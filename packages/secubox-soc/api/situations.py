# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Situations de la Vigie SOC (#3963) : ce qui se passe, trié par urgence. Lecture seule, aucun balayage de journal.

Sources, toutes déjà calculées ailleurs : WAF (`/dossiers/sites` pour les sites sous attaque et les décisions en attente,
`/populations` pour les campagnes), actord (propositions de SADE) et la base de décisions, santé (`health-doctor.json`,
`health/status.json`). Le WAF est lu dans les fichiers que ses tâches de fond écrivent (#4257) ; tout est calculé par
un fil de fond, chaque minute, en double tampon : la route rend le dernier relevé, jamais un calcul.

Une source injoignable, trop ancienne ou périmée est DITE dans `sources` et n'est jamais lue comme « rien à signaler » :
les chiffres qui en dépendent valent null. Les noms de services et de
sites relevés par la Santé sont un inventaire : administrateur réel seulement. Les phrases sont construites ici à partir de mesures ; aucune adresse ne sort."""
import asyncio
import json
import os
import re
import stat
import tempfile
import threading
import time
from collections import OrderedDict
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends

from secubox_core.auth import require_lecture

from . import defense, defense_etat, substrat

router = APIRouter(tags=["situations"])
log = logging.getLogger("secubox.soc.situations")

DELAI_S = 4.0
ECHEANCE_S = 12.0        # une passe de fond entière, toutes sources comprises
PARIS = ZoneInfo("Europe/Paris")
SITES_MAX, POPULATIONS_MAX, VITAUX_MAX, LENTS_MAX = 6, 12, 8, 8
SANTE_FRAICHE_S = 600
SONDE_ARRETEE_S = 24 * 3600   # sans relevé depuis un jour : la sonde est arrêtée
TAILLE_MAX = 4 * 1024 * 1024
VUES_MAX = 24 * 1024 * 1024      # vues prêtes du WAF (dossiers de tous les sites)
WAF_PERIME_S = 600               # même seuil que le WAF (`dossiers.PERIME_S`)
PERIODE_S = 60.0                 # une passe de fond par minute (#4257)
DOUBLE_TAMPON_S = 900            # une passe partielle ne remplace pas un relevé complet de moins de 15 min (#3011)
POPULATIONS_FRAICHES_S = 2 * 3600
DEFAUTS = {"SECUBOX_SOC_SANTE": "/var/cache/secubox/health-doctor.json",
           "SECUBOX_SOC_SANTE_SITES": "/var/cache/secubox/health/status.json",
           # #4257 : relevés prêts du WAF, lus en fichier (groupe secubox-waf) — plus de socket par calcul
           "SECUBOX_SOC_WAF_VUES": "/var/lib/secubox/waf/dossiers-vues.json",
           "SECUBOX_SOC_WAF_POPULATIONS": "/var/lib/secubox/waf/populations.json",
           # #4257 : dernier relevé des situations, écrit par la tâche de fond en double tampon
           "SECUBOX_SOC_SITUATIONS": "/var/lib/secubox/soc/situations"}

FAMILLES = {"collecte": "Collecte", "messagerie": "Mots de passe sur la messagerie",
            "acces_distant": "Balayage des leurres de service", "balayage_web": "Balayage des sites web",
            "autre": "Autre activité"}
GESTES_FAMILLE = {"collecte": "Recopie du contenu", "messagerie": "Essais de mots de passe sur la messagerie",
                  "acces_distant": "Essais sur les leurres de service", "balayage_web": "Sondes de chemins de sites web",
                  "autre": "Activité hostile"}
CLASSES = {"proxy_loue": "Relais loués", "hebergeur": "Hébergeurs", "acces": "Accès grand public",
           "mobile_partage": "Mobile ou satellite", "cdn": "Réseaux de diffusion", "relais_vie_privee": "Relais de vie privée",
           "scanner_recherche": "Balayeurs de recherche", "inconnu": "Réseau inconnu"}
GESTES = {"ban": ("bannissement", "bannissements"), "limiter": ("ralentissement", "ralentissements"),
          "leurre": ("envoi vers un leurre", "envois vers un leurre"), "prolonger": ("prolongation", "prolongations")}
VITAUX = {"haproxy": "L’entrée du site (HAProxy)", "nginx": "Le serveur web (nginx)", "secubox-metrics": "Les mesures de la box",
          "secubox-hub": "Le tableau de bord", "gitea-lxc": "Le dépôt de code", "mail-lxc": "Le courrier",
          "cookie-audit-ledger": "Le registre des cookies", "filesystems": "Les disques", "waf-selftest": "L’essai de blocage du WAF",
          "clamav": "L’antivirus"}

_NOM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
OPERATEUR_MIN = 60             # part des adresses au-delà de laquelle l'opérateur nomme la campagne
_POP_ID = re.compile(r"^[A-Za-z0-9:_-]{1,96}$")
_ADRESSE = re.compile(r"(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9a-fA-F]{0,4}:){3,7}[0-9a-fA-F]{0,4})(?![\w.])")


# ── français ─────────────────────────────────────────────────────────────────────────────────────────────────────

def nb(n: Any) -> str:
    return f"{int(n):,}".replace(",", " ")


def pl(n: int, sing: str, plur: str) -> str:
    return f"{nb(n)} {sing if abs(int(n)) < 2 else plur}"


def _entier(v: Any) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _n(v: Any) -> int:
    return _entier(v) or 0


def _texte(v: Any, taille: int = 200) -> str:
    """Texte venu d'une source, borné ; une adresse n'en sort jamais."""
    s = v if isinstance(v, str) else ""
    return _ADRESSE.sub("adresse masquée", "".join(c if c.isprintable() else " " for c in s))[:taille]


# ── sources ──────────────────────────────────────────────────────────────────────────────────────────────────────

class Sources:
    """État de lecture de chaque source, dans l'ordre d'affichage."""

    def __init__(self):
        self.l: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    def dire(self, ident: str, nom: str, erreur: Optional[str] = None, arret: Optional[int] = None) -> None:
        """`arret` : date du dernier relevé d'une sonde qui ne tourne plus (ni lue, ni en panne)."""
        self.l[ident] = {"id": ident, "nom": nom, "ok": erreur is None, "erreur": erreur}
        if arret is not None:
            self.l[ident]["arret"] = int(arret)

    def ok(self, *idents: str) -> bool:
        return all(self.l.get(i, {}).get("ok") for i in idents)


def _motif(r: Dict[str, Any]) -> str:
    e = str(r.get("erreur") or "")
    if e.startswith("http 404"):
        return "mesure absente de cette version"
    if e.startswith(("http 401", "http 403")):
        return "lecture refusée"
    if e == "délai":
        return "ne répond pas à temps"
    return "injoignable"


_memo_vues: Dict[str, Any] = {"cle": None, "vues": None}


def _vues_waf() -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Vues prêtes du WAF (#4257), relues une fois par écriture. (vues, motif) ; (None, None) : pas encore écrites."""
    chemin = os.environ.get("SECUBOX_SOC_WAF_VUES") or DEFAUTS["SECUBOX_SOC_WAF_VUES"]
    try:
        st = os.stat(chemin)
    except FileNotFoundError:
        return None, None
    except OSError:
        return None, "http 403"
    cle = (chemin, st.st_mtime_ns, st.st_ino, st.st_size)
    if _memo_vues["cle"] == cle:
        return _memo_vues["vues"], None
    d, motif = _fichier("SECUBOX_SOC_WAF_VUES", VUES_MAX)
    if motif == "aucune mesure":
        return None, None
    v = d.get("vues") if isinstance(d, dict) else None
    if motif or not isinstance(v, dict) or not all(isinstance(v.get(k), dict) for k in ("commun", "dossiers", "liste")):
        return None, "http 403" if motif == "illisible" else "réponse inattendue"
    _memo_vues.update(cle=cle, vues=v)
    return v, None


def _avec_age_waf(d: Dict[str, Any], maintenant: float) -> Dict[str, Any]:
    age = max(0, int(maintenant - (_entier(d.get("genere_le")) or 0)))
    return {**d, "age_s": age, "perime": age > WAF_PERIME_S, "disponible": True}


def _waf_fichier(chemin: str) -> Dict[str, Any]:
    """Même réponse que les routes du WAF (`/dossiers/sites`, `/dossiers/sites/<site>`, `/populations`), lue dans les
    fichiers que ses tâches de fond écrivent : aucun appel au WAF, aucun calcul chez lui (#4257)."""
    t = time.time()
    if chemin == "/populations":
        d, motif = _fichier("SECUBOX_SOC_WAF_POPULATIONS")
        if motif == "aucune mesure":
            return {"ok": True, "donnees": {"disponible": False}, "erreur": None}
        if motif or not isinstance(d, dict) or not isinstance(d.get("populations"), list):
            return {"ok": False, "donnees": None, "erreur": "http 403" if motif == "illisible" else "réponse inattendue"}
        g = d.get("genere_le")
        age = int(t - g) if isinstance(g, (int, float)) and not isinstance(g, bool) else None
        return {"ok": True, "donnees": {**d, "disponible": True, "age_s": age}, "erreur": None}
    v, motif = _vues_waf()
    if motif:
        return {"ok": False, "donnees": None, "erreur": motif}
    if chemin == "/dossiers/sites":
        if v is None:
            return {"ok": True, "donnees": {"disponible": False, "genere_le": None, "couverture_depuis": None}, "erreur": None}
        return {"ok": True, "donnees": {**_avec_age_waf(v["liste"], t), "calmes": []}, "erreur": None}
    if chemin.startswith("/dossiers/sites/"):
        d = v["dossiers"].get(chemin[len("/dossiers/sites/"):]) if v else None
        if not isinstance(d, dict):
            return {"ok": False, "donnees": None, "erreur": "http 404"}
        return {"ok": True, "donnees": {**_avec_age_waf(v["commun"], t), **d}, "erreur": None}
    return {"ok": False, "donnees": None, "erreur": "http 404"}


def _lire_waf(chemin: str, entetes: Dict[str, str], echeance: float) -> Dict[str, Any]:
    r = _waf_fichier(chemin)
    if r["ok"] and not isinstance(r["donnees"], dict):
        return {"ok": False, "donnees": None, "erreur": "réponse inattendue"}
    return r


def _fichier(var: str, maxi: int = TAILLE_MAX) -> Tuple[Any, Optional[str]]:
    return _json_borne(os.environ.get(var) or DEFAUTS[var], maxi)


def _json_borne(chemin: str, maxi: int = TAILLE_MAX) -> Tuple[Any, Optional[str]]:
    """JSON d'un fichier ordinaire (jamais un lien), borné. (donnée, motif)."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, "aucune mesure"
    except OSError:
        return None, "illisible"
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None, "illisible"
            brut = f.read(maxi + 1)
        return (json.loads(brut.decode("utf-8")), None) if len(brut) <= maxi else (None, "illisible")
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None, "illisible"


def _epoque(v: Any) -> Optional[int]:
    if not isinstance(v, str) or len(v) > 40:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())


# ── fabrique ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _situation(ident: str, titre: str, sous: str, etiquettes: List[List[str]], urgence: int, phrase: str, **k: Any) -> Dict[str, Any]:
    vide = {"serie": None, "serie_jours": None, "serie_note": None, "jours_fin": None, "couches": None, "debut": None, "pas": 3600, "partielles": [],
            "attaque": False, "chaine": [], "categories": [], "origine": {"unite": "", "lignes": []}, "faits": [], "geste": None,
            "poids": 0}
    return {**vide, "id": ident, "titre": titre, "sous_titre": sous, "etiquettes": etiquettes, "urgence": urgence, "phrase": phrase, **k}


def _geste(libelle: str, href: str, note: str, genre: str = "") -> Dict[str, str]:
    return {"libelle": libelle, "href": href, "note": note, "genre": genre}


_ACTOR = ("Voir ce qui serait banni", "/actor/", "Ouvre Actor. Rien n’est posé avant ta confirmation.", "r")


def _cible(nom: Any, servies: Optional[set]) -> str:
    """Nom d'un site que le WAF sert ; sinon un nom venu de l'attaquant, jamais recopié. Sans relevé du WAF, rien à dire."""
    if not isinstance(nom, str) or not nom or servies is None:
        return ""
    return nom if nom in servies and _NOM.match(nom) else "un nom non servi"


def _operateur(p: Dict[str, Any]) -> Tuple[str, int]:
    """(nom, part en %) de l'opérateur qui porte l'essentiel d'une population ; ("", 0) s'il n'y en a pas. Le nom vient de
    l'annuaire des réseaux, pas de l'attaquant ; il est borné quand même."""
    l, n = p.get("reseaux_top"), _n(p.get("adresses"))
    if not isinstance(l, list) or not l or not isinstance(l[0], dict) or n < 1:
        return "", 0
    nom = " ".join(_texte(l[0].get("org"), 60).split())
    part = min(100, 100 * _n(l[0].get("adresses")) // n)
    return (nom, part) if nom and part >= OPERATEUR_MIN else ("", 0)


def _distinguer(pops: List[Dict[str, Any]]) -> None:
    """Deux campagnes de même titre : le nombre de réseaux les distingue, puis, au besoin, celui des adresses actives."""
    reseaux = [x.pop("reseaux", 0) for x in pops]
    for suffixe in (lambda i: pl(reseaux[i], "réseau", "réseaux") if reseaux[i] else "",
                    lambda i: pl(pops[i]["poids"], "adresse", "adresses")):
        vus: Dict[str, int] = {}
        for x in pops:
            vus[x["titre"]] = vus.get(x["titre"], 0) + 1
        for i, x in enumerate(pops):
            if vus[x["titre"]] > 1 and suffixe(i):
                x["titre"] += f" · {suffixe(i)}"


def _population(p: Dict[str, Any], rotation: Dict[str, Dict[str, Any]], propose: bool, servies: Optional[set], releve: Optional[int],
                maintenant: float) -> Optional[Dict[str, Any]]:
    ident = p.get("id")
    if not isinstance(ident, str) or not _POP_ID.match(ident) or p.get("etat") == "inactive" or not _n(p.get("actives_24h")):
        return None
    fam = p.get("famille")
    fam = fam if isinstance(fam, str) and fam in FAMILLES else "autre"
    cible = _cible(p.get("nom_cible"), servies) if fam not in ("messagerie", "acces_distant") else ""     # là, la cible est un compte
    nom = FAMILLES[fam] + (f" : {cible}" if cible else "")
    operateur, part = _operateur(p)
    n, act, ban = _n(p.get("adresses")), _n(p.get("actives_24h")), _n(p.get("bannies_24h"))
    une, reseaux, tourne = _n(p.get("une")), _n(p.get("reseaux")), p.get("rotation") is True
    nom += f" · {operateur}" if operateur else ""
    camp = rotation.get(ident)
    a_bannir = _n(camp.get("a_bannir")) if camp and propose else 0
    bannie = p.get("etat") == "bannie"
    serie = p.get("serie") if isinstance(p.get("serie"), list) and len(p["serie"]) == 7 else []
    jours = [_entier(v) for v in serie]
    etiq = ([["à décider", "r"]] if a_bannir else []) + ([["adresses tournantes", "o"]] if tourne else []) + \
        ([["bannie", "v"]] if bannie else [["observée", "o" if tourne else ""]])
    ou = f" sur {cible}" if cible else ""
    de = f" de {pl(reseaux, 'réseau', 'réseaux')}" if reseaux else ""
    phrase = [f"{GESTES_FAMILLE[fam]}{ou} depuis {pl(n, 'adresse', 'adresses')}{de} en sept jours."]
    if operateur:
        phrase.append(f"{'Toutes' if part >= 100 else f'{part} % des adresses'} appartiennent à {operateur}.")
    if tourne and une:
        phrase.append(f"{une} % des adresses n’ont été vues qu’une fois.")
    if ban >= act:
        phrase.append("La seule active depuis 24 h est bannie." if act == 1 else f"Les {nb(act)} actives depuis 24 h sont toutes bannies.")
    else:
        phrase.append(f"{pl(act, 'est active', 'sont actives')} depuis 24 h, "
                      + ("aucune n’est bannie." if not ban else f"{nb(ban)} {'est bannie' if ban < 2 else 'sont bannies'}."))
    avant = [v for v in jours[:-2] if v is not None] if len(jours) == 7 else []
    # la dernière case est le jour du RELEVÉ : juste après minuit ce n'est pas aujourd'hui, et « hier » n'est pas encore complet
    meme_jour = releve is not None and datetime.fromtimestamp(releve, PARIS).date() == datetime.fromtimestamp(maintenant, PARIS).date()
    if meme_jour and len(jours) == 7 and jours[-2] is not None and avant:
        moy = round(sum(avant) / len(avant))
        phrase.append(f"Hier : {pl(jours[-2], 'tentative', 'tentatives')}, contre {nb(moy)} par jour en moyenne les jours d’avant.")
    if a_bannir:
        phrase.append(f"{pl(a_bannir, 'adresse est proposée', 'adresses sont proposées')} au bannissement et "
                      f"{'attend' if a_bannir < 2 else 'attendent'} ta décision.")
    faits = []
    if _n(p.get("premier")):
        faits.append({"ts": p["premier"], "texte": "Première tentative de la période", "preuve": "relevé des populations"})
    if camp and _n(camp.get("etablie_le")):
        faits.append({"ts": camp["etablie_le"], "texte": f"Campagne à adresses tournantes reconnue : {pl(_n(camp.get('sources')), 'adresse', 'adresses')}",
                      "preuve": "détecteur de rotation"})
    if a_bannir and _n(camp.get("dernier")):
        faits.append({"ts": camp["dernier"], "texte": pl(a_bannir, "adresse proposée au bannissement", "adresses proposées au bannissement"),
                      "preuve": "attend ta décision"})
    if _n(p.get("dernier")):
        faits.append({"ts": p["dernier"], "texte": "Dernière tentative vue", "preuve": "relevé des populations"})
    faits.sort(key=lambda f: f["ts"])
    classes = p.get("classes") if isinstance(p.get("classes"), dict) else {}
    return _situation(
        "population:" + ident, nom, f"{pl(act, 'adresse active', 'adresses actives')} en 24 h", etiq,
        100 if a_bannir else 35 if bannie else 70 if tourne else 50, " ".join(phrase),
        serie_jours=jours if any(v is not None for v in jours) else None, jours_fin=releve,
        serie_note="Cette campagne est mesurée par jour, pas par heure ; la dernière journée du relevé est partielle.",
        chaineTitre="Les adresses, de la vue au blocage",
        chaine=[{"nom": "Vues en sept jours", "n": n, "cle": "recues", "def": "Adresses distinctes de la population."},
                {"nom": "Actives depuis 24 h", "n": act, "cle": "hostiles", "def": "Adresses revues depuis 24 h."},
                {"nom": "Bannies depuis 24 h", "n": ban, "cle": "arrete", "def": "Adresses actives bannies depuis 24 h."}],
        origine={"unite": "%", "lignes": [{"cle": c, "nom": CLASSES[c], "n": _n(v)} for c, v in classes.items() if c in CLASSES]},
        faits=faits, poids=act, reseaux=reseaux,
        geste=_geste(*_ACTOR) if a_bannir else _geste("Ouvrir la campagne dans le WAF", "/waf/#campaigns", "Le détail de la population vit dans le WAF."))


def _site(d: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ident = d.get("id")
    if not isinstance(ident, str) or not _NOM.match(ident):
        return None
    prendre = ("serie", "couches", "chaine", "categories", "faits", "debut", "pas", "partielles", "attaque")
    origine = d.get("origine") if isinstance(d.get("origine"), dict) else {"unite": "", "lignes": []}
    # « à décider » est porté par la campagne : une décision ne se compte pas deux fois
    etiq = [[_texte(t[0], 40), t[1]] for t in d.get("etiquettes", []) if isinstance(t, list) and len(t) == 2 and t[0] != "à décider"]
    faits = [{"ts": f.get("ts"), "texte": _texte(f.get("texte")), "preuve": _texte(f.get("preuve"), 60)}
             for f in d.get("faits", []) if isinstance(f, dict)]
    return _situation("site:" + ident, _texte(d.get("titre"), 253), _texte(d.get("sous_titre")), etiq, 80, _texte(d.get("phrase"), 1200),
                      **{**{k: d[k] for k in prendre if k in d}, "faits": faits}, origine=origine, poids=_n(d.get("total")), chaineTitre="Le mur, en 24 h",
                      geste=_geste("Ouvrir le dossier du site", "/waf/#sites:" + ident, "Le détail par site vit dans le WAF."))


def _candidats(cle: str, d: Any) -> Optional[Dict[str, Any]]:
    """Adresses que les bans automatiques proposent sans les poser (mode propose)."""
    if not isinstance(d, dict) or d.get("etat") != "ok" or d.get("mode") != "propose" or not _n(d.get("a_bannir")):
        return None
    n = d["a_bannir"]
    origine = "par les campagnes corrélées" if cle == "campagnes" else "par le suivi des acteurs"
    return _situation(
        "candidats:" + cle, "Adresses proposées au bannissement", f"{pl(n, 'adresse', 'adresses')}, {origine}", [["à décider", "r"]], 95,
        f"{pl(n, 'adresse est proposée', 'adresses sont proposées')} au bannissement {origine}. Le mode est « proposer » : rien n’est posé.",
        chaine=[{"nom": "Proposées", "n": n, "cle": "passe", "def": "Adresses distinctes à bannir selon l’état publié."},
                {"nom": "Déjà bannies", "n": _entier(d.get("bannis")), "cle": "arrete", "def": "Adresses distinctes déjà bannies."}],
        faits=[{"ts": d["genere_le"], "texte": "État publié par le pare-feu", "preuve": "pare-feu"}] if _n(d.get("genere_le")) else [],
        poids=n, geste=_geste(*_ACTOR))


def _rotation_seule(c: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Campagne à adresses tournantes qui propose des bans et n'a pas (encore) de population au relevé."""
    n, hote = _n(c.get("a_bannir")), c.get("hote")
    if not n:
        return None
    hote = hote if isinstance(hote, str) and _NOM.match(hote) else "un nom non servi"
    return _situation(
        "rotation:" + _texte(c.get("id"), 32), "Adresses tournantes : " + hote, f"{pl(n, 'adresse proposée', 'adresses proposées')} au bannissement",
        [["à décider", "r"], ["adresses tournantes", "o"]], 100,
        f"Campagne reconnue à {pl(_n(c.get('sources')), 'adresse', 'adresses')}. {pl(n, 'est proposée', 'sont proposées')} au bannissement et "
        f"{'attend' if n < 2 else 'attendent'} ta décision.",
        chaine=[{"nom": "Vues", "n": _entier(c.get("sources")), "cle": "recues"}, {"nom": "Épargnées", "n": _entier(c.get("epargnees")), "cle": "hostiles"},
                {"nom": "Proposées", "n": n, "cle": "passe"}, {"nom": "Bannies", "n": _entier(c.get("bannies")), "cle": "arrete"}],
        faits=[{"ts": c[k], "texte": t, "preuve": "détecteur de rotation"} for k, t in
               (("etablie_le", "Campagne reconnue"), ("dernier", "Dernière adresse vue")) if _n(c.get(k))],
        poids=n, geste=_geste(*_ACTOR))


def _sade(s: Sources, echeance: float) -> Optional[Dict[str, Any]]:
    """Propositions de SADE en attente (même règle que /defense/proposals : sans décision, ou à redécider)."""
    r = substrat.lire("actord", "/proposals", entetes={"X-Sbx-Vue": "complete"}, delai=DELAI_S, echeance=echeance)
    if not r["ok"]:
        s.dire("sade", "Propositions de SADE", _motif(r))
        return None
    try:
        etats = defense_etat.etats_decisions()
        mode = defense_etat.mode_courant()
    except defense_etat.EtatIndisponible:
        s.dire("sade", "Propositions de SADE", "base des décisions illisible")
        return None
    s.dire("sade", "Propositions de SADE")
    attente = [p for p in defense._propositions(r) if p["geste"] in GESTES and etats.get(p["empreinte"], "en_attente") == "en_attente"]
    if not attente:
        return None
    n, par = len(attente), {g: sum(p["geste"] == g for p in attente) for g in GESTES}
    detail = ", ".join(pl(k, *GESTES[g]) for g, k in par.items() if k)
    scores = [p["score"] for p in attente if p["score"] is not None]
    demande = mode in ("reactive", "active")
    d = r["donnees"] if isinstance(r["donnees"], dict) else {}
    ts = d.get("genere_le")
    return _situation(
        "sade", "Propositions de SADE", f"{pl(n, 'geste proposé', 'gestes proposés')}", [["à décider", "r"]] if demande else [["observation", ""]],
        90 if demande else 25,
        f"SADE propose {pl(n, 'geste', 'gestes')} : {detail}." + (f" Le score le plus haut est {max(scores)} sur 100." if scores else "")
        + (f" {'Il attend' if n < 2 else 'Ils attendent'} ta décision." if demande else " SADE est en observation : rien ne t’est demandé."),
        chaineTitre="Les gestes proposés", chaine=[{"nom": GESTES[g][0][:1].upper() + GESTES[g][0][1:], "n": k, "cle": "passe"} for g, k in par.items() if k],
        faits=[{"ts": int(ts), "texte": "Propositions recalculées", "preuve": "SADE"}] if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0 else [],
        poids=n, geste=_geste("Ouvrir les propositions", "/soc/#tdef", "Chaque geste se décide un par un, dans Cyber Defense Live.", "r" if demande else ""))


def _sante(s: Sources, maintenant: float, admin: bool) -> Tuple[List[Dict[str, Any]], int]:
    """Services vitaux en échec et sites lents ou muets : seulement ce qu'une mesure fraîche dit. Leurs noms sont un
    inventaire : administrateur réel seulement, les autres lecteurs reçoivent des comptes. Rend aussi ce qui est tu."""
    out: List[Dict[str, Any]] = []
    tus = 0
    d, motif = _fichier("SECUBOX_SOC_SANTE")
    ts = _epoque(d.get("generated_at")) if isinstance(d, dict) else None
    if motif is None and (ts is None or not isinstance(d.get("checks"), dict)):
        motif = "illisible"
    if motif is None and maintenant - ts > SANTE_FRAICHE_S:
        motif = "mesure périmée"
    s.dire("sante", "Santé des services vitaux", motif)
    if motif is None:
        pannes = [c for c, e in d["checks"].items() if isinstance(e, dict) and e.get("ok") is False and e.get("niveau") != "avertissement"
                  and isinstance(c, str) and _NOM.match(c)]
        if pannes and not admin:
            out.append(_situation(
                "vitaux", "Services vitaux en échec", pl(len(pannes), "contrôle", "contrôles"), [["service en échec", "r"]], 85,
                f"{pl(len(pannes), 'contrôle échoue', 'contrôles échouent')} au dernier passage. Les noms sont réservés à l’administrateur.",
                faits=[{"ts": ts, "texte": pl(len(pannes), "contrôle en échec", "contrôles en échec"), "preuve": "contrôle de santé"}], poids=len(pannes),
                geste=_geste("Ouvrir la Santé", "/health/", "Le détail vit dans la page Santé.", "r")))
        tus = max(0, len(pannes) - VITAUX_MAX) if admin else 0
        for c in pannes[:VITAUX_MAX] if admin else []:
            nom = VITAUX.get(c, c)
            out.append(_situation(
                "vital:" + c, nom, "Contrôle en échec", [["service en échec", "r"]], 85,
                f"Le contrôle « {c} » échoue au dernier passage. Les contrôles passent chaque minute.",
                faits=[{"ts": ts, "texte": "Contrôle en échec", "preuve": "contrôle de santé"}], poids=1,
                geste=_geste("Ouvrir la Santé", "/health/", "Le détail et le bouton « Réparer » vivent dans la page Santé.", "r")))
    d, motif = _fichier("SECUBOX_SOC_SANTE_SITES")
    ts = _epoque(d.get("timestamp")) if isinstance(d, dict) else None
    if motif is None and (ts is None or not isinstance(d.get("vhosts"), dict)):
        motif = "illisible"
    if motif is None and maintenant - ts > SANTE_FRAICHE_S:
        motif = "mesure périmée"
    # une sonde arrêtée depuis longtemps n'est pas une source en panne : rien n'est mesuré, c'est dit une fois, sans alerte
    if motif == "mesure périmée" and maintenant - ts > SONDE_ARRETEE_S:
        s.dire("sante_sites", "Temps de réponse des sites", "non mesuré, la sonde ne tourne plus", arret=ts)
    else:
        s.dire("sante_sites", "Temps de réponse des sites", motif)
    if motif is None:
        sites = [(n, v) for n, v in d["vhosts"].items() if isinstance(n, str) and _NOM.match(n) and isinstance(v, dict)]
        lents = sorted(((n, float(v["latency_ms"])) for n, v in sites if v.get("status") == "slow"
                        and isinstance(v.get("latency_ms"), (int, float)) and not isinstance(v.get("latency_ms"), bool) and 0 <= v["latency_ms"] < 1e7), key=lambda x: -x[1])
        # « down » compte aussi les refus voulus (401, 403, 404) : seuls un délai dépassé ou une erreur 5xx disent une panne
        muets = sorted(n for n, v in sites if v.get("status") == "down" and (v.get("error") == "timeout" or _n(v.get("status_code")) >= 500))
        if muets:
            out.append(_situation(
                "sites-muets", "Sites sans réponse", pl(len(muets), "site", "sites"), [["service en échec", "r"]], 82,
                f"{pl(len(muets), 'site ne répond', 'sites ne répondent')} pas ou {'rend' if len(muets) < 2 else 'rendent'} une erreur au dernier contrôle"
                + (f"\u00a0: {_liste_noms(muets)}." if admin else "."),
                faits=[{"ts": ts, "texte": n, "preuve": "contrôle de santé"} for n in muets[:LENTS_MAX]] if admin else
                [{"ts": ts, "texte": pl(len(muets), "site sans réponse", "sites sans réponse"), "preuve": "contrôle de santé"}], poids=len(muets),
                geste=_geste("Ouvrir la Santé", "/health/", "Le détail par site vit dans la page Santé.", "r")))
        if lents:
            out.append(_situation(
                "sites-lents", "Sites lents", pl(len(lents), "site", "sites"), [["service lent", "o"]], 55,
                f"{pl(len(lents), 'site dépasse', 'sites dépassent')} le seuil de réponse au dernier contrôle. Le plus lent "
                + (f"est {lents[0][0]}, à" if admin else "répond en") + f" {nb(round(lents[0][1]))} ms.",
                chaineTitre="Temps de réponse (ms)" if admin else None,
                chaine=[{"nom": n, "n": round(v), "cle": "passe"} for n, v in lents[:LENTS_MAX]] if admin else [],
                faits=[{"ts": ts, "texte": f"{n} : {nb(round(v))} ms", "preuve": "contrôle de santé"} for n, v in lents[:LENTS_MAX]] if admin else
                [{"ts": ts, "texte": f"Temps le plus long : {nb(round(lents[0][1]))} ms", "preuve": "contrôle de santé"}], poids=len(lents),
                geste=_geste("Ouvrir la Santé", "/health/", "Le détail par site vit dans la page Santé.")))
    return out, tus


def _liste_noms(noms: List[str], n: int = 3) -> str:
    vus = ", ".join(noms[:n])
    return vus if len(noms) <= n else f"{vus} et {pl(len(noms) - n, 'autre', 'autres')}"


def calculer(entetes: Dict[str, str], maintenant: float, admin: bool = False, echeance: Optional[float] = None) -> Dict[str, Any]:
    s, out = Sources(), []
    fin = time.monotonic() + ECHEANCE_S if echeance is None else echeance
    r = _lire_waf("/dossiers/sites", entetes, fin)
    sites = r["donnees"] if r["ok"] else None
    chiffrable = False
    if sites is not None and sites.get("disponible") is not True:
        s.dire("waf_sites", "WAF, relevé par site", "premier relevé en cours")
        sites = None
    elif sites is None:
        s.dire("waf_sites", "WAF, relevé par site", _motif(r))
    elif sites.get("perime") is True or sites.get("journal") == "illisible":
        s.dire("waf_sites", "WAF, relevé par site", "relevé figé")
        sites = None                    # un relevé figé n'est pas « les 24 dernières heures » ni « en ce moment »
    elif sites.get("rattrapage") is True or sites.get("complet") is False:
        s.dire("waf_sites", "WAF, relevé par site", "lecture en retard, chiffres suspendus")
    else:
        s.dire("waf_sites", "WAF, relevé par site")
        chiffrable = True
    dec = sites.get("decisions") if sites and isinstance(sites.get("decisions"), dict) else {}
    rot = dec.get("rotation") if isinstance(dec.get("rotation"), dict) else {}
    camps = {c["id"]: c for c in (rot.get("campagnes") if isinstance(rot.get("campagnes"), list) else [])
             if isinstance(c, dict) and isinstance(c.get("id"), str)}
    propose = rot.get("mode") == "propose" and rot.get("etat") == "ok"
    servies = {x for x in sites["cibles_servies"] if isinstance(x, str)} if sites and isinstance(sites.get("cibles_servies"), list) else None

    r = _lire_waf("/populations", entetes, fin)
    pops: List[Dict[str, Any]] = []
    if not r["ok"]:
        s.dire("waf_populations", "WAF, campagnes", _motif(r))
    elif r["donnees"].get("disponible") is not True or not isinstance(r["donnees"].get("populations"), list):
        s.dire("waf_populations", "WAF, campagnes", "aucun relevé")
    else:
        age = _entier(r["donnees"].get("age_s"))
        if age is None or age > POPULATIONS_FRAICHES_S:
            s.dire("waf_populations", "WAF, campagnes", "relevé figé")     # ni « depuis 24 h » ni « hier » sur un vieux relevé
        else:
            s.dire("waf_populations", "WAF, campagnes", "relevé partiel" if r["donnees"].get("complet") is False else None)
            releve = int(maintenant) - age
            pops = [x for x in (_population(p, camps, propose, servies, releve, maintenant) for p in r["donnees"]["populations"]
                                if isinstance(p, dict)) if x]
    pops.sort(key=lambda x: (-x["urgence"], -x["poids"]))
    _distinguer(pops)
    out += pops[:POPULATIONS_MAX]
    couvertes = {x["id"].split(":", 1)[1] for x in pops}
    if propose:
        out += [x for x in (_rotation_seule(c) for i, c in camps.items() if i not in couvertes) if x]
    out += [x for x in (_candidats(k, dec.get(k)) for k in ("campagnes", "acteurs")) if x]

    attaques = [x for x in ((sites or {}).get("sites") or []) if isinstance(x, dict) and x.get("attaque") is True
                and isinstance(x.get("id"), str) and _NOM.match(x["id"]) and x["id"] != "noms-inconnus"] if chiffrable else []
    muet = False
    for x in attaques[:SITES_MAX]:
        d = {"ok": False, "erreur": "délai"} if muet else _lire_waf("/dossiers/sites/" + x["id"], entetes, fin)
        # un WAF qui ne répond plus : les suivants ne sont pas attendus ; un 404 (site sorti du relevé) ne dit rien des autres
        muet = muet or (not d["ok"] and not str(d.get("erreur") or "").startswith("http "))
        v = _site(d["donnees"] if d["ok"] and d["donnees"].get("disponible") is True else {**x, "phrase": "Site sous attaque. Le détail n’a pas pu être lu."})
        if v:
            out.append(v)
    sade = _sade(s, fin)
    if sade:
        out.append(sade)
    sante, vitaux_tus = _sante(s, maintenant, admin)
    out += sante
    out.sort(key=lambda x: (-x["urgence"], -x["poids"], x["titre"]))

    ch = sites.get("chiffres") if chiffrable and isinstance(sites.get("chiffres"), dict) else {}
    series = ch.get("series") if isinstance(ch.get("series"), dict) else {}
    decideurs = s.ok("waf_sites", "sade") and rot.get("tronque") is not True
    a_decider = sum(1 for x in out if ["à décider", "r"] in x["etiquettes"])
    complet = all(x["ok"] for x in s.l.values() if "arret" not in x)
    autres = {"populations": max(0, len(pops) - POPULATIONS_MAX), "sites": max(0, len(attaques) - SITES_MAX), "vitaux": vitaux_tus}
    partiel = not complet or any(autres.values()) or rot.get("tronque") is True
    return {
        "genere_le": int(maintenant), "situations": out, "sources": list(s.l.values()), "complet": complet, "autres": autres,
        "chiffres": {
            # une source muette : le compte connu est un minimum annoncé ; sans rien de connu, null (jamais 0)
            "a_decider": a_decider if decideurs or a_decider else None, "a_decider_partiel": not decideurs,
            "en_cours": len(out) if not partiel or out else None, "en_cours_partiel": partiel,
            "ecartees_24h": _entier(ch.get("ecartees")), "passees_24h": _entier(ch.get("passees")),
            "series": {"ecartees": series.get("ecartees"), "passees": series.get("passees")},
            "heures_mesurees": _entier((sites or {}).get("heures_mesurees"))},
    }


# ── service (#4257) : tâche de fond en double tampon ; la route ne calcule jamais ───────────────────────────────────
# Le calcul ne dépend plus de l'appelant (WAF lu en fichier, actord sans jeton, santé en fichier) : deux vues seulement,
# administrateur réel ou lecteur, calculées chaque minute par un fil de fond. La route rend la dernière, avec son âge.

_RELEVES: Dict[bool, Optional[Dict[str, Any]]] = {True: None, False: None}
_VERROU = threading.Lock()
_fil: Dict[str, Any] = {"fil": None}


def _chemin(admin: bool) -> str:
    base = os.environ.get("SECUBOX_SOC_SITUATIONS") or DEFAUTS["SECUBOX_SOC_SITUATIONS"]
    return os.path.join(base, "situations-admin.json" if admin else "situations-lecture.json")


def _valide(d: Any) -> bool:
    return isinstance(d, dict) and isinstance(d.get("situations"), list) and isinstance(d.get("genere_le"), int) \
        and isinstance(d.get("sources"), list)


def lire_releve(admin: bool) -> Optional[Dict[str, Any]]:
    """Le dernier relevé de cette vue : en mémoire, sinon le fichier de la dernière passe (redémarrage). Jamais calculé."""
    with _VERROU:
        p = _RELEVES[admin]
    if p is not None:
        return p
    d, motif = _json_borne(_chemin(admin), VUES_MAX)
    if motif or not _valide(d):
        return None
    with _VERROU:
        if _RELEVES[admin] is None:
            _RELEVES[admin] = d
        return _RELEVES[admin]


def _garder(neuf: Dict[str, Any], en_place: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Double tampon (#3011) : un relevé partiel ne remplace pas un relevé complet de moins de DOUBLE_TAMPON_S."""
    if neuf.get("complet") is True or not en_place or en_place.get("complet") is not True:
        return neuf
    return en_place if neuf["genere_le"] - en_place["genere_le"] < DOUBLE_TAMPON_S else neuf


def _ecrire(chemin: str, releve: Dict[str, Any]) -> bool:
    """Temporaire du même dossier puis rename : un lecteur voit l'ancien relevé entier ou le nouveau entier."""
    dossier = os.path.dirname(chemin)
    tmp = None
    try:
        os.makedirs(dossier, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".situations-", suffix=".tmp", dir=dossier)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o640)
            json.dump(releve, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, chemin)
        return True
    except (OSError, TypeError, ValueError):
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False


def produire(maintenant: Optional[float] = None) -> None:
    """Une passe de fond : les deux vues, chacune gardée en double tampon puis écrite atomiquement."""
    for admin in (True, False):
        t = time.time() if maintenant is None else maintenant
        neuf = calculer({}, t, admin, time.monotonic() + ECHEANCE_S)
        en_place = lire_releve(admin)
        garde = _garder(neuf, en_place)
        with _VERROU:
            _RELEVES[admin] = garde
        if garde is neuf:
            _ecrire(_chemin(admin), neuf)


def _boucle() -> None:
    while True:
        try:
            produire()
        except Exception as e:  # noqa: BLE001 — le relevé précédent reste servi avec son âge ; repris au tour suivant
            log.warning("situations : passe en échec : %s", type(e).__name__)
        time.sleep(PERIODE_S)


def demarrer() -> None:
    """Lance le fil de fond une fois par processus (au démarrage, ou à la première lecture si le module est monté sans
    cycle de vie, comme dans l'agrégateur)."""
    if os.environ.get("SECUBOX_SOC_SITUATIONS_FOND") == "0":    # bancs d'essai : passes lancées à la main
        return
    with _VERROU:
        f = _fil["fil"]
        if f is not None and f.is_alive():
            return
        f = _fil["fil"] = threading.Thread(target=_boucle, name="situations-fond", daemon=True)
    f.start()


def vider() -> None:
    with _VERROU:
        _RELEVES[True] = _RELEVES[False] = None
    _memo_vues.update(cle=None, vues=None)


def _pas_encore(t: float) -> Dict[str, Any]:
    """Premier démarrage : rien n'est encore calculé. Dit tel quel, jamais « rien à signaler »."""
    return {"genere_le": int(t), "age_s": 0, "disponible": False, "situations": [], "complet": False,
            "sources": [{"id": "situations", "nom": "Situations", "ok": False, "erreur": "pas encore calculé"}],
            "autres": {"populations": 0, "sites": 0, "vitaux": 0},
            "chiffres": {"a_decider": None, "a_decider_partiel": True, "en_cours": None, "en_cours_partiel": True,
                         "ecartees_24h": None, "passees_24h": None, "series": {"ecartees": None, "passees": None},
                         "heures_mesurees": None}}


@router.get("/situations")
async def situations(payload: Any = Depends(require_lecture), admin: bool = Depends(defense._est_admin)):
    """Les situations, de la plus urgente à la plus calme, et l'état de lecture de chaque source. Lit le dernier relevé
    de la tâche de fond (#4257) : jamais de calcul ici, 200 avec son âge même ancien."""
    demarrer()
    t = time.time()
    p = await asyncio.to_thread(lire_releve, bool(admin))
    if p is None:
        return _pas_encore(t)
    return {**p, "disponible": True, "age_s": max(0, int(t - p["genere_le"]))}
