# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Priorités des campagnes par le risque (#4279) : producteur de fond et routes, lecture seule pour le score.

Un fil de fond lit, toutes les PERIODE_S secondes, des relevés DÉJÀ calculés ailleurs :
- populations de surveillance du WAF (`/var/lib/secubox/waf/populations.json`) ;
- campagnes d'attaque du profileur sbxwaf (`/var/cache/secubox/waf/campaigns.json` : signature, outil, attaquants,
  sondes, haute_valeur, exemple_sequence ; ni cible ni dates) ;
- table des routes du WAF et `/etc/secubox/haproxy.toml` (Exposition : site public, nom servi non public, nom non servi) ;
- référentiel de criticité `/etc/secubox/criticite.toml` (Impact ; un leurre fait baisser Exposition et Impact) ;
- relevé des paquets vulnérables de cve-triage, seulement quand une population cite des CVE (sinon Vulnérabilité « abs »).
Il normalise les deux types d'objets, les note (`priorite.evaluer`) et écrit `/var/lib/secubox/soc/priorites.json` en
double tampon (#3011, patron `tampon` de #4257) : un relevé partiel ne remplace pas un complet récent. La route ne fait
que lire ce fichier. Aucune adresse ne sort (on compte les attaquants, on ne les nomme pas). La priorité ne déclenche
AUCUN blocage : la règle de décision de SADE reste séparée.
"""
import asyncio
import json
import logging
import os
import re
import tempfile
import threading
import time
import tomllib
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Body, Depends, HTTPException

from secubox_core.auth import require_jwt, require_lecture

from . import criticite, defense_etat, priorite

router = APIRouter(tags=["priorites"])
log = logging.getLogger("secubox.soc.priorites")

PERIODE_S = 120.0
DOUBLE_TAMPON_S = 900
TAILLE_MAX = 24 * 1024 * 1024
ITEMS_MAX = 80
CAMPAGNE_MEMBRES_POPULATION = 10        # = SEUIL_PROFILEUR du WAF : au-delà, la campagne a sa population (et sa carte)
DEFAUTS = {"SECUBOX_SOC_WAF_POPULATIONS": "/var/lib/secubox/waf/populations.json",
           "SECUBOX_SOC_WAF_CAMPAGNES": "/var/cache/secubox/waf/campaigns.json",
           "SECUBOX_SOC_WAF_ROUTES": "/etc/secubox/waf/haproxy-routes.json",
           "SECUBOX_SOC_HAPROXY_TOML": "/etc/secubox/haproxy.toml",
           "SECUBOX_SOC_CVE_PAQUETS": "/var/lib/secubox/cve-triage/paquets-vulns.json",
           "SECUBOX_SOC_PRIORITES": "/var/lib/secubox/soc/priorites.json"}
FAMILLES = {"collecte": "Collecte", "messagerie": "Mots de passe sur la messagerie",
            "acces_distant": "Balayage des leurres de service", "balayage_web": "Balayage des sites web",
            "autre": "Autre activité"}
MODULE_FAMILLE = {"messagerie": "mail", "acces_distant": "acces_distant"}   # cibles qui sont des comptes, pas des sites
_POP_ID = re.compile(r"^[A-Za-z0-9:_-]{1,96}$")
_SIGNATURE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")
_HOTE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_CHEMIN = re.compile(r"^/[A-Za-z0-9._~/#-]{0,80}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_OUTIL = re.compile(r"^[A-Za-z0-9 ._/-]{1,40}$")
PRIVES = ("admin.", "localhost")
PRIVES_FIN = (".local", ".lan", ".onion", ".internal")


def _env(cle: str) -> str:
    return os.environ.get(cle) or DEFAUTS[cle]


def _json(cle: str) -> Tuple[Any, Optional[str]]:
    p = _env(cle)
    try:
        if os.path.getsize(p) > TAILLE_MAX:
            return None, "trop volumineux"
        with open(p, encoding="utf-8") as f:
            return json.load(f), None
    except FileNotFoundError:
        return None, "absent"
    except (OSError, ValueError, RecursionError) as e:
        return None, f"illisible ({e.__class__.__name__})"


def _entier(v: Any) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


# ── sources ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def _exposition_table() -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """hôte → publique | interne, d'après la table de routes du WAF moins les vhosts `waf_bypass` ou désactivés."""
    routes, motif = _json("SECUBOX_SOC_WAF_ROUTES")
    if motif or not isinstance(routes, dict):
        return None, motif or "forme inattendue"
    exclus = set()
    try:
        with open(_env("SECUBOX_SOC_HAPROXY_TOML"), "rb") as f:
            vh = tomllib.load(f).get("vhosts", {})
        for nom, v in (vh.items() if isinstance(vh, dict) else []):
            if isinstance(v, dict) and ("true" in str(v.get("waf_bypass", False)).lower() or v.get("enabled", True) is False):
                exclus.add(str(v.get("domain", nom)).lower())
    except (OSError, tomllib.TOMLDecodeError):
        pass                                     # sans haproxy.toml, la table de routes suffit (aucun site exclu)
    res = {}
    for h in routes:
        h = str(h).strip().lower()
        if not _HOTE.match(h):
            continue
        public = not _IPV4.match(h) and not h.startswith(PRIVES) and not h.endswith(PRIVES_FIN) and h not in exclus
        res[h] = "publique" if public else "interne"
    return res, None


def _cves_box() -> Tuple[Optional[List[str]], Optional[str]]:
    d, motif = _json("SECUBOX_SOC_CVE_PAQUETS")
    if motif or not isinstance(d, dict) or not isinstance(d.get("paquets"), list):
        return None, motif or "forme inattendue"
    res = set()
    for p in d["paquets"]:
        for c in (p.get("cves") if isinstance(p, dict) and isinstance(p.get("cves"), list) else []):
            v = c.get("cve") if isinstance(c, dict) else None
            if isinstance(v, str) and _CVE.match(v):
                res.add(v)
    return sorted(res), None


# ── normalisation ────────────────────────────────────────────────────────────────────────────────────────────────────

def _cible_site(nom: str, expo: Optional[Dict[str, str]], ref: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """Une cible de site. Un nom que le WAF ne sert pas vient de l'attaquant : jamais recopié."""
    c, src = criticite.pour_vhost(ref, nom)
    if expo is None:
        return {"cible": "site", "affiche": "site non vérifié", "genre": "vhost", "criticite": c, "source": src, "exposition": None}
    if nom in expo:
        return {"cible": nom, "affiche": nom, "genre": "vhost", "criticite": c, "source": src, "exposition": expo[nom]}
    return {"cible": "non_servi", "affiche": "un nom non servi", "genre": "vhost", "criticite": c if c == "leurre" else "faible",
            "source": src if c == "leurre" else "nom non servi", "exposition": "non_servie"}


def normaliser_population(p: Dict[str, Any], camp: Optional[Dict[str, Any]], expo: Optional[Dict[str, str]],
                          ref: Dict[str, Dict[str, str]], cves_box: Optional[List[str]]) -> Optional[Dict[str, Any]]:
    ident = p.get("id")
    if not isinstance(ident, str) or not _POP_ID.match(ident) or p.get("etat") == "inactive":
        return None
    fam = p.get("famille") if p.get("famille") in FAMILLES else "autre"
    if fam in MODULE_FAMILLE:
        c, src = criticite.pour_module(ref, MODULE_FAMILLE[fam])
        perimetre = [{"cible": MODULE_FAMILLE[fam], "affiche": f"module {MODULE_FAMILLE[fam]}", "genre": "module",
                      "criticite": c, "source": src, "exposition": None}]
    else:
        noms = [str(x).strip().lower() for x in (p.get("cibles") or []) if isinstance(x, str)][:3]
        perimetre = [_cible_site(n, expo, ref) for n in noms if _HOTE.match(n)]
    servi = next((x["affiche"] for x in perimetre if x["genre"] == "vhost" and x["exposition"] in ("publique", "interne")), "")
    origine = ident.split(":", 1)[0] if ":" in ident else "autre"
    origine = origine if origine in ("profileur", "rotation", "famille") else "autre"
    cves = sorted({x for x in (p.get("cves") or []) if isinstance(x, str) and _CVE.match(x)})[:20]
    serie = p.get("serie") if isinstance(p.get("serie"), list) and len(p["serie"]) == 7 else None
    danger: Dict[str, Any] = {"famille": fam, "cves": cves, "rotation": p.get("rotation") is True, "haute_valeur": None, "outil": None}
    sondes = None
    if camp:
        danger["haute_valeur"], sondes = _entier(camp.get("haute_valeur")), _entier(camp.get("sondes"))
        danger["outil"] = camp.get("outil") if isinstance(camp.get("outil"), str) and _OUTIL.match(camp["outil"]) else None
    return {"id": "population:" + ident, "type": "population",
            "titre": FAMILLES[fam] + (f" : {servi}" if servi else ""),
            "perimetre": perimetre,
            "compteurs": {"sondes": sondes, "adresses": _entier(p.get("adresses")), "actives_24h": _entier(p.get("actives_24h")),
                          "reseaux": _entier(p.get("reseaux")), "serie_jours": serie},
            "danger": danger,
            "preuves": {"succes": None, "cves_vulnerables": cves_box if cves else None},
            "confiance": {"origine": origine, "membres": _entier(p.get("adresses")) if origine == "profileur" else None},
            "reponse": p.get("etat") if p.get("etat") in ("observee", "bannie") else None,
            "carte": bool(_entier(p.get("actives_24h")))}


def _motif_principal(seq: Any) -> str:
    """Chemin le plus fréquent de l'exemple de séquence, s'il est sobre (sinon rien : jamais de texte d'attaquant brut)."""
    chemins = [s.split("?", 1)[0] for s in (seq if isinstance(seq, list) else []) if isinstance(s, str)]
    chemins = [s for s in chemins if _CHEMIN.match(s)]
    return Counter(chemins).most_common(1)[0][0] if chemins else ""


def normaliser_campagne(c: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    sig = c.get("signature")
    membres = c.get("attaquants")
    if not isinstance(sig, str) or not _SIGNATURE.match(sig) or not isinstance(membres, list):
        return None
    n = len(membres)
    outil = c.get("outil") if isinstance(c.get("outil"), str) and _OUTIL.match(c["outil"]) else None
    motif = _motif_principal(c.get("exemple_sequence"))
    titre = "Campagne d’attaque" + (f" ({outil})" if outil else "") + (f" : {motif}" if motif else "")
    return {"id": "campagne:" + sig, "type": "campagne", "titre": titre,
            "perimetre": [],                                  # campaigns.json ne porte pas la cible (hors périmètre, Go)
            "compteurs": {"sondes": _entier(c.get("sondes")), "adresses": n, "actives_24h": None, "reseaux": None,
                          "serie_jours": None},
            "danger": {"haute_valeur": _entier(c.get("haute_valeur")), "outil": outil, "famille": None, "cves": [], "rotation": False},
            "preuves": {"succes": None, "cves_vulnerables": None},
            "confiance": {"origine": "profileur", "membres": n},
            "reponse": None, "carte": False}


# ── passe ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _sortie(o: Dict[str, Any]) -> Dict[str, Any]:
    e = priorite.evaluer(o)
    k = o["compteurs"]
    return {"id": o["id"], "type": o["type"], "titre": o["titre"], "carte": o["carte"], "reponse": o["reponse"],
            "perimetre": [{"cible": x["affiche"], "criticite": x["criticite"], "exposition": x["exposition"]} for x in o["perimetre"]],
            "chiffres": {"attaquants": k["adresses"], "sondes": k["sondes"], "haute_valeur": o["danger"]["haute_valeur"],
                         "actives_24h": k["actives_24h"]},
            **e}


def calculer(maintenant: float) -> Dict[str, Any]:
    sources: List[Dict[str, Any]] = []

    def dire(ident: str, nom: str, motif: Optional[str]) -> None:
        sources.append({"id": ident, "nom": nom, "ok": motif is None, "erreur": motif})

    ref, motif_ref = criticite.charger()
    dire("criticite", "Référentiel de criticité", None if motif_ref is None else
         ("absent : tout vaut « normale »" if motif_ref == "absent" else motif_ref))
    expo, m = _exposition_table()
    dire("routes", "Routes du WAF (exposition)", m)
    cves_box, m = _cves_box()
    dire("cve", "Paquets vulnérables (cve-triage)", m)
    pops, m_pop = _json("SECUBOX_SOC_WAF_POPULATIONS")
    if not m_pop and not (isinstance(pops, dict) and isinstance(pops.get("populations"), list)):
        m_pop = "forme inattendue"
    dire("populations", "WAF, populations", m_pop)
    camps, m_camp = _json("SECUBOX_SOC_WAF_CAMPAGNES")
    if not m_camp and not (isinstance(camps, dict) and isinstance(camps.get("campagnes"), list)):
        m_camp = "forme inattendue"
    dire("campagnes", "WAF, campagnes d’attaque", m_camp)

    par_sig = {c["signature"]: c for c in (camps["campagnes"] if not m_camp else [])
               if isinstance(c, dict) and isinstance(c.get("signature"), str)}
    objets: List[Dict[str, Any]] = []
    liees = set()
    for p in (pops["populations"] if not m_pop else []):
        if not isinstance(p, dict):
            continue
        ident = p.get("id") if isinstance(p.get("id"), str) else ""
        camp = par_sig.get(ident[len("profileur:"):]) if ident.startswith("profileur:") else None
        o = normaliser_population(p, camp, expo, ref, cves_box)
        if o:
            objets.append(o)
            if camp:
                liees.add(camp["signature"])
    for sig, c in par_sig.items():
        if sig in liees:
            continue
        n = len(c.get("attaquants") or []) if isinstance(c.get("attaquants"), list) else 0
        if n >= CAMPAGNE_MEMBRES_POPULATION and not m_pop:
            continue                                     # elle a sa population (dite plus haut, même inactive)
        if not (_entier(c.get("haute_valeur")) or n >= 2):
            continue                                     # adresse isolée sans sonde de haute valeur : bruit de fond
        o = normaliser_campagne(c)
        if o:
            objets.append(o)
    items = [_sortie(o) for o in objets]
    items.sort(key=lambda x: (priorite.RANG[x["niveau"]], -x["pourcent"], -x["total"], x["id"]))
    compte = {n: sum(1 for x in items if x["niveau"] == n) for n in ("P0", "P1", "P2", "P3")}
    return {"genere_le": int(maintenant), "complet": not (m_pop or m_camp), "sources": sources,
            "items": items[:ITEMS_MAX], "autres": max(0, len(items) - ITEMS_MAX), "compte": compte,
            "bareme": [{"cle": k, "nom": n, "max": mx} for k, n, mx in priorite.CRITERES],
            "note": "La priorité classe par le risque ; elle ne déclenche aucun blocage."}


# ── double tampon et fil de fond (#4257) ─────────────────────────────────────────────────────────────────────────────

_VERROU = threading.Lock()
_RELEVE: Dict[str, Any] = {"r": None}
_fil: Dict[str, Any] = {"fil": None}


def _valide(d: Any) -> bool:
    return isinstance(d, dict) and isinstance(d.get("items"), list) and isinstance(d.get("genere_le"), int)


def lire_releve() -> Optional[Dict[str, Any]]:
    with _VERROU:
        if _RELEVE["r"] is not None:
            return _RELEVE["r"]
    d, motif = _json("SECUBOX_SOC_PRIORITES")
    if motif or not _valide(d):
        return None
    with _VERROU:
        _RELEVE["r"] = _RELEVE["r"] or d
        return _RELEVE["r"]


def ecrire(releve: Dict[str, Any]) -> bool:
    """Patron `tampon.ecrire` : un partiel ne remplace pas un complet de moins de DOUBLE_TAMPON_S ; temporaire + rename."""
    en_place = lire_releve()
    if releve.get("complet") is False and en_place and en_place.get("complet") is True \
            and releve["genere_le"] - en_place["genere_le"] < DOUBLE_TAMPON_S:
        return False
    chemin = _env("SECUBOX_SOC_PRIORITES")
    tmp = None
    try:
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".priorites-", suffix=".tmp", dir=os.path.dirname(chemin))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o640)
            json.dump(releve, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, chemin)
    except (OSError, TypeError, ValueError) as e:
        log.warning("priorités : écriture impossible : %s", e.__class__.__name__)
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False
    with _VERROU:
        _RELEVE["r"] = releve
    return True


def produire(maintenant: Optional[float] = None) -> bool:
    return ecrire(calculer(time.time() if maintenant is None else maintenant))


def _boucle() -> None:
    while True:
        try:
            produire()
        except Exception as e:  # noqa: BLE001 — le relevé précédent reste servi avec son âge ; repris au tour suivant
            log.warning("priorités : passe en échec : %s", type(e).__name__)
        time.sleep(PERIODE_S)


def demarrer() -> None:
    if os.environ.get("SECUBOX_SOC_PRIORITES_FOND") == "0":      # bancs d'essai : passes lancées à la main
        return
    with _VERROU:
        f = _fil["fil"]
        if f is not None and f.is_alive():
            return
        f = _fil["fil"] = threading.Thread(target=_boucle, name="priorites-fond", daemon=True)
    f.start()


def vider() -> None:
    with _VERROU:
        _RELEVE["r"] = None


# ── routes ───────────────────────────────────────────────────────────────────────────────────────────────────────────

@router.get("/priorites", dependencies=[Depends(require_lecture)])
async def priorites():
    """Dernier relevé des priorités, avec son âge. Jamais de calcul ici ; premier démarrage : `disponible: false`."""
    demarrer()
    t = time.time()
    p = await asyncio.to_thread(lire_releve)
    if p is None:
        return {"disponible": False, "genere_le": None, "age_s": None, "items": [], "autres": 0, "compte": None,
                "sources": [{"id": "priorites", "nom": "Priorités", "ok": False, "erreur": "pas encore calculé"}]}
    return {**p, "disponible": True, "age_s": max(0, int(t - p["genere_le"]))}


@router.get("/criticite", dependencies=[Depends(require_lecture)])
async def criticite_lire():
    ref, motif = await asyncio.to_thread(criticite.charger)
    return {"referentiel": ref, "erreur": motif, "defaut": criticite.DEFAUT, "criticites": list(criticite.CRITICITES)}


@router.post("/criticite")
def criticite_ecrire(corps: Dict[str, Any] = Body(...), jeton: Dict[str, Any] = Depends(require_jwt)):
    """Remplace le référentiel (double tampon, audité). Administrateur réel seulement. Corps : {"texte": "<TOML>"}."""
    texte = corps.get("texte") if isinstance(corps, dict) else None
    par = str((jeton or {}).get("sub") or "inconnu")
    try:
        r = criticite.ecrire(texte, par)
    except criticite.Invalide as e:
        raise HTTPException(status_code=400, detail=str(e))
    except defense_etat.AuditIndisponible:
        raise HTTPException(status_code=503, detail="audit indisponible : changement défait")
    except OSError as e:
        raise HTTPException(status_code=503, detail=f"écriture impossible ({e.__class__.__name__})")
    return {"ok": True, **r}
