# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4677, DeviceLab LOT 3, étape 1) — bandeau vivant du pensionnaire, sur DONNÉES ENREGISTRÉES.

Construit l'objet du « bandeau vivant » du panneau Vivarium à partir d'un passage déjà enregistré (jamais du temps
réel, jamais d'exécution). La restitution est REGROUPÉE PAR C2 DISTINCT (dest masquée, port, proto) : pour chaque C2,
ses échanges DÉCODÉS côté serveur et la/les CHARGE(S) qu'il a amenée(s). Le lien charge↔C2 : une commande du dialogue
(ex. « wget http://…/Mozi.m ») cite un nom de charge ; rapport.json["secondes_charges"] (charges tirées DANS le clone,
#4657) dit si la charge a été COLLECTÉE (statut « tiree » : sha256 + taille) ou seulement « demandée, non collectée ».
S'y ajoutent : famille/architecture, nombre de C2 actifs, flux d'alertes TEXTUELLES horodatées, et un état BRUT.
Rien n'est relayé : on lit les octets déjà sur disque
(`rapport.json`, `c2/<n>-<ip>_<port>.echange.json` du puits), bornés (O_NOFOLLOW, fichier ordinaire, taille
plafonnée, au plus ÉCHANGES_MAX échanges). Aucune adresse n'en sort : toute chaîne passe par `analyste.masquer`
(« <ip> »), et l'appelant (api/main.py) remasque en profondeur.

Exploit nommé : la base de signatures versionnée `exploits.json` est RÉUTILISÉE (`analyste.charger_kb` /
`analyste.identifier`), jamais dupliquée — elle reconnaît déjà Realtek miniigd picsdesc.xml (CVE-2014-8361),
TR-064 /UD/act, GPON diag_Form, Netgear /cgi-bin/;, soap.cgi WANIPConn1, board.cgi, boaform, /language, M-SEARCH.
Une signature absente reste inconnue, jamais devinée.

Commandes extraites : le texte décodé de ce que l'échantillon a ÉMIS (segments « recu ») est passé à `_commandes`,
qui relève le contenu des champs d'injection SOAP (NewInternalClient, NewNTPServer, …) et toute ligne portant un
verbe de charge (wget, curl, tftp, ftpget, busybox, chmod, /bin/…, ./binaire). Les commandes sont RELEVÉES, jamais
exécutées (le bandeau les étiquette « non exécuté » côté page).

POSTURE — RESTITUTION, PAS INTERPRÉTATION (garde-fou du propriétaire, 11/12) : ce module ne RESTITUE que ce qui a été
capté (exploit NOMMÉ par signature connue, commandes LITTÉRALES, nombre de C2, échanges décodés, alertes TEXTUELLES
horodatées) et ne CALCULE rien : aucun score de menace, aucun verdict « malveillant/bénin », aucun niveau de risque
ou de gravité calculé, aucune corrélation inter-passages, aucune métrique agrégée, aucune recommandation. Ce qu'on
fera des alertes (indicateurs, reports) est une décision ULTÉRIEURE, hors de ce lot.

ÉTAT (brut, factuel — jamais une note ni un pourcentage) : vivant/éteint (un C2 actif a-t-il été capté ?),
nombre de C2 distincts classés par le puits (liste `c2` du rapport, jamais la masse des `contacts`), nombre
d'échanges C2 décodés avec octets échangés (établi oui/non), fraîcheur du dernier passage (âge brut en secondes,
non noté). Aucune agrégation, aucune pondération.
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path

from . import analyste, conversations
from . import collecte_tor as ct

ECHANGES_MAX = 20            # au plus 20 échanges décodés dans le bandeau
FICHIER_MAX = 1 << 20        # taille d'un echange.json lu (1 Mio), comme le puits en écrit
RAPPORT_MAX = 8 << 20        # rapport.json, comme api/main.py
SEGMENTS_LUS = 16            # segments « recu » décodés par échange (le texte émis par l'échantillon)
TEXTE_MAX = 8192             # texte décodé gardé par échange pour l'analyse de requête / commandes
CMD_MAX = 6                  # commandes relevées par échange
LOADERS_MAX = 4              # URL de loader relevées par échange (#4685)
ALERTES_MAX = 24             # alertes horodatées dans le flux
FLUX_MAX = 4 << 20           # flux.jsonl lu pour les ordres DHT (borne de lecture)
ORDRES_DHT_MAX = 2000        # lignes de flux.jsonl parcourues pour les ordres DHT
SECONDES_MAX = 256           # entrées de rapport.json["secondes_charges"] parcourues (borne alignée sur le reste)

_NOM = re.compile(r"[0-9]{1,6}-([0-9A-Za-z._-]{1,80})_([0-9]{1,5})\.echange\.json")
# Première ligne de requête (méthode en capitales, M-SEARCH compris) : la « signature » reconnue par exploits.json.
_REQ = re.compile(r"^[A-Z][A-Z-]{1,15} \S[^\r\n]{0,400}", re.M)
# Champs d'injection de commande des exploits SOAP (UPnP / TR-064) : la commande est cachée dedans.
_SOAP = re.compile(r"<(NewInternalClient|NewNTPServer|NewStatusURL|NewDownloadURL|NewFilename)>(.{0,600}?)</\1>",
                   re.IGNORECASE | re.DOTALL)
# Verbe de charge : téléchargement, interpréteur, binaire déposé.
_TOKEN = re.compile(r"\b(?:wget|curl|tftp|ftpget|busybox|chmod)\b|/bin/|\./[A-Za-z0-9._-]+", re.IGNORECASE)
_TELECHARGE = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b", re.IGNORECASE)
# URL de loader (#4685) : ce que l'attaque irait CHERCHER (wget/curl http(s)/ftp/tftp, ou tftp busybox -r NOM HOTE).
# RELEVÉE, jamais atteinte ; l'hôte ne tire rien (le clone contenu le fera, boucle gk6). Masquée pour l'affichage.
_URL = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&)<>]{1,300}", re.IGNORECASE)
# Découpe schéma://[userinfo@]hôte[:port][/chemin] : l'HÔTE (quelle que soit sa forme — point-décimal, IPv6,
# entier décimal/hexadécimal accepté par busybox, ou nom de domaine C2) est TOUJOURS réduit à « <ip> » ; seuls
# le schéma, le port et le chemin restent. Ferme la fuite d'hôte réel dans le champ loaders (lisible par tous).
_URL_PARTS = re.compile(r"(?P<schema>https?|ftp|tftp)://(?:[^/@\s]*@)?(?:\[[^\]]{1,60}\]|[^/:\s]{1,255})(?P<reste>[:/][^\s'\";|&)<>]{0,290})?", re.IGNORECASE)
_TFTP_R = re.compile(r"\btftp\b[^\n;|&]*?-[a-z]*r[a-z]*\s+(\S{1,80})[^\n;|&]*?\s(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]{2,45}\]|[A-Za-z0-9.-]{1,80})", re.IGNORECASE)


def _lire_octets(p: Path, maxi: int) -> bytes | None:
    """Octets d'un fichier ORDINAIRE, sans suivre de lien, bornés : None si absent, lien, non régulier ou trop gros."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        b = f.read(maxi + 1)
    return None if len(b) > maxi else b


def _prefixe(p: Path, n: int) -> bytes | None:
    """Les n premiers octets d'un fichier ORDINAIRE, sans suivre de lien (le .bin d'un échange peut être gros :
    seul son début, qui porte la requête et la commande injectée, est lu)."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        return f.read(n)


def _json(p: Path, maxi: int):
    b = _lire_octets(p, maxi)
    if not b:
        return None
    try:
        return json.loads(b)
    except ValueError:
        return None


def _instant(s) -> float | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def _entier(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _texte_recu(e: dict) -> str:
    """Texte décodé des segments « recu » (ce que l'échantillon a ÉMIS : requête + commande injectée)."""
    morceaux = []
    for s in (e.get("segments") or []):
        if not isinstance(s, dict) or s.get("sens") != "recu":
            continue
        try:
            b = base64.b64decode(str(s.get("donnees") or ""), validate=True)
        except ValueError:
            continue
        morceaux.append(b.decode("utf-8", "replace"))
        if len(morceaux) >= SEGMENTS_LUS:
            break
    return "\n".join(morceaux)[:TEXTE_MAX]


def _commandes(texte: str) -> list[str]:
    """Commandes RELEVÉES (jamais exécutées) : champs d'injection SOAP, puis lignes portant un verbe de charge.
    Chaque commande est masquée (adresses « <ip> », non imprimables retirés) et bornée ; dédupliquée, au plus CMD_MAX."""
    out: list[str] = []
    vus: set[str] = set()

    def ajouter(c: str) -> None:
        c = analyste.masquer(c.replace("\r", " ").replace("\n", " ").strip())
        if c and c not in vus and _TOKEN.search(c):
            vus.add(c)
            out.append(c)

    for _, inner in _SOAP.findall(texte):
        ajouter(inner)
        if len(out) >= CMD_MAX:
            return out[:CMD_MAX]
    for ligne in texte.splitlines():
        ajouter(ligne)
        if len(out) >= CMD_MAX:
            break
    return out[:CMD_MAX]


def _loaders(texte: str) -> list[str]:
    """URL de loader RELEVÉES (jamais atteintes), masquées (hôte → « <ip> »). Dédupliquées, bornées à LOADERS_MAX.
    Alimente la boucle de détonation (le clone contenu tire, pas l'hôte ; gk6 seulement) sans jamais exposer l'IP réelle."""
    out: list[str] = []
    vus: set[str] = set()

    def ajouter(u: str) -> None:
        u = u.replace("\r", " ").replace("\n", " ").strip().rstrip(".,'\"")
        m = _URL_PARTS.match(u)
        if not m:
            return
        # Hôte jeté, port + chemin gardés ; masquer en plus le résultat (une IP littérale dans le chemin passerait sinon).
        u = analyste.masquer(f"{m.group('schema').lower()}://<ip>{m.group('reste') or ''}")
        if u and u not in vus:
            vus.add(u)
            out.append(u)

    for u in _URL.findall(texte):
        ajouter(u)
        if len(out) >= LOADERS_MAX:
            return out[:LOADERS_MAX]
    for nom, hote in _TFTP_R.findall(texte):
        ajouter(f"tftp://{hote}/{nom}")
        if len(out) >= LOADERS_MAX:
            break
    return out[:LOADERS_MAX]


APERCU_MAX = 64


def _apercu(texte: str) -> str | None:
    """Aperçu lisible de ce que l'échantillon a émis quand ce n'est PAS une requête HTTP reconnue (balise binaire d'un
    bot, p. ex. « XOR\\x00 » sur 25565) : ASCII imprimable gardé, le reste en \\xNN, borné, adresses masquées. Sans
    lui, l'échange s'affichait « — » alors que le bot a bien parlé."""
    if not texte:
        return None
    sortie = "".join(c if 32 <= ord(c) < 127 else f"\\x{ord(c):02x}" if ord(c) < 256 else "\\ufffd"
                     for c in texte[:APERCU_MAX])
    return analyste.masquer(sortie)[:APERCU_MAX * 4] or None


def _echange(nom: str, e: dict, kb: dict, brut: bytes | None = None) -> dict | None:
    m = _NOM.fullmatch(nom)
    if not m or not isinstance(e, dict) or e.get("format") != conversations.FORMAT:
        return None
    # Le .bin (flux émis par l'échantillon, complet) prime : les segments de l'echange.json ne gardent qu'un EXTRAIT
    # (512 octets) qui coupe souvent la commande injectée (NewInternalClient). Repli sur les segments sans .bin.
    texte = brut.decode("utf-8", "replace")[:TEXTE_MAX] if brut else _texte_recu(e)
    mreq = _REQ.search(texte)
    requete = analyste.masquer(mreq.group(0)) if mreq else None
    port = int(m.group(2))
    ex = analyste.identifier(kb, requete, port) if requete else None
    exploit = None
    if ex:
        # Pas de « confiance » ici : ce serait trop proche d'un score ; le bandeau RESTITUE sans note (#4677).
        exploit = {"id": ex.get("id"), "nom": ex.get("nom"), "emoji": ex.get("emoji"),
                   "cve": list(ex.get("cve") or []), "categorie": ex.get("categorie"), "nature": ex.get("nature")}
    return {"dest": analyste.masquer(m.group(1).replace("_", ":")), "port": port,
            "mode": e.get("mode") if e.get("mode") in ("simulateur", "relais_tor") else "?",
            "recus": _entier(e.get("recus")), "envoyes": _entier(e.get("envoyes")),
            "segments": len(e.get("segments") or []) + _entier(e.get("segments_omis")),
            "debut": analyste.masquer(str(e.get("debut") or ""))[:32] or None,
            "requete": requete, "apercu": None if requete else _apercu(texte),
            "exploit": exploit, "commandes": _commandes(texte),
            "loaders": _loaders(texte)}


def _lire_echanges_bruts(dossier: Path, kb: dict) -> list[tuple]:
    """[(cle_brute, echange_public)] : la clé brute (dest, port) — l'adresse réelle du nom de fichier — sert UNIQUEMENT
    au regroupement par C2 distinct en mémoire, jamais rendue ; l'échange public est déjà masqué. Borné à ÉCHANGES_MAX."""
    try:
        noms = sorted(n for n in os.listdir(Path(dossier) / "c2") if _NOM.fullmatch(n))
    except OSError:
        return []
    out = []
    for n in noms:
        b = _lire_octets(Path(dossier) / "c2" / n, FICHIER_MAX)
        if not b:
            continue
        try:
            e = json.loads(b)
        except ValueError:
            continue
        x = _echange(n, e, kb, _prefixe(Path(dossier) / "c2" / n.replace(".echange.json", ".bin"), TEXTE_MAX))
        if x:
            m = _NOM.fullmatch(n)
            out.append(((m.group(1), int(m.group(2))), x))
        if len(out) >= ECHANGES_MAX:
            break
    return out


def echanges(dossier: Path, kb: dict) -> list[dict]:
    """Liste à plat des échanges C2 décodés, dans l'ordre des flux (lecture bornée, O_NOFOLLOW ; borné à ÉCHANGES_MAX)."""
    return [x for _, x in _lire_echanges_bruts(dossier, kb)]


_NOM_CHARGE = re.compile(r"[/=]([A-Za-z0-9._-]{1,64}\.[A-Za-z0-9][A-Za-z0-9._-]{0,16})")
_NOM_POINT = re.compile(r"\./([A-Za-z0-9._-]{1,64})")


def _noms_charge(cmd: str) -> set[str]:
    """Noms de charge LITTÉRALEMENT référencés par une commande (basename d'une URL, fichier téléchargé, binaire ./nom)."""
    return {x for x in set(_NOM_CHARGE.findall(cmd)) | set(_NOM_POINT.findall(cmd)) if x}


def _charges_de(secondes) -> list[dict]:
    """Normalise rapport.json["secondes_charges"] (charges de second niveau tirées DANS le clone, #4657) : champs
    connus seulement, nom et statut (« tiree » = collectée ; « echec » / « trop_grande » / « refus_ou_vide » = non)."""
    out = []
    for s in (secondes if isinstance(secondes, list) else [])[:SECONDES_MAX]:
        if isinstance(s, dict) and isinstance(s.get("nom"), str):
            out.append({"nom": s["nom"], "statut": s.get("statut"), "port": _entier(s.get("port")),
                        "sha256": s.get("sha256") if isinstance(s.get("sha256"), str) else None,
                        "taille": s.get("taille") if isinstance(s.get("taille"), int) and not isinstance(s.get("taille"), bool) else None})
    return out


def _charge_liee(s: dict) -> dict:
    """Restitution d'une charge rattachée à un C2 : collectée (statut « tiree » : sha/taille) ou demandée non collectée."""
    collectee = s["statut"] == "tiree"
    return {"nom": analyste.masquer(s["nom"]), "demandee": True, "collectee": collectee, "statut": s["statut"],
            "sha256": s["sha256"] if collectee else None, "taille": s["taille"] if collectee else None}


def groupes_c2(dossier: Path, kb: dict, secondes) -> tuple[list[dict], list[dict]]:
    """Restitution regroupée PAR C2 DISTINCT (dest masquée, port, proto) : ses échanges décodés et la/les charge(s)
    LIÉE(S) à ce C2. Une charge est liée si son nom est littéralement cité dans une commande du dialogue, ou si elle a
    été tirée sur le port de ce C2. Un nom cité sans aucune charge correspondante est « demandé, non collecté ». Les
    charges collectées non rattachées à un C2 sont rendues à part. Aucune corrélation inter-passages (étape 2, #4677)."""
    bruts = _lire_echanges_bruts(dossier, kb)
    charges = _charges_de(secondes)
    groupes: dict = {}
    ordre: list = []
    for cle, x in bruts:
        g = groupes.get(cle)
        if g is None:
            g = groupes[cle] = {"dest": x["dest"], "port": cle[1], "proto": "tcp", "echanges": [], "charges": []}
            ordre.append(cle)
        g["echanges"].append(x)
    lies = set()
    for cle in ordre:
        g = groupes[cle]
        noms_ref: set = set()
        for e in g["echanges"]:
            for c in e["commandes"]:
                noms_ref |= _noms_charge(c)
        vus: set = set()
        for i, s in enumerate(charges):
            if (s["nom"] in noms_ref or (s["port"] and s["port"] == g["port"])) and s["nom"] not in vus:
                vus.add(s["nom"])
                lies.add(i)
                g["charges"].append(_charge_liee(s))
        noms_sec = {s["nom"] for s in charges}
        for nom in sorted(noms_ref):
            if nom not in noms_sec and nom not in vus:
                vus.add(nom)
                g["charges"].append({"nom": analyste.masquer(nom), "demandee": True, "collectee": False,
                                     "statut": None, "sha256": None, "taille": None})
    hors = [{"nom": analyste.masquer(s["nom"]), "collectee": s["statut"] == "tiree", "statut": s["statut"],
             "sha256": s["sha256"] if s["statut"] == "tiree" else None,
             "taille": s["taille"] if s["statut"] == "tiree" else None}
            for i, s in enumerate(charges) if i not in lies]
    return [groupes[c] for c in ordre], hors


def etat(c2_actifs: int, etablis: int, age_s: float | None) -> dict:
    """État BRUT et factuel du pensionnaire (jamais une note ni un pourcentage) : vivant/éteint (un C2 actif a-t-il été
    capté ?), nombre de C2 actifs, nombre d'échanges établis (et oui/non), fraîcheur du dernier passage (âge brut en
    secondes). Aucun score, aucun verdict, aucune pondération — restitution seule."""
    return {"vivant": c2_actifs > 0, "c2_actifs": c2_actifs,
            "echanges_etablis": etablis, "echange_etabli": etablis > 0,
            "fraicheur_s": int(age_s) if age_s is not None and age_s >= 0 else None}


def _famille(r: dict) -> dict | None:
    """Famille de l'échantillon, telle que NOMMÉE par signature dans rapport.json (restitution d'un libellé déjà posé,
    jamais recalculée ici) : nature (« ver »…), emoji, catégorie d'équipement. None si absente. On NE restitue PAS le
    verdict ni le score de l'analyste (pas d'interprétation ni de note dans le bandeau)."""
    a = r.get("analyse")
    if not isinstance(a, dict) or a.get("format") != analyste.FORMAT:
        return None
    vc = a.get("verdict_cles") if isinstance(a.get("verdict_cles"), dict) else {}
    nat = {"nature": vc.get("nature"), "emoji": vc.get("emoji"), "categorie": vc.get("categorie")}
    return nat if any(nat.values()) else None


def _cle_alerte(a: dict) -> tuple:
    """Clé d'identité d'une alerte pour replier des répétitions consécutives (même boucle de balayage Mozi :
    le clone retape les mêmes ports victimes dans la même minute)."""
    return (a.get("type"), a.get("dest"), a.get("port"), a.get("nom"), a.get("commande"),
            a.get("ordre"), a.get("cible"), a.get("url"), a.get("detail"))


def _plier(out: list[dict]) -> list[dict]:
    """Replie les alertes IDENTIQUES (même type/dest/port/nom/commande) en une seule, avec un compteur `n` (restitution :
    le texte « ×N » est formé côté page). La boucle de balayage Mozi retape les mêmes ports victimes, de façon ENTRELACÉE
    (propagation, exploit, propagation…) : le repli se fait donc sur TOUT le flux, pas seulement les lignes voisines. On
    garde la PREMIÈRE occurrence (position et horodatage) et on compte les suivantes."""
    plie: list[dict] = []
    index: dict = {}
    for a in out:
        k = _cle_alerte(a)
        j = index.get(k)
        if j is not None:
            plie[j]["n"] = plie[j].get("n", 1) + 1
        else:
            index[k] = len(plie)
            plie.append(dict(a))
    return plie


def _alertes(echs: list[dict], horodatage: str | None) -> list[dict]:
    """Flux d'alertes TEXTUELLES horodatées, dérivé des échanges (restitution : le texte final est formé côté page
    pour l'i18n). TYPES FACTUELS (aucune gravité ni risque CALCULÉ) : « propagation » = le clone (bot infecté) attaque
    une AUTRE victime sur un port de service connu, exploit reconnu à l'appui (Mozi est un ver P2P : ces connexions
    SORTANTES ne sont PAS des C2) ; « exploit » = signature reconnue ; « telechargement » = ordre wget/tftp relevé
    (jamais exécuté) ; « decouverte » = balayage/voisinage ; « c2 » = contact de contrôle/pair SANS exploit. Horodatage
    = début de l'échange, à défaut celui du passage (pas de temps réel). Répétitions consécutives repliées. Borné à
    ALERTES_MAX APRÈS repli."""
    out = []
    for x in echs:
        t = x.get("debut") or horodatage
        ex = x.get("exploit")
        if ex and ex.get("nature") == "decouverte":
            out.append({"t": t, "type": "decouverte", "dest": x.get("dest"), "port": x.get("port"), "nom": ex.get("nom")})
        elif ex:
            # Connexion SORTANTE vers une victime sur un port de service exploité : propagation, pas un C2.
            out.append({"t": t, "type": "propagation", "dest": x.get("dest"), "port": x.get("port"),
                        "nom": ex.get("nom"), "emoji": ex.get("emoji")})
            out.append({"t": t, "type": "exploit", "nom": ex.get("nom"), "cve": ex.get("cve") or []})
        else:
            out.append({"t": t, "type": "c2", "dest": x.get("dest"), "port": x.get("port")})
        for c in x.get("commandes") or []:
            if _TELECHARGE.search(c):
                out.append({"t": t, "type": "telechargement", "commande": c})
    return _plier(out)[:ALERTES_MAX]


def _hors_session(dossier: Path, sha: str | None) -> list[dict]:
    """Charges collectées hors session par Tor (lignes `hors_session_tor` de flux.jsonl), sans destination."""
    b = _lire_octets(Path(dossier) / "flux.jsonl", FLUX_MAX)
    if not b:
        return []
    lignes = []
    for ligne in b.splitlines():
        if b"hors_session_tor" not in ligne:
            continue
        try:
            lignes.append(json.loads(ligne))
        except ValueError:
            continue
    out = ct.charges(lignes, sha if isinstance(sha, str) else None)
    for a in out:
        a.pop("dest", None)
    return out


def _ordres_dht(dossier: Path, horodatage: str | None) -> list[dict]:
    """Ordres captés dans la config Mozi livrée par la DHT (lignes `ordre_dht` de flux.jsonl, écrites par le puits —
    OBSERVÉES, jamais exécutées ni relayées). Un ordre « atk » = DDoS (cible masquée) ; « idp »/« dip » = mise à jour
    (URL masquée) ; sinon « config ». `signe` = bloc de signature détecté (NON vérifié, v1). Adresses masquées. Replié
    ×N côté _plier. Lecture bornée, O_NOFOLLOW."""
    b = _lire_octets(Path(dossier) / "flux.jsonl", FLUX_MAX)
    if not b:
        return []
    out: list[dict] = []
    for ligne in b.splitlines()[:ORDRES_DHT_MAX]:
        if b"ordre_dht" not in ligne:
            continue
        try:
            x = json.loads(ligne)
        except ValueError:
            continue
        secs = x.get("ordre_dht")
        if not isinstance(secs, list) or not secs:
            continue
        tags = {s.get("tag"): str(s.get("valeur") or "") for s in secs if isinstance(s, dict)}
        t = x.get("t") if isinstance(x.get("t"), str) else horodatage
        signe = bool(x.get("ordre_signe"))
        if tags.get("atk"):
            a = {"t": t, "type": "ordre_dht", "ordre": "atk", "cible": _masque_cible(tags["atk"])[:64], "signe": signe}
        elif tags.get("idp") or tags.get("dip"):
            url = next((_masque_url(u) for u in (tags.get("idp"), tags.get("dip")) if u), "")
            a = {"t": t, "type": "ordre_dht", "ordre": "maj", "url": url[:120], "signe": signe}
        else:
            det = tags.get("ver") or tags.get("ss") or next(iter(tags.values()), "")
            a = {"t": t, "type": "ordre_dht", "ordre": "config", "detail": analyste.masquer(str(det))[:64], "signe": signe}
        out.append(a)
        if len(out) >= ALERTES_MAX:
            break
    return out


def _adhesion_stats(dossier: Path) -> dict | None:
    """#4666 Partie B — statistiques de l'ADHÉSION RÉELLE à la DHT (V5) pour le bandeau : requêtes de lecture RELAYÉES
    au vrai réseau Mozi (lignes `dht_q_*_adhesion`, verdict `relaye`, écrites par le puits), par type KRPC, nombre de
    pairs réels distincts (ports de destination, adresses déjà masquées par le puits), et activité du MAÎTRE (ordres
    reçus via la vraie DHT : atk/maj/config, dernier horodatage). Rien (None) si aucune adhésion relayée. Lecture bornée.
    Ne lève jamais : un flux illisible rend None."""
    b = _lire_octets(Path(dossier) / "flux.jsonl", FLUX_MAX)
    if not b:
        return None
    par_type: dict[str, int] = {}
    ports: set[str] = set()
    requetes = 0
    ordres = {"atk": 0, "maj": 0, "config": 0}
    dernier_ordre = None
    for ligne in b.splitlines()[:ORDRES_DHT_MAX]:
        if b"_adhesion" not in ligne and b"ordre_dht" not in ligne:
            continue
        try:
            x = json.loads(ligne)
        except ValueError:
            continue
        raison = x.get("raison") if isinstance(x.get("raison"), str) else ""
        if raison.endswith("_adhesion") and x.get("verdict") == "relaye":
            requetes += 1
            krpc = x.get("krpc") if isinstance(x.get("krpc"), str) else ""
            typ = krpc[2:] if krpc.startswith("q_") else (krpc or "autre")
            par_type[typ] = par_type.get(typ, 0) + 1
            dest = x.get("dest") if isinstance(x.get("dest"), str) else ""
            if ":" in dest:
                ports.add(dest.rsplit(":", 1)[1])
        secs = x.get("ordre_dht")
        if isinstance(secs, list) and secs:
            tags = {s.get("tag") for s in secs if isinstance(s, dict)}
            cle = "atk" if "atk" in tags else "maj" if (tags & {"idp", "dip"}) else "config"
            ordres[cle] += 1
            if isinstance(x.get("t"), str):
                dernier_ordre = x["t"]
    total_ordres = sum(ordres.values())
    if requetes == 0 and total_ordres == 0:
        return None
    return {"requetes": requetes, "par_type": par_type, "pairs": len(ports),
            "ordres": total_ordres, "ordres_par_type": ordres, "dernier_ordre": dernier_ordre}


_HOTE_TOKEN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,254})")


def _masque_hote(s: str) -> str:
    """Réduit toute partie ressemblant à un hôte (nom de domaine compris, qu'analyste.masquer ne touche pas) à
    « <hote> », APRÈS masquage des IP. Ferme la fuite d'un C2/cible nommé dans un ordre DHT."""
    s = analyste.masquer(s or "")
    return _HOTE_TOKEN.sub(lambda m: m.group(0) if m.group(0) == "<hote>" else "<hote>"
                           if any(c.isalpha() for c in m.group(0)) else m.group(0), s)


def _masque_cible(c: str) -> str:
    """Cible d'un ordre atk « hôte:port:méthode » : masque l'hôte (IP ou nom), garde port et méthode."""
    parts = (c or "").split(":")
    if parts:
        parts[0] = analyste.masquer(parts[0]) if any(ch.isdigit() for ch in parts[0]) and "." in parts[0] \
            else ("<hote>" if any(ch.isalpha() for ch in parts[0]) else analyste.masquer(parts[0]))
    return ":".join(parts)


def _masque_url(u: str) -> str:
    """Réduit l'hôte d'une URL à « <ip> » (même règle que le champ loaders) ; garde schéma, port, chemin.
    Sans schéma reconnu, masque IP ET nom d'hôte (repli durci)."""
    m = _URL_PARTS.search(u or "")
    if not m:
        return _masque_hote(u or "")
    return f"{m.group('schema')}://<ip>{m.group('reste') or ''}"


def vivant(dossier: Path, passage: str, source: str | None, depuis: str | None = None,
           maintenant: float | None = None, kb: dict | None = None) -> dict:
    """Objet du bandeau vivant pour un passage enregistré. `source` : « pensionnaire » (armé) ou « dernier » (dernier
    passage à C2 vivant). Toujours un dict propre, jamais d'exception vers l'API : si rapport.json manque, present=False."""
    kb = kb or analyste.charger_kb()
    base = {"present": False, "source": source, "passage": passage,
            "depuis": analyste.masquer(str(depuis or ""))[:32] or None}
    r = _json(Path(dossier) / "rapport.json", RAPPORT_MAX)
    if not isinstance(r, dict):
        return base
    # C2 distincts = destinations que le PUITS a classées C2 (liste `c2` du rapport), pas la masse des contacts
    # balayés (`contacts`, qui comptait 500 « C2 » sur un passage Mozi) ; la clé brute reste en mémoire.
    c2_distincts = len({(c.get("dest"), c.get("port")) for c in (r.get("c2") or [])[:4096] if isinstance(c, dict)})
    # #4666 : charges collectées hors session par Tor, relues dans flux.jsonl (le pensionnaire continue après son
    # rapport) et fusionnées par sha256 : « N charge(s) collectée(s) » les compte.
    secondes = ct.fusionner(r.get("secondes_charges"), _hors_session(Path(dossier), r.get("sha256")))
    groupes, charges_hors = groupes_c2(Path(dossier), kb, secondes)
    echs = [e for g in groupes for e in g["echanges"]]   # à plat : alertes et décompte d'établis
    etablis = sum(1 for x in echs if x["recus"] > 0 or x["envoyes"] > 0)
    horo = r.get("fin") or r.get("debut")
    horo = horo if isinstance(horo, str) else None
    inst = _instant(horo)
    age = (maintenant - inst) if (maintenant is not None and inst is not None) else None
    base.update(present=True, horodatage=horo, arch=analyste.masquer(r.get("arch") or "")[:32] or None,
                famille=_famille(r), c2_actifs=c2_distincts, echanges_etablis=etablis, echanges_total=len(echs),
                etat=etat(c2_distincts, etablis, age), c2=groupes, charges_non_rattachees=charges_hors,
                alertes=_plier(_alertes(echs, analyste.masquer(str(horo or ""))[:32] or None)
                               + _ordres_dht(Path(dossier), analyste.masquer(str(horo or ""))[:32] or None))[:ALERTES_MAX],
                # Réservé à l'étape 2 (#4677, clone résident) : évolution du pensionnaire dans le temps. NON implémenté
                # ici (restitution d'un passage simple seulement, aucune corrélation inter-passages).
                evolution=None, version_kb=kb.get("version"),
                # #4666 Partie B : activité d'adhésion réelle à la DHT (pairs, maître) ; None si V5 jamais relayé.
                adhesion=_adhesion_stats(Path(dossier)),
                origine=_origine(r))
    return base


def _origine(r: dict) -> dict | None:
    """D'où vient le passage : session telnet rejouée (session, décor, étapes, chaîne) ou échantillon (empreinte)."""
    def court(x) -> str | None:
        return analyste.masquer(x)[:64] or None if isinstance(x, str) else None
    rj = r.get("rejeu")
    if isinstance(rj, dict):
        etapes = rj.get("etapes")
        chaine = rj.get("chaine") if isinstance(rj.get("chaine"), list) else []
        return {"type": "session", "session": court(rj.get("session")), "decor": court(rj.get("decor")),
                "etapes": etapes if type(etapes) is int else (len(etapes) if isinstance(etapes, list) else None),
                "chaine": [c for c in (court(x) for x in chaine[:8]) if c]}
    sha = r.get("sha256")
    if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
        return {"type": "echantillon", "sha256": sha}
    return None
