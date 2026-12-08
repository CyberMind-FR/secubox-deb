# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""HoneyEvent v1 (#4570, épopée HoneyGate #4569) : contrat d'événement commun à tous les leurres.

Spécification : docs/sas/HONEYEVENT.md ; schéma : schema/honeyevent-1.schema.json. Implémentation jumelle en Go :
packages/secubox-sas-telnet/honeyevent (mêmes règles, mêmes empreintes : vecteurs partagés tests/honeyevent/).

Lecture et adaptation SEULEMENT : les capteurs n'émettent pas encore ce format (HG-02). Les adaptateurs relisent
l'ancien JSONL du sas telnet/SSH, les lignes `tool=authwatch` du journal de menaces et la preuve d'isolement.

Intégrité (réemploi de la chaîne EVID #4463, aucune crypto nouvelle) : `empreinte` = sha256 du JSON canonique
(clés triées, séparateurs compacts, UTF-8 non échappé — la forme `canonique` de campagnes.py) de l'événement privé de
son champ `empreinte` ; `precedent` = empreinte de l'événement précédent de la même session ; `origine.empreinte` =
sha256 de la ligne brute adaptée, soit exactement le maillon 1 (`evid_empreinte`) pour la ligne qui porte l'EVID.

TOUT CE QUI VIENT DU ROBOT EST HOSTILE : chaînes bornées en octets, aucun caractère de contrôle hors \\n et \\t."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
from datetime import datetime, timezone

VERSION = 1
TAILLE_MAX = 16384  # octets du JSON canonique d'un événement
IOC_MAX = 32

TYPES = ("connexion", "authentification", "commande", "telechargement_annonce", "charge_recue", "fin", "refus",
         "preuve_isolement", "troncature", "banc_rapport")

# Rapport d'un passage au banc simulateur (#4574) : bornes et vocabulaires, mêmes que le jumeau Go.
BANC_LISTE_MAX = 256
BANC_CHAINE = 512
BANC_DUREE_MAX = 120
BANC_ISSUES = ("fin", "echeance", "erreur")
BANC_VERDICTS = ("relaye", "puits", "refuse")
BANC_PROTOS = ("tcp", "udp", "dns", "http", "https", "ftp", "tftp")
BANC_ARCHS = ("arm", "aarch64", "mips", "mipsel", "i386", "x86_64", "sh")

# Données propres à chaque type : clé → (genre, borne en octets pour une chaîne). Vocabulaire FERMÉ en v1.
_S, _B, _I, _L, _R = "chaine", "booleen", "entier", "ioc", "banc"
DONNEES: dict[str, dict[str, tuple[str, int]]] = {
    "connexion": {"decor": (_S, 64), "client": (_S, 256), "agent": (_S, 32), "sonde": (_B, 0), "octets": (_I, 0),
                  "action": (_S, 32), "detail": (_S, 512)},
    "authentification": {"utilisateur": (_S, 128), "mot_de_passe": (_S, 128), "accepte": (_B, 0),
                         "methode": (_S, 32), "cle": (_S, 128), "client": (_S, 256)},
    "commande": {"commande": (_S, 4096), "reponse": (_S, 2048), "ioc": (_L, 0)},
    "telechargement_annonce": {"url": (_S, 512), "outil": (_S, 32), "port": (_I, 0)},
    "charge_recue": {"sha256": (_S, 64), "taille": (_I, 0), "arch": (_S, 32), "url": (_S, 512)},
    "fin": {"motif": (_S, 128)},
    "refus": {"quoi": (_S, 64), "detail": (_S, 512)},
    "preuve_isolement": {"prouve": (_B, 0), "essais": (_I, 0), "fuites": (_I, 0), "motif": (_S, 128)},
    "troncature": {},
    "banc_rapport": {"arch": (_R, 0), "duree_s": (_R, 0), "issue": (_R, 0), "appels": (_R, 0), "fichiers": (_R, 0),
                     "flux": (_R, 0), "charges": (_R, 0)},
}
REQUIS = {"commande": ("commande",), "telechargement_annonce": ("url",), "charge_recue": ("sha256",),
          "refus": ("quoi",), "preuve_isolement": ("prouve", "essais", "fuites"),
          "banc_rapport": ("arch", "duree_s", "issue", "appels", "fichiers", "flux", "charges")}
SOURCE_REQUISE = ("connexion", "authentification")
IOC_GENRES = ("url", "hote", "fichier")

RE_ID = re.compile(r"[0-9a-f]{24}")
RE_T = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
RE_NOM = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
RE_PROTO = re.compile(r"[a-z0-9][a-z0-9-]{0,15}")
RE_SITE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RE_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RE_EVID = re.compile(r"EVID-(TEST-)?[0-9]{8}-[0-9a-f]{12}")
RE_T_DECALE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?[+-][0-9]{2}:[0-9]{2}")
RE_SHA = re.compile(r"[0-9a-f]{64}")
RE_FORMAT = re.compile(r"[a-z0-9-]{1,32}/[0-9]{1,3}")
_INTERDIT = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f  ]")
_CLES = {"version", "id", "t", "capteur", "source", "session", "type", "donnees", "evid", "origine", "precedent",
         "empreinte"}


# ---------------------------------------------------------------- forme canonique, empreinte, assainissement
def canonique(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def empreinte(ev: dict) -> str:
    return hashlib.sha256(canonique({k: v for k, v in ev.items() if k != "empreinte"})).hexdigest()


def assainir(s: str, max_octets: int) -> str:
    """Même règle d'échappement que journal.Assainir (Go) : contrôles (hors \\n, \\t), DEL, C1 et U+2028/2029 en
    \\xNN ; demi-codet isolé en U+FFFD (ce que fait encoding/json en Go). Bornée en OCTETS UTF-8 : au-delà, coupée
    à max-3 octets et suffixée « … »."""
    out = []
    for c in s:
        o = ord(c)
        if 0xd800 <= o < 0xe000:
            c = "\ufffd"
        elif (o < 0x20 and c not in "\n\t") or 0x7f <= o < 0xa0 or o in (0x2028, 0x2029):
            c = f"\\x{o:02x}"
        out.append(c)
    r = "".join(out)
    if len(r.encode()) <= max_octets:
        return r
    coupe, n = [], 0
    for c in r:
        lc = len(c.encode())
        if n + lc > max_octets - 3:
            break
        coupe.append(c)
        n += lc
    return "".join(coupe) + "…"


def _charger(brut: bytes):
    """JSON d'une ligne brute ; UTF-8 invalide remplacé par U+FFFD (comme encoding/json en Go). None si illisible."""
    try:
        return json.loads(brut.decode("utf-8", "replace"))
    except ValueError:
        return None


_borne = assainir


# ---------------------------------------------------------------- validation
def _chaine(v, max_octets: int) -> str | None:
    if not isinstance(v, str):
        return "chaîne attendue"
    if len(v.encode("utf-8", "surrogatepass")) > max_octets:
        return f"plus de {max_octets} octets"
    if _INTERDIT.search(v) or any(0xd800 <= ord(c) < 0xe000 for c in v):
        return "caractère interdit (contrôle, U+2028/2029 ou UTF-8 invalide)"
    return None


def _entier(v, bas: int, haut: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and bas <= v <= haut


def valider(ev) -> list[str]:
    """Rend la liste des écarts au contrat (vide = conforme). Ne lève jamais."""
    if not isinstance(ev, dict):
        return ["objet attendu"]
    e = []
    for k in ev:
        if k not in _CLES:
            e.append(f"clé inconnue : {str(k)[:32]}")
    if not _entier(ev.get("version"), VERSION, VERSION):
        e.append("version : 1 attendu")
    if not (isinstance(ev.get("id"), str) and RE_ID.fullmatch(ev["id"])):
        e.append("id : 24 hex attendus")
    if not (isinstance(ev.get("t"), str) and RE_T.fullmatch(ev["t"])):
        e.append("t : horodatage UTC RFC 3339 en Z attendu")
    c = ev.get("capteur")
    if not isinstance(c, dict) or set(c) - {"nom", "protocole", "port", "site"}:
        e.append("capteur : objet {nom, protocole, port, site} attendu")
    else:
        if not (isinstance(c.get("nom"), str) and RE_NOM.fullmatch(c["nom"])):
            e.append("capteur.nom invalide")
        if not (isinstance(c.get("protocole"), str) and RE_PROTO.fullmatch(c["protocole"])):
            e.append("capteur.protocole invalide")
        if not _entier(c.get("port"), 0, 65535):
            e.append("capteur.port invalide")
        if not (isinstance(c.get("site"), str) and RE_SITE.fullmatch(c["site"])):
            e.append("capteur.site invalide")
    typ = ev.get("type")
    if typ not in TYPES:
        e.append("type hors vocabulaire")
    s = ev.get("source")
    if s is None:
        if typ in SOURCE_REQUISE:
            e.append("source requise pour ce type")
    elif not isinstance(s, dict) or set(s) - {"ip", "port"}:
        e.append("source : objet {ip, port} attendu")
    else:
        ip = s.get("ip")
        ok = ip == "local"
        if not ok and isinstance(ip, str) and len(ip) <= 45 and "%" not in ip:
            try:
                ipaddress.ip_address(ip)
                ok = True
            except ValueError:
                ok = False
        if not ok:
            e.append("source.ip invalide")
        if "port" in s and not _entier(s["port"], 0, 65535):
            e.append("source.port invalide")
    if not (isinstance(ev.get("session"), str) and RE_SESSION.fullmatch(ev["session"])):
        e.append("session invalide")
    d = ev.get("donnees")
    if not isinstance(d, dict):
        e.append("donnees : objet attendu")
    elif typ in DONNEES:
        regles = DONNEES[typ]
        for k, v in d.items():
            if k not in regles:
                e.append(f"donnees.{str(k)[:32]} : clé hors vocabulaire du type {typ}")
                continue
            genre, borne = regles[k]
            if genre == _S:
                err = _chaine(v, borne)
                if err:
                    e.append(f"donnees.{k} : {err}")
            elif genre == _B and not isinstance(v, bool):
                e.append(f"donnees.{k} : booléen attendu")
            elif genre == _I and not _entier(v, 0, 2**53):
                e.append(f"donnees.{k} : entier positif attendu")
            elif genre == _L:
                e.extend(_valider_ioc(v))
            elif genre == _R:
                e.extend(_valider_banc(k, v))
        for k in REQUIS.get(typ, ()):
            if k not in d:
                e.append(f"donnees.{k} requis")
        if typ == "charge_recue" and isinstance(d.get("sha256"), str) and not RE_SHA.fullmatch(d["sha256"]):
            e.append("donnees.sha256 : 64 hex attendus")
        if typ == "telechargement_annonce" and "port" in d and not _entier(d["port"], 0, 65535):
            e.append("donnees.port invalide")
    if "evid" in ev and not (isinstance(ev["evid"], str) and RE_EVID.fullmatch(ev["evid"])):
        e.append("evid invalide")
    o = ev.get("origine")
    if o is not None and not (isinstance(o, dict) and not set(o) - {"format", "empreinte"}
                              and isinstance(o.get("format"), str) and RE_FORMAT.fullmatch(o["format"])
                              and isinstance(o.get("empreinte"), str) and RE_SHA.fullmatch(o["empreinte"])):
        e.append("origine invalide")
    if "precedent" in ev and not (isinstance(ev["precedent"], str) and RE_SHA.fullmatch(ev["precedent"])):
        e.append("precedent invalide")
    if "empreinte" in ev:
        if not (isinstance(ev["empreinte"], str) and RE_SHA.fullmatch(ev["empreinte"])):
            e.append("empreinte invalide")
        elif not e and ev["empreinte"] != empreinte(ev):
            e.append("empreinte ne correspond pas au contenu")
    if not e:
        try:
            if len(canonique(ev)) > TAILLE_MAX:
                e.append(f"événement de plus de {TAILLE_MAX} octets")
        except (TypeError, ValueError):
            e.append("non sérialisable")
    return e


def _valider_ioc(v) -> list[str]:
    if not isinstance(v, list) or len(v) > IOC_MAX:
        return [f"donnees.ioc : liste d'au plus {IOC_MAX} attendue"]
    e = []
    for i in v:
        if not isinstance(i, dict) or set(i) - {"genre", "valeur", "outil", "port"} or i.get("genre") not in IOC_GENRES:
            e.append("donnees.ioc : entrée invalide")
            continue
        for k, b in (("valeur", 512), ("outil", 32)):
            if k in i and _chaine(i[k], b):
                e.append(f"donnees.ioc.{k} invalide")
        if "valeur" not in i:
            e.append("donnees.ioc.valeur requise")
        if "port" in i and not _entier(i["port"], 0, 65535):
            e.append("donnees.ioc.port invalide")
    return e


def _banc_liste(pre: str, v, cles: tuple, f) -> list[str]:
    if not isinstance(v, list) or len(v) > BANC_LISTE_MAX:
        return [f"{pre} : liste d'au plus {BANC_LISTE_MAX} attendue"]
    e = []
    for m in v:
        if not isinstance(m, dict) or set(m) != set(cles):
            e.append(f"{pre} : entrée invalide")
            continue
        e.extend(f(m))
    return e


def _banc_chaine(pre: str, m: dict, c: str) -> list[str]:
    err = _chaine(m[c], BANC_CHAINE)
    return [f"{pre}.{c} : {err}"] if err else []


def _banc_sha(pre: str, m: dict, c: str) -> list[str]:
    return [] if isinstance(m[c], str) and RE_SHA.fullmatch(m[c]) else [f"{pre}.{c} : 64 hex attendus"]


def _banc_entier(pre: str, m: dict, c: str, haut: int) -> list[str]:
    return [] if _entier(m[c], 0, haut) else [f"{pre}.{c} : entier invalide"]


def _valider_banc(k: str, v) -> list[str]:
    """Champs du rapport d'un passage au banc simulateur (#4574) ; mêmes règles que honeyevent.validerBanc (Go)."""
    pre = "donnees." + k
    if k == "arch":
        return [] if isinstance(v, str) and v in BANC_ARCHS else [pre + " : architecture hors vocabulaire"]
    if k == "issue":
        return [] if isinstance(v, str) and v in BANC_ISSUES else [pre + " : fin, echeance ou erreur attendu"]
    if k == "duree_s":
        return [] if _entier(v, 0, BANC_DUREE_MAX) else [pre + f" : entier de 0 à {BANC_DUREE_MAX} attendu"]
    if k == "appels":
        return [] if _entier(v, 0, 2**53) else [pre + " : entier positif attendu"]
    if k == "fichiers":
        return _banc_liste(pre, v, ("chemin", "sha256", "taille"), lambda m: _banc_chaine(pre, m, "chemin")
                           + _banc_sha(pre, m, "sha256") + _banc_entier(pre, m, "taille", 2**53))
    if k == "flux":
        def flux(m):
            e = _banc_chaine(pre, m, "dest") + _banc_entier(pre, m, "port", 65535) \
                + _banc_entier(pre, m, "octets", 2**53)
            if not (isinstance(m["proto"], str) and m["proto"] in BANC_PROTOS):
                e.append(pre + ".proto : hors vocabulaire")
            if not (isinstance(m["verdict"], str) and m["verdict"] in BANC_VERDICTS):
                e.append(pre + ".verdict : relaye, puits ou refuse attendu")
            return e
        return _banc_liste(pre, v, ("proto", "dest", "port", "octets", "verdict"), flux)
    if k == "charges":
        def charge(m):
            e = _banc_sha(pre, m, "sha256") + _banc_chaine(pre, m, "url_assainie")
            if not (isinstance(m["evid"], str) and RE_EVID.fullmatch(m["evid"])):
                e.append(pre + ".evid invalide")
            return e
        return _banc_liste(pre, v, ("sha256", "evid", "url_assainie"), charge)
    return []


def verifier_chaine(evs: list[dict]) -> list[str]:
    """Contrôle les maillons `precedent` par session, dans l'ordre donné. Un maillon manquant est signalé, jamais
    réparé (même règle que campagnes.py)."""
    e, dernier = [], {}
    for n, ev in enumerate(evs):
        s = ev.get("session")
        if ev.get("empreinte") != empreinte(ev):
            e.append(f"#{n} : empreinte incorrecte")
        if ev.get("precedent") != dernier.get(s):
            e.append(f"#{n} : precedent rompu")
        dernier[s] = ev.get("empreinte")
    return e


# ---------------------------------------------------------------- construction
def nouvel_id() -> str:
    return secrets.token_hex(12)


def sceller(evs: list[dict]) -> list[dict]:
    """Pose `precedent` et `empreinte` dans l'ordre, par session. Modifie et rend la liste."""
    dernier: dict[str, str] = {}
    for ev in evs:
        ev.pop("empreinte", None)
        ev.pop("precedent", None)
        p = dernier.get(ev["session"])
        if p:
            ev["precedent"] = p
        ev["empreinte"] = empreinte(ev)
        dernier[ev["session"]] = ev["empreinte"]
    return evs


def _id_adapte(fmt: str, brut: bytes, rang: int) -> str:
    return hashlib.sha256(fmt.encode() + b"\n" + brut + b"\n" + str(rang).encode()).hexdigest()[:24]


def _site(site: str) -> str:
    return site if RE_SITE.fullmatch(site or "") else "inconnu"


def _ip(v) -> str | None:
    """Adresse gardée TELLE QUELLE si elle se lit (aucune normalisation : même résultat qu'en Go) ; zone refusée."""
    if v == "local":
        return v
    if not isinstance(v, str) or len(v) > 45 or "%" in v:
        return None
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return None
    return v


def _port(v) -> int | None:
    return v if _entier(v, 0, 65535) else None


def _t_utc(v) -> str | None:
    """RFC 3339 → UTC en Z. Une valeur déjà en Z conforme est gardée telle quelle (pas de perte de précision)."""
    if not isinstance(v, str):
        return None
    if RE_T.fullmatch(v):
        return v
    if not RE_T_DECALE.fullmatch(v):
        return None
    try:
        d = datetime.fromisoformat(v)
    except ValueError:
        return None
    if d.tzinfo is None:
        return None
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- adaptateur : ancien JSONL du sas (telnet/SSH)
FORMAT_SAS = "sas-jsonl/0"
PORT_PUBLIC = {"telnet": 23, "ssh": 22}
_TYPE_SAS = {"debut": "connexion", "login": "authentification", "commande": "commande", "fin": "fin",
             "refus": "refus", "tronque": "troncature"}


def depuis_sas_jsonl(lignes, site: str) -> list[dict]:
    """Un fichier de session du sas (une ligne JSON par événement, format journal.Evenement) → HoneyEvent v1 scellés.

    Une ligne illisible ou d'un type inconnu est ignorée (comptée nulle part : la source reste le fichier). Le
    protocole et la source ne figurent que sur `debut` : ils sont reportés sur toute la session."""
    brutes = []
    for brut in lignes:
        brut = brut.rstrip(b"\r\n") if isinstance(brut, bytes) else brut.rstrip("\r\n").encode()
        d = _charger(brut)
        if isinstance(d, dict):
            brutes.append((brut, d))
    proto, src = "telnet", None
    for _, d in brutes:
        if d.get("type") == "debut":
            if d.get("protocole") == "ssh":
                proto = "ssh"
            ip = _ip(d.get("src"))
            if ip:
                src = {"ip": ip}
                p = _port(d.get("src_port"))
                if p:
                    src["port"] = p
            break
    capteur = {"nom": "sas-" + proto, "protocole": proto, "port": PORT_PUBLIC[proto], "site": _site(site)}
    out = []
    for rang, (brut, d) in enumerate(brutes):
        typ = _TYPE_SAS.get(d.get("type"))
        t = _t_utc(d.get("t"))
        sess = d.get("session")
        if not typ or not t or not (isinstance(sess, str) and RE_SESSION.fullmatch(sess)):
            continue
        ev = {"version": VERSION, "id": _id_adapte(FORMAT_SAS, brut, rang), "t": t, "capteur": dict(capteur),
              "session": sess, "type": typ, "donnees": _donnees_sas(typ, d),
              "origine": {"format": FORMAT_SAS, "empreinte": hashlib.sha256(brut).hexdigest()}}
        if src:
            ev["source"] = dict(src)
        if isinstance(d.get("evid"), str) and RE_EVID.fullmatch(d["evid"]):
            ev["evid"] = d["evid"]
        if typ in SOURCE_REQUISE and not src:
            continue  # session sans début lisible : on ne fabrique pas de source
        _ajuster(ev)
        out.append(ev)
    return sceller(out)


MARGE_SCEAU = 256  # place gardée pour « precedent » et « empreinte » (2 × 64 hex + clés)


def _ajuster(ev: dict) -> None:
    """Tient l'événement sous TAILLE_MAX : retire les derniers indicateurs tant qu'il déborde (la commande et la
    réponse, bornées à 4096 + 2048 octets, tiennent toujours seules)."""
    ioc = ev["donnees"].get("ioc")
    while ioc and len(canonique(ev)) > TAILLE_MAX - MARGE_SCEAU:
        ioc.pop()
    if ioc == []:
        del ev["donnees"]["ioc"]


def _donnees_sas(typ: str, d: dict) -> dict:
    def s(cle, borne, dest=None, into=None):
        v = d.get(cle)
        if isinstance(v, str) and v:
            (into if into is not None else r)[dest or cle] = _borne(v, borne)
    r: dict = {}
    if typ == "connexion":
        s("decor", 64)
        if d.get("sonde") is True:
            r["sonde"] = True
    elif typ == "authentification":
        s("utilisateur", 128)
        s("mot_de_passe", 128)
        r["accepte"] = d.get("accepte") is True
        s("methode", 32)
        s("cle", 128)
        s("client", 256)
    elif typ == "commande":
        r["commande"] = _borne(d.get("commande") if isinstance(d.get("commande"), str) else "", 4096)
        s("reponse", 2048)
        ioc = []
        for i in (d.get("ioc") if isinstance(d.get("ioc"), list) else [])[:IOC_MAX]:
            if isinstance(i, dict) and i.get("genre") in IOC_GENRES and isinstance(i.get("valeur"), str):
                x = {"genre": i["genre"], "valeur": _borne(i["valeur"], 512)}
                if isinstance(i.get("outil"), str) and i["outil"]:
                    x["outil"] = _borne(i["outil"], 32)
                if _port(i.get("port")):
                    x["port"] = i["port"]
                ioc.append(x)
        if ioc:
            r["ioc"] = ioc
    elif typ == "fin":
        s("motif", 128)
    elif typ == "refus":
        r["quoi"] = _borne(d.get("motif") if isinstance(d.get("motif"), str) else "", 64)
        s("commande", 512, "detail")
    return r


# ---------------------------------------------------------------- adaptateur : sbx-authwatch (journal de menaces)
FORMAT_AUTHWATCH = "authwatch-menace/0"
_PORT_DETAIL = re.compile(r"\(port ([0-9]{1,5})\)")


def depuis_authwatch(brut: bytes | str, site: str) -> list[dict]:
    """Une ligne du journal de menaces écrite par sbx-authwatch pour un leurre (`tool=authwatch`,
    `category=leurre:<service>`) → connexion + une authentification par essai, scellés. Autre ligne : []."""
    brut = brut.rstrip(b"\r\n") if isinstance(brut, bytes) else brut.rstrip("\r\n").encode()
    d = _charger(brut)
    if not isinstance(d, dict) or d.get("tool") != "authwatch":
        return []
    cat = d.get("category")
    if not (isinstance(cat, str) and cat.startswith("leurre:")):
        return []
    proto = cat[len("leurre:"):].lower()
    t, ip = _t_utc(d.get("timestamp")), _ip(d.get("client_ip"))
    if not RE_PROTO.fullmatch(proto) or not t or not ip:
        return []
    port = 0
    m = _PORT_DETAIL.search(d.get("rule_id") if isinstance(d.get("rule_id"), str) else "")
    if m and int(m.group(1)) <= 65535:
        port = int(m.group(1))
    em = hashlib.sha256(brut).hexdigest()
    sess = "aw-" + em[:12]
    base = {"version": VERSION, "t": t, "capteur": {"nom": "authwatch", "protocole": proto, "port": port,
                                                     "site": _site(site)},
            "source": {"ip": ip}, "session": sess, "origine": {"format": FORMAT_AUTHWATCH, "empreinte": em}}
    con: dict = {}
    for cle, borne in (("agent", 32), ("action", 32)):
        if isinstance(d.get(cle), str) and d[cle]:
            con[cle] = _borne(d[cle], borne)
    if isinstance(d.get("user_agent"), str) and d["user_agent"]:
        con["client"] = _borne(d["user_agent"], 256)
    out = [dict(base, id=_id_adapte(FORMAT_AUTHWATCH, brut, 0), type="connexion", donnees=con)]
    for n, e in enumerate((d.get("essais") if isinstance(d.get("essais"), list) else [])[:IOC_MAX], start=1):
        if not isinstance(e, dict):
            continue
        a: dict = {"accepte": False}
        for src, dst in (("compte", "utilisateur"), ("mot_de_passe", "mot_de_passe")):
            if isinstance(e.get(src), str) and e[src]:
                a[dst] = _borne(e[src], 128)
        out.append(dict(base, id=_id_adapte(FORMAT_AUTHWATCH, brut, n), type="authentification", donnees=a))
    for ev in out:
        ev["capteur"] = dict(ev["capteur"])
        ev["source"] = dict(ev["source"])
        ev["origine"] = dict(ev["origine"])
    return sceller(out)


# ---------------------------------------------------------------- adaptateur : preuve d'isolement du sas
FORMAT_PREUVE = "sas-preuve/0"


def depuis_preuve(brut: bytes | str, site: str, protocole: str = "telnet") -> list[dict]:
    """/var/lib/secubox-sas-telnet/preuve.json {t, essais, fuites, prouve, motif?} → preuve_isolement."""
    brut = brut.strip() if isinstance(brut, bytes) else brut.strip().encode()
    d = _charger(brut)
    if not isinstance(d, dict) or protocole not in PORT_PUBLIC:
        return []
    t = _t_utc(d.get("t"))
    if not t or not _entier(d.get("essais"), 0, 2**53) or not _entier(d.get("fuites"), 0, 2**53):
        return []
    em = hashlib.sha256(brut).hexdigest()
    don = {"prouve": d.get("prouve") is True, "essais": d["essais"], "fuites": d["fuites"]}
    if isinstance(d.get("motif"), str) and d["motif"]:
        don["motif"] = _borne(d["motif"], 128)
    ev = {"version": VERSION, "id": _id_adapte(FORMAT_PREUVE, brut, 0), "t": t,
          "capteur": {"nom": "sas-" + protocole, "protocole": protocole, "port": PORT_PUBLIC[protocole],
                      "site": _site(site)},
          "session": "preuve-" + em[:12], "type": "preuve_isolement", "donnees": don,
          "origine": {"format": FORMAT_PREUVE, "empreinte": em}}
    return sceller([ev])


def main(argv: list[str] | None = None) -> int:
    """python3 -I -m sas_analyse.honeyevent {sas|authwatch|preuve|valider} <fichier> [site] : JSONL sur la sortie."""
    import sys
    a = sys.argv[1:] if argv is None else argv
    if len(a) < 2 or a[0] not in ("sas", "authwatch", "preuve", "valider"):
        print(main.__doc__, file=sys.stderr)
        return 2
    site = a[2] if len(a) > 2 else "local"
    with open(a[1], "rb") as f:
        donnees = f.read(64 * 1024 * 1024)
    if a[0] == "valider":
        ko = 0
        for n, ligne in enumerate(donnees.splitlines(), start=1):
            try:
                err = valider(json.loads(ligne))
            except ValueError:
                err = ["JSON illisible"]
            if err:
                ko += 1
                print(f"ligne {n} : {'; '.join(err)}", file=sys.stderr)
        return 1 if ko else 0
    if a[0] == "sas":
        evs = depuis_sas_jsonl(donnees.splitlines(), site)
    elif a[0] == "preuve":
        evs = depuis_preuve(donnees, site)
    else:
        evs = [e for ligne in donnees.splitlines() for e in depuis_authwatch(ligne, site)]
    for ev in evs:
        print(canonique(ev).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
