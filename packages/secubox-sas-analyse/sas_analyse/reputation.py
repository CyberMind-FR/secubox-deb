# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Réputation PAR EMPREINTE : seul le sha256 (ou l'URL du chargeur pour URLhaus) part ; jamais le fichier.
L'envoi d'un fichier (partager) n'a lieu que sur demande explicite d'un administrateur, réglage activé."""
from __future__ import annotations

import json
import logging
import secrets
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("sbx-sas-analyse")

VT = "https://www.virustotal.com/api/v3/files/"
VT_GUI = "https://www.virustotal.com/gui/file/"
MB = "https://mb-api.abuse.ch/api/v1/"
MB_GUI = "https://bazaar.abuse.ch/sample/"
UH = "https://urlhaus-api.abuse.ch/v1/url/"
UH_GUI = "https://urlhaus.abuse.ch/browse.php?search="
CIRCL = "https://hashlookup.circl.lu/lookup/sha256/"
AGENT = "SecuBox-sas-analyse/0.1"
REPONSE_MAX = 4 * 1024 * 1024


def _ouvrir(req: urllib.request.Request, timeout: int = 30) -> tuple[int, bytes]:
    """HTTPS vérifié (contexte par défaut, CA du système). Rend (code, corps) ; 4xx rendus, pas levés."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — URL https constante
            return r.status, r.read(REPONSE_MAX)
    except urllib.error.HTTPError as e:
        return e.code, e.read(REPONSE_MAX) if e.fp else b""


OUVRIR = _ouvrir  # remplacé par les tests


def _texte(v, n=200):
    return str(v)[:n] if v not in (None, "") else None


def virustotal(sha: str, cle: str) -> dict:
    code, corps = OUVRIR(urllib.request.Request(VT + sha, headers={"x-apikey": cle, "Accept": "application/json",
                                                                   "User-Agent": AGENT}))
    if code == 404:
        return {"etat": "inconnu", "lien": None}
    if code == 429:
        return {"etat": "quota"}
    if code in (401, 403):
        return {"etat": "cle_refusee"}
    if code != 200:
        return {"etat": "erreur", "code": code}
    try:
        a = json.loads(corps)["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return {"etat": "erreur", "code": code}
    stats = a.get("last_analysis_stats") or {}
    total = sum(v for k, v in stats.items() if isinstance(v, int) and k in
                ("malicious", "suspicious", "undetected", "harmless"))
    ptc = a.get("popular_threat_classification") or {}
    return {"etat": "connu", "detections": stats.get("malicious") if isinstance(stats.get("malicious"), int) else None,
            "total": total or None, "famille": _texte(ptc.get("suggested_threat_label")),
            "premiere_soumission": a.get("first_submission_date"), "lien": VT_GUI + sha}


def _abuse(url: str, champs: dict, cle: str) -> tuple[int, dict | None]:
    corps = urllib.parse.urlencode(champs).encode()
    code, rep = OUVRIR(urllib.request.Request(url, data=corps, method="POST", headers={
        "Auth-Key": cle, "Accept": "application/json", "User-Agent": AGENT,
        "Content-Type": "application/x-www-form-urlencoded"}))
    try:
        return code, json.loads(rep) if code == 200 else None
    except ValueError:
        return code, None


def malwarebazaar(sha: str, cle: str) -> dict:
    code, j = _abuse(MB, {"query": "get_info", "hash": sha}, cle)
    if code in (401, 403):
        return {"etat": "cle_refusee"}
    if j is None:
        return {"etat": "erreur", "code": code}
    st = j.get("query_status")
    if st in ("hash_not_found", "no_results"):
        return {"etat": "inconnu"}
    if st != "ok" or not isinstance(j.get("data"), list) or not j["data"]:
        return {"etat": "erreur", "statut": _texte(st, 60)}
    d = j["data"][0]
    tags = [str(t)[:40] for t in (d.get("tags") or []) if isinstance(t, str)][:12]
    return {"etat": "connu", "signature": _texte(d.get("signature")), "tags": tags,
            "premiere_soumission": _texte(d.get("first_seen"), 40), "lien": MB_GUI + sha + "/"}


def urlhaus(url: str, cle: str) -> dict:
    code, j = _abuse(UH, {"url": url}, cle)
    if code in (401, 403):
        return {"url": url, "etat": "cle_refusee"}
    if j is None:
        return {"url": url, "etat": "erreur", "code": code}
    st = j.get("query_status")
    if st == "no_results":
        return {"url": url, "etat": "inconnu"}
    if st != "ok":
        return {"url": url, "etat": "erreur", "statut": _texte(st, 60)}
    return {"url": url, "etat": "connu", "menace": _texte(j.get("threat"), 60),
            "statut": _texte(j.get("url_status"), 30),
            "tags": [str(t)[:40] for t in (j.get("tags") or []) if isinstance(t, str)][:12],
            "lien": _texte(j.get("urlhaus_reference"), 300)}


def partager_malwarebazaar(nom: str, contenu: bytes, cle: str) -> dict:
    """ENVOI DU FICHIER (l'échantillon devient PUBLIC). Appelé seulement pour une demande d'administrateur, réglage
    partage_echantillons = true relu au moment de l'envoi. Aucune adresse ni donnée de session jointe."""
    borne = "sbx" + secrets.token_hex(16)
    meta = json.dumps({"anonymous": 0, "tags": ["telnet", "honeypot"], "delivery_method": "other"})
    parties = [
        f'--{borne}\r\nContent-Disposition: form-data; name="json_data"\r\n\r\n{meta}\r\n'.encode(),
        f'--{borne}\r\nContent-Disposition: form-data; name="file"; filename="{nom}"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'.encode() + contenu + b"\r\n",
        f"--{borne}--\r\n".encode()]
    code, rep = OUVRIR(urllib.request.Request(MB, data=b"".join(parties), method="POST", headers={
        "Auth-Key": cle, "User-Agent": AGENT, "Content-Type": f"multipart/form-data; boundary={borne}"}), timeout=120)
    try:
        st = json.loads(rep).get("query_status") if code == 200 else None
    except ValueError:
        st = None
    return {"etat": "envoye" if st in ("inserted", "file_already_known") else "erreur",
            "statut": _texte(st, 60), "code": code}


def liens(sha: str) -> dict:
    """Pages web publiques de l'empreinte, sans clé ni appel (#4468) : l'administrateur les ouvre lui-même."""
    return {"virustotal": VT_GUI + sha, "malwarebazaar": MB_GUI + sha + "/", "urlhaus": UH_GUI + sha}


def circl(sha: str) -> dict:
    """CIRCL hashlookup, SANS clé, par empreinte seule (#4468). 404 = inconnu (cas normal d'un malware récent)."""
    code, corps = OUVRIR(urllib.request.Request(CIRCL + sha, headers={"Accept": "application/json",
                                                                      "User-Agent": AGENT}), timeout=20)
    if code == 404:
        return {"etat": "inconnu"}
    if code == 429:
        return {"etat": "quota"}
    if code != 200:
        return {"etat": "erreur", "code": code}
    try:
        j = json.loads(corps)
    except ValueError:
        return {"etat": "erreur", "code": code}
    if not isinstance(j, dict):
        return {"etat": "erreur", "code": code}
    return {"etat": "connu", "source": _texte(j.get("source") or j.get("db"), 60),
            "nom": _texte(j.get("FileName"), 120), "connu_malveillant": bool(j.get("KnownMalicious")),
            "lien": CIRCL + sha}
