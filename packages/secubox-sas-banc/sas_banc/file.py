# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""File d'attente du banc (#4574) : modèle TIRÉ, le banc (gk6) initie tout, la box d'analyse (gk2) n'écrit jamais ici.

Un tour (`secubox-sas-banc-file.service`, minuterie 5 min ou demande de l'API locale) :
1. renvoie les rapports encore non acceptés par la box d'analyse ;
2. `GET /banc/file` → empreintes en attente ; prend la PREMIÈRE non refusée localement ;
3. `GET /banc/echantillon/<sha256>.zip` (zip AES « infected ») ; déchiffré EN MÉMOIRE, empreinte revérifiée, écrit
   0400 dans `entrants/` le temps du passage (jamais exécuté sur l'hôte : sbx-banc-passer le lit en octets) ;
4. passage (`passage.passer`, verrou de l'orchestrateur : un seul passage à la fois, manuel ou tiré) ;
5. `rapport.ecrire` puis `POST /banc/rapport` : l'événement seul (≤ 16 Kio) ; le zip complet reste sur le banc.

Transport : écouteur maillé :8799 de la box d'analyse (10.10.0.0/24), compte de service Ed25519 `sas-banc` (méthode +
chemin exact, trois routes fermées, jeton à usage unique), clé privée par LoadCredential — comme la remontée #4489.

Configuration /etc/secubox/sas-banc.toml (aucun secret) :
    [analyse]
    nom = "gk2"              # nom court de la box d'analyse (audience du jeton)
    adresse = "10.10.0.1"    # son adresse sur le maillage
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from . import rapport, zipae
from .clone import Chemins, ErreurBanc

log = logging.getLogger("sas-banc-file")

CONF = Path(os.environ.get("SBX_SAS_BANC_CONF", "/etc/secubox/sas-banc.toml"))
COMPTE = "sas-banc"
PORT_MAILLAGE = 8799
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
NOM = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
LISTE_MAX = 256 * 1024
ZIP_MAX = zipae.ZIP_MAX
FILE_MAX = 1000
REFUSES_MAX = 5000
DELAI_S = 60


class Refus(Exception):
    pass


def lire_conf(chemin: Path = CONF) -> dict | None:
    try:
        a = tomllib.loads(chemin.read_text(encoding="utf-8")).get("analyse")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(a, dict) or not isinstance(a.get("nom"), str) or not NOM.fullmatch(a["nom"]):
        return None
    try:
        ip = ipaddress.ip_address(str(a.get("adresse")))
    except ValueError:
        return None
    return {"nom": a["nom"], "adresse": str(ip)} if ip in MAILLAGE else None


def site_local() -> str:
    try:
        nom = (socket.gethostname() or "").split(".")[0].strip().lower()
    except OSError:
        nom = ""
    return nom if NOM.fullmatch(nom) else "banc"


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 — la box d'analyse ne renvoie jamais ailleurs
        return None


_OUVREUR = urllib.request.build_opener(_SansRedirection, urllib.request.ProxyHandler({}))


class Transport:
    """Requêtes signées vers la box d'analyse ; `ouvrir` remplaçable (tests, aucun réseau)."""

    def __init__(self, analyse: dict, cle: bytes, ouvrir=None):
        self.a, self.cle, self.ouvrir = analyse, cle, ouvrir or _OUVREUR.open

    def _req(self, methode: str, chemin: str, corps: bytes, maxi: int) -> bytes:
        from secubox_core.compte_service import frapper_jeton  # noqa: PLC0415
        jeton = frapper_jeton(self.cle, COMPTE, aud=self.a["nom"], corps=corps, maintenant=time.time(),
                              methode=methode, chemin=chemin)
        url = f"http://{self.a['adresse']}:{PORT_MAILLAGE}/api/v1/sas-analyse{chemin}"
        h = {"Authorization": f"Bearer {jeton}", "User-Agent": "secubox-sas-banc"}
        if methode == "POST":
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=corps if methode == "POST" else None, headers=h, method=methode)
        try:
            with self.ouvrir(req, timeout=DELAI_S) as r:
                b = r.read(maxi + 1)
        except urllib.error.HTTPError as e:
            raise Refus(f"{chemin} : HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise Refus(f"{chemin} : {e}") from None
        if len(b) > maxi:
            raise Refus(f"{chemin} : réponse au-delà de {maxi} octets")
        return b

    def file(self) -> list[str]:
        try:
            v = json.loads(self._req("GET", "/banc/file", b"", LISTE_MAX))
        except ValueError:
            raise Refus("file : réponse non JSON") from None
        f = v.get("file") if isinstance(v, dict) else None
        return [s for s in (f if isinstance(f, list) else [])[:FILE_MAX] if isinstance(s, str) and SHA256.fullmatch(s)]

    def echantillon(self, sha: str) -> bytes:
        return self._req("GET", f"/banc/echantillon/{sha}.zip", b"", ZIP_MAX)

    def rapport(self, corps: bytes) -> None:
        self._req("POST", "/banc/rapport", corps, 64 * 1024)


def _json(p: Path, defaut):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return defaut


def _refuses(c: Chemins) -> dict:
    r = _json(c.passages.parent / "file-refuses.json", {})
    return r if isinstance(r, dict) else {}


def _refuser(c: Chemins, sha: str, raison: str) -> None:
    r = _refuses(c)
    r[sha] = raison
    r = dict(list(r.items())[-REFUSES_MAX:])
    rapport._ecrire(c.passages.parent / "file-refuses.json", json.dumps(r).encode())


def renvoyer(c: Chemins, t: Transport) -> int:
    """Rapports écrits mais pas encore acceptés par la box d'analyse (marque `envoye` absente)."""
    n = 0
    try:
        dossiers = sorted(p for p in c.passages.iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        return 0
    for d in dossiers:
        if (d / "envoye").exists() or not (d / "rapport.jsonl").exists():
            continue
        r = _json(d / "rapport.json", {})
        ev = _json(d / "rapport.jsonl", None)
        if not isinstance(r, dict) or not isinstance(ev, dict) or not SHA256.fullmatch(str(r.get("sha256"))):
            continue
        t.rapport(rapport.enveloppe(r["sha256"], ev))
        (d / "envoye").touch()
        n += 1
    return n


def _ecrire_entrant(c: Chemins, sha: str, clair: bytes) -> Path:
    d = c.passages.parent / "entrants"
    d.mkdir(mode=0o700, exist_ok=True)
    p = d / sha
    p.unlink(missing_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(clair)
    return p


def tour(c: Chemins, t: Transport, site: str, passer=None) -> dict:
    """Un tour de file : renvoi des rapports en attente, puis UN échantillon au plus. Rend un bilan."""
    if passer is None:
        from .passage import passer  # noqa: PLC0415
    c.run.mkdir(parents=True, exist_ok=True)
    (c.run / "demande-file").unlink(missing_ok=True)
    fd = os.open(c.run / "file.verrou", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"etat": "occupe"}
        bilan = {"etat": "vide", "renvoyes": renvoyer(c, t), "sha256": None}
        refuses = _refuses(c)
        sha = next((s for s in t.file() if s not in refuses), None)
        if sha is None:
            return bilan
        bilan["sha256"] = sha
        z = t.echantillon(sha)
        try:
            _, clair = zipae.lire(z)
        except zipae.ZipInvalide as e:
            _refuser(c, sha, "zip_invalide")
            return dict(bilan, etat="refuse", raison=str(e)[:100])
        if hashlib.sha256(clair).hexdigest() != sha:
            _refuser(c, sha, "empreinte")
            return dict(bilan, etat="refuse", raison="empreinte")
        entrant = _ecrire_entrant(c, sha, clair)
        del clair, z
        try:
            dossier = passer(entrant, chemins=c)
        except ErreurBanc as e:
            if e.raison in ("arch_inconnue", "echantillon_taille", "echantillon_invalide"):
                _refuser(c, sha, e.raison)
                return dict(bilan, etat="refuse", raison=e.raison)
            return dict(bilan, etat="reporte", raison=e.raison)  # passage en cours, isolement non prouvé : plus tard
        finally:
            entrant.unlink(missing_ok=True)
        ev = rapport.ecrire(Path(dossier), site)
        t.rapport(rapport.enveloppe(sha, ev))
        (Path(dossier) / "envoye").touch()
        return dict(bilan, etat="passe", passage=Path(dossier).name)
    finally:
        os.close(fd)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    analyse = lire_conf()
    if analyse is None:
        log.info("aucune box d'analyse configurée (%s) : rien à tirer", CONF)
        return 0
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    try:
        cle = (Path(cred) / "cle").read_bytes() if cred else b""
    except OSError:
        cle = b""
    if not cle:
        log.error("clé sas-banc absente (LoadCredential=cle) : secubox-sas-bancctl cle-file")
        return 1
    try:
        b = tour(Chemins(), Transport(analyse, cle), site_local())
    except (Refus, OSError, ValueError) as e:
        log.warning("file du banc : %s", str(e)[:300])
        return 2
    log.info("file du banc : %s", json.dumps(b, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
