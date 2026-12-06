# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Remontée des captures d'un site vers la box d'analyse (#4489).

Sur l'existant, rien d'inventé côté transport :
- le SITE (gk1) sert quatre routes de LECTURE (`/remontee/...` de l'API du sas), gardées par le compte de service
  Ed25519 `sas-lecture` (secubox_core.compte_service : GET + chemin exact, ≤ 60 s, jti unique, audience = nom de la
  box du site) et publiées SEULEMENT sur l'écouteur maillé :8799 de l'annuaire (10.10.0.0/24, nginx
  `secubox-mesh.d/sas-telnet.conf`) ;
- la box d'ANALYSE (gk2) détient seule la clé privée et tire, toutes les 5 minutes (`python3 -m api.remontee`, unité
  secubox-sas-remontee) : sessions, journaux de session, fiches et zips AES (« infected », jamais déchiffrés ici).
  Rangement : /data/secubox/sas/sites/<site>/ ; l'API du sas les fusionne en les marquant du site, secubox-sas-analyse
  analyse les charges.

Configuration : /etc/secubox/sas-remontee.toml (aucun secret) :
    site = ""                      # nom de CE site dans les captures ; vide = nom court de l'hôte
    [[sites]]                      # sites dont les captures remontent ICI ; aucun par défaut
    nom = "gk1"                    # nom court de l'hôte du site (audience du jeton)
    adresse = "10.10.0.8"          # adresse du site sur le maillage (10.10.0.0/24 seulement)
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sas-remontee")

CONF = Path(os.environ.get("SBX_SAS_REMONTEE_CONF", "/etc/secubox/sas-remontee.toml"))
SITES = Path(os.environ.get("SBX_SAS_SITES", "/data/secubox/sas/sites"))
COMPTE = "sas-lecture"
PORT_MAILLAGE = 8799
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
NOM = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ID_SESSION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
SITES_MAX = 16
LISTE_MAX = 16 * 1024 * 1024
SESSION_MAX = 512 * 1024
ZIP_MAX = 64 * 1024 * 1024
QUOTA_SITE = 2 * 1024 * 1024 * 1024
NOUVELLES_SESSIONS_PAR_PASSAGE = 300
NOUVEAUX_ZIPS_PAR_PASSAGE = 20
DELAI_S = 30


def maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def lire_conf(chemin: Path = CONF) -> dict:
    """{"site": str, "sites": [{"nom", "adresse"}]} validés ; entrée invalide ignorée et signalée, jamais devinée."""
    try:
        brut = tomllib.loads(chemin.read_text(encoding="utf-8"))
    except FileNotFoundError:
        brut = {}
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        log.warning("configuration de la remontée illisible (%s) : aucun site", e)
        brut = {}
    site = brut.get("site") if isinstance(brut.get("site"), str) else ""
    sites = []
    for s in (brut.get("sites") if isinstance(brut.get("sites"), list) else [])[:SITES_MAX]:
        nom = s.get("nom") if isinstance(s, dict) else None
        adresse = s.get("adresse") if isinstance(s, dict) else None
        try:
            ip = ipaddress.ip_address(str(adresse))
        except ValueError:
            ip = None
        if not (isinstance(nom, str) and NOM.fullmatch(nom)) or ip is None or ip not in MAILLAGE:
            log.warning("site de remontée refusé : %r (nom court, adresse du maillage 10.10.0.0/24)", s)
            continue
        if any(x["nom"] == nom for x in sites):
            continue
        sites.append({"nom": nom, "adresse": str(ip)})
    return {"site": site if NOM.fullmatch(site or "") else "", "sites": sites}


def site_local(conf: dict | None = None) -> str:
    """Nom de CE site : `site` du TOML, sinon le nom court de l'hôte (même règle que nom_box_locale)."""
    nom = (conf if conf is not None else lire_conf()).get("site") or ""
    if not nom:
        try:
            nom = (socket.gethostname() or "").split(".")[0].strip().lower()
        except OSError:
            nom = ""
    return nom if NOM.fullmatch(nom) else "local"


def dossiers_sites(racine: Path | None = None) -> list[Path]:
    racine = racine or SITES
    try:
        return sorted(p for p in racine.iterdir() if NOM.fullmatch(p.name) and p.is_dir() and not p.is_symlink())
    except OSError:
        return []


# --- Tirage (box d'analyse) ------------------------------------------------------------------------------------------

class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 — un site ne renvoie jamais ailleurs
        return None


_OUVREUR = urllib.request.build_opener(_SansRedirection, urllib.request.ProxyHandler({}))


class Refus(Exception):
    pass


def _entetes(cle: bytes, aud: str, chemin: str) -> dict:
    from secubox_core.compte_service import frapper_jeton  # noqa: PLC0415
    jeton = frapper_jeton(cle, COMPTE, aud=aud, corps=b"", maintenant=time.time(), methode="GET", chemin=chemin)
    return {"Authorization": f"Bearer {jeton}", "Accept": "application/json", "User-Agent": "secubox-sas-remontee"}


def tirer(site: dict, cle: bytes, chemin: str, maxi: int, ouvrir=None) -> bytes:
    """GET signé de `/remontee/...` (chemin vu par l'API du site) sur l'écouteur maillé ; borné à `maxi` octets."""
    url = f"http://{site['adresse']}:{PORT_MAILLAGE}/api/v1/sas-telnet{chemin}"
    req = urllib.request.Request(url, headers=_entetes(cle, site["nom"], chemin))
    try:
        with (ouvrir or _OUVREUR.open)(req, timeout=DELAI_S) as r:
            donnees = r.read(maxi + 1)
    except urllib.error.HTTPError as e:
        raise Refus(f"{chemin} : HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise Refus(f"{chemin} : {e}") from None
    if len(donnees) > maxi:
        raise Refus(f"{chemin} : réponse au-delà de {maxi} octets")
    return donnees


def _json(b: bytes) -> dict:
    try:
        v = json.loads(b)
    except ValueError:
        raise Refus("réponse non JSON") from None
    if not isinstance(v, dict):
        raise Refus("réponse inattendue")
    return v


def ecrire_atomique(p: Path, donnees: bytes, mode: int = 0o640) -> None:
    fd, nom = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=p.parent)
    tmp = Path(nom)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(donnees)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _taille(d: Path) -> int:
    try:
        return sum(p.stat().st_size for p in d.glob("*.zip") if p.is_file())
    except OSError:
        return 0


def passer_site(site: dict, cle: bytes, racine: Path | None = None, ouvrir=None) -> dict:
    """Un passage pour un site. Rend le bilan (aussi écrit dans <site>/etat.json). Une erreur n'efface rien."""
    racine = racine or SITES
    d = racine / site["nom"]
    for x in (d, d / "sessions", d / "echantillons"):
        x.mkdir(mode=0o750, exist_ok=True)
    bilan = {"t": maintenant(), "site": site["nom"], "adresse": site["adresse"], "ok": False, "erreur": None,
             "sessions": 0, "nouvelles_sessions": 0, "echantillons": 0, "nouveaux_echantillons": 0}
    try:
        liste = _json(tirer(site, cle, "/remontee/sessions", LISTE_MAX, ouvrir))
        if liste.get("site") != site["nom"]:
            # Le site s'annonce sous un autre nom : on garde le nom configuré (audience vérifiée par le site lui-même).
            log.warning("site %s : s'annonce « %s »", site["nom"], str(liste.get("site"))[:40])
        sessions = [s for s in (liste.get("sessions") or []) if isinstance(s, dict)
                    and isinstance(s.get("id"), str) and ID_SESSION.fullmatch(s["id"])]
        nouvelles = 0
        for s in sessions:
            p = d / "sessions" / f"{s['id']}.jsonl"
            # Une session encore ouverte (sans fin) ou plus longue chez le site est relue ; sinon jamais deux fois.
            if p.exists() and s.get("fin"):
                continue
            if nouvelles >= NOUVELLES_SESSIONS_PAR_PASSAGE:
                break
            ev = _json(tirer(site, cle, f"/remontee/session/{s['id']}", SESSION_MAX * 4, ouvrir)).get("evenements")
            lignes = b"".join(json.dumps(e, ensure_ascii=False).encode() + b"\n" for e in (ev or []) if isinstance(e, dict))
            ecrire_atomique(p, lignes[:SESSION_MAX])
            nouvelles += 1
        ecrire_atomique(d / "sessions.json", json.dumps({
            "t": bilan["t"], "site": site["nom"], "sessions": sessions,
            "url_sha": liste.get("url_sha") if isinstance(liste.get("url_sha"), dict) else {},
            "signatures": [x for x in (liste.get("signatures") or []) if isinstance(x, dict)],
            "campagnes": [x for x in (liste.get("campagnes") or []) if isinstance(x, dict)],
        }, ensure_ascii=False).encode())
        bilan.update(sessions=len(sessions), nouvelles_sessions=nouvelles)

        ech = _json(tirer(site, cle, "/remontee/echantillons", LISTE_MAX, ouvrir))
        brut = ech.get("echantillons")
        fiches = {k: v for k, v in (brut.items() if isinstance(brut, dict) else [])
                  if SHA256.fullmatch(str(k)) and isinstance(v, dict) and v.get("sha256") == k}
        n = 0
        for sha in sorted(fiches, key=lambda k: str(fiches[k].get("derniere") or ""), reverse=True):
            p = d / "echantillons" / f"{sha}.zip"
            if p.exists() or n >= NOUVEAUX_ZIPS_PAR_PASSAGE:
                continue
            if _taille(d / "echantillons") + ZIP_MAX > QUOTA_SITE:
                log.warning("site %s : quota de %d octets atteint, charges suivantes non tirées", site["nom"], QUOTA_SITE)
                break
            z = tirer(site, cle, f"/remontee/echantillon/{sha}", ZIP_MAX, ouvrir)
            if not z.startswith(b"PK\x03\x04"):
                raise Refus(f"charge {sha[:12]} : pas un zip")
            ecrire_atomique(p, z)  # chiffré tel quel (« infected ») ; l'analyse revérifie l'empreinte du contenu
            n += 1
        ecrire_atomique(d / "echantillons.json", json.dumps({
            "t": bilan["t"], "site": site["nom"], "echantillons": fiches,
            "origines": ech.get("origines") if isinstance(ech.get("origines"), dict) else {},
        }, ensure_ascii=False).encode())
        bilan.update(echantillons=len(fiches), nouveaux_echantillons=n, ok=True)
    except (Refus, OSError, ValueError) as e:
        bilan["erreur"] = str(e)[:300]
        log.warning("remontée du site %s : %s", site["nom"], bilan["erreur"])
    ecrire_atomique(d / "etat.json", json.dumps(bilan, ensure_ascii=False).encode())
    return bilan


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    conf = lire_conf()
    if not conf["sites"]:
        log.info("aucun site configuré (%s) : rien à tirer", CONF)
        return 0
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    try:
        cle = (Path(cred) / "cle").read_bytes() if cred else b""
    except OSError:
        cle = b""
    if not cle:
        log.error("clé sas-lecture absente (LoadCredential=cle) : secubox-sas-telnetctl remontee cle")
        return 1
    rc = 0
    for site in conf["sites"]:
        try:
            b = passer_site(site, cle)
        except Exception:  # noqa: BLE001 — un site ne bloque jamais le tirage des autres ; journalisé
            log.exception("remontée du site %s : échec inattendu", site["nom"])
            b = {"ok": False}
        log.info("site %s : %s", site["nom"], json.dumps(b, ensure_ascii=False))
        rc |= 0 if b["ok"] else 2
    return rc


if __name__ == "__main__":
    sys.exit(main())
