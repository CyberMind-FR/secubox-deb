# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Relance d'une charge collectée pendant un rejeu du banc (#4666).

Cette box (gk2) TIRE du banc (gk6), par le maillage seulement, `GET /api/v1/sas-banc/banc/charge-session/<passage>/
<sha>.zip` avec un jeton Ed25519 du compte de service `sas-analyse` (clé privée sur cette box seule, LoadCredential).
Le zip reçu (AES, mot de passe `infected`) est ouvert par `zipae.lire` en mémoire, l'empreinte du clair doit égaler
<sha>, puis le zip est rangé TEL QUEL dans le site `banc` (#4489) : `SITES/banc/echantillons/<sha>.zip` (O_EXCL puis
link : jamais d'écrasement ; déjà connu ailleurs → « deja_connu ») et sa fiche (`type` via `file`) dans
`SITES/banc/echantillons.json`, ce qui le rend visible du moteur et passable au banc (banc_auto.passables).

Demandes : fichiers vides `ETAT/banc/relances/<passage>_<sha>` déposés par l'API ou par le ctl, traités par
`sbx-sas-relance demandes` (unité secubox-sas-relance.path) ; résultat dans `ETAT/banc/relances-faites/<nom>.json`.
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from sas_analyse import local, moteur, zipae

log = logging.getLogger("sas-relance")

PORT_MAILLAGE = 8799
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
SHA = re.compile(r"[0-9a-f]{64}")
DEMANDE = re.compile(r"([0-9]{14}-[0-9a-f]{8})_([0-9a-f]{64})")
NOM_BOX = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
SITE = "banc"
DEMANDES_MAX = 32
DELAI = 60


class Refus(Exception):
    pass


def conf_banc(conf: Path | None = None) -> tuple[str, str]:
    """(nom, adresse) du banc depuis `[banc]` de sas-analyse.toml ; adresse dans le maillage, sinon Refus."""
    try:
        with open(conf or moteur.CONF, "rb") as f:
            b = (tomllib.load(f).get("banc") or {})
    except (OSError, tomllib.TOMLDecodeError):
        raise Refus("configuration_illisible") from None
    nom, adr = b.get("nom"), b.get("adresse")
    if not isinstance(nom, str) or not NOM_BOX.fullmatch(nom) or not isinstance(adr, str):
        raise Refus("banc_non_configure")
    try:
        if ipaddress.ip_address(adr) not in MAILLAGE:
            raise Refus("adresse_hors_maillage")
    except ValueError:
        raise Refus("adresse_invalide") from None
    return nom, adr


def chemin_api(passage: str, sha: str) -> str:
    if not ID.fullmatch(passage) or not SHA.fullmatch(sha):
        raise Refus("identifiant_invalide")
    return f"/banc/charge-session/{passage}/{sha}.zip"


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: ARG002
        return None


_OUVREUR = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SansRedirection)


def tirer(cle_pem: bytes, nom: str, adresse: str, passage: str, sha: str) -> bytes:
    """Le zip tel que servi par le banc, borné à zipae.ZIP_MAX ; Refus sur toute anomalie."""
    from secubox_core.compte_service import frapper_jeton  # noqa: PLC0415
    ch = chemin_api(passage, sha)
    jeton = frapper_jeton(cle_pem, "sas-analyse", nom, b"", int(time.time()), methode="GET", chemin=ch)
    req = urllib.request.Request(f"http://{adresse}:{PORT_MAILLAGE}/api/v1/sas-banc{ch}",
                                 headers={"Authorization": f"Bearer {jeton}"})
    try:
        with _OUVREUR.open(req, timeout=DELAI) as r:
            b = r.read(zipae.ZIP_MAX + 1)
    except urllib.error.HTTPError as e:
        raise Refus("absente" if e.code == 404 else f"http_{e.code}") from None
    except (urllib.error.URLError, OSError):
        raise Refus("banc_injoignable") from None
    if len(b) > zipae.ZIP_MAX:
        raise Refus("trop_grand")
    return b


def admettre(donnees: bytes, sha: str, passage: str) -> str:
    """Range le zip vérifié dans le site `banc` : « admis » ou « deja_connu ». Jamais d'écrasement."""
    try:
        _nom, clair = zipae.lire(donnees)
    except zipae.ZipInvalide:
        raise Refus("zip_invalide") from None
    if hashlib.sha256(clair).hexdigest() != sha:
        raise Refus("empreinte_differente")
    if sha in moteur.zips():
        return "deja_connu"
    racine = moteur.SITES / SITE
    d = racine / "echantillons"
    if d.is_symlink() or racine.is_symlink() or not d.is_dir():
        raise Refus("depot_absent")
    final, tmp = d / f"{sha}.zip", d / f".{sha}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(donnees)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, final)  # échoue si présent : jamais d'écrasement
    except FileExistsError:
        return "deja_connu"
    finally:
        tmp.unlink(missing_ok=True)
    t = local.type_file(clair)
    desc = (t.get("description") or "").lower()
    typ = ("elf-" + ("arm" if "arm" in desc else "mips" if "mips" in desc else "x86-64" if "x86-64" in desc
                     else "m68k" if "68k" in desc else "autre")) if "elf" in desc \
        else "script" if "script" in desc or "text" in desc else "donnees"
    ix_p = racine / "echantillons.json"
    verrou = os.open(racine / ".echantillons.verrou", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        ix = moteur.lire_json(ix_p, {}, 16 * 1024 * 1024) or {}
        fiches = ix.get("echantillons") if isinstance(ix.get("echantillons"), dict) else {}
        h = moteur.rfc(moteur.maintenant())
        fiches[sha] = {"type": typ, "taille": len(clair), "premiere": h, "derniere": h, "nombre": 1, "urls": [],
                       "passage": passage}
        moteur.ecrire_json(ix_p, {"echantillons": fiches})
    finally:
        os.close(verrou)
    return "admis"


def relancer(cle_pem: bytes, passage: str, sha: str, conf: Path | None = None) -> str:
    nom, adr = conf_banc(conf)
    r = admettre(tirer(cle_pem, nom, adr, passage, sha), sha, passage)
    moteur.auditer("sas_charge_relancee", passage=passage, sha256=sha, banc=nom, resultat=r)
    return r


def demander(etat: Path, passage: str, sha: str) -> str:
    """Dépose la demande (fichier vide O_EXCL) : « demande » ou « deja_demande »."""
    chemin_api(passage, sha)
    d = etat / "banc" / "relances"
    try:
        if len(os.listdir(d)) >= DEMANDES_MAX:
            raise Refus("file_pleine")
        os.close(os.open(d / f"{passage}_{sha}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o640))
    except FileExistsError:
        return "deja_demande"
    except FileNotFoundError:
        raise Refus("file_absente") from None
    return "demande"


def traiter_demandes(etat: Path, cle_pem: bytes) -> dict:
    d, faites = etat / "banc" / "relances", etat / "banc" / "relances-faites"
    bilan: dict[str, str] = {}
    for e in sorted(os.scandir(d), key=lambda e: e.name)[:DEMANDES_MAX]:
        m = DEMANDE.fullmatch(e.name)
        if m and e.is_file(follow_symlinks=False):
            try:
                r = relancer(cle_pem, m[1], m[2])
            except Refus as x:
                r = f"refus:{x}"
                moteur.auditer("sas_charge_relance_refusee", passage=m[1], sha256=m[2], raison=str(x))
            bilan[e.name] = r
            moteur.ecrire_json(faites / f"{e.name}.json", {"resultat": r, "ts": moteur.rfc(moteur.maintenant())})
        os.unlink(d / e.name)
    return bilan


def cle_credential() -> bytes:
    rep = os.environ.get("CREDENTIALS_DIRECTORY")
    if not rep:
        raise Refus("cle_absente")
    with open(os.path.join(rep, "cle"), "rb") as f:
        return f.read(4096)


def resume(bilan: dict) -> str:
    return json.dumps(bilan, ensure_ascii=True, sort_keys=True)
