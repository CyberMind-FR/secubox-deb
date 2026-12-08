# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Autorisation ROOT de la clé publique du banc simulateur (#4574, revue finale) : `secubox-sas-analysectl banc-autoriser`.

La clé (imprimée sur gk6 par `secubox-sas-bancctl cle-file`) est lue bornée (4 Kio), doit être une clé PUBLIQUE
Ed25519, est RECODÉE (jamais le texte reçu tel quel) et écrite atomiquement là où `secubox_core.compte_service` la
cherche : `/etc/secubox-comptes-service/sas-banc/<kid>.pub` (kid = SHA-256 hex du DER SubjectPublicKeyInfo), dossiers
0755 et fichier 0644 à root. Dossiers ouverts sans suivre de lien (O_DIRECTORY|O_NOFOLLOW), fichier temporaire créé
O_EXCL|O_NOFOLLOW puis renommé par descripteurs. Chaque décision (appliquée, déjà présente, refusée) est écrite dans
audit.log (jamais la clé, seulement son kid).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOSSIER = "etc/secubox-comptes-service"
COMPTE = "sas-banc"
AUDIT = "var/log/secubox/audit.log"
TAILLE_MAX = 4096
CLES_MAX = 4
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refus(Exception):
    pass


def recoder(pem: bytes) -> tuple[str, bytes]:
    """(kid, PEM recodé) d'une clé publique Ed25519 ; Refus sinon."""
    if len(pem) > TAILLE_MAX:
        raise Refus("trop_grande")
    try:
        cle = serialization.load_pem_public_key(pem)
    except Exception:  # noqa: BLE001 — toute erreur de lecture est un refus
        raise Refus("illisible") from None
    if not isinstance(cle, Ed25519PublicKey):
        raise Refus("non_ed25519")
    der = cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    propre = cle.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest(), propre


def _dossier(nom: str, parent: int, uid: int | None) -> int:
    try:
        os.mkdir(nom, 0o755, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(nom, _DIR, dir_fd=parent)
    st = os.fstat(fd)
    if (uid is not None and st.st_uid != uid) or st.st_mode & 0o022:
        os.close(fd)
        raise Refus("dossier_non_root")
    return fd


def _ouvrir_racine(racine: str) -> int:
    fd = os.open(racine, _DIR)
    return fd


def audit(racine: str, resultat: str, valeur: str, action: str = "banc-autoriser") -> None:
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "module": "sas-analyse",
                        "action": action, "resultat": resultat, "valeur": valeur},
                       ensure_ascii=False, separators=(",", ":"))
    chemin = os.path.join(racine, AUDIT)
    os.makedirs(os.path.dirname(chemin), mode=0o755, exist_ok=True)
    fd = os.open(chemin, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, (ligne + "\n").encode())
    finally:
        os.close(fd)


def autoriser(pem: bytes, racine: str = "/", uid: int | None = 0) -> tuple[str, str]:
    """Écrit la clé ; renvoie (resultat, kid) avec resultat = applique | deja. Refus (et audit) sinon."""
    try:
        kid, propre = recoder(pem)
    except Refus as e:
        audit(racine, "refuse", str(e))
        raise
    rfd = _ouvrir_racine(racine)
    fds = [rfd]
    try:
        cur = rfd
        for part in DOSSIER.split("/") + [COMPTE]:
            cur = _dossier(part, cur, uid if part in ("secubox-comptes-service", COMPTE) else None)
            fds.append(cur)
        nom = f"{kid}.pub"
        try:
            st = os.stat(nom, dir_fd=cur, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
            try:
                actuel = os.read(fd, TAILLE_MAX + 1)
            finally:
                os.close(fd)
            if actuel == propre:
                audit(racine, "deja", kid)
                return "deja", kid
        presentes = [n for n in os.listdir(cur) if n.endswith(".pub") and n != nom]
        if len(presentes) >= CLES_MAX:
            audit(racine, "refuse", "trop_de_cles")
            raise Refus("trop_de_cles")
        tmp = f".{kid}.{secrets.token_hex(4)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=cur)
        try:
            os.write(fd, propre)
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.rename(tmp, nom, src_dir_fd=cur, dst_dir_fd=cur)
        except BaseException:
            os.unlink(tmp, dir_fd=cur)
            raise
        os.fsync(cur)
        audit(racine, "applique", kid)
        return "applique", kid
    finally:
        for f in reversed(fds):
            os.close(f)
