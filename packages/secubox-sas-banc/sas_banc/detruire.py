# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Destruction ROOT d'un clone du banc (#4574), sans aucun outil LXC.

Jamais `lxc-destroy` : il exécuterait `lxc.hook.destroy` et effacerait `lxc.rootfs.path` de la config. Ici, après l'arrêt par l'unité (secubox-sas-bancctl), le répertoire
/data/lxc/sas-banc-clones/banc-<id> est supprimé par descripteurs : parent ouvert sans suivre de lien, clone refusé si
c'est un lien ou s'il n'appartient pas au propriétaire attendu, parcours sans jamais suivre un lien (un lien est
supprimé, pas sa cible), sans quitter le système de fichiers (un montage resté en place ⇒ refus).
"""
from __future__ import annotations

import os
import pwd
import re
import stat
import sys

CLONES = "/data/lxc/sas-banc-clones"
MOTIF_NOM = re.compile(r"banc-[0-9]{14}-[0-9a-f]{8}")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refus(Exception):
    pass


def _ouvrir_chemin(chemin: str) -> int:
    """Ouvre un répertoire absolu composant par composant, sans suivre aucun lien."""
    fd = os.open("/", _DIR)
    try:
        for part in [p for p in chemin.split("/") if p]:
            if part in (".", ".."):
                raise Refus("chemin invalide")
            nfd = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except OSError as e:
        os.close(fd)
        raise Refus(f"parent inaccessible ou lien : {e.strerror}") from None


def _vider(dfd: int, dev: int) -> None:
    for nom in os.listdir(dfd):
        st = os.stat(nom, dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != dev:
                raise Refus("montage dans le clone")
            cfd = os.open(nom, _DIR, dir_fd=dfd)
            try:
                if os.fstat(cfd).st_ino != st.st_ino:
                    raise Refus("répertoire remplacé")
                _vider(cfd, dev)
            finally:
                os.close(cfd)
            os.rmdir(nom, dir_fd=dfd)
        else:
            os.unlink(nom, dir_fd=dfd)


def detruire(nom: str, clones: str = CLONES, proprietaire: int | tuple[int, ...] | None = None) -> bool:
    """Supprime clones/nom ; False si absent. Refus (exception) si lien, mauvais propriétaire ou montage.
    Propriétaires admis par défaut : root (clone créé par `secubox-sas-bancctl creer`, 0.4.2) et secubox-sas-banc
    (clones laissés par 0.4.1 ; à retirer une fois ceux-ci purgés). Jamais le root du clone (1325000)."""
    if not MOTIF_NOM.fullmatch(nom):
        raise Refus("nom invalide")
    if proprietaire is None:
        try:
            ancien = (pwd.getpwnam("secubox-sas-banc").pw_uid,)
        except KeyError:
            ancien = ()
        proprietaire = (0, *ancien)
    if isinstance(proprietaire, int):
        proprietaire = (proprietaire,)
    pfd = _ouvrir_chemin(clones)
    try:
        try:
            st = os.stat(nom, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            raise Refus("le clone n'est pas un répertoire (lien ?)")
        if st.st_uid not in proprietaire:
            raise Refus("propriétaire inattendu")
        try:
            cfd = os.open(nom, _DIR, dir_fd=pfd)
        except OSError as e:
            raise Refus(f"ouverture refusée : {e.strerror}") from None
        try:
            if os.fstat(cfd).st_ino != st.st_ino:
                raise Refus("clone remplacé")
            _vider(cfd, st.st_dev)
        finally:
            os.close(cfd)
        os.rmdir(nom, dir_fd=pfd)
        return True
    finally:
        os.close(pfd)


def main(argv: list[str] | None = None) -> int:
    a = sys.argv[1:] if argv is None else argv
    if len(a) != 1:
        print("usage : secubox-sas-banc-detruire banc-<id>", file=sys.stderr)
        return 2
    try:
        detruire(a[0])
    except (Refus, OSError) as e:
        print(f"refus : {e}", file=sys.stderr)
        return 1
    return 0
