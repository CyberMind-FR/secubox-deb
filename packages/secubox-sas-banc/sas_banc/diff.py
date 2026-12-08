# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Fichiers produits par un passage (#4574) : couche haute de l'overlay du clone et tmpfs /tmp.

Rien n'est extrait ni exécuté : la couche haute est parcourue sans suivre les liens ; le tmpfs est relevé AVANT
l'arrêt du clone sous forme d'archive tar lue en flux (membres réguliers hachés, jamais écrits sur disque).
"""
from __future__ import annotations

import hashlib
import os
import stat
import tarfile
from pathlib import Path
from typing import IO

MAX_FICHIERS = 2000
_BLOC = 1 << 16


def _nom(chemin: str) -> str:
    """Nom assaini et borné (chemin choisi par l'échantillon)."""
    propre = "".join(c if c.isprintable() and c not in "\\\"" else "_" for c in chemin)
    return propre[:512]


def _sha256_flux(f: IO[bytes]) -> str:
    h = hashlib.sha256()
    for bloc in iter(lambda: f.read(_BLOC), b""):
        h.update(bloc)
    return h.hexdigest()


def couche_haute(delta: Path) -> list[dict]:
    """Fichiers de la couche haute de l'overlay (écrits par le clone), sans suivre aucun lien."""
    res: list[dict] = []
    if not delta.is_dir():
        return res
    for racine, dossiers, fichiers in os.walk(delta, followlinks=False):
        for nom in sorted(fichiers):
            p = Path(racine) / nom
            rel = "/" + str(p.relative_to(delta))
            try:
                st = os.lstat(p)
            except OSError:
                continue
            entree = {"zone": "rootfs", "chemin": _nom(rel), "taille": st.st_size}
            if stat.S_ISREG(st.st_mode):
                try:
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as f:
                        entree["sha256"] = _sha256_flux(f)
                except OSError:
                    entree["sha256"] = None
            else:
                entree["type"] = "autre"
            res.append(entree)
            if len(res) >= MAX_FICHIERS:
                return res
    return res


def tmpfs_depuis_tar(flux: IO[bytes], exclure: frozenset[str] = frozenset()) -> list[dict]:
    """Fichiers réguliers d'une archive tar du tmpfs (lue en flux), avec SHA-256. Liens et spéciaux listés seulement."""
    res: list[dict] = []
    try:
        with tarfile.open(fileobj=flux, mode="r|") as tar:
            for m in tar:
                chemin = "/tmp/" + m.name.lstrip("./").lstrip("/")
                if chemin.rstrip("/") in exclure or m.isdir():
                    continue
                entree = {"zone": "tmpfs", "chemin": _nom(chemin), "taille": m.size if m.isreg() else 0}
                if m.isreg():
                    f = tar.extractfile(m)
                    entree["sha256"] = _sha256_flux(f) if f else None
                else:
                    entree["type"] = "lien" if (m.issym() or m.islnk()) else "autre"
                res.append(entree)
                if len(res) >= MAX_FICHIERS:
                    break
    except (tarfile.TarError, EOFError, OSError):
        res.append({"zone": "tmpfs", "erreur": "archive_tronquee"})
    return res
