# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 Gérald Kerma <devel@cybermind.fr>
"""Écriture atomique et durable d'un petit fichier texte (#4315).

`Path.write_text` sur un fichier NEUF, suivi d'une coupure dans les secondes
qui suivent, laisse sur ext4 (allocation différée) un inode déjà journalisé
mais sans données : un fichier de 0 octet. C'est ce qu'a produit une coupure
~9 s après `profilectl scan` au premier démarrage : 109 manifestes vides.

Ici : fichier temporaire dans le MÊME répertoire, fsync des données,
os.replace (atomique), puis fsync du répertoire pour rendre le renommage
durable. Une coupure laisse soit l'ancien contenu, soit le nouveau, jamais
un fichier tronqué.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def ecrire_atomique(path: Path, text: str, *, mode: int | None = None) -> None:
    path = Path(path)
    if mode is None:
        try:
            mode = os.stat(path).st_mode & 0o7777
        except FileNotFoundError:
            mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    fsync_repertoire(path.parent)


def fsync_repertoire(directory: Path) -> None:
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def manifeste_vide(path: Path) -> bool:
    """Vrai si le fichier n'a aucun contenu utile (0 octet ou blancs seuls) :
    trace d'une écriture interrompue, jamais un choix de l'opérateur."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return False
    return not data.strip()
