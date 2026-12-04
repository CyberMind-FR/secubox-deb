# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 Gérald Kerma <devel@cybermind.fr>
"""Écriture durable des fichiers du premier pas (#4315).

Une coupure dans les secondes qui suivent une écriture laisse, sur ext4, un
fichier neuf de 0 octet (cas mesuré : 109 manifestes vides au premier
démarrage). Ici : tmp dans le même répertoire, fsync, os.replace, fsync du
répertoire.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def ecrire(path: Path, texte: str, *, mode: int | None = None) -> None:
    path = Path(path)
    st = path.stat() if path.exists() else None
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
        if st is not None:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, mode if mode is not None else (st.st_mode & 0o7777 if st else 0o644))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    try:
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)
