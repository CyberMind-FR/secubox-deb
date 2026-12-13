# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Marqueur du banc de détonation (gk6 seulement, jamais gk2) : /etc/secubox/devicelab/banc, fichier RÉGULIER, à
root, ouvert sans suivre de lien. Exigé pour l'adhésion DHT, le relais de collecte et la vie du pensionnaire (#4666)."""
from __future__ import annotations

import os
import stat
from pathlib import Path

MARQUEUR_BANC = "etc/secubox/devicelab/banc"


def marqueur_ok(racine: Path | str | None = None, essai: bool = False) -> bool:
    """Vrai si le marqueur est un fichier régulier (O_NOFOLLOW) appartenant à root ; en essai, au propriétaire
    courant (les tests ne tournent pas sous root)."""
    p = Path(racine or "/") / MARQUEUR_BANC
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    return stat.S_ISREG(st.st_mode) and st.st_uid == (os.getuid() if essai else 0)
