# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4522 : capture doit rester traversable (x pour « autres ») sans être listable."""
from pathlib import Path

PREP = Path(__file__).resolve().parents[1] / "sbin" / "secubox-sas-telnet-prep"


def test_capture_traversable_non_listable():
    texte = PREP.read_text()
    assert 'chmod 2751 "$MNT"' in texte
    assert 'chmod 2750 "$MNT"' not in texte
