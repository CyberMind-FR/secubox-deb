# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Règle udev de la LED ESPRESSObin : limitée au device-tree, déclencheur heartbeat, rien d'autre."""
from pathlib import Path

REGLE = Path(__file__).resolve().parents[1] / "udev" / "90-secubox-led-espressobin.rules"


def test_une_seule_regle_limitee_a_l_espressobin():
    lignes = [x for x in REGLE.read_text().splitlines() if x.strip() and not x.startswith("#")]
    assert len(lignes) == 1
    r = lignes[0]
    assert 'SUBSYSTEM=="leds"' in r and 'KERNEL=="led2"' in r
    assert "globalscale,espressobin /proc/device-tree/compatible" in r
    assert r.endswith('ATTR{trigger}="heartbeat"')
