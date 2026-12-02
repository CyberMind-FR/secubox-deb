# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4153 : un journalctl -f figé (aucune ligne) est tué ; le flux se ferme et le service sort en échec."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import subprocess
import sys
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(RACINE), str(RACINE.parents[1] / "common")]


def _script():
    chemin = RACINE / "sbin/secubox-adguard-dnsfeed"
    chargeur = importlib.machinery.SourceFileLoader("feed_4153", str(chemin))
    spec = importlib.util.spec_from_loader("feed_4153", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


def test_silence_tue_le_lecteur():
    m = _script()
    p = subprocess.Popen(["sh", "-c", "echo une; exec sleep 30"], stdout=subprocess.PIPE, text=True)
    t0 = time.monotonic()
    lues = list(m._garde_silence(p, p.stdout, silence_s=1.0, pas_s=0.2))
    assert lues == ["une\n"] and p.wait(5) != 0 and time.monotonic() - t0 < 10


def test_flux_vivant_non_tue():
    m = _script()
    p = subprocess.Popen(["sh", "-c", "for i in 1 2 3 4 5; do echo $i; sleep 0.4; done"], stdout=subprocess.PIPE, text=True)
    assert len(list(m._garde_silence(p, p.stdout, silence_s=1.0, pas_s=0.2))) == 5 and p.wait(5) == 0
