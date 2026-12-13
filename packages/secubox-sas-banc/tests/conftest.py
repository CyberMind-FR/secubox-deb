# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 : armer exige un clone en sursis et présent. Les tests du registre (#4663, #4674, lot B) d'avant ce
changement portent sur autre chose : ils voient un clone armable. Les tests de la survie réelle (marque `sursis_reel`)
gardent la vraie vérification."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def pytest_configure(config):
    config.addinivalue_line("markers", "sursis_reel: vraie vérification clone_absent de permanence.armer (#4666)")


@pytest.fixture(autouse=True)
def _clone_armable(request, monkeypatch):
    if request.node.get_closest_marker("sursis_reel"):
        return
    from sas_banc import permanence as pm

    monkeypatch.setattr(pm.su, "valide", lambda *a, **k: True)
    monkeypatch.setattr(pm, "clone_present", lambda *a, **k: True)
    monkeypatch.setattr(pm, "marqueur_ok", lambda *a, **k: True)
