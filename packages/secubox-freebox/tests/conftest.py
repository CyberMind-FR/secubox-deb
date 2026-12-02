# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
import sys
from pathlib import Path

_pkg = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_pkg))
sys.path.insert(0, str(_pkg.parents[1] / "common"))

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _sonde_dns_simulee(monkeypatch):
    """#4211 : aucune vraie requête DNS dans les tests ; la box « sert » le DNS sauf si un test dit le contraire."""
    from api import dnscontrole
    monkeypatch.setattr(dnscontrole, "repond", lambda ip, delai=2.0: True)


@pytest.fixture(autouse=True)
def _origine_dns_temporaire(monkeypatch, tmp_path):
    """#4230 : la mémoire du DNS d'origine ne s'écrit jamais hors du dossier du test."""
    from api import dnscontrole
    monkeypatch.setattr(dnscontrole, "CHEMIN_ORIGINE", str(tmp_path / "dns-origine.json"))
