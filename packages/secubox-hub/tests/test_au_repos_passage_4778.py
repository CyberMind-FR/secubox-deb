# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4778 — le relevé du hub demande l'heure de départ du passage : sans elle, une tâche planifiée saisie
« activating » restait exclue du repos et s'affichait dégradée (gk2, charge 11, 16/12)."""
from pathlib import Path

SRC = (Path(__file__).resolve().parents[1] / "api" / "main.py").read_text()


def test_le_show_du_hub_demande_le_debut_du_passage():
    assert "TriggeredBy,InactiveExitTimestampMonotonic" in SRC
