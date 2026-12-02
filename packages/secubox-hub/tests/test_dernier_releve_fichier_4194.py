# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4194 : /shared/dernier-releve.js (pages sans sidebar.js) porte le même bloc que sidebar.js."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

SHARED = Path(__file__).resolve().parents[1] / "www" / "shared"
DEBUT = "/* ── Dernier relevé connu (#4194)"
FIN = "})(window);"


def _bloc(texte: str) -> str:
    i = texte.index(DEBUT)
    j = texte.index(FIN, i) + len(FIN)
    return texte[i:j]


def test_bloc_identique_a_sidebar():
    seul = (SHARED / "dernier-releve.js").read_text(encoding="utf-8")
    side = (SHARED / "sidebar.js").read_text(encoding="utf-8")
    assert _bloc(seul) == _bloc(side)


def test_fichier_autonome_sans_autre_code():
    seul = (SHARED / "dernier-releve.js").read_text(encoding="utf-8")
    reste = seul[seul.index(FIN) + len(FIN):].strip()
    assert reste == ""


def test_node_check():
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("node absent")
    r = subprocess.run([node, "--check", str(SHARED / "dernier-releve.js")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
