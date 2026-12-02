# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4204 : retenues et observées sont deux ensembles distincts du WAF ; plus de soustraction qui donnait toujours 0."""
from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "www" / "soc"


def test_plus_de_soustraction():
    for f in ("index.html", "guardian.html"):
        s = (WWW / f).read_text(encoding="utf-8")
        assert "total - obs" not in s and "total-obs" not in s, f
        assert "retenues" in s, f
