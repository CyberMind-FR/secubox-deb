# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Favicon dé de l'admin (#4561) : fichiers, tailles, injection par sidebar.js, syntaxe JS."""
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[1] / "www" / "shared"


def _dim(p):
    d = p.read_bytes()
    assert d[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", d[16:24])


def test_bande_png():
    p = SHARED / "favicon-de-bande.png"
    assert _dim(p) == (16 * 32, 32)
    assert p.stat().st_size < 10_000


def test_favicon_fixe():
    p = SHARED / "favicon-de.png"
    assert _dim(p) == (32, 32)
    assert p.stat().st_size < 10_000


def test_gif_secours():
    p = SHARED / "favicon-de.gif"
    d = p.read_bytes()
    assert d[:6] in (b"GIF87a", b"GIF89a")
    assert struct.unpack("<HH", d[6:10]) == (32, 32)
    assert p.stat().st_size < 30_000


def test_sidebar_charge_favicon():
    assert "/shared/favicon-de.js" in (SHARED / "sidebar.js").read_text(encoding="utf-8")


def test_favicon_js_garde_hall_et_mouvement():
    s = (SHARED / "favicon-de.js").read_text(encoding="utf-8")
    assert "/hall" in s and "prefers-reduced-motion" in s and "document.hidden" in s


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
@pytest.mark.parametrize("f", ["favicon-de.js", "sidebar.js"])
def test_node_check(f):
    r = subprocess.run(["node", "--check", str(SHARED / f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
