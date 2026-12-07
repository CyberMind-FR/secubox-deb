# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Gardes de secubox-eye-remote : échec fermé (#1260), routeurs montés (#1259)."""
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parent.parent.parent
COMMON = PKG.parent.parent / "common"

# Un secubox_core introuvable doit faire ÉCHOUER l'import, jamais produire une
# garde no-op. sys.modules[...] = None rend l'import impossible.
_SANS_CORE = """
import sys
sys.path[:0] = [{pkg!r}, {common!r}]
sys.modules['secubox_core'] = None
sys.modules['secubox_core.auth'] = None
try:
    import {mod}
except ImportError:
    print('REFUS')
else:
    print('CHARGE')
"""


@pytest.mark.parametrize("mod", [
    "api.main", "api.routers.leases", "api.routers.devices",
    "api.routers.boot_media", "api.routers.pairing",
])
def test_sans_secubox_core_refus(mod):
    out = subprocess.run(
        [sys.executable, "-c", _SANS_CORE.format(pkg=str(PKG), common=str(COMMON), mod=mod)],
        capture_output=True, text=True, timeout=60,
    )
    assert out.stdout.strip() == "REFUS", out.stdout + out.stderr


def test_aucun_repli_require_jwt_dans_le_paquet():
    for f in (PKG / "api").rglob("*.py"):
        src = f.read_text()
        assert "Fallback JWT auth" not in src, f
        assert "def require_jwt" not in src, f


def _app():
    pytest.importorskip("fastapi")
    from api.main import app
    return app


def test_routeurs_montes_et_gardes():
    from fastapi.testclient import TestClient
    client = TestClient(_app())
    # Sans jeton : refus (401/403), jamais 404 (non monté) ni 200 (ouvert).
    for meth, path in [
        ("get", "/api/v1/eye-remote/devices"),
        ("get", "/api/v1/eye-remote/devices/x"),
        ("delete", "/api/v1/eye-remote/devices/x"),
        ("post", "/api/v1/eye-remote/pair/qr"),
        ("post", "/api/v1/eye-remote/pair"),
        ("get", "/api/v1/eye-remote/leases"),
    ]:
        r = getattr(client, meth)(path, headers={"X-Forwarded-For": "203.0.113.9"})
        assert r.status_code in (401, 403), (meth, path, r.status_code)


def test_routeurs_non_surs_non_montes():
    paths = {getattr(r, "path", "") for r in _app().routes}
    assert not any("/ws/webui" in p for p in paths)
    assert not any("/serial/console" in p for p in paths)
    assert not any("boot-media" in p for p in paths)
