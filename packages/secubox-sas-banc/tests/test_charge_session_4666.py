# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
"""#4666 : route tirée par la box d'analyse (compte sas-analyse), zip servi tel quel."""
import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.compte_service import require_sas_analyse  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_4666", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

ID = "20261213041326-bdab3d2c"
SHA = "4" * 64


def test_route_gardee_par_sas_analyse():
    r = next(r for r in main.app.routes if getattr(r, "path", "") == "/banc/charge-session/{ident}/{sha}.zip")
    assert set(r.methods) == {"GET"}
    assert any(d.call is require_sas_analyse for d in r.dependant.dependencies)


@pytest.fixture
def client(tmp_path, monkeypatch):
    c = tmp_path / ID / "charges"
    c.mkdir(parents=True)
    (c / f"{SHA}.zip").write_bytes(b"PK\x03\x04chiffre")
    monkeypatch.setattr(main, "PASSAGES", tmp_path)
    main.app.dependency_overrides[require_sas_analyse] = lambda: {"sub": "sas-analyse"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_sert_le_zip_tel_quel(client):
    c, _ = client
    r = c.get(f"/banc/charge-session/{ID}/{SHA}.zip")
    assert r.status_code == 200 and r.content == b"PK\x03\x04chiffre"
    assert r.headers["content-type"] == "application/zip"


def test_absente_404(client):
    c, _ = client
    assert c.get(f"/banc/charge-session/{ID}/{'5' * 64}.zip").status_code == 404


@pytest.mark.parametrize("ident,sha", [("x", SHA), (ID, "A" * 64), (ID, "4" * 63)])
def test_identifiants_invalides(client, ident, sha):
    c, _ = client
    assert c.get(f"/banc/charge-session/{ident}/{sha}.zip").status_code == 400


def test_lien_symbolique_refuse(client):
    c, t = client
    (t / "secret").write_bytes(b"x")
    (t / ID / "charges" / f"{'6' * 64}.zip").symlink_to(t / "secret")
    assert c.get(f"/banc/charge-session/{ID}/{'6' * 64}.zip").status_code == 404


def test_sans_jeton_refuse(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "PASSAGES", tmp_path)
    r = TestClient(main.app).get(f"/banc/charge-session/{ID}/{SHA}.zip")
    assert r.status_code in (401, 403)
