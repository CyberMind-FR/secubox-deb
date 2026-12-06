# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4460 : API — gardes, partage refusé par défaut, double confirmation, audit."""
import json

import pytest
from fastapi.testclient import TestClient

import importlib.util
from pathlib import Path

from secubox_core.auth import require_jwt, require_lecture

# Chargé par chemin : un autre paquet de la session pytest a aussi un module « api.main ».
_spec = importlib.util.spec_from_file_location("sas_analyse_api", Path(__file__).resolve().parents[1] / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

SHA = "c" * 64


@pytest.fixture
def client(tmp_path, monkeypatch):
    for n in ("ech", "ana", "etat/demandes"):
        (tmp_path / n).mkdir(parents=True)
    (tmp_path / "ech" / f"{SHA}.zip").write_bytes(b"PK")
    (tmp_path / "ana" / f"{SHA}.json").write_text(json.dumps({"sha256": SHA, "local": {"clamav": {"etat": "propre"}}}))
    (tmp_path / "audit.log").touch()
    monkeypatch.setattr(main, "ECHANTILLONS", tmp_path / "ech")
    monkeypatch.setattr(main, "ANALYSE", tmp_path / "ana")
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat")
    monkeypatch.setattr(main, "AUDIT", tmp_path / "audit.log")
    monkeypatch.setattr(main, "CONF", tmp_path / "conf.toml")
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "admin"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_routes_gardees():
    gardes = {}
    for r in main.app.routes:
        deps = [d.call for d in getattr(r, "dependant", None).dependencies] if hasattr(r, "dependant") else []
        gardes[r.path] = deps
    assert require_jwt in gardes["/resultats"] and require_jwt in gardes["/partage"]
    assert require_lecture in gardes["/etat"]


def test_resultats(client):
    c, _ = client
    assert c.get("/resultats").json()["resultats"][SHA]["local"]["clamav"]["etat"] == "propre"


def test_partage_refuse_par_defaut_et_audite(client):
    c, t = client
    r = c.post("/partage", json={"sha256": SHA, "confirmation": SHA[:12]}, headers={"X-SBX-Geste": "1"})
    assert r.status_code == 403
    assert "sas_partage_refuse" in (t / "audit.log").read_text()
    assert not list((t / "etat" / "demandes").iterdir())


def test_partage_double_confirmation(client):
    c, t = client
    (t / "conf.toml").write_text("partage_echantillons = true\n")
    assert c.post("/partage", json={"sha256": SHA, "confirmation": SHA[:12]}).status_code == 400  # sans geste
    assert c.post("/partage", json={"sha256": SHA, "confirmation": "x"},
                  headers={"X-SBX-Geste": "1"}).status_code == 400
    r = c.post("/partage", json={"sha256": SHA, "confirmation": SHA[:12]}, headers={"X-SBX-Geste": "1"})
    assert r.status_code == 200 and r.json()["public"] is True
    assert (t / "etat" / "demandes" / f"{SHA}.json").exists()
    assert "sas_partage_demande" in (t / "audit.log").read_text()


def test_etat_reglage_courant(client):
    c, t = client
    assert c.get("/etat").json()["partage_echantillons"] is False


def test_rapport_soc_4468(client):
    c, t = client
    assert require_jwt in [d.call for r in main.app.routes if getattr(r, "path", "") == "/rapport/{sha}"
                           for d in r.dependant.dependencies]
    assert c.get(f"/rapport/{SHA}").status_code == 404
    assert c.get("/rapport/..%2fx").status_code in (400, 404)
    (t / "ana" / f"rapport-{SHA}.md").write_text("# Rapport\n")
    r = c.get(f"/rapport/{SHA}")
    assert r.status_code == 200 and r.text == "# Rapport\n" and "attachment" in r.headers["content-disposition"]
