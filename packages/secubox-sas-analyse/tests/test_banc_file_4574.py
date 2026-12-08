# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4574 : file du banc côté box d'analyse — mise en file par geste admin, routes du compte sas-banc, rapport scellé."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sas_analyse import honeyevent as h
from secubox_core.auth import require_jwt, require_lecture

_spec = importlib.util.spec_from_file_location("sas_analyse_api_banc",
                                               Path(__file__).resolve().parents[1] / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

SHA = "c" * 64
EXEMPLE = json.loads((Path(__file__).resolve().parents[1] / "schema" / "banc_rapport.exemple.json").read_text())
GESTE = {"X-SBX-Geste": "1"}


def evenement():
    ev = copy.deepcopy(EXEMPLE)
    ev["origine"] = {"format": "banc-zip/1", "empreinte": "d" * 64}
    return h.sceller([ev])[0]


@pytest.fixture
def client(tmp_path, monkeypatch):
    for n in ("ech", "ana", "sites", "etat/banc/file", "etat/banc/rapports"):
        (tmp_path / n).mkdir(parents=True)
    (tmp_path / "ech" / f"{SHA}.zip").write_bytes(b"PK\x03\x04zip")
    (tmp_path / "ana" / f"{SHA}.json").write_text(json.dumps({"sha256": SHA}))
    (tmp_path / "audit.log").touch()
    monkeypatch.setattr(main, "ECHANTILLONS", tmp_path / "ech")
    monkeypatch.setattr(main, "SITES", tmp_path / "sites")
    monkeypatch.setattr(main, "ANALYSE", tmp_path / "ana")
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat")
    monkeypatch.setattr(main, "AUDIT", tmp_path / "audit.log")
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[main.require_sas_banc] = lambda: {"sub": "sas-banc", "compte_service": "sas-banc"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_gardes_des_routes_du_banc():
    g = {r.path: [d.call for d in r.dependant.dependencies] for r in main.app.routes if hasattr(r, "dependant")}
    for p in ("/banc/file", "/banc/echantillon/{sha}.zip", "/banc/rapport"):
        assert main.require_sas_banc in g[p] and require_jwt not in g[p], p
    for p in ("/banc/session/{ident}", "/banc/catalogue"):
        assert main.require_sas_banc in g[p] and require_jwt not in g[p], p
    assert require_jwt in g["/banc/mettre-en-file"] and require_jwt in g["/banc/rapports/{cle}"]
    assert require_jwt in g["/banc/auto"]


def test_routes_du_banc_refusees_sans_jeton():
    c = TestClient(main.app)
    assert c.get("/banc/file").status_code == 401
    assert c.get(f"/banc/echantillon/{SHA}.zip").status_code == 401
    assert c.post("/banc/rapport", content=b"{}").status_code == 401


def test_file_vide(client):
    c, _ = client
    assert c.get("/banc/file").json() == {"file": []}


def test_mise_en_file_geste_admin(client):
    c, tmp = client
    assert c.post("/banc/mettre-en-file", json={"sha256": SHA}).status_code == 400   # sans geste
    assert c.post("/banc/mettre-en-file", json={"sha256": "zz"}, headers=GESTE).status_code == 400
    assert c.post("/banc/mettre-en-file", json={"sha256": "a" * 64}, headers=GESTE).status_code == 404  # inconnu
    assert c.post("/banc/mettre-en-file", json={"sha256": SHA}, headers=GESTE).json() == {"etat": "en_file"}
    assert c.post("/banc/mettre-en-file", json={"sha256": SHA}, headers=GESTE).json() == {"etat": "deja_en_file"}
    assert c.get("/banc/file").json() == {"file": [{"type": "echantillon", "id": SHA}]}
    assert "sas_banc_mise_en_file" in (tmp / "audit.log").read_text()
    assert c.get("/resultats").json()["resultats"][SHA]["banc"] == {"etat": "en_file"}


def test_echantillon_non_en_file_404_et_sha_invalide(client):
    c, _ = client
    assert c.get(f"/banc/echantillon/{SHA}.zip").status_code == 404
    assert c.get("/banc/echantillon/xyz.zip").status_code == 400
    c.post("/banc/mettre-en-file", json={"sha256": SHA}, headers=GESTE)
    r = c.get(f"/banc/echantillon/{SHA}.zip")
    assert r.status_code == 200 and r.content == b"PK\x03\x04zip"


def test_rapport_recu_range_et_retire_de_la_file(client):
    c, tmp = client
    ev = evenement()
    corps = {"echantillon": SHA, "evenement": ev}
    assert c.post("/banc/rapport", content=json.dumps(corps)).status_code == 404  # pas en file
    c.post("/banc/mettre-en-file", json={"sha256": SHA}, headers=GESTE)
    r = c.post("/banc/rapport", content=json.dumps(corps))
    assert r.status_code == 200 and r.json()["empreinte"] == ev["empreinte"]
    assert c.get("/banc/file").json() == {"file": []}
    assert c.get(f"/banc/rapports/{SHA}").json() == ev
    b = c.get("/resultats").json()["resultats"][SHA]["banc"]
    assert b["etat"] == "rapport" and b["zip_sha256"] == "d" * 64 and b["passage"] == ev["session"]


@pytest.mark.parametrize("abimer", ["empreinte", "contenu", "non_scelle", "type", "origine", "enveloppe", "sha"])
def test_rapport_mal_scelle_ou_invalide_refuse(client, abimer):
    c, tmp = client
    c.post("/banc/mettre-en-file", json={"sha256": SHA}, headers=GESTE)
    ev = evenement()
    corps = {"echantillon": SHA, "evenement": ev}
    if abimer == "empreinte":
        ev["empreinte"] = "0" * 64
    elif abimer == "contenu":
        ev["donnees"]["appels"] = 1  # empreinte ne correspond plus
    elif abimer == "non_scelle":
        del ev["empreinte"]
    elif abimer == "type":
        ev["type"] = "fin"
        ev["donnees"] = {}
        h.sceller([ev])
    elif abimer == "origine":
        del ev["origine"]
        h.sceller([ev])
    elif abimer == "enveloppe":
        corps["autre"] = 1
    elif abimer == "sha":
        corps["echantillon"] = "XYZ"
    r = c.post("/banc/rapport", content=json.dumps(corps))
    assert r.status_code in (400, 422)
    assert c.get("/banc/file").json() == {"file": [{"type": "echantillon", "id": SHA}]}
    assert not (tmp / "etat/banc/rapports" / f"{SHA}.json").exists()
