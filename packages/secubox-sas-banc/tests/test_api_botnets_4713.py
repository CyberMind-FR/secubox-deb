# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API du registre des botnets (#4713)."""
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from sas_banc import botnets as bt  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_botnets", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)


@pytest.fixture
def api(tmp_path, monkeypatch):
    (tmp_path / "run").mkdir()
    reg_d = tmp_path / "botnets"
    reg_d.mkdir()
    monkeypatch.setattr(main, "PASSAGES", tmp_path / "passages")
    monkeypatch.setattr(main, "RUN", tmp_path / "run")
    monkeypatch.setattr(main, "BOTNETS", reg_d)
    reg = bt.charger_vide()
    cle = bt.integrer(reg, "p", "a" * 64, {"c2": {"196.251.69.197:443": {"essais": 2, "reponse": True}}, "ordres": [],
                                          "noms": ["ordercatgo.duckdns.org"], "orphelin": False, "pairs": 3},
                      datetime.now(timezone.utc))
    bt.enregistrer(reg_d / bt.REGISTRE, reg)
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), cle, tmp_path
    main.app.dependency_overrides.clear()


def test_liste_masquee(api):
    c, cle, _ = api
    r = c.get("/botnets").json()
    assert r["botnets"][0]["cle"] == cle and r["botnets"][0]["etat"] == "vivant" and r["compteurs"] == {"vivant": 1}
    assert "196.251.69.197" not in json.dumps(r)


def test_detail_et_inconnu(api):
    c, cle, _ = api
    assert c.get(f"/botnets/{cle}").json()["statistiques"]["pairs"] == 3
    assert c.get("/botnets/b-000000000000").status_code == 404
    assert c.get("/botnets/xx").status_code == 400


def test_reglage(api):
    c, cle, tmp = api
    assert c.post(f"/botnets/{cle}/reglage", json={"force": "mort"}).status_code == 400  # sans geste
    h = {"X-SBX-Geste": "1"}
    assert c.post(f"/botnets/{cle}/reglage", json={"force": "zombie"}, headers=h).status_code == 422
    r = c.post(f"/botnets/{cle}/reglage", json={"force": "mort", "pensionnaire": True}, headers=h)
    assert r.status_code == 200 and c.get("/botnets").json()["botnets"][0]["etat"] == "mort"
    vus = []
    assert bt.relayer_audits(tmp / "run" / "audit-botnet", lambda *a: vus.append(a)) == 1
    assert vus[0][0] == "sas_banc_botnet_reglage" and "force=mort" in vus[0][2]
