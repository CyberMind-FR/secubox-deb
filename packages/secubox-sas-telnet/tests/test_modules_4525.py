# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Catalogue des modules du leurre (#4525) : lecture gardée, geste par module, chaque geste connu du ctl."""
from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from api import main
from secubox_core.auth import require_jwt, require_lecture

CTL = Path(__file__).resolve().parents[1] / "sbin" / "secubox-sas-telnetctl"


def _client(tmp_path, monkeypatch):
    (tmp_path / "etat.json").write_text(json.dumps({"redirection_demandee": True, "redirection_active": True,
                                                     "sonde_ok": True, "redirection_ssh_demandee": False}))
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat.json")
    main.app.dependency_overrides.clear()
    return TestClient(main.app)


def test_modules_garde(tmp_path, monkeypatch):
    import secubox_core.auth as auth
    monkeypatch.setattr(auth, "mode_tableau_de_bord_actif", lambda: False)
    c = _client(tmp_path, monkeypatch)
    assert c.get("/modules").status_code in (401, 403)
    assert c.post("/module/ssh", json={"actif": True}, headers={"X-SBX-Geste": "1"}).status_code in (401, 403)


def test_modules_catalogue_et_etat(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "admin"}
    l = {m["nom"]: m for m in c.get("/modules").json()["modules"]}
    assert set(l) >= {"telnet", "ssh"}
    assert l["telnet"]["active"] is True and l["telnet"]["ports"] == [23]
    assert l["ssh"]["demande"] is False and l["ssh"]["avertissement"]
    main.app.dependency_overrides.clear()


def test_module_inconnu_404(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    assert c.post("/module/rdp", json={"actif": True}, headers={"X-SBX-Geste": "1"}).status_code == 404
    main.app.dependency_overrides.clear()


def test_chaque_geste_du_catalogue_accepte_par_le_ctl():
    texte = CTL.read_text()
    cles = re.search(r'assert v\["cle"\] in \(([^)]*)\)', texte).group(1)
    for m in main.MODULES_LEURRE.values():
        assert f'"{m["geste"]}"' in cles, m["geste"]
