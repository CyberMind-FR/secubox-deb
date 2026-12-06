# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API de lecture du sas telnet (#4398) : gardes, aucune adresse dans /status, aucune route d'action, lecture sûre."""
from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

from api import main
from secubox_core.auth import require_jwt, require_lecture


@pytest.fixture()
def env(tmp_path, monkeypatch):
    hote = tmp_path / "hote"
    sess = tmp_path / "sessions"
    hote.mkdir()
    sess.mkdir()
    (tmp_path / "etat.json").write_text(json.dumps({"mode": "observation", "redirection_demandee": False,
                                                     "redirection_active": False, "sonde_ok": True, "sorties_bloquees": 12}))
    rapport = {"sessions": [{"id": "20261206T100000Z-000000000001", "debut": "2999-01-01T00:00:00Z", "src": "203.0.113.5",
                             "accepte": True, "commandes": ["enable", "<script>alert(1)</script>"],
                             "famille": ["ressemble à Mirai (motif x)"]}],
               "campagnes": [{"id": "abc"}], "indicateurs": [{"genre": "url", "valeur": "http://192.0.2.1/x"}]}
    (hote / "analyse.json").write_text(json.dumps(rapport))
    (hote / "resume.json").write_text(json.dumps({"sessions_24h": 1, "connexions_acceptees_24h": 1, "campagnes": 1,
                                                  "familles_24h": {"Mirai": 1}}))
    (tmp_path / "preuve.json").write_text(json.dumps({"t": "x", "essais": 15, "fuites": 0, "prouve": True}))
    monkeypatch.setattr(main, "PREUVE", tmp_path / "preuve.json")
    (sess / "20261206T100000Z-000000000001.jsonl").write_text('{"type":"debut","src":"203.0.113.5"}\nxx\n')
    os.symlink("/etc/passwd", sess / "20261206T100000Z-000000000002.jsonl")
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat.json")
    monkeypatch.setattr(main, "HOTE", hote)
    monkeypatch.setattr(main, "SESSIONS", sess)
    main.app.dependency_overrides.clear()
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


def test_gardes(env, monkeypatch):
    # Hors mode tableau de bord (qui ouvre la seule lecture SANS adresse, /status, au LAN : voulu).
    import secubox_core.auth as auth
    monkeypatch.setattr(auth, "mode_tableau_de_bord_actif", lambda: False)
    for route in ("/status", "/arriere-plans", "/sessions", "/campagnes", "/indicateurs",
                  "/sessions/20261206T100000Z-000000000001"):
        assert env.get(route).status_code in (401, 403), route
    assert env.get("/health").status_code == 200


def test_aucune_route_d_action():
    for r in main.app.routes:
        assert getattr(r, "methods", {"GET"}) <= {"GET", "HEAD"}, r.path


def test_status_sans_adresse(env):
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "t"}
    r = env.get("/status").json()
    assert r["sessions_24h"] == 1 and r["sorties_reelles"] == 0 and r["familles_24h"] == {"Mirai": 1}
    assert "203.0.113.5" not in json.dumps(r)
    assert r["redirection_active"] is False and r["collecte"] is False
    ap = env.get("/arriere-plans").json()["arriere_plans"]
    assert [a["id"] for a in ap if a["verrouille"]] == ["reel", "hybride"]


def test_sessions_jwt(env):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    assert env.get("/sessions").json()["sessions"][0]["commandes"] == 2
    r = env.get("/sessions/20261206T100000Z-000000000001").json()
    assert len(r["evenements"]) == 1
    assert env.get("/sessions/20261206T100000Z-000000000002").status_code == 404  # lien symbolique refusé
    assert env.get("/sessions/..%2F..%2Fetc%2Fpasswd").status_code in (400, 404)
