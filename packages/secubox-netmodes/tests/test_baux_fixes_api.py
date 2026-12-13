# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
# ruff: noqa: F811 — fixtures pytest importées (client, pont)
"""Baux DHCP fixes : GET /routeur/baux-fixes (require_lecture, copie réduite au nombre pour un lecteur restreint) et
POST /routeur/baux-fixes/{ajouter,modifier,retirer} (require_jwt), argv exact du sudoers, tri de forme avant sudo."""
import json
from unittest import mock

import pytest
from fastapi.testclient import TestClient

import secubox_core.config as _cfg

_cfg._CONFIG = {"global": {}, "api": {"socket_dir": "/tmp/secubox", "jwt_secret": "test"}, "auth": {"users": {}}}
with mock.patch("pathlib.Path.mkdir"):
    from api import main, routeur_api  # noqa: E402

from secubox_core.auth import require_jwt, require_lecture  # noqa: E402
from test_panneau_api_3190 import CTL, anonyme, client, faux, pont  # noqa: E402,F401

ETAT_BAUX = {"baux": [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50", "nom": "nas", "note": "", "valide": True}],
             "reseau": "192.168.42.0/24", "box": "192.168.42.1", "max": 256, "dhcp_actif": True}
BAIL = {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50", "nom": "nas", "note": "bureau"}


def test_lecture_admin_complete(client, monkeypatch):
    s = faux(monkeypatch, [(0, ETAT_BAUX)])
    assert client.get("/routeur/baux-fixes").json() == ETAT_BAUX
    assert s.sudo() == [["sudo", "-n", CTL, "baux-etat"]]


def test_lecture_restreinte_nombre_seul_en_cache(client, monkeypatch):
    s = faux(monkeypatch, [(0, ETAT_BAUX)])
    anonyme()
    for _ in range(3):
        assert client.get("/routeur/baux-fixes").json() == {"nombre": 1, "max": 256}
    assert len(s.sudo()) == 1


@pytest.mark.parametrize("op,corps", [("ajouter", BAIL), ("modifier", BAIL), ("retirer", {"mac": BAIL["mac"]})])
def test_action_argv_exact_et_entree(client, monkeypatch, op, corps):
    s = faux(monkeypatch, [(0, ETAT_BAUX)])
    r = client.post(f"/routeur/baux-fixes/{op}", json=corps)
    assert r.status_code == 200
    argv, kw = s.appels[0]
    assert argv == ["sudo", "-n", CTL, f"baux-{op}", "alice"]
    assert json.loads(kw["input"]) == corps and not kw.get("shell")


def test_retirer_n_envoie_que_la_mac(client, monkeypatch):
    s = faux(monkeypatch, [(0, ETAT_BAUX)])
    client.post("/routeur/baux-fixes/retirer", json=BAIL)
    assert json.loads(s.appels[0][1]["input"]) == {"mac": BAIL["mac"]}


@pytest.mark.parametrize("corps", [None, [], "x", {}, {"ip": "192.168.42.5"}, {"mac": "aa:bb:cc:dd:ee:01"},
                                   {**BAIL, "autre": "1"}, {**BAIL, "ip": 5}, {**BAIL, "note": "x" * 101}])
def test_forme_refusee_avant_sudo(client, monkeypatch, corps):
    s = faux(monkeypatch, [])
    assert client.post("/routeur/baux-fixes/ajouter", json=corps).status_code == 400
    assert s.appels == []


def test_operation_inconnue_404(client, monkeypatch):
    s = faux(monkeypatch, [])
    assert client.post("/routeur/baux-fixes/vider", json=BAIL).status_code == 404
    assert s.appels == []


def test_refus_du_controleur_409(client, monkeypatch):
    faux(monkeypatch, [(3, {"erreur": "MAC aa:bb:cc:dd:ee:01 déjà fixée : modifier son bail"})])
    r = client.post("/routeur/baux-fixes/ajouter", json=BAIL)
    assert r.status_code == 409 and "déjà fixée" in r.json()["detail"]


def test_actions_gardees_par_require_jwt():
    for route in routeur_api.router.routes:
        if route.path.startswith("/routeur/baux-fixes"):
            gardes = {d.call for d in route.dependant.dependencies}
            assert gardes == ({require_jwt} if "POST" in route.methods else {require_lecture}), route.path


def test_sans_jeton_401(monkeypatch):
    main.app.dependency_overrides.clear()
    c = TestClient(main.app)
    assert c.post("/routeur/baux-fixes/ajouter", json=BAIL).status_code in (401, 403)
