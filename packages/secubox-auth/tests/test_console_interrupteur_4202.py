# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4202 : interrupteur de la connexion automatique du kiosque (compte de service console)."""
from test_console_route import _demande, env  # noqa: F401


def _admin(c):
    r = c.post("/login", json={"username": "admin", "password": "GoodPass!42xyz"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_garde_administrateur(env):  # noqa: F811
    c, _, _ = env
    assert c.get("/console/etat").status_code == 401
    assert c.post("/console/actif", json={"actif": False}).status_code == 401


def test_couper_revoque_la_session_et_refuse_un_nouveau_jeton(env):  # noqa: F811
    c, _, _ = env
    jeton = _demande(c).json()["access_token"]
    h = _admin(c)
    assert c.get("/console/etat", headers=h).json()["actif"] is True
    e = c.post("/console/actif", json={"actif": False}, headers=h).json()
    assert e["actif"] is False and e["compte_actif"] is False
    assert c.get("/console/etat", headers={"Authorization": "Bearer " + jeton}).status_code == 401
    assert _demande(c).status_code == 403


def test_retablir(env):  # noqa: F811
    c, _, _ = env
    h = _admin(c)
    c.post("/console/actif", json={"actif": False}, headers=h)
    assert c.post("/console/actif", json={"actif": True}, headers=h).json()["actif"] is True
    assert _demande(c).status_code == 200


def test_corps_strict(env):  # noqa: F811
    c, _, _ = env
    h = _admin(c)
    assert c.post("/console/actif", json={"actif": "non"}, headers=h).status_code == 422
    assert c.post("/console/actif", json={"actif": True, "x": 1}, headers=h).status_code == 422
