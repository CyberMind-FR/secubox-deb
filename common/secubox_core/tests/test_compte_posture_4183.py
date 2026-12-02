# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4183 : compte `posture-lecture` (GET + chemin), gardes multi-comptes et `require_jwt_ou_compte`."""
from __future__ import annotations

import os
import sys
import time

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
from test_compte_service_3716 import _nouvelle_cle, _poser, cs  # noqa: E402,F401

CHEMIN = "/status"


def _dossier(tmp_path, compte):
    d = tmp_path / compte
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    c = _nouvelle_cle()
    _poser(d, c)
    return c


@pytest.fixture
def posture(cs, tmp_path):
    return _dossier(tmp_path, "posture-lecture")


@pytest.fixture
def ia(cs, tmp_path):
    return _dossier(tmp_path, "ai-lecture")


def _j(cs, cle, compte="posture-lecture", chemin=CHEMIN, methode="GET"):
    return cs.frapper_jeton(cle.prive, compte, "gk2", b"", time.time(), methode=methode, chemin=chemin)


def _client(garde):
    app = FastAPI()

    def route(p=Depends(garde)):
        return {"sub": p.get("sub")}
    app.add_api_route(CHEMIN, route, methods=["GET"])
    app.add_api_route("/autre", route, methods=["GET"])
    return TestClient(app)


def _h(j):
    return {"Authorization": f"Bearer {j}"}


def test_compte_declare_lie_a_get(cs):
    assert cs.COMPTES_SERVICE["posture-lecture"] == "posture-lecture"
    assert cs.COMPTES_LIES_REQUETE["posture-lecture"] == frozenset({"GET"})


def test_lecture_deux_comptes(cs, posture, ia):
    c = _client(cs.require_lecture_ou_compte("ai-lecture", "posture-lecture"))
    assert c.get(CHEMIN, headers=_h(_j(cs, posture))).json()["sub"] == "posture-lecture"
    assert c.get(CHEMIN, headers=_h(_j(cs, ia, compte="ai-lecture"))).json()["sub"] == "ai-lecture"


def test_compte_non_admis_refuse(cs, posture):
    c = _client(cs.require_lecture_ou_compte("ai-lecture"))
    assert c.get(CHEMIN, headers=_h(_j(cs, posture))).status_code in (401, 403)


def test_chemin_et_rejeu(cs, posture):
    c = _client(cs.require_jwt_ou_compte("posture-lecture"))
    assert c.get("/autre", headers=_h(_j(cs, posture))).status_code == 401
    j = _j(cs, posture)
    assert c.get(CHEMIN, headers=_h(j)).status_code == 200
    assert c.get(CHEMIN, headers=_h(j)).status_code == 401


def test_jwt_ou_compte_sans_porteur_exige_l_admin(cs, posture):
    c = _client(cs.require_jwt_ou_compte("posture-lecture"))
    assert c.get(CHEMIN).status_code == 401


def test_cle_d_un_autre_compte_ne_signe_pas_pour_la_posture(cs, posture, ia):
    c = _client(cs.require_jwt_ou_compte("posture-lecture"))
    assert c.get(CHEMIN, headers=_h(_j(cs, ia, compte="posture-lecture"))).status_code == 401
