# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4666 : compte `sas-analyse` (gk2 tire une charge collectée par le banc gk6) : une seule route GET, chemin exact."""
from __future__ import annotations

import os
import sys
import time

import pytest
from fastapi import Depends, FastAPI
from fastapi.responses import Response
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
from test_compte_service_3716 import _nouvelle_cle, _poser, cs  # noqa: E402,F401

CH = "/banc/charge-session/20261213041326-bdab3d2c/" + "a" * 64 + ".zip"


@pytest.fixture
def analyse(cs, tmp_path):
    d = tmp_path / "sas-analyse"
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    c = _nouvelle_cle()
    _poser(d, c)
    return c


def _j(cs, cle, methode, chemin, compte="sas-analyse"):
    return cs.frapper_jeton(cle.prive, compte, "gk2", b"", time.time(), methode=methode, chemin=chemin)


def _client(cs):
    app = FastAPI()
    garde = cs.require_sas_analyse

    def charge(passage: str, nom: str, p=Depends(garde)):
        return Response(b"Z" * (64 * 1024), media_type="application/zip")

    def autre(p=Depends(garde)):
        return {"sub": p.get("sub")}
    app.add_api_route("/banc/charge-session/{passage}/{nom}", charge, methods=["GET"])
    app.add_api_route("/banc/file", autre, methods=["GET"])
    return TestClient(app)


def _h(j):
    return {"Authorization": f"Bearer {j}"}


def test_compte_declare(cs):
    assert cs.COMPTES_SERVICE["sas-analyse"] == "sas-analyse"
    assert cs.COMPTES_LIES_REQUETE["sas-analyse"] == frozenset({"GET"})
    assert cs.TAILLE_MAX_CORPS == 16 * 1024


def test_route_unique_acceptee_reponse_non_bornee(cs, analyse):
    r = _client(cs).get(CH, headers=_h(_j(cs, analyse, "GET", CH)))
    assert r.status_code == 200 and len(r.content) == 64 * 1024


def test_frapper_refuse_hors_route(cs, analyse):
    for m, ch in (("POST", CH), ("GET", "/banc/file"), ("GET", "/banc/echantillon/" + "a" * 64 + ".zip"),
                  ("GET", "/banc/charge-session/../x/" + "a" * 64 + ".zip"),
                  ("GET", "/banc/charge-session/20261213041326-bdab3d2c/" + "A" * 64 + ".zip"),
                  ("GET", CH + "/")):
        with pytest.raises(ValueError):
            _j(cs, analyse, m, ch)


def test_cle_sas_banc_refusee_sur_cette_route(cs, analyse, tmp_path):
    d = tmp_path / "sas-banc"
    d.mkdir(mode=0o755)
    autre = _nouvelle_cle()
    _poser(d, autre)
    j = cs.frapper_jeton(autre.prive, "sas-banc", "gk2", b"", time.time(), methode="GET", chemin="/banc/file")
    c = _client(cs)
    assert c.get("/banc/file", headers=_h(j)).status_code == 401
    assert c.get(CH, headers=_h(_j(cs, analyse, "GET", CH))).status_code == 200
