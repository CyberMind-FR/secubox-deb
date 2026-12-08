# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4574 : compte `sas-banc` (GET + POST, chemin exact, trois routes fermées), corps borné inchangé (16 Kio)."""
from __future__ import annotations

import os
import sys
import time

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
from test_compte_service_3716 import _nouvelle_cle, _poser, cs  # noqa: E402,F401

SHA = "a" * 64
ZIP = f"/banc/echantillon/{SHA}.zip"


@pytest.fixture
def banc(cs, tmp_path):
    d = tmp_path / "sas-banc"
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    c = _nouvelle_cle()
    _poser(d, c)
    return c


def _j(cs, cle, methode, chemin, corps=b"", compte="sas-banc"):
    return cs.frapper_jeton(cle.prive, compte, "gk2", corps, time.time(), methode=methode, chemin=chemin)


def _client(cs):
    app = FastAPI()
    garde = cs.garde_compte_service("sas-banc")

    def lire(p=Depends(garde)):
        return {"sub": p.get("sub")}

    async def ecrire(request: Request, p=Depends(garde)):
        return {"sub": p.get("sub"), "n": len(await request.body())}
    app.add_api_route("/banc/file", lire, methods=["GET"])
    app.add_api_route("/banc/echantillon/{n}", lire, methods=["GET"])
    app.add_api_route("/banc/rapport", ecrire, methods=["POST"])
    app.add_api_route("/banc/autre", lire, methods=["GET"])
    return TestClient(app)


def _h(j):
    return {"Authorization": f"Bearer {j}"}


def test_compte_declare(cs):
    assert cs.COMPTES_SERVICE["sas-banc"] == "sas-banc"
    assert cs.COMPTES_LIES_REQUETE["sas-banc"] == frozenset({"GET", "POST"})
    assert cs.TAILLE_MAX_CORPS == 16 * 1024  # la garde commune n'est pas assouplie


def test_frapper_refuse_hors_routes(cs, banc):
    for m, ch in (("GET", "/banc/autre"), ("POST", "/banc/file"), ("GET", "/banc/rapport"),
                  ("GET", "/banc/echantillon/xyz.zip"), ("GET", "/banc/file/")):
        with pytest.raises(ValueError):
            _j(cs, banc, m, ch)


def test_trois_routes_acceptees(cs, banc):
    c = _client(cs)
    assert c.get("/banc/file", headers=_h(_j(cs, banc, "GET", "/banc/file"))).json()["sub"] == "sas-banc"
    assert c.get(ZIP, headers=_h(_j(cs, banc, "GET", ZIP))).status_code == 200
    corps = b'{"x":1}'
    r = c.post("/banc/rapport", content=corps, headers=_h(_j(cs, banc, "POST", "/banc/rapport", corps)))
    assert r.status_code == 200 and r.json()["n"] == len(corps)


def test_route_non_permise_refusee_par_la_garde(cs, banc, monkeypatch):
    c = _client(cs)
    # Un jeton frappé sans la restriction (clé volée, client modifié) reste refusé par la garde.
    monkeypatch.setitem(cs.ROUTES_PERMISES, "sas-banc", (("GET", cs.re.compile(r"/banc/.*")),))
    j = _j(cs, banc, "GET", "/banc/autre")
    monkeypatch.undo()
    assert c.get("/banc/autre", headers=_h(j)).status_code == 401


def test_chemin_methode_corps_rejeu(cs, banc):
    c = _client(cs)
    assert c.get(ZIP, headers=_h(_j(cs, banc, "GET", "/banc/file"))).status_code == 401
    j = _j(cs, banc, "POST", "/banc/rapport", b"a")
    assert c.post("/banc/rapport", content=b"b", headers=_h(j)).status_code == 401
    assert c.post("/banc/rapport", content=b"a", headers=_h(j)).status_code == 200
    assert c.post("/banc/rapport", content=b"a", headers=_h(j)).status_code == 401


def test_corps_au_dela_de_16_kio_refuse(cs, banc):
    c = _client(cs)
    corps = b"x" * (16 * 1024 + 1)
    r = c.post("/banc/rapport", content=corps, headers=_h(_j(cs, banc, "POST", "/banc/rapport", corps)))
    assert r.status_code == 413


def test_reponse_non_bornee(cs, banc):
    """La borne ne vaut que pour le corps de la REQUÊTE : une réponse (zip d'échantillon) peut dépasser 16 Kio."""
    app = FastAPI()
    garde = cs.garde_compte_service("sas-banc")

    def gros(p=Depends(garde)):
        from fastapi.responses import Response
        return Response(b"P" * (64 * 1024), media_type="application/zip")
    app.add_api_route("/banc/echantillon/{n}", gros, methods=["GET"])
    r = TestClient(app).get(ZIP, headers=_h(_j(cs, banc, "GET", ZIP)))
    assert r.status_code == 200 and len(r.content) == 64 * 1024


def test_cle_d_un_autre_compte_refusee(cs, banc, tmp_path):
    d = tmp_path / "sas-lecture"
    d.mkdir(mode=0o755)
    autre = _nouvelle_cle()
    _poser(d, autre)
    c = _client(cs)
    assert c.get("/banc/file", headers=_h(_j(cs, autre, "GET", "/banc/file"))).status_code == 401


def test_routes_de_l_analyseur_automatique(cs, banc):
    """Analyseur automatique (#4574) : session du sas et catalogue en GET seulement, identifiant de session strict."""
    for ch in ("/banc/session/20261208T084240Z-82e97bf1b520", "/banc/catalogue"):
        _j(cs, banc, "GET", ch)
        with pytest.raises(ValueError):
            _j(cs, banc, "POST", ch)
    for ch in ("/banc/session/../file", "/banc/session/20261208T084240Z-82E97BF1B520", "/banc/catalogue/x"):
        with pytest.raises(ValueError):
            _j(cs, banc, "GET", ch)
