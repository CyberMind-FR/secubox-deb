# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4604 — routes, gardes, lecture seule ; fils de fond remplacés (aucune socket réelle)."""
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from api import flux, main
from secubox_core.auth import require_lecture

P = "/api/v1/sensor"


@pytest.fixture
def client(faux, monkeypatch):
    monkeypatch.setattr(main, "demarrer", lambda: None)
    monkeypatch.setattr(flux, "DISTRIBUTEUR", str(faux["racine"] / "absent.sock"))
    monkeypatch.setattr(main, "AGREGAT", flux.Agregat())
    monkeypatch.setattr(main, "ECHANTILLONNEUR", main.mesures.Echantillonneur())
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    with TestClient(main.app) as c:
        yield c
    main.app.dependency_overrides.clear()


def test_chaque_route_a_sa_garde_et_aucune_mutante():
    vus = {}
    for r in main.app.routes:
        if isinstance(r, APIRoute):
            assert r.methods <= {"GET", "HEAD"}, (r.path, r.methods)
            vus[r.path.removeprefix(P)] = [d.call for d in r.dependant.dependencies]
    assert set(vus) == {"/health", "/status", "/etat", "/flux", "/appareils"}
    assert vus["/health"] == []
    for chemin in ("/status", "/etat", "/flux", "/appareils"):
        assert require_lecture in vus[chemin], chemin


def test_sans_jeton_refuse(faux, monkeypatch):
    monkeypatch.setattr(main, "demarrer", lambda: None)
    monkeypatch.setenv("SECUBOX_TABLEAU_DE_BORD", "0")
    c = TestClient(main.app)
    assert c.get(P + "/health").status_code == 200
    for chemin in ("/status", "/etat", "/flux", "/appareils"):
        assert c.get(P + chemin).status_code in (401, 403), chemin


def test_etat(client):
    main.ECHANTILLONNEUR.tic()
    e = client.get(P + "/etat").json()
    assert e["pont"]["mode"] == "coupure"
    assert e["pont"]["ponts"]["br-tap"] == ["lan0", "veth-b"]
    assert set(e["interfaces"]) == set(main.mesures.INTERFACES)
    assert e["gestion"]["ipv4"]["br-lan"] == ["192.168.1.45/24"]
    assert e["moteur_dpi"]["socket"] is False and e["moteur_dpi"]["connecte"] is False
    assert e["maillage"]["mesure"] is False               # horodatage du faux fichier très ancien : périmé
    assert e["lien_maitre"]["etat"] == "inconnu"
    assert e["systeme"]["historique_charge"] == [0.42]


def test_flux_et_appareils(client):
    from test_flux import ev_flux
    main.AGREGAT.ingerer(ev_flux(1, "new", src="192.168.1.20"))
    main.AGREGAT.ingerer(ev_flux(2, "new", src="192.168.1.77", proto="DNS", cat="Network", o=(10, 20)))
    f = client.get(P + "/flux?n=1").json()
    assert len(f["applications"]) == 1 and f["actifs"] == 2
    assert client.get(P + "/flux?n=500").status_code == 422
    a = client.get(P + "/appareils").json()
    assert a["total"] == 3                                 # entrée locale écartée
    tele = a["appareils"][0]
    assert tele["mac"] == "00:00:5e:00:53:01" and tele["cote"] == "appareils" and tele["ips"] == ["192.168.1.20"]
    assert tele["octets"] == 1000 and tele["apps"] == ["TLS.NetFlix"]
    assert a["appareils"][-1]["cote"] == "amont"
    assert [x["ip"] for x in a["adresses_sans_mac"]] == ["192.168.1.77"]


def test_chemin_court_du_relais(client):
    """Le relais du pilotage retire /api/v1/sensor : le module doit répondre sur /etat aussi."""
    assert client.get("/etat").status_code == 200
    assert client.get("/appareils").status_code == 200
