# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4740 — API du libre-service : gardes, boîte et propriétaire pris dans la session, 404 sur la boîte d'autrui,
suspension (423), délai entre deux filtrages (429), préconfiguration ident_switch en tâche de fond, vue admin."""
import pathlib
import sys
import types

import pytest

PKG = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
from fastapi.testclient import TestClient  # noqa: E402
from api.main import app  # noqa: E402
from api.routers import externes as E  # noqa: E402
from secubox_core.auth import require_jwt, require_personne  # noqa: E402

PERSONNES = {"alice": {"user_uuid": "u-alice", "pseudo": "alice"},
             "sbx-tel-alice": {"user_uuid": "u-alice", "pseudo": "alice"}}
BOITES = {
    "alice@secubox.in": {"local_user": "alice@secubox.in", "adresse": "alice@perso.fr", "proprietaire": "u-alice"},
    "bob@secubox.in": {"local_user": "bob@secubox.in", "adresse": "bob@perso.fr", "proprietaire": "u-bob"},
}


class Faux:
    """mailctl simulé : applique le filtre --proprietaire comme le vrai moteur."""

    def __init__(self):
        self.appels, self.etat = [], {"suspendu": False, "en_cours": False, "trop_tot": False, "attente": False}

    def __call__(self, args, entree=None, timeout=180, acteur=""):
        self.appels.append((list(args), entree, acteur))
        prop = args[args.index("--proprietaire") + 1] if "--proprietaire" in args else None
        if args[0] == "list":
            return {"externes": [e for e in BOITES.values() if prop is None or e["proprietaire"] == prop],
                    "profils": {"ovh": {}}, "max_par_personne": 3, "preconfig": None}
        if args[0] == "etat":
            return dict(self.etat)
        return {"ok": True}


@pytest.fixture
def client(monkeypatch):
    f = Faux()
    monkeypatch.setattr(E, "_mailctl", f)
    lances = []
    monkeypatch.setattr(E.subprocess, "run", lambda a, **k: lances.append(a) or types.SimpleNamespace(returncode=0))
    monkeypatch.setattr(E, "boite_de_session", lambda qui: "alice@secubox.in")
    import secubox_core.capacites as C
    monkeypatch.setattr(C, "personne_du_porteur", lambda qui: PERSONNES.get(qui.get("sub")))
    monkeypatch.setattr(app, "dependency_overrides", {require_personne: lambda: {"sub": "alice"},
                                                      require_jwt: lambda: {"sub": "admin"}})
    c = TestClient(app)
    c.faux, c.lances = f, lances
    return c


def test_gardes():
    vues = {}
    for route in app.routes:
        chemin = getattr(route, "path", "")
        if chemin.startswith("/mon-courrier/externes") or chemin.startswith("/externes"):
            deps = {d.call for d in route.dependant.dependencies}
            for d in route.dependant.dependencies:
                deps |= {x.call for x in d.dependencies}
            vues[(chemin, tuple(sorted(route.methods)))] = deps
    perso = [k for k in vues if k[0].startswith("/mon-courrier/externes")]
    assert len(perso) == 5
    for k, deps in vues.items():
        if k[0].startswith("/mon-courrier"):
            assert require_personne in deps and require_jwt not in deps, k
        elif k[0] != "/externes/profils":
            assert require_jwt in deps, k
    assert ("/externes/{local_user}/suspendre", ("POST",)) in vues


def test_sans_session_refuse(monkeypatch):
    monkeypatch.setattr(app, "dependency_overrides", {})
    c = TestClient(app)
    for m, u in (("GET", "/mon-courrier/externes"), ("POST", "/mon-courrier/externes"),
                 ("DELETE", "/mon-courrier/externes/alice@perso.fr"), ("POST", "/externes/alice@secubox.in/suspendre")):
        assert c.request(m, u, json={}).status_code in (401, 403)


def test_liste_seulement_les_siennes(client):
    d = client.get("/mon-courrier/externes").json()
    assert [e["adresse"] for e in d["externes"]] == ["alice@perso.fr"] and d["max_par_personne"] == 3


def test_ajout_boite_et_proprietaire_de_session(client):
    r = client.post("/mon-courrier/externes", json={"profil": "ovh", "user": "alice@perso.fr", "password": "p",
                                                    "local_user": "bob@secubox.in", "proprietaire": "bob",
                                                    "remplacer": True, "deplacer": True})
    assert r.status_code == 200 and r.json()["preconfig"] == "en_cours"
    args, corps, acteur = client.faux.appels[-1]
    assert args == ["add", "--proprietaire", "u-alice"] and acteur == "alice"
    assert corps["local_user"] == "alice@secubox.in" and corps["remplacer"] is False and corps["deplacer"] is False
    assert "proprietaire" not in corps
    assert ["/usr/sbin/mailctl", "webmail-preconfig"] in client.lances          # préconfiguration en tâche de fond
    assert all("p" != a for a in client.lances[-1])                              # mot de passe jamais en argument


def test_boite_d_autrui_404(client):
    for m, u, j in (("DELETE", "/mon-courrier/externes/bob@perso.fr", None),
                    ("POST", "/mon-courrier/externes/bob@perso.fr/filtrer", None),
                    ("POST", "/mon-courrier/externes/bob@perso.fr/deplacer", {"actif": True}),
                    ("POST", "/mon-courrier/externes/inexistante@perso.fr/filtrer", None)):
        assert client.request(m, u, json=j).status_code == 404, u
    assert not any(a[0][0] in ("del", "deplacer", "etat") for a in client.faux.appels)


def test_retrait_et_deplacer_les_siennes(client):
    assert client.delete("/mon-courrier/externes/alice@perso.fr").status_code == 200
    assert client.faux.appels[-1][0] == ["del", "alice@secubox.in", "--proprietaire", "u-alice"]
    assert client.post("/mon-courrier/externes/alice@perso.fr/deplacer", json={"actif": True}).status_code == 200
    assert client.faux.appels[-1][0] == ["deplacer", "alice@secubox.in", "on", "--proprietaire", "u-alice"]


def test_filtrer_suspendue_trop_tot_et_lancement(client):
    u = "/mon-courrier/externes/alice@perso.fr/filtrer"
    client.faux.etat["suspendu"] = True
    assert client.post(u).status_code == 423
    client.faux.etat |= {"suspendu": False, "trop_tot": True}
    r = client.post(u)
    assert r.status_code == 429 and r.json()["detail"]["erreur"] == "trop_tot"
    client.faux.etat |= {"trop_tot": False, "attente": True}
    assert client.post(u, json={"forcer": True}).status_code == 429          # jamais forcer en libre-service
    client.faux.etat["attente"] = False
    assert client.post(u).status_code == 200
    lance = client.lances[-1]
    assert lance[1:] == ["externes", "run", "alice@secubox.in", "--usager", "--proprietaire", "u-alice"]
    assert "--forcer" not in lance


def test_admin_suspendre_et_filtrer_suspendue(client):
    assert client.post("/externes/alice@secubox.in/suspendre", json={"actif": True}).status_code == 200
    assert client.faux.appels[-1][0] == ["suspendre", "alice@secubox.in", "on"] and client.faux.appels[-1][2] == "admin"
    client.faux.etat["suspendu"] = True
    assert client.post("/externes/alice@secubox.in/filtrer", json={"forcer": True}).status_code == 423
    d = client.get("/externes").json()
    assert {e["proprietaire"] for e in d["externes"]} == {"u-alice", "u-bob"}


@pytest.mark.parametrize("porteur", [
    {"sub": "root"},                                  # compte système non rattaché à une personne SBX OS
    {"sub": "sbx-appareil-orphelin"},                 # session d'appareil sans personne
    {"sub": "pilotage:gk6"},                          # porteur délégué du pilotage
    {"sub": "alice", "scope": "mail"},                # jeton à portée restreinte
])
def test_libre_service_reserve_aux_personnes_sbx_os(client, porteur):
    app.dependency_overrides[require_personne] = lambda: porteur
    for m, u, j in (("GET", "/mon-courrier/externes", None),
                    ("POST", "/mon-courrier/externes", {"profil": "ovh", "user": "x@perso.fr", "password": "p"}),
                    ("DELETE", "/mon-courrier/externes/alice@perso.fr", None),
                    ("POST", "/mon-courrier/externes/alice@perso.fr/filtrer", None),
                    ("POST", "/mon-courrier/externes/alice@perso.fr/deplacer", {"actif": True})):
        assert client.request(m, u, json=j).status_code == 403, (porteur, u)
    assert client.faux.appels == []


def test_appareil_rattache_a_la_personne_admis(client):
    app.dependency_overrides[require_personne] = lambda: {"sub": "sbx-tel-alice"}
    d = client.get("/mon-courrier/externes").json()
    assert [e["adresse"] for e in d["externes"]] == ["alice@perso.fr"]


def test_ports_du_corps_ignores(client):
    client.post("/mon-courrier/externes", json={"profil": "imap", "user": "a@x.fr", "password": "p", "host": "imap.x.fr",
                                                "port": 143, "smtp_port": 25})
    corps = client.faux.appels[-1][1]
    assert corps["port"] == 993 and corps["smtp_port"] == 465
