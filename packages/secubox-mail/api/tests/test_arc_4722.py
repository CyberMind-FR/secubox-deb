# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 2 — API : gardes (require_jwt / require_personne) et boîte prise dans la session, jamais dans la requête."""
import pathlib
import sys
import types

PKG = pathlib.Path(__file__).resolve().parents[1]


# ─── API : gardes et boîte de session ─────────────────────────────────────────
sys.path.insert(0, str(PKG))
from fastapi.testclient import TestClient  # noqa: E402
from api.main import app  # noqa: E402
from api.routers import arc as R  # noqa: E402
from secubox_core.auth import require_jwt, require_personne  # noqa: E402


def test_gardes_des_routes():
    gardes = {}
    for route in app.routes:
        if getattr(route, "path", "") in ("/couleurs/politique", "/couleurs/regles", "/couleurs/calibrage",
                                          "/couleurs/calibrage/gel", "/mon-courrier", "/mon-courrier/regles"):
            deps = {d.call for d in route.dependant.dependencies}
            for d in route.dependant.dependencies:
                deps |= {x.call for x in d.dependencies}
            gardes[(route.path, tuple(sorted(route.methods)))] = deps
    assert len(gardes) == 7
    for (chemin, methodes), deps in gardes.items():
        if chemin.startswith("/mon-courrier"):
            assert require_personne in deps and require_jwt not in deps
        else:
            assert require_jwt in deps


def test_sans_session_refuse(monkeypatch):
    monkeypatch.setattr(app, "dependency_overrides", {})      # d'autres modules de test posent des surcharges globales
    c = TestClient(app)
    for m, u in (("get", "/mon-courrier"), ("post", "/mon-courrier/regles"), ("get", "/couleurs/politique"),
                 ("post", "/couleurs/calibrage/gel")):
        assert c.request(m.upper(), u, json={}).status_code in (401, 403)


def test_mon_courrier_boite_de_la_session(monkeypatch):
    vus = []
    monkeypatch.setattr(R, "_mailctl", lambda args, entree=None, acteur="", timeout=120: vus.append((args, entree)) or {"ok": 1})
    monkeypatch.setattr(app, "dependency_overrides", {require_personne: lambda: {"sub": "alice"}})
    c = TestClient(app)
    fake = types.ModuleType("capacites")
    fake.compte_lie = lambda p, a: None
    monkeypatch.setitem(sys.modules, "secubox_core.capacites", fake)
    import secubox_core
    monkeypatch.setattr(secubox_core, "capacites", fake, raising=False)
    assert c.get("/mon-courrier").status_code == 403
    fake.compte_lie = lambda p, a: "Alice@Exemple.fr" if a == "email" else None
    assert c.get("/mon-courrier?boite=autre@x.fr").status_code == 200
    assert vus[-1][0] == ["arc", "regles", "alice@exemple.fr"]
    assert c.post("/mon-courrier/regles", json={"renvoi_vert": True}).status_code == 422
    assert c.post("/mon-courrier/regles", json={"factures": True, "boite": "autre@x.fr"}).status_code == 200
    assert vus[-1][0] == ["arc", "regles-ecrire", "alice@exemple.fr"]


def test_politique_admin_violet_force(monkeypatch):
    vus = []
    monkeypatch.setattr(R, "_mailctl", lambda args, entree=None, acteur="", timeout=120: vus.append(entree) or {})
    monkeypatch.setattr(app, "dependency_overrides", {require_jwt: lambda: {"sub": "admin"}})
    c = TestClient(app)
    assert c.post("/couleurs/politique", json={"rouge": "supprimer", "orange": "aucun"}).status_code == 422
    assert c.post("/couleurs/politique", json={"rouge": "aucun", "orange": "aucun", "violet": "aucun"}).status_code == 200
    assert vus[-1] == {"violet": "quarantaine", "rouge": "aucun", "orange": "aucun"}
