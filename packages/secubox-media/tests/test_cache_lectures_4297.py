# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4297 — lectures sondées (roots, detect, jobs) en cache court ; tout geste d'écriture vide le cache."""
import json
import subprocess

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")


@pytest.fixture
def client(monkeypatch):
    try:
        import api.main as m
    except ImportError as e:  # secubox_core hors environnement
        pytest.skip(str(e))
    from fastapi.testclient import TestClient
    appels = []

    def faux_run(cmd, input=None, capture_output=True, text=True, timeout=30):
        appels.append(cmd[3])
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "roots": [], "jobs": []}) + "\n", "")

    monkeypatch.setattr(m.subprocess, "run", faux_run)
    m._invalider_cache()
    m.app.dependency_overrides[m.require_jwt] = lambda: {"sub": "admin"}
    m.app.dependency_overrides[m.require_lecture] = lambda: {"sub": "admin"}
    yield TestClient(m.app), appels
    m.app.dependency_overrides.clear()
    m._invalider_cache()


def test_roots_relu_une_seule_fois_dans_la_duree_de_vie(client):
    c, appels = client
    for _ in range(5):
        assert c.get("/roots").status_code == 200
    assert appels.count("roots") == 1


def test_un_geste_vide_le_cache(client):
    c, appels = client
    c.get("/roots"); c.get("/jobs")
    assert c.post("/roots/delete", json={"label": "Photos"}).status_code == 200
    c.get("/roots"); c.get("/jobs")
    assert appels.count("roots") == 2 and appels.count("jobs") == 2


def test_une_lecture_ne_vide_pas_le_cache(client):
    c, appels = client
    c.get("/roots")
    c.get("/browse?path=/data")
    c.get("/roots")
    assert appels.count("roots") == 1
