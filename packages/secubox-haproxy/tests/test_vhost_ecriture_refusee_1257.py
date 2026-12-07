# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#1257 : add/update/delete vhost et waf-bypass ne renvoient plus jamais success sans effet.

Elles refusent (501 + motif), n'écrivent pas haproxy.toml, ne relancent rien, et auditent la tentative.
Sans jeton : refus d'authentification (jamais 501, jamais 200).
"""
import json

import pytest
from fastapi.testclient import TestClient

from api import main as api_main
from secubox_core.auth import require_jwt

CORPS = {"name": "c.exemple.org", "domain": "c.exemple.org", "backend": "web", "waf_bypass": True}
ROUTES = [
    ("post", "/vhost", CORPS, "ajout"),
    ("put", "/vhost/a.exemple.org", CORPS, "modification"),
    ("delete", "/vhost/a.exemple.org", None, "suppression"),
    ("post", "/vhost/a.exemple.org/waf-bypass", {"bypass": True}, "waf_bypass"),
    ("post", "/vhost/a.exemple.org/waf-bypass", {"bypass": False}, "waf_bypass"),
]


def _appel(client, methode, chemin, corps):
    if corps is None:
        return getattr(client, methode)(chemin)
    return client.request(methode.upper(), chemin, json=corps)


@pytest.fixture
def env(tmp_path, monkeypatch):
    toml = tmp_path / "haproxy.toml"
    toml.write_text('[vhosts.a_exemple_org]\ndomain = "a.exemple.org"\nbackend = "web"\n')
    audit = tmp_path / "audit.log"
    monkeypatch.setattr(api_main, "AUDIT_LOG", str(audit))
    monkeypatch.setattr(api_main, "HAPROXY_TOML", str(toml))

    async def interdit(*a, **k):
        raise AssertionError("sync_waf_routes ne doit pas être appelé")

    monkeypatch.setattr(api_main, "sync_waf_routes", interdit)
    yield toml, audit
    api_main.app.dependency_overrides.clear()


@pytest.mark.parametrize("methode,chemin,corps,action", ROUTES)
def test_refus_501_motif_et_audit(env, methode, chemin, corps, action):
    toml, audit = env
    avant = toml.read_bytes()
    api_main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    r = _appel(TestClient(api_main.app), methode, chemin, corps)
    assert r.status_code == 501
    assert "success" not in r.json()
    assert "haproxy.toml" in r.json()["detail"] and "#1257" in r.json()["detail"]
    assert toml.read_bytes() == avant
    lignes = [json.loads(x) for x in audit.read_text().splitlines()]
    assert len(lignes) == 1
    e = lignes[0]
    assert e["type"] == "haproxy_vhost" and e["evenement"] == "ecriture_refusee"
    assert e["action"] == action and e["acteur"] == "admin" and e["code"] == 501


@pytest.mark.parametrize("methode,chemin,corps,action", ROUTES)
def test_sans_jeton_refus_d_authentification(env, methode, chemin, corps, action):
    _, audit = env
    r = _appel(TestClient(api_main.app), methode, chemin, corps)
    assert r.status_code in (401, 403)
    assert not audit.exists()


def test_aucune_route_vhost_ne_renvoie_success():
    src = open(api_main.__file__, encoding="utf-8").read()
    debut = src.index("# ── Écriture des vhosts")
    bloc = "\n".join(l for l in src[debut:src.index("# ── Backends", debut)].splitlines() if not l.lstrip().startswith("#"))
    assert '"success"' not in bloc and "sync_waf_routes" not in bloc
    assert bloc.count("Depends(require_jwt)") == 4
