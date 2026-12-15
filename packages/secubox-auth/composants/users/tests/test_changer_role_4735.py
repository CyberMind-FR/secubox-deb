# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4735 : changer le rôle d'un compte (moteur, API, usersctl, page)."""
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from argon2 import PasswordHasher

ROOT = Path(__file__).resolve().parents[5]
COMPOSANT = ROOT / "packages" / "secubox-auth" / "composants" / "users"
PAGE = COMPOSANT / "www" / "users" / "index.html"
USERSCTL = COMPOSANT / "sbin" / "usersctl"
CHOISI = PasswordHasher().hash("une phrase longue et choisie")


def compte(nom, role="viewer", **k):
    return {"username": nom, "email": None, "role": role, "enabled": True, "password_hash": CHOISI,
            "must_change_password": False, "totp": None, "google": None, "services": [],
            "created": "2026-09-01T00:00:00+00:00", "last_login": None, **k}


@pytest.fixture
def box(tmp_path, monkeypatch):
    users = tmp_path / "users.json"
    users.write_text(json.dumps({"version": 2, "groups": [], "users": [
        compte("chef", role="admin"), compte("bob"), compte("adjoint", role="admin"),
        compte("double", role="operator", roles=["admin", "user"])]}))
    monkeypatch.setenv("USERS_FILE", str(users))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("SECUBOX_CONF", str(tmp_path / "secubox.conf"))
    monkeypatch.setenv("SECUBOX_AUTH_SESSIONS", str(tmp_path / "sessions.json"))
    from secubox_core import config as sbx_config
    monkeypatch.setattr(sbx_config, "_CONF_PATHS", [])
    monkeypatch.setattr(sbx_config, "_CONFIG", None)
    import api.main as m
    importlib.reload(m)
    from fastapi.testclient import TestClient
    sujet = {"sub": "chef"}
    m.app.dependency_overrides[m.require_jwt] = lambda: sujet
    m.app.dependency_overrides[m.require_session] = lambda: sujet
    monkeypatch.setattr(m, "user_has_permission", lambda *_a, **_k: True)
    monkeypatch.setattr(m, "est_admin_reel", lambda _p: True)
    revoques = []
    monkeypatch.setattr(m._engine, "revoke_sessions", lambda u: revoques.append(u) or 0)

    class B:
        pass
    b = B()
    b.c, b.m, b.e, b.revoques, b.users = TestClient(m.app), m, m._engine, revoques, users
    b.u = lambda nom: next(x for x in json.loads(users.read_text())["users"] if x["username"] == nom)
    b.audit = lambda: [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    return b


# --- moteur ---

def test_moteur_promouvoir_audite(box):
    assert box.e.changer_role("bob", "operator", par="chef") is True
    assert box.u("bob")["role"] == "operator"
    a = box.audit()[-1]
    assert a["evenement"] == "role_change" and a["compte"] == "bob"
    assert a["ancien"] == "viewer" and a["nouveau"] == "operator" and a["par"] == "chef"
    assert box.revoques == []


def test_moteur_meme_role_sans_effet(box):
    assert box.e.changer_role("bob", "viewer") is False


def test_moteur_refuse_role_inconnu(box):
    with pytest.raises(box.m._engine_mod.EngineError):
        box.e.changer_role("bob", "root")
    assert box.u("bob")["role"] == "viewer"


def test_moteur_refuse_compte_inconnu(box):
    with pytest.raises(box.m._engine_mod.EngineError):
        box.e.changer_role("personne", "viewer")


def test_moteur_retrogradation_revoque(box):
    assert box.e.changer_role("adjoint", "viewer", par="chef") is True
    assert box.u("adjoint")["role"] == "viewer" and box.revoques == ["adjoint"]


def test_moteur_refuse_dernier_admin(box):
    box.e.changer_role("adjoint", "viewer")
    with pytest.raises(box.m._engine_mod.EngineError):
        box.e.changer_role("chef", "operator")
    assert box.u("chef")["role"] == "admin"


def test_moteur_admin_par_roles_retrograde(box):
    """Relecture #4737 : role=operator + roles=["admin"] reste admin ; le quitter retire « admin » de roles."""
    assert box.e.changer_role("double", "viewer", par="chef") is True
    u = box.u("double")
    assert u["role"] == "viewer" and "admin" not in u["roles"] and "user" in u["roles"]
    assert box.revoques == ["double"] and box.audit()[-1]["ancien_admin"] is True


def test_moteur_erreurs_typees(box):
    E = box.m._engine_mod
    with pytest.raises(E.RoleInconnu):
        box.e.changer_role("bob", "root")
    with pytest.raises(E.CompteInconnu):
        box.e.changer_role("personne", "viewer")
    box.e.changer_role("adjoint", "viewer")
    box.e.changer_role("double", "viewer")
    with pytest.raises(E.DernierAdmin):
        box.e.changer_role("chef", "viewer")


def test_moteur_echec_ecriture_audite(box, monkeypatch):
    def casse(_doc):
        raise OSError("disque plein")
    monkeypatch.setattr(box.e, "_save", casse)
    with pytest.raises(OSError):
        box.e.changer_role("bob", "operator")
    assert box.audit()[-1]["evenement"] == "role_change_echec"


# --- API ---

def test_api_exige_admin_reel(box, monkeypatch):
    monkeypatch.setattr(box.m, "est_admin_reel", lambda _p: False)
    assert box.c.put("/user/bob/role", json={"role": "operator"}).status_code == 403
    assert box.u("bob")["role"] == "viewer"


def test_api_change_role(box):
    r = box.c.put("/user/bob/role", json={"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin" and box.u("bob")["role"] == "admin"


def test_api_codes_refus(box):
    assert box.c.put("/user/bob/role", json={"role": "root"}).status_code == 400
    assert box.c.put("/user/personne/role", json={"role": "viewer"}).status_code == 404
    assert box.c.put("/user/chef/role", json={"role": "viewer"}).status_code == 409   # soi-même
    doc = json.loads(box.users.read_text())                    # adjoint : admin sans mot de passe, non configuré
    next(x for x in doc["users"] if x["username"] == "adjoint")["password_hash"] = None
    box.users.write_text(json.dumps(doc))
    box.m.app.dependency_overrides[box.m.require_session] = lambda: {"sub": "adjoint"}
    assert box.c.put("/user/chef/role", json={"role": "viewer"}).status_code == 409   # dernier admin
    assert box.u("chef")["role"] == "admin"


# --- usersctl ---

def test_usersctl_set_role(box):
    env = {"PATH": os.environ["PATH"], "USERS_FILE": str(box.users),
           "SECUBOX_AUDIT_LOG": os.environ["SECUBOX_AUDIT_LOG"],
           "PYTHONPATH": str(ROOT / "common") + ":" + str(COMPOSANT)}
    r = subprocess.run([sys.executable, str(USERSCTL), "set-role", "bob", "operator"],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert box.u("bob")["role"] == "operator"
    r = subprocess.run([sys.executable, str(USERSCTL), "set-role", "bob", "root"],
                       env=env, capture_output=True, text=True)
    assert r.returncode != 0
    r = subprocess.run([sys.executable, str(USERSCTL), "set-role", "adjoint", "viewer"],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "NOT revoked" in r.stdout


# --- page ---

def test_page_porte_le_choix_du_role():
    html = PAGE.read_text()
    assert 'id="eRole"' in html and "/role'" in html
