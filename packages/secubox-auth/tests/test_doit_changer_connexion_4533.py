# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4533 : la connexion respecte « doit changer le mot de passe » ; un mot de passe vide n'ouvre jamais de session."""
import importlib
import json
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

PROVISOIRE = "provisoire-tres-long-42"
NOUVEAU = "une autre phrase longue et choisie"


def _compte(nom, mdp, a_changer, role="viewer"):
    return {"username": nom, "email": None, "role": role, "enabled": True,
            "password_hash": PasswordHasher().hash(mdp) if mdp else None,
            "must_change_password": a_changer, "totp": None, "google": None, "services": [],
            "created": "2026-09-01T00:00:00+00:00", "last_login": None}


@pytest.fixture
def c(tmp_path: Path, monkeypatch):
    """Box configurée : « chef » a choisi son mot de passe ; « bob » est à changer ; « vide » n'a pas de mot de passe."""
    users = tmp_path / "users.json"
    users.write_text(json.dumps({"version": 2, "groups": [], "admin_configure_le": "2026-09-01T00:00:00+00:00", "users": [
        _compte("chef", "une phrase longue et choisie", False, "admin"), _compte("bob", PROVISOIRE, True),
        _compte("vide", None, True), _compte("vide2", None, False)]}))
    (tmp_path / "sessions.json").write_text("[]")
    (tmp_path / "totp-pending.json").write_text("{}")
    for k, v in {"USERS_FILE": users, "SECUBOX_AUTH_DATA_DIR": tmp_path,
                 "SECUBOX_AUTH_SESSIONS": tmp_path / "sessions.json",
                 "SECUBOX_AUTH_AUDIT": tmp_path / "audit.log",
                 "SECUBOX_AUTH_TOTP_PENDING": tmp_path / "totp-pending.json",
                 "SECUBOX_AUTH_DELEGUES": tmp_path / "delegues.json", "SECUBOX_CONF": tmp_path / "secubox.conf",
                 "SECUBOX_AUTH_REGLAGES": tmp_path / "reglages.json",
                 "SECUBOX_USERS_JSON": users, "SECUBOX_AUDIT_LOG": tmp_path / "audit-secubox.log"}.items():
        monkeypatch.setenv(k, str(v))
    monkeypatch.setenv("SECUBOX_JWT_SECRET", "test-secret-de-trente-deux-octets!!")
    from secubox_core import config as sbx_config, user_store
    monkeypatch.setattr(sbx_config, "_CONF_PATHS", [])
    monkeypatch.setattr(sbx_config, "_CONFIG", None)
    monkeypatch.setattr(user_store, "USERS_PATH", users)
    from api import main as auth_main
    importlib.reload(auth_main)
    return TestClient(auth_main.app)


def _login(c, nom, mdp, lan="1"):
    return c.post("/login", json={"username": nom, "password": mdp}, headers={"X-SecuBox-LAN": lan})


def _u(tmp_path, nom):
    return next(u for u in json.loads((tmp_path / "users.json").read_text())["users"] if u["username"] == nom)


def test_a_changer_le_bon_mot_de_passe_n_ouvre_que_le_changement(c):
    r = _login(c, "bob", PROVISOIRE)
    assert r.status_code == 200 and r.json().get("setup_required") is True
    assert "access_token" not in r.json() and "sbx_session" not in r.headers.get("set-cookie", "")


def test_a_changer_un_mauvais_mot_de_passe_reste_un_401(c):
    r = _login(c, "bob", "pas-le-bon-mot-de-passe")
    assert r.status_code == 401 and "setup_token" not in r.text


def test_le_jeton_de_changement_n_ouvre_aucune_autre_route(c):
    jeton = _login(c, "bob", PROVISOIRE).json()["setup_token"]
    h = {"Authorization": "Bearer " + jeton}
    assert c.get("/langue", headers=h).status_code in (401, 403)
    assert c.get("/mot-de-passe-defaut", headers=h).status_code in (401, 403)


def test_apres_le_changement_la_session_normale_et_le_drapeau_retombe(c, tmp_path):
    jeton = _login(c, "bob", PROVISOIRE).json()["setup_token"]
    r = c.post("/set-password", json={"new_password": NOUVEAU}, headers={"Authorization": "Bearer " + jeton})
    assert r.status_code == 200
    assert _u(tmp_path, "bob")["must_change_password"] is False
    assert _login(c, "bob", PROVISOIRE).status_code == 401
    r = _login(c, "bob", NOUVEAU).json()
    assert "access_token" in r and "setup_token" not in r


@pytest.mark.parametrize("nom", ["vide", "vide2"])
@pytest.mark.parametrize("mdp", ["", "nimporte-quel-mot-de-passe"])
@pytest.mark.parametrize("lan", ["1", "0"])
def test_mot_de_passe_vide_jamais_de_session(c, nom, mdp, lan):
    r, inconnu = _login(c, nom, mdp, lan), _login(c, "inconnu", mdp, lan)
    assert r.status_code == inconnu.status_code == 401 and r.json() == inconnu.json()
    assert "access_token" not in r.text and "setup_token" not in r.text
