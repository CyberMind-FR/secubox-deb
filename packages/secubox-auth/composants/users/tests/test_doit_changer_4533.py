# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4533 : « doit changer le mot de passe à la prochaine connexion » et mot de passe effacé, côté page Utilisateurs."""
import importlib
import json
from pathlib import Path

import pytest
from argon2 import PasswordHasher

ROOT = Path(__file__).resolve().parents[5]
PAGE = ROOT / "packages" / "secubox-auth" / "composants" / "users" / "www" / "users" / "index.html"
CHOISI = PasswordHasher().hash("une phrase longue et choisie")


def compte(nom, h=CHOISI, role="viewer", **k):
    return {"username": nom, "email": None, "role": role, "enabled": True, "password_hash": h,
            "must_change_password": h is None, "totp": None, "google": None, "services": [],
            "created": "2026-09-01T00:00:00+00:00", "last_login": None, **k}


@pytest.fixture
def box(tmp_path, monkeypatch):
    users = tmp_path / "users.json"
    users.write_text(json.dumps({"version": 2, "groups": [], "users": [
        compte("chef", role="admin"), compte("bob"), compte("vide", None),
        compte("adjoint", role="admin", must_change_password=True)]}))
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
    m.app.dependency_overrides[m.require_session] = lambda: sujet
    monkeypatch.setattr(m, "user_has_permission", lambda *_a, **_k: True)
    revoques = []
    monkeypatch.setattr(m._engine, "revoke_sessions", lambda u: revoques.append(u) or 0)

    class B:
        pass
    b = B()
    b.c, b.m, b.sujet, b.revoques, b.tmp = TestClient(m.app), m, sujet, revoques, tmp_path
    b.u = lambda nom: next(x for x in json.loads(users.read_text())["users"] if x["username"] == nom)
    b.audit = lambda: [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    return b


def test_creation_a_changer_par_defaut(box, monkeypatch):
    monkeypatch.setattr(box.m._cs, "conf", lambda: {"services_par_defaut": []})
    r = box.c.post("/user", json={"username": "alice", "email": "a@x.org", "password": "GoodPass!42xyz", "forcer": False})
    assert r.status_code == 200 and box.u("alice")["must_change_password"] is True
    assert box.audit()[-1]["evenement"] == "compte_cree" and box.audit()[-1]["doit_changer"] is True


def test_creation_sans_changement_si_decoche(box):
    r = box.c.post("/user", json={"username": "alice", "email": "a@x.org", "password": "GoodPass!42xyz",
                                  "forcer": False, "doit_changer": False})
    assert r.status_code == 200 and box.u("alice")["must_change_password"] is False


def test_creation_sans_mot_de_passe_reste_a_changer(box):
    box.c.post("/user", json={"username": "alice", "email": "a@x.org", "password": "", "forcer": False, "doit_changer": False})
    assert box.u("alice")["must_change_password"] is True and box.u("alice")["password_hash"] is None


def test_lever_le_drapeau_audite_et_revoque(box):
    r = box.c.put("/user/bob", json={"doit_changer": True})
    assert r.status_code == 200 and box.u("bob")["must_change_password"] is True
    a = box.audit()[-1]
    assert a["evenement"] == "mot_de_passe_a_changer_regle" and a["compte"] == "bob" and a["valeur"] is True
    assert a["par"] == "chef" and box.revoques == ["bob"]
    assert r.json()["user"]["must_change_password"] is True and "password_hash" not in r.json()["user"]


def test_baisser_le_drapeau(box):
    box.c.put("/user/bob", json={"doit_changer": True})
    assert box.c.put("/user/bob", json={"doit_changer": False}).status_code == 200
    assert box.u("bob")["must_change_password"] is False and box.audit()[-1]["valeur"] is False


def test_drapeau_inchange_rien_n_est_ecrit(box):
    box.c.put("/user/bob", json={"doit_changer": False})
    assert not (box.tmp / "audit.log").exists() and box.revoques == []


def test_sans_mot_de_passe_le_drapeau_reste_leve(box):
    assert box.c.put("/user/vide", json={"doit_changer": False}).status_code == 400
    assert box.u("vide")["must_change_password"] is True


def test_dernier_admin_configure_jamais_a_changer(box):
    box.sujet["sub"] = "adjoint"
    assert box.c.put("/user/chef", json={"doit_changer": True}).status_code == 400
    assert box.u("chef")["must_change_password"] is False


def test_effacer_est_un_geste_explicite_audite(box):
    r = box.c.put("/user/bob", json={"effacer_mdp": True})
    assert r.status_code == 200 and r.json()["user"]["mdp_defini"] is False
    u = box.u("bob")
    assert u["password_hash"] is None and u["must_change_password"] is True and box.revoques == ["bob"]
    assert box.audit()[-1]["evenement"] == "mot_de_passe_efface" and box.audit()[-1]["par"] == "chef"


def test_effacer_jamais_son_propre_compte_ni_le_dernier_admin(box):
    assert box.c.put("/user/chef", json={"effacer_mdp": True}).status_code == 400
    box.sujet["sub"] = "adjoint"
    assert box.c.put("/user/chef", json={"effacer_mdp": True}).status_code == 400
    assert box.u("chef")["password_hash"] == CHOISI


def test_mise_a_jour_sans_option_ne_touche_pas_le_mot_de_passe(box):
    box.c.put("/user/bob", json={"email": "b@x.org"})
    assert box.u("bob")["password_hash"] == CHOISI and box.u("bob")["must_change_password"] is False


def test_mot_de_passe_pose_par_un_admin_est_a_changer(box):
    assert box.c.post("/user/bob/password", json={"password": "GoodPass!42xyz"}).status_code == 200
    assert box.u("bob")["must_change_password"] is True and box.revoques == ["bob"]
    a = box.audit()[-1]
    assert a["evenement"] == "mot_de_passe_pose" and a["doit_changer"] is True and "GoodPass" not in json.dumps(a)


def test_mot_de_passe_pose_par_un_admin_sans_changement_si_demande(box):
    box.c.post("/user/bob/password", json={"password": "GoodPass!42xyz", "doit_changer": False})
    assert box.u("bob")["must_change_password"] is False


def test_son_propre_mot_de_passe_n_est_jamais_a_changer(box):
    box.sujet["sub"] = "bob"
    box.c.post("/user/bob/password", json={"password": "GoodPass!42xyz", "doit_changer": True})
    assert box.u("bob")["must_change_password"] is False


def test_mot_de_passe_vide_refuse(box):
    assert box.c.post("/user/bob/password", json={"password": ""}).status_code == 400
    assert box.u("bob")["password_hash"] == CHOISI


def test_page_options_et_badges():
    t = PAGE.read_text()
    assert 'id="nDoitChanger" checked' in t and 'id="eDoitChanger"' in t and 'id="eEffacer"' in t
    assert "doit_changer: $('nDoitChanger').checked" in t and "effacer_mdp = true" in t
    assert "vide = inchangé" in t                    # le champ vide garde son sens
    assert 'T("p.a_changer"' in t and 'T("p.sans_mdp"' in t
