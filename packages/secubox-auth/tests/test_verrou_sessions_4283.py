# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Verrou du registre des sessions créé par root (#4283).

gk6 : `sessions.json.verrou` appartenait à root ; le service (User=secubox) levait PermissionError à l'ouverture
avec O_CREAT, et la page affichait « Identifiants invalides » avec le bon mot de passe."""
import os

import pytest

from test_otp_reseau import MDP, env  # noqa: F401 — banc partagé

from secubox_core import sessions as reg


def _open_refuse_creat(vrai):
    """Reproduit gk6 : un verrou existant d'un autre propriétaire, refusé dès qu'O_CREAT est demandé."""
    def faux(chemin, drapeaux, *a, **k):
        if str(chemin).endswith(".verrou") and drapeaux & os.O_CREAT:
            raise PermissionError(13, "Permission denied", str(chemin))
        return vrai(chemin, drapeaux, *a, **k)
    return faux


def test_verrou_root_preexistant_login_ok(env, monkeypatch):  # noqa: F811
    c, tmp = env
    (tmp / "sessions.json.verrou").write_text("")
    monkeypatch.setattr(reg.os, "open", _open_refuse_creat(os.open))
    r = c.post("/login", json={"username": "gandalf", "password": MDP}, headers={"X-SecuBox-LAN": "1"})
    assert r.status_code == 200 and r.json().get("access_token")
    assert '"username": "gandalf"' in (tmp / "sessions.json").read_text()


def test_verrou_illisible_503_jamais_identifiants_invalides(env, monkeypatch):
    c, tmp = env
    (tmp / "sessions.json.verrou").write_text("")
    vrai = os.open

    def faux(chemin, drapeaux, *a, **k):
        if str(chemin).endswith("sessions.json.verrou"):
            raise PermissionError(13, "Permission denied", str(chemin))
        return vrai(chemin, drapeaux, *a, **k)
    monkeypatch.setattr(reg.os, "open", faux)
    r = c.post("/login", json={"username": "gandalf", "password": MDP}, headers={"X-SecuBox-LAN": "1"})
    assert r.status_code == 503
    assert "identifiants non en cause" in r.json()["detail"]
    # Un mauvais mot de passe reste un 401 : la panne n'est jugée qu'après la vérification.
    r = c.post("/login", json={"username": "gandalf", "password": "mauvais"}, headers={"X-SecuBox-LAN": "1"})
    assert r.status_code == 401


def test_creation_en_root_herite_du_proprietaire(tmp_path, monkeypatch):
    protege = tmp_path / "sessions.json"
    protege.write_text("[]")
    st = protege.stat()
    appels = []
    monkeypatch.setattr(reg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(reg.os, "fchown", lambda fd, u, g: appels.append((u, g)))
    fd = reg.ouvrir_verrou(str(protege) + ".verrou", protege)
    os.close(fd)
    assert appels == ([(st.st_uid, st.st_gid)] if (st.st_uid, st.st_gid) != (0, 0) else [])
    # Déjà présent : rouvert tel quel, sans O_CREAT ni changement de propriétaire.
    appels.clear()
    os.close(reg.ouvrir_verrou(str(protege) + ".verrou", protege))
    assert appels == []


def test_creation_en_root_sans_fichier_protege_prend_le_repertoire(tmp_path, monkeypatch):
    appels = []
    monkeypatch.setattr(reg.os, "geteuid", lambda: 0)
    monkeypatch.setattr(reg.os, "fchown", lambda fd, u, g: appels.append((u, g)))
    os.close(reg.ouvrir_verrou(tmp_path / "absent.json.verrou", tmp_path / "absent.json"))
    st = tmp_path.stat()
    assert appels == [(st.st_uid, st.st_gid)]


def test_non_root_ne_change_jamais_le_proprietaire(tmp_path, monkeypatch):
    monkeypatch.setattr(reg.os, "fchown", lambda *a: pytest.fail("fchown hors root"))
    monkeypatch.setattr(reg.os, "geteuid", lambda: 1000)
    os.close(reg.ouvrir_verrou(tmp_path / "x.verrou", tmp_path / "x"))
