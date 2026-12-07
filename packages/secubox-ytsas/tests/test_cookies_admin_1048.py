# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#1048 — le dépôt des cookies YouTube est un geste d'administration.

Sans le jeton de garde d'administration (posé par nginx après /auth/verify?exige=admin), POST /cookies rend 401 et le coffre
n'est pas touché ; l'état public ne dit que la présence ; le vhost public ne sert pas la route de dépôt."""
import os
import pathlib
import re
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("YTSAS_DOWNLOAD_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "lxc" / "app"))
import main  # noqa: E402

PKG = pathlib.Path(__file__).resolve().parent.parent
ROUTES = (PKG / "nginx" / "ytsas-routes.conf").read_text(encoding="utf-8")
PUBLIC = (PKG / "nginx" / "ytsas.conf").read_text(encoding="utf-8")

JETON = "b" * 64
AVEC_SESSION = (
    "# Netscape HTTP Cookie File\n"
    "#HttpOnly_.youtube.com\tTRUE\t/\tTRUE\t1800000000\t__Secure-1PSID\tAAAA\n"
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    garde = tmp_path / ".garde-admin"
    garde.write_text(JETON, encoding="utf-8")
    coffre = tmp_path / "cookies.txt"
    monkeypatch.setattr(main, "GARDE_ADMIN_PATH", str(garde))
    monkeypatch.setattr(main, "COOKIE_PATH", str(coffre))
    # un moteur neuf : d'autres tests remplacent main.engine par un factice
    monkeypatch.setattr(main, "engine", main.Engine(str(tmp_path), main.library, str(coffre)))
    return TestClient(main.app), coffre


def test_depot_sans_jeton_401_et_coffre_intact(client):
    c, coffre = client
    r = c.post("/api/v1/ytsas/cookies", content=AVEC_SESSION, headers={"Content-Type": "text/plain"})
    assert r.status_code == 401
    assert not coffre.exists()


def test_depot_jeton_faux_401(client):
    c, coffre = client
    r = c.post("/api/v1/ytsas/cookies", content=AVEC_SESSION, headers={"X-Sbx-Garde-Admin": "x" * 64})
    assert r.status_code == 401
    assert not coffre.exists()


def test_depot_sans_jeton_installe_ferme_par_defaut(client, monkeypatch, tmp_path):
    c, coffre = client
    monkeypatch.setattr(main, "GARDE_ADMIN_PATH", str(tmp_path / "absent"))
    r = c.post("/api/v1/ytsas/cookies", content=AVEC_SESSION, headers={"X-Sbx-Garde-Admin": JETON})
    assert r.status_code == 401
    assert not coffre.exists()


def test_depot_avec_jeton_admin_ecrit_le_coffre(client):
    c, coffre = client
    r = c.post("/api/v1/ytsas/cookies", content=AVEC_SESSION, headers={"X-Sbx-Garde-Admin": JETON})
    assert r.status_code == 200, r.text
    assert coffre.read_text() == AVEC_SESSION
    assert (coffre.stat().st_mode & 0o777) == 0o600


def test_etat_public_reduit_a_la_presence(client):
    c, _ = client
    assert c.get("/api/v1/ytsas/cookies/status").json() == {"present": False}
    complet = c.get("/api/v1/ytsas/cookies/status", headers={"X-Sbx-Garde-Admin": JETON}).json()
    assert set(complet) == {"present", "mtime", "stale"}


def test_nginx_admin_garde_le_depot():
    bloc = re.search(r"location = /api/v1/ytsas/cookies \{(.*?)\n\}", ROUTES, re.S).group(1)
    assert "auth_request /__sbx_ytsas_admin;" in bloc
    assert "limit_except POST" in bloc
    assert "secubox-ytsas-garde" in bloc
    lecture = re.search(r"location = /api/v1/ytsas/cookies/status \{(.*?)\n\}", ROUTES, re.S).group(1)
    assert "auth_request /__sbx_ytsas_lecture;" in lecture


def test_vhost_public_ne_sert_pas_le_depot():
    bloc = re.search(r"location \^~ /api/v1/ytsas/cookies \{(.*?)\n    \}", PUBLIC, re.S).group(1)
    assert "return 404;" in bloc
    assert "secubox-ytsas-garde" not in PUBLIC
