# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Liste et révocation des sessions d'administration (#4547)."""
import json

from test_otp_reseau import MDP, env  # noqa: F401 — banc partagé

from api import sessions_admin as sa

FF = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


def _entete(tok):
    return {"Authorization": "Bearer " + tok, "X-SecuBox-LAN": "1"}


def _ouvrir(c, nom="gandalf"):
    r = c.post("/login", json={"username": nom, "password": MDP},
               headers={"X-SecuBox-LAN": "1", "User-Agent": FF})
    return r.json()["access_token"]


def test_appareil_abrege():
    assert sa.appareil(FF) == "Firefox 133 · Linux"
    assert sa.appareil("curl/8.5.0") == "curl 8.5.0"
    assert sa.appareil("") == ""
    assert len(sa.appareil("x" * 500)) <= 40


def test_liste_sans_secret_ni_identifiant_complet(env):  # noqa: F811
    c, tmp = env
    tok = _ouvrir(c)
    r = c.get("/sessions", headers=_entete(tok))
    assert r.status_code == 200
    corps = r.text
    ligne = json.loads((tmp / "sessions.json").read_text())[0]
    assert ligne["id"] not in corps and tok not in corps
    s = r.json()["sessions"][0]
    assert s["ref"] == ligne["id"][:8] and s["appareil"] == "Firefox 133 · Linux"
    assert s["courante"] is True and s["otp"] is False and "id" not in s


def test_liste_exige_jwt(env):  # noqa: F811
    c, _ = env
    assert c.get("/sessions", headers={"X-SecuBox-LAN": "1"}).status_code in (401, 403)
    assert c.post("/sessions/abcdef01/revoquer", headers={"X-SecuBox-LAN": "1"}).status_code in (401, 403)


def test_revoquer_coupe_et_audite(env, monkeypatch):  # noqa: F811
    c, tmp = env
    from secubox_core import comptes_admin
    journal = tmp / "securite.log"
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(journal))
    t1, t2 = _ouvrir(c), _ouvrir(c)
    rangees = json.loads((tmp / "sessions.json").read_text())
    cible = rangees[1]["id"]
    r = c.post(f"/sessions/{cible[:8]}/revoquer", headers=_entete(t1))
    assert r.status_code == 200 and r.json()["revoked"] == cible[:8] and r.json()["audit"] is True
    restantes = [s["id"] for s in json.loads((tmp / "sessions.json").read_text())]
    assert cible not in restantes and len(restantes) == 1
    # La session révoquée ne passe plus la garde.
    assert c.get("/sessions", headers=_entete(t2)).status_code == 401
    ligne = json.loads(journal.read_text().splitlines()[-1])
    assert ligne["evenement"] == "session_revoquee" and ligne["session"] == cible[:8]
    assert cible not in journal.read_text()
    assert "session_revoquee" in (tmp / "audit.log").read_text()


def test_revoquer_inconnue_ou_malformee(env):  # noqa: F811
    c, _ = env
    t = _ouvrir(c)
    assert c.post("/sessions/00000000/revoquer", headers=_entete(t)).status_code == 404
    assert c.post("/sessions/ab/revoquer", headers=_entete(t)).status_code == 404       # trop court : jamais de préfixe large
    assert c.post("/sessions/ZZZZZZZZ/revoquer", headers=_entete(t)).status_code == 404


def test_otp_enregistre_a_l_ouverture(env):  # noqa: F811
    c, tmp = env
    _ouvrir(c, "neuf")
    assert json.loads((tmp / "sessions.json").read_text())[0].get("otp", "").startswith(("facultatif", "désactivé"))
