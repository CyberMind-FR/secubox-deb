# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Lot G2a (#4402) : messages de l'API auth traduits ; `detail` jamais modifié, `code` + `message` ajoutés."""
import json
import re
from pathlib import Path

import pytest

from test_otp_reseau import MDP, env  # noqa: F401 — banc partagé

API = Path(__file__).resolve().parents[1] / "api"


def test_detail_intact_message_allemand(env):  # noqa: F811
    c, _ = env
    r = c.get("/langue", headers={"Authorization": "Bearer pas.un.jeton", "X-SBX-Lang": "de-DE"})
    assert r.status_code == 401
    assert r.json() == {"detail": "Token invalide ou expiré", "code": "auth.jeton_invalide",
                        "message": "Ungültiges oder abgelaufenes Token"}
    fr = c.get("/langue", headers={"Authorization": "Bearer pas.un.jeton"}).json()
    assert fr["detail"] == fr["message"] == "Token invalide ou expiré"


def test_identifiants_incorrects_traduits(env):  # noqa: F811
    c, _ = env
    r = c.post("/login", json={"username": "gandalf", "password": "faux"},
               headers={"X-SecuBox-LAN": "1", "Accept-Language": "it-IT,it;q=0.9"})
    assert r.status_code == 401 and r.json()["detail"] == "Identifiants incorrects"
    assert r.json()["message"] == "Credenziali errate"


def test_profil_l_emporte_sur_l_entete(env):  # noqa: F811
    c, _ = env
    r = c.post("/login", json={"username": "gandalf", "password": MDP}, headers={"X-SecuBox-LAN": "1"})
    h = {"Authorization": "Bearer " + r.json()["access_token"]}
    assert c.post("/langue", json={"langue": "es-ES"}, headers=h).status_code == 200
    r = c.post("/langue", json={"langue": "xx"}, headers=dict(h, **{"X-SBX-Lang": "de-DE"}))
    assert r.status_code == 400 and r.json()["detail"] == "Langue non prise en charge"
    assert r.json()["code"] == "auth.langue_non_prise" and r.json()["message"] == "Idioma no admitido"


def test_table_ne_reference_que_des_details_emis():
    from api.main import DETAILS_AUTH
    src = (API / "main.py").read_text(encoding="utf-8")
    for detail in DETAILS_AUTH:
        assert re.search(r'detail="' + re.escape(detail) + '"', src), detail


@pytest.mark.parametrize("langue", ["en-US", "de-DE", "es-ES", "it-IT"])
def test_catalogues_complets(langue):
    from api.main import DETAILS_AUTH
    d = json.loads((API / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))
    assert set(DETAILS_AUTH.values()) <= set(d)
