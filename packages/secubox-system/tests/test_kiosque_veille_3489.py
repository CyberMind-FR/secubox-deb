# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#3489 — veille du kiosque depuis le System Hub : route gardée require_jwt, corps borné, appel de l'unité root, statut."""
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

PAQUETS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PAQUETS.parent / "common"))


def charge_api():
    import importlib.util
    spec = importlib.util.spec_from_file_location("api_systeme_3489", PAQUETS / "secubox-system" / "api" / "main.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Res:
    def __init__(self, out="", rc=0, err=""):
        self.stdout, self.stderr, self.returncode = out, err, rc


API = charge_api()


def _route():
    # Routeur du module, pas app.routes : FastAPI ≥ 0.141 y garde les routeurs inclus en bloc (_IncludedRouter, #4235).
    return next(r for r in API.router.routes if str(getattr(r, "path", "")).endswith("/kiosk/veille"))


def test_route_post_gardee_par_require_jwt():
    r = _route()
    assert r.methods == {"POST"}
    assert any(d.call is API.require_jwt for d in r.dependant.dependencies)


@pytest.mark.parametrize("corps", [
    {"actif": "oui", "ecran_min": 5, "arret_min": 30}, {"actif": True, "ecran_min": 0, "arret_min": 30},
    {"actif": True, "ecran_min": 5, "arret_min": 1441}, {"actif": True, "ecran_min": "5", "arret_min": 30},
    {"actif": True, "ecran_min": 5.5, "arret_min": 30}, {"actif": True, "ecran_min": 5, "arret_min": 30, "x": 1},
])
def test_corps_borne(corps):
    with pytest.raises(ValidationError):
        API.KioskVeille(**corps)


def test_ecran_superieur_a_arret_refuse():
    import asyncio
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        asyncio.run(API.kiosk_veille_endpoint(API.KioskVeille(actif=True, ecran_min=30, arret_min=10), user={}))


def test_kiosk_veille_passe_par_l_unite_root(monkeypatch, tmp_path):
    from secubox_core import kiosk
    appels = []
    (tmp_path / "script").write_text("#!/bin/sh\n")
    monkeypatch.setattr(kiosk, "KIOSK_SETUP_SCRIPT", tmp_path / "script")
    monkeypatch.setattr(kiosk.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(kiosk.subprocess, "run", lambda cmd, **k: appels.append(cmd) or Res("", 0, ""))
    assert kiosk.kiosk_veille(True, 5, 30)["success"] is True
    assert kiosk.kiosk_veille(False, 5, 30)["success"] is True
    assert appels == [["systemctl", "start", "--wait", "secubox-kiosk-setup@veille-on-5-30.service"],
                      ["systemctl", "start", "--wait", "secubox-kiosk-setup@veille-off.service"]]
    assert kiosk.kiosk_veille(True, 30, 5)["success"] is False and len(appels) == 2


def test_statut_veille_absent_invalide_actif(monkeypatch, tmp_path):
    from secubox_core import kiosk
    monkeypatch.setattr(kiosk, "KIOSK_TOML", tmp_path / "absent.toml")
    monkeypatch.setattr(kiosk, "KIOSK_VEILLE_ETAT", tmp_path / "etat.json")
    assert kiosk.veille_status() == {"actif": False, "ecran_min": 5, "arret_min": 30, "etat": "inactif"}
    t = tmp_path / "k.toml"
    t.write_text("[veille]\nactif = true\necran_min = 40\narret_min = 30\n")
    monkeypatch.setattr(kiosk, "KIOSK_TOML", t)
    assert kiosk.veille_status()["actif"] is False
    t.write_text("[veille]\nactif = true\necran_min = 3\narret_min = 20\n")
    (tmp_path / "etat.json").write_text('{"etat": "veille"}')
    assert kiosk.veille_status() == {"actif": True, "ecran_min": 3, "arret_min": 20, "etat": "veille"}


def test_page_reglage_dans_le_panneau_kiosque():
    page = (PAQUETS / "secubox-system" / "www" / "system" / "index.html").read_text()
    for i in ('id="veilleActif"', 'id="veilleEcran"', 'id="veilleArret"', "'/kiosk/veille'", "Veille automatique"):
        assert i in page, i
    assert "reconnexion" not in page.lower()
