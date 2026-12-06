# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Bêta 3 (#4495) : page /dmz/ et messages de l'API secubox-dmz traduits. Français source, catalogues complets en
en-US, de-DE, es-ES, it-IT (en-GB → en-US), variables identiques, `detail` des erreurs jamais modifié."""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
DEPOT = PKG.parents[1]
COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
sys.path.insert(0, str(DEPOT / "common"))


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def _cat(dossier, langue):
    return json.loads((dossier / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("langue", COMPLETES)
def test_page_catalogue_complet(langue):
    page = (PKG / "www/dmz/index.html").read_text(encoding="utf-8")
    cles = _completude().cles_page(page)
    assert len(cles) > 150
    d, en = _cat(PKG / "www/dmz/i18n", langue), _cat(PKG / "www/dmz/i18n", "en-US")
    assert set(cles) <= set(d), set(cles) - set(d)
    assert set(d) == set(en)
    for k, v in d.items():
        assert isinstance(v, str) and v.strip(), k
        assert set(VAR.findall(v)) == set(VAR.findall(en[k])), k
        if cles.get(k):
            assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), k
    assert set(_cat(PKG / "www/dmz/i18n", "en-GB")) <= set(en)


def test_page_charge_le_mecanisme_commun():
    page = (PKG / "www/dmz/index.html").read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in page and 'charger("dmz")' in page


def test_identifiants_techniques_non_traduits():
    for langue in COMPLETES:
        d = _cat(PKG / "www/dmz/i18n", langue)
        assert "/etc/secubox/dmz-redirections.toml" in d["dmz.etat.titre"]
        assert "audit.log" in d["dmz.redir.fichier"]
        assert "inet secubox_dmz" in d["dmz.g.regles"]


@pytest.mark.parametrize("langue", COMPLETES)
def test_api_catalogue_complet(langue):
    from secubox_core.i18n import cles_utilisees
    cles = cles_utilisees([(PKG / "api/main.py").read_text(encoding="utf-8")])
    d = _cat(PKG / "api/i18n", langue)
    assert set(d) == set(cles)
    for k, fr in cles.items():
        assert set(VAR.findall(d[k])) == set(VAR.findall(fr)), k


def test_api_detail_intact_message_traduit(monkeypatch):
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    from test_page_4482 import _api
    main = _api()
    refus = subprocess.CompletedProcess([], 1, "", "[dmz] ERREUR : port 8444 déjà pris\n")
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: refus)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        c = TestClient(main.app)
        r = c.post("/modifier", json={"geste": "couper"}, headers={"X-SBX-Lang": "de-DE"})
        assert r.status_code == 400 and r.json() == {"detail": "id requis", "code": "dmz.id_requis",
                                                     "message": "id erforderlich"}
        r = c.post("/modifier", json={"geste": "couper", "id": "a"}, headers={"Accept-Language": "en-GB"})
        assert r.status_code == 409 and r.json()["detail"] == "port 8444 déjà pris"
        assert r.json()["message"] == "Refused by the controller: port 8444 déjà pris"
        fr = c.post("/modifier", json={"geste": "couper"}).json()
        assert fr["detail"] == fr["message"] == "id requis"
    finally:
        main.app.dependency_overrides.clear()
