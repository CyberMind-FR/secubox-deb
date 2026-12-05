# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Langue mémorisée dans le profil de l'utilisateur connecté (#4337) : garde, liste blanche, persistance, audit."""
import json

import pytest

from test_otp_reseau import MDP, env  # noqa: F401 — banc partagé


@pytest.fixture
def banc(env, monkeypatch, tmp_path):  # noqa: F811
    c, tmp = env
    audit = tmp_path / "audit-secubox.log"
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(audit))
    r = c.post("/login", json={"username": "gandalf", "password": MDP}, headers={"X-SecuBox-LAN": "1"})
    assert r.status_code == 200
    return c, tmp, audit, {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.mark.parametrize("prefixe", ["", "/auth"])
def test_sans_session_401(env, prefixe):  # noqa: F811
    c, _ = env
    assert c.get(prefixe + "/langue").status_code == 401
    assert c.post(prefixe + "/langue", json={"langue": "en-US"}).status_code == 401


def test_jeton_invalide_401(env):  # noqa: F811
    c, _ = env
    h = {"Authorization": "Bearer pas.un.jeton"}
    assert c.get("/langue", headers=h).status_code == 401
    assert c.post("/langue", json={"langue": "en-US"}, headers=h).status_code == 401


def test_vide_puis_persiste(banc):
    c, tmp, audit, h = banc
    assert c.get("/langue", headers=h).json()["langue"] is None
    r = c.post("/langue", json={"langue": "de-DE"}, headers=h)
    assert r.status_code == 200 and r.json() == {"langue": "de-DE"}
    assert c.get("/auth/langue", headers=h).json()["langue"] == "de-DE"
    assert json.loads((tmp / "langues.json").read_text()) == {"gandalf": "de-DE"}
    assert (tmp / "langues.json").stat().st_mode & 0o777 == 0o640
    ligne = json.loads(audit.read_text().strip().splitlines()[-1])
    assert ligne["evenement"] == "langue_changee" and ligne["compte"] == "gandalf"
    assert ligne["avant"] is None and ligne["apres"] == "de-DE"


def test_meme_langue_pas_de_nouvelle_ligne(banc):
    c, _, audit, h = banc
    c.post("/langue", json={"langue": "it-IT"}, headers=h)
    c.post("/langue", json={"langue": "it-IT"}, headers=h)
    assert len(audit.read_text().strip().splitlines()) == 1


@pytest.mark.parametrize("valeur", ["fr", "en", "EN-US", "en_US", "pt-BR", "", "../x", "de-DE\n", 3, None])
def test_liste_blanche(banc, valeur):
    c, tmp, audit, h = banc
    r = c.post("/langue", json={"langue": valeur}, headers=h)
    assert r.status_code in (400, 422)
    assert not (tmp / "langues.json").exists() and not audit.exists()


def test_champ_inconnu_refuse(banc):
    c, _, _, h = banc
    assert c.post("/langue", json={"langue": "en-US", "compte": "autre"}, headers=h).status_code == 422


@pytest.mark.parametrize("code", ["fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT"])
def test_six_langues_admises(banc, code):
    c, _, _, h = banc
    assert c.post("/langue", json={"langue": code}, headers=h).status_code == 200
    assert c.get("/langue", headers=h).json()["langue"] == code


def test_fichier_corrompu_repart_vide(banc):
    c, tmp, _, h = banc
    (tmp / "langues.json").write_text("{pas du json")
    assert c.get("/langue", headers=h).json()["langue"] is None
    assert c.post("/langue", json={"langue": "es-ES"}, headers=h).status_code == 200
    assert json.loads((tmp / "langues.json").read_text()) == {"gandalf": "es-ES"}


def test_entrees_etrangeres_ignorees(banc):
    c, tmp, _, h = banc
    (tmp / "langues.json").write_text(json.dumps({"gandalf": "xx-XX", "autre": "en-GB", "../x": "en-US"}))
    assert c.get("/langue", headers=h).json()["langue"] is None
    c.post("/langue", json={"langue": "en-US"}, headers=h)
    assert json.loads((tmp / "langues.json").read_text()) == {"autre": "en-GB", "gandalf": "en-US"}


def test_registre_plein_503(banc, monkeypatch):
    from api import langue
    c, tmp, _, h = banc
    (tmp / "langues.json").write_text(json.dumps({"a": "en-US"}))
    monkeypatch.setattr(langue, "MAX_COMPTES", 1)
    assert c.post("/langue", json={"langue": "en-US"}, headers=h).status_code == 503
