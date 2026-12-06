# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Langue par défaut de la box (#4386) : lecture anonyme minimale, écriture administrateur, liste blanche, audit."""
import json
import tomllib

import pytest

from test_otp_reseau import MDP, env  # noqa: F401 — banc partagé


@pytest.fixture
def banc(env, monkeypatch, tmp_path):  # noqa: F811
    c, _ = env
    audit = tmp_path / "audit-secubox.log"
    dossier = tmp_path / "etc-langue"
    dossier.mkdir()
    fichier = dossier / "defaut.toml"
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(audit))
    monkeypatch.setenv("SECUBOX_LANGUE_DEFAUT", str(fichier))

    def jeton(nom):
        r = c.post("/login", json={"username": nom, "password": MDP}, headers={"X-SecuBox-LAN": "1"})
        assert r.status_code == 200
        return {"Authorization": "Bearer " + r.json()["access_token"]}
    return c, fichier, audit, jeton


@pytest.mark.parametrize("prefixe", ["", "/auth"])
def test_lecture_anonyme_minimale(banc, prefixe):
    c, _, _, _ = banc
    r = c.get(prefixe + "/langue/defaut")
    assert r.status_code == 200
    assert r.json() == {"langue": None, "langues": ["fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT"]}


@pytest.mark.parametrize("prefixe", ["", "/auth"])
def test_ecriture_sans_jeton_401(banc, prefixe):
    c, fichier, audit, _ = banc
    assert c.post(prefixe + "/langue/defaut", json={"langue": "en-US"}).status_code == 401
    h = {"Authorization": "Bearer pas.un.jeton"}
    assert c.post(prefixe + "/langue/defaut", json={"langue": "en-US"}, headers=h).status_code == 401
    assert not fichier.exists() and not audit.exists()


def test_usager_non_admin_403(banc):
    c, fichier, audit, jeton = banc
    assert c.post("/langue/defaut", json={"langue": "en-US"}, headers=jeton("lecteur")).status_code == 403
    assert not fichier.exists() and not audit.exists()


def test_admin_ecrit_persiste_audite(banc):
    c, fichier, audit, jeton = banc
    h = jeton("gandalf")
    r = c.post("/auth/langue/defaut", json={"langue": "de-DE"}, headers=h)
    assert r.status_code == 200 and r.json() == {"langue": "de-DE"}
    assert tomllib.loads(fichier.read_text())["defaut"] == "de-DE"
    assert fichier.stat().st_mode & 0o777 == 0o640
    assert c.get("/langue/defaut").json()["langue"] == "de-DE"
    ligne = json.loads(audit.read_text().strip().splitlines()[-1])
    assert ligne["evenement"] == "langue_defaut_changee" and ligne["compte"] == "gandalf"
    assert ligne["avant"] is None and ligne["apres"] == "de-DE"
    # Même valeur : rien de plus au journal.
    c.post("/langue/defaut", json={"langue": "de-DE"}, headers=h)
    assert len(audit.read_text().strip().splitlines()) == 1
    # null efface le défaut : le navigateur décide de nouveau.
    assert c.post("/langue/defaut", json={"langue": None}, headers=h).status_code == 200
    assert not fichier.exists() and c.get("/langue/defaut").json()["langue"] is None
    assert json.loads(audit.read_text().strip().splitlines()[-1])["apres"] is None


@pytest.mark.parametrize("valeur", ["fr", "en", "EN-US", "en_US", "pt-BR", "", "../x", "de-DE\n", 'x"\n', 3])
def test_liste_blanche(banc, valeur):
    c, fichier, audit, jeton = banc
    r = c.post("/langue/defaut", json={"langue": valeur}, headers=jeton("gandalf"))
    assert r.status_code in (400, 422)
    assert not fichier.exists() and not audit.exists()


def test_champ_inconnu_et_corps_vide_refuses(banc):
    c, _, _, jeton = banc
    h = jeton("gandalf")
    assert c.post("/langue/defaut", json={"langue": "en-US", "x": 1}, headers=h).status_code == 422
    assert c.post("/langue/defaut", json={}, headers=h).status_code == 422


def test_fichier_hors_liste_ou_corrompu_ignore(banc):
    c, fichier, _, _ = banc
    fichier.write_text('defaut = "xx-XX"\n')
    assert c.get("/langue/defaut").json()["langue"] is None
    fichier.write_text("pas = du toml [")
    assert c.get("/langue/defaut").json()["langue"] is None


def test_audit_indisponible_rien_ne_change(banc, monkeypatch, tmp_path):
    c, fichier, _, jeton = banc
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "absent" / "audit.log"))
    assert c.post("/langue/defaut", json={"langue": "it-IT"}, headers=jeton("gandalf")).status_code == 503
    assert not fichier.exists()


def test_ecriture_impossible_dementie_au_journal(banc, monkeypatch):
    from api import langue
    c, fichier, audit, jeton = banc

    def refus(_):
        raise PermissionError("lecture seule")
    monkeypatch.setattr(langue, "ecrire_defaut", refus)
    assert c.post("/langue/defaut", json={"langue": "es-ES"}, headers=jeton("gandalf")).status_code == 503
    lignes = [json.loads(x) for x in audit.read_text().strip().splitlines()]
    assert [x["evenement"] for x in lignes] == ["langue_defaut_changee", "langue_defaut_echec"]
    assert not fichier.exists()
