# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Lot G1 (#4382) : traduction des textes d'API — langue de la requête, repli, `detail` jamais modifié."""
import json
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from secubox_core import i18n
from secubox_core.i18n import ErreurApi, Traducteur, installer_i18n, t

LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
CAT_COMMUN = Path(i18n.__file__).resolve().parent / "i18n"


@pytest.fixture(autouse=True)
def sans_profil(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_AUTH_LANGUES", str(tmp_path / "absent.json"))


@pytest.fixture
def catalogue(tmp_path):
    d = tmp_path / "i18n"
    d.mkdir()
    (d / "en-US.json").write_text(json.dumps({"vhost.inconnu": "Unknown vhost: {nom}", "etat": "Color"}))
    (d / "en-GB.json").write_text(json.dumps({"etat": "Colour"}))
    (d / "de-DE.json").write_text(json.dumps({"vhost.inconnu": "Unbekannter Vhost: {nom}"}))
    return d


def _app(catalogue):
    app = FastAPI()
    T = installer_i18n(app, catalogue, details={"Vhost absent": "vhost.inconnu"})
    tr = Traducteur(catalogue)

    @app.get("/erreur/{nom}")
    def erreur(nom: str):
        raise ErreurApi(404, "vhost.inconnu", "Vhost inconnu : {nom}", nom=nom)

    @app.get("/ancien")
    def ancien():
        raise HTTPException(404, "Vhost absent")

    @app.get("/brut")
    def brut():
        raise HTTPException(409, "Conflit sans clé")

    @app.get("/garde")
    def garde():
        raise HTTPException(401, "Token invalide ou expiré", headers={"WWW-Authenticate": "Bearer"})

    @app.get("/ok")
    def ok():
        return {"statut": "ok", "etat": tr("etat", "Couleur")}

    assert T is not None
    return TestClient(app)


@pytest.mark.parametrize("valeur,attendu", [
    ("de-DE", "de-DE"), ("de", "de-DE"), ("EN_gb", "en-GB"), ("en", "en-US"), ("en-AU", "en-US"),
    ("it-CH", "it-IT"), ("pt-BR", None), ("", None), (None, None), ("../../etc", None),
])
def test_normaliser(valeur, attendu):
    assert i18n.normaliser(valeur) == attendu


def test_accept_language_par_poids():
    assert i18n.depuis_accept_language("pt-BR,de;q=0.5,es;q=0.9") == "es-ES"
    assert i18n.depuis_accept_language("pt,zh") is None
    assert i18n.depuis_accept_language("de;q=0") is None


def test_priorite_entete_sur_accept_language():
    assert i18n.langue_des_entetes({"x-sbx-lang": "it-IT", "accept-language": "de"}) == "it-IT"
    assert i18n.langue_des_entetes({"x-sbx-lang": "klingon", "accept-language": "de"}) == "de-DE"
    assert i18n.langue_des_entetes({}) == "fr-FR"


def test_detail_intact_message_traduit(catalogue):
    c = _app(catalogue)
    r = c.get("/erreur/x", headers={"X-SBX-Lang": "de-DE"})
    assert r.status_code == 404
    assert r.json() == {"detail": "Vhost inconnu : x", "code": "vhost.inconnu", "message": "Unbekannter Vhost: x"}
    fr = c.get("/erreur/x").json()
    assert fr["detail"] == "Vhost inconnu : x" and fr["message"] == "Vhost inconnu : x"


def test_repli_en_gb_vers_en_us_puis_francais(catalogue):
    c = _app(catalogue)
    assert c.get("/erreur/y", headers={"X-SBX-Lang": "en-GB"}).json()["message"] == "Unknown vhost: y"
    assert c.get("/erreur/y", headers={"X-SBX-Lang": "es-ES"}).json()["message"] == "Vhost inconnu : y"
    assert c.get("/ok", headers={"X-SBX-Lang": "en-GB"}).json() == {"statut": "ok", "etat": "Colour"}
    assert c.get("/ok", headers={"Accept-Language": "en-US"}).json()["etat"] == "Color"


def test_detail_ancien_reconnu_sans_changer(catalogue):
    r = _app(catalogue).get("/ancien", headers={"X-SBX-Lang": "de-DE"})
    assert r.json()["detail"] == "Vhost absent" and r.json()["code"] == "vhost.inconnu"


def test_erreur_sans_cle_strictement_inchangee(catalogue):
    r = _app(catalogue).get("/brut", headers={"X-SBX-Lang": "de-DE"})
    assert r.status_code == 409 and r.json() == {"detail": "Conflit sans clé"}


def test_garde_commune_traduite_en_gardant_entetes(catalogue):
    r = _app(catalogue).get("/garde", headers={"X-SBX-Lang": "de-DE"})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert r.json() == {"detail": "Token invalide ou expiré", "code": "auth.jeton_invalide",
                        "message": "Ungültiges oder abgelaufenes Token"}


def test_t_hors_requete_rend_le_francais():
    assert t("inexistante", "Bonjour {n}", n=2) == "Bonjour 2"
    assert t("auth.identifiants_incorrects", "Identifiants incorrects", langue="it-IT") == "Credenziali errate"


def test_profil_prime_si_session_valide(tmp_path, monkeypatch):
    f = tmp_path / "langues.json"
    f.write_text(json.dumps({"alice": "es-ES"}))
    monkeypatch.setenv("SECUBOX_AUTH_LANGUES", str(f))
    from secubox_core import auth
    monkeypatch.setattr(auth, "_validate_token", lambda j: {"sub": "alice"} if j == "bon" else None)
    assert i18n.langue_des_entetes({"authorization": "Bearer bon", "x-sbx-lang": "de-DE"}) == "es-ES"
    assert i18n.langue_des_entetes({"cookie": "a=b; secubox_session=bon", "x-sbx-lang": "de"}) == "es-ES"
    assert i18n.langue_des_entetes({"authorization": "Bearer faux", "x-sbx-lang": "de-DE"}) == "de-DE"


def test_catalogues_communs_complets():
    """Chaque `detail` commun connu a sa traduction dans les quatre langues complètes, mêmes variables."""
    for code in LANGUES_COMPLETES:
        d = json.loads((CAT_COMMUN / f"{code}.json").read_text(encoding="utf-8"))
        for cle in i18n.DETAILS_COMMUNS.values():
            assert cle in d, (code, cle)
    assert json.loads((CAT_COMMUN / "en-GB.json").read_text()) == {}


def test_details_communs_existent_dans_le_code():
    """La table ne référence que des `detail` réellement émis par secubox_core (sinon elle ment)."""
    src = (Path(i18n.__file__).resolve().parent / "auth.py").read_text(encoding="utf-8")
    for detail in i18n.DETAILS_COMMUNS:
        assert f'"{detail}"' in src, detail


def test_cles_utilisees():
    src = 'x = T("a.b", "Texte {n}")\nraise ErreurApi(404, "c.d", "Autre")\nt("e", "F")'
    assert i18n.cles_utilisees([src]) == {"a.b": "Texte {n}", "c.d": "Autre", "e": "F"}


def test_gestionnaire_du_module_garde_pour_les_erreurs_sans_cle(catalogue):
    from fastapi.responses import JSONResponse
    from starlette.exceptions import HTTPException as SHE
    app = FastAPI()

    @app.exception_handler(SHE)
    async def propre(request, exc):
        return JSONResponse({"erreur": exc.detail}, status_code=exc.status_code)

    installer_i18n(app, catalogue)

    @app.get("/brut")
    def brut():
        raise HTTPException(418, "Théière")

    @app.get("/cle")
    def cle():
        raise ErreurApi(404, "vhost.inconnu", "Vhost inconnu : {nom}", nom="z")

    c = TestClient(app)
    assert c.get("/brut").json() == {"erreur": "Théière"}
    assert c.get("/cle", headers={"X-SBX-Lang": "de"}).json()["message"] == "Unbekannter Vhost: z"


def test_profil_relu_seulement_si_change(tmp_path, monkeypatch):
    f = tmp_path / "langues.json"
    f.write_text(json.dumps({"bob": "it-IT"}))
    monkeypatch.setenv("SECUBOX_AUTH_LANGUES", str(f))
    from secubox_core import auth
    monkeypatch.setattr(auth, "_validate_token", lambda j: {"sub": "bob"})
    assert i18n.langue_des_entetes({"authorization": "Bearer x"}) == "it-IT"
    f.write_text(json.dumps({"bob": "de-DE", "x": 1}))
    assert i18n.langue_des_entetes({"authorization": "Bearer x"}) == "de-DE"
