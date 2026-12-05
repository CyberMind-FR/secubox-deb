# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4333 (bêta 3) — Premier Pas traduit : catalogue en-US complet (clés dynamiques comprises), français intact, rendu réel."""
import json
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
DEPOT = RACINE.parents[1]
PAGE = RACINE / "www" / "premier-pas" / "index.html"
SRC = PAGE.read_text(encoding="utf-8")
EN = json.loads((RACINE / "www" / "premier-pas" / "i18n" / "en-US.json").read_text(encoding="utf-8"))
I18N_JS = (DEPOT / "packages" / "secubox-hub" / "www" / "shared" / "i18n.js").read_text(encoding="utf-8")
sys.path.insert(0, str(RACINE))

PROFILS = ("actuel", "secure-gateway", "minimal", "mobile", "lite", "full", "distante", "isp", "media-lab")


def test_cles_dynamiques_couvertes():
    from premier_pas import profil as P
    for e in P.LIBELLES:
        assert "etape." + e in EN, e
        if e != "appliquer":
            assert e + ".aide" in EN, e
    for mode in P.MODES_RESEAU:
        assert f"reseau.opt.{mode}" in EN
    for mode in P.MODES_MAILLAGE:
        assert f"maillage.opt.{mode}" in EN
    for p in PROFILS:
        assert "profil." + p in EN
    assert {"groupe.general", "groupe.particulier", "majs.opt.oui", "majs.opt.non"} <= set(EN)


def test_completude_statique():
    import importlib.util as u
    s = u.spec_from_file_location("c", DEPOT / "scripts" / "i18n-completude.py")
    m = u.module_from_spec(s)
    s.loader.exec_module(m)
    assert m.verifier(DEPOT, "en-US") == []


def test_jamais_d_identifiant_traduit():
    """Les valeurs envoyées à l'API restent les identifiants (langue « fr »/« en », modes, profils)."""
    assert 'langue: $("#c-langue").value.slice(0, 2)' in SRC
    assert '["routeur","Routeur"' in SRC and '["automesh","Automatique"' in SRC
    assert all(isinstance(v, str) and v for v in EN.values())


playwright = pytest.importorskip("playwright.sync_api")

ETAT = {"fait": False, "profil": {}, "reprendre": "bienvenue", "proposition": {}, "moteur": {}, "acces": {"ips": [], "noms": []},
        "etapes": [{"id": i, "libelle": lib, "statut": "a_faire"} for i, lib in
                   [("bienvenue", "Bienvenue"), ("nom", "Nom de la box"), ("horloge", "Horloge"), ("appliquer", "Appliquer")]]}
CHOIX = {"nom": "secubox-live", "fuseau": "Europe/Paris", "fuseaux": ["Europe/Paris"], "profil_propose": "lite",
         "groupes": {"general": "Profils généraux"}, "profils": [{"id": "lite", "libelle": "Lite — usage quotidien", "modules": 20, "groupe": "general"}]}


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, langue=None, sans_i18n=False):
    ctx = navigateur.new_context(locale="fr-FR")
    if langue:
        ctx.add_init_script("localStorage.setItem('sbx_lang', '%s')" % langue)
    p = ctx.new_page()
    erreurs = []
    p.on("pageerror", lambda e: erreurs.append(str(e)))

    def route(r, *_):
        u = r.request.url.split("http://sbx.test", 1)[1].split("#")[0]
        if u == "/shared/i18n.js":
            return r.fulfill(status=404 if sans_i18n else 200, content_type="application/javascript", body="" if sans_i18n else I18N_JS)
        if u == "/premier-pas/i18n/en-US.json":
            return r.fulfill(status=200, content_type="application/json", body=json.dumps(EN))
        if u.startswith("/api/v1/premier-pas/"):
            c = u.split("/api/v1/premier-pas", 1)[1].split("?")[0]
            corps = {"/etat": ETAT, "/choix": CHOIX, "/code": {"code": "ABCD1234"}}.get(c)
            return r.fulfill(status=200 if corps else 404, content_type="application/json", body=json.dumps(corps or {}))
        if u.startswith("/premier-pas/"):
            return r.fulfill(status=200, content_type="text/html", body=SRC)
        r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", route)
    p.goto("http://sbx.test/premier-pas/#jeton-test")
    p.wait_for_selector("#suiv")
    return ctx, p, erreurs


def test_francais_par_defaut(navigateur):
    ctx, p, err = ouvre(navigateur)
    assert p.inner_text("h1") == "Bienvenue" and p.inner_text("#suiv") == "Continuer" and err == []
    ctx.close()


def test_anglais_choisi(navigateur):
    ctx, p, err = ouvre(navigateur, "en-US")
    assert p.inner_text("h1") == "Welcome" and p.inner_text("#suiv") == "Continue"
    assert "Clock" in p.inner_text("#rail") and p.evaluate("document.documentElement.lang") == "en" and err == []
    ctx.close()


def test_bascule_en_direct_puis_repli_en_gb(navigateur):
    ctx, p, err = ouvre(navigateur)
    p.select_option("#c-langue", "en-GB")          # pas de catalogue en-GB : repli sur en-US
    p.wait_for_function("document.querySelector('h1').textContent === 'Welcome'")
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "en-GB" and err == []
    ctx.close()


def test_sans_le_mecanisme_la_page_reste_en_francais(navigateur):
    ctx, p, err = ouvre(navigateur, "en-US", sans_i18n=True)
    assert p.inner_text("h1") == "Bienvenue" and err == []
    ctx.close()
