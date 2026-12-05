# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4335 (bêta 3) — barre latérale traduite : six langues au sélecteur, catalogues complets, repli sans erreur, français intact."""
import json
import re
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
DEPOT = RACINE.parents[1]
SHARED = RACINE / "www" / "shared"
SIDEBAR = (SHARED / "sidebar.js").read_text(encoding="utf-8")
I18N_JS = (SHARED / "i18n.js").read_text(encoding="utf-8")
CATS = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (SHARED / "i18n").glob("*.json")}
ESPACES = json.loads((RACINE / "espaces.json").read_text(encoding="utf-8"))
LANGUES = ("fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT")


def test_catalogues_livres():
    assert set(CATS) == {"en-US", "en-GB", "de-DE", "es-ES", "it-IT"}
    assert set(CATS["en-GB"]) < set(CATS["en-US"])                     # surcharge partielle
    for l in ("de-DE", "es-ES", "it-IT"):
        assert set(CATS[l]) == set(CATS["en-US"]), l


def test_completude_toutes_langues():
    import importlib.util as u
    s = u.spec_from_file_location("c", DEPOT / "scripts" / "i18n-completude.py")
    m = u.module_from_spec(s)
    s.loader.exec_module(m)
    assert [e for e in m.verifier(DEPOT, None) if "/shared/" in e] == []
    cles = m.cles_page(SIDEBAR)
    assert len(cles) >= 20 and "secours.essai" in cles and "releve.panne" in cles


def test_espaces_dynamiques_couverts():
    ids = [e["id"] for e in ESPACES["espaces"]] + ["autre"]
    for l in ("en-US", "de-DE", "es-ES", "it-IT"):
        for i in ids:
            assert "espace." + i in CATS[l], (l, i)


def test_selecteur_six_langues_nommees_dans_leur_langue():
    for code, nom in [("fr-FR", "Français"), ("en-US", "English (US)"), ("en-GB", "English (UK)"),
                      ("de-DE", "Deutsch"), ("es-ES", "Español"), ("it-IT", "Italiano")]:
        assert f"['{code}', '{nom}']" in SIDEBAR


def test_repli_et_dernier_releve_intacts():
    assert "var REPLI = { 'en-GB': ['en-US'] };" in I18N_JS
    assert "W.__sbxDernier = { cle: cle, version: 1 };" in SIDEBAR and "W.fetch = function (entree, init)" in SIDEBAR
    # Le bouton « Actualiser » des pages est toujours reconnu en français (jamais traduit dans la détection).
    assert "(Actualiser|Rafraîchir)" in SIDEBAR


playwright = pytest.importorskip("playwright.sync_api")

MENU = {"categories": [{"name": "Système", "icon": "⚙️", "items": [{"name": "Hub", "path": "/hub/", "icon": "🏠"}]}],
        "espaces": [{"id": "systeme", "nom": "Système", "icone": "⚙️", "items": [{"name": "Hub", "path": "/hub/", "icon": "🏠"}]},
                    {"id": "protection", "nom": "Protection", "icone": "🛡️", "items": []}]}
PAGE = '<!doctype html><html><head><meta charset="utf-8"></head><body><nav id="sidebar"></nav><main>x</main>' \
       '<script src="/shared/sidebar.js"></script></body></html>'


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, langue=None, sans_i18n=False, menu_ok=True):
    ctx = navigateur.new_context(locale="fr-FR")
    if langue:
        ctx.add_init_script("localStorage.setItem('sbx_lang', '%s')" % langue)
    p = ctx.new_page()
    erreurs, lus = [], []
    p.on("pageerror", lambda e: erreurs.append(str(e)))

    def route(r, *_):
        u = r.request.url.split("http://sbx.test", 1)[1].split("#")[0].split("?")[0]
        lus.append(u)
        if u == "/shared/sidebar.js":
            return r.fulfill(status=200, content_type="application/javascript", body=SIDEBAR)
        if u == "/shared/i18n.js":
            return r.fulfill(status=404 if sans_i18n else 200, content_type="application/javascript", body="" if sans_i18n else I18N_JS)
        m = re.fullmatch(r"/shared/i18n/([A-Za-z-]+)\.json", u)
        if m:
            c = CATS.get(m.group(1))
            return r.fulfill(status=200 if c else 404, content_type="application/json", body=json.dumps(c or {}))
        if u == "/api/v1/hub/public/menu":
            return r.fulfill(status=200 if menu_ok else 503, content_type="application/json", body=json.dumps(MENU if menu_ok else {}))
        if u == "/page/":
            return r.fulfill(status=200, content_type="text/html", body=PAGE)
        r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", route)
    p.goto("http://sbx.test/page/")
    p.wait_for_selector("#sbx-langue", timeout=15000)
    return ctx, p, erreurs, lus


def test_francais_par_defaut_sans_charger_i18n(navigateur):
    ctx, p, err, lus = ouvre(navigateur)
    t = p.inner_text("#sidebar")
    assert "SYSTÈME" in t and "Vue par catégories" in t and err == []
    assert "/shared/i18n.js" not in lus
    assert p.eval_on_selector("#sbx-langue", "s => [...s.options].map(o => o.value)") == list(LANGUES)
    ctx.close()


@pytest.mark.parametrize("langue,attendu", [("en-US", "SYSTEM"), ("de-DE", "SYSTEM"), ("es-ES", "SISTEMA"), ("it-IT", "SISTEMA")])
def test_langue_choisie(navigateur, langue, attendu):
    ctx, p, err, _ = ouvre(navigateur, langue)
    t = p.inner_text("#sidebar")
    assert attendu in t and "Vue par catégories" not in t and err == []
    assert p.eval_on_selector("#sbx-langue", "s => s.value") == langue
    ctx.close()


def test_en_gb_surcharge_puis_en_us(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "en-GB")
    t = p.inner_text("#sidebar")
    assert "SYSTEM" in t and "Category view" in t and err == []
    ctx.close()


def test_sans_i18n_la_barre_reste_en_francais(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "en-US", sans_i18n=True)
    assert "SYSTÈME" in p.inner_text("#sidebar") and err == []
    ctx.close()


def test_secours_traduit(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "en-US", menu_ok=False)
    t = p.inner_text("#sidebar")
    assert "Module stopped" in t and "Automatic retry in 30 s" in t and err == []
    ctx.close()


def test_selecteur_ecrit_sbx_lang(navigateur):
    ctx, p, err, _ = ouvre(navigateur)
    with p.expect_navigation():
        p.select_option("#sbx-langue", "it-IT")
    p.wait_for_selector("#sbx-langue")
    p.wait_for_function("document.querySelector('#sidebar').innerText.includes('SISTEMA')", timeout=15000)
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "it-IT" and err == []
    ctx.close()
