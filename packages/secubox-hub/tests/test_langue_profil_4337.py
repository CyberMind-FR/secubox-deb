# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4337 (bêta 3) — langue du profil côté box : elle l'emporte sur le cache sbx_lang (qu'elle met à jour), choisir()
l'envoie au profil, et hors connexion tout retombe sur sbx_lang sans erreur."""
import json
import re
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
SHARED = RACINE / "www" / "shared"
SIDEBAR = (SHARED / "sidebar.js").read_text(encoding="utf-8")
I18N_JS = (SHARED / "i18n.js").read_text(encoding="utf-8")
CATS = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (SHARED / "i18n").glob("*.json")}


def test_route_et_api_publiees():
    assert "'/api/v1/auth/langue'" in I18N_JS and "profil: profil" in I18N_JS
    assert "'/api/v1/auth/langue'" in SIDEBAR and "sbx_lang_profil" in SIDEBAR


playwright = pytest.importorskip("playwright.sync_api")

MENU = {"categories": [{"name": "Système", "icon": "⚙️", "items": [{"name": "Hub", "path": "/hub/", "icon": "🏠"}]}],
        "espaces": [{"id": "systeme", "nom": "Système", "icone": "⚙️", "items": [{"name": "Hub", "path": "/hub/", "icon": "🏠"}]}]}
PAGE_MOD = ('<!doctype html><html><head><meta charset="utf-8"></head><body><h1 data-i18n="t">Bonjour</h1>'
            '<script src="/shared/i18n.js"></script></body></html>')
PAGE_BARRE = ('<!doctype html><html><head><meta charset="utf-8"></head><body><nav id="sidebar"></nav><main>x</main>'
              '<script src="/shared/sidebar.js"></script></body></html>')
CAT_MOD = {"en-US": {"t": "Hello"}, "de-DE": {"t": "Hallo"}, "es-ES": {"t": "Hola"}}


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, page, cache=None, profil=None, statut=200, hors_ligne=False):
    ctx = navigateur.new_context(locale="fr-FR")
    if cache:
        ctx.add_init_script("if (!sessionStorage.getItem('init')) { localStorage.setItem('sbx_lang', '%s'); "
                            "sessionStorage.setItem('init', '1'); }" % cache)
    p = ctx.new_page()
    etat = {"erreurs": [], "posts": [], "pages": 0, "profil": profil}
    p.on("pageerror", lambda e: etat["erreurs"].append(str(e)))

    def route(r, *_):
        u = r.request.url.split("http://sbx.test", 1)[1].split("#")[0].split("?")[0]
        if u == "/shared/sidebar.js":
            return r.fulfill(status=200, content_type="application/javascript", body=SIDEBAR)
        if u == "/shared/i18n.js":
            return r.fulfill(status=200, content_type="application/javascript", body=I18N_JS)
        m = re.fullmatch(r"/shared/i18n/([A-Za-z-]+)\.json", u)
        if m:
            c = CATS.get(m.group(1))
            return r.fulfill(status=200 if c else 404, content_type="application/json", body=json.dumps(c or {}))
        m = re.fullmatch(r"/mod/i18n/([A-Za-z-]+)\.json", u)
        if m:
            c = CAT_MOD.get(m.group(1))
            return r.fulfill(status=200 if c else 404, content_type="application/json", body=json.dumps(c or {}))
        if u == "/api/v1/auth/langue":
            if hors_ligne:
                return r.abort()
            if r.request.method == "POST":
                corps = json.loads(r.request.post_data or "{}")
                etat["posts"].append(corps)
                if statut == 200:
                    etat["profil"] = corps.get("langue")
                return r.fulfill(status=statut, content_type="application/json", body=json.dumps(corps))
            if statut != 200:
                return r.fulfill(status=statut, content_type="application/json", body='{"detail":"x"}')
            return r.fulfill(status=200, content_type="application/json", body=json.dumps({"langue": etat["profil"]}))
        if u == "/api/v1/hub/public/menu":
            return r.fulfill(status=200, content_type="application/json", body=json.dumps(MENU))
        if u == "/page/":
            etat["pages"] += 1
            return r.fulfill(status=200, content_type="text/html", body=page)
        r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", route)
    p.goto("http://sbx.test/page/")
    return ctx, p, etat


def charge(p):
    return p.evaluate("window.sbxI18n.charger('mod')")


def test_profil_l_emporte_et_met_le_cache_a_jour(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="en-US", profil="de-DE")
    assert charge(p) == "de-DE"
    assert p.inner_text("h1") == "Hallo"
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "de-DE" and etat["erreurs"] == []
    ctx.close()


@pytest.mark.parametrize("statut", [401, 403, 503])
def test_sans_session_repli_sur_le_cache(navigateur, statut):
    ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="en-US", profil="de-DE", statut=statut)
    assert charge(p) == "en-US" and p.inner_text("h1") == "Hello"
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "en-US" and etat["erreurs"] == []
    ctx.close()


def test_hors_ligne_repli_sur_le_cache(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="es-ES", hors_ligne=True)
    assert charge(p) == "es-ES" and p.inner_text("h1") == "Hola" and etat["erreurs"] == []
    ctx.close()


def test_profil_vide_ou_hors_liste_garde_le_cache(navigateur):
    for valeur in (None, "pt-BR", "en"):
        ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="en-US", profil=valeur)
        assert charge(p) == "en-US" and etat["erreurs"] == []
        ctx.close()


def test_choisir_envoie_au_profil(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="en-US", profil="en-US")
    charge(p)
    assert p.evaluate("window.sbxI18n.choisir('es-ES')") == "es-ES"
    assert etat["posts"] == [{"langue": "es-ES"}] and p.inner_text("h1") == "Hola"
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "es-ES" and etat["erreurs"] == []
    ctx.close()


def test_choisir_hors_connexion_silencieux(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_MOD, cache="en-US", hors_ligne=True)
    charge(p)
    assert p.evaluate("window.sbxI18n.choisir('de-DE')") == "de-DE"
    assert p.inner_text("h1") == "Hallo" and p.evaluate("localStorage.getItem('sbx_lang')") == "de-DE"
    assert etat["erreurs"] == []
    ctx.close()


def test_barre_reprend_la_langue_du_profil_une_seule_fois(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_BARRE, profil="it-IT")
    p.wait_for_function("document.querySelector('#sidebar') && document.querySelector('#sidebar').innerText.includes('SISTEMA')",
                        timeout=15000)
    p.wait_for_timeout(2000)
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "it-IT"
    assert etat["pages"] == 2 and etat["erreurs"] == []
    ctx.close()


def test_barre_sans_session_ne_recharge_pas(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_BARRE, cache="en-US", statut=401)
    p.wait_for_selector("#sbx-langue", timeout=15000)
    p.wait_for_timeout(2000)
    assert "SYSTEM" in p.inner_text("#sidebar") and etat["pages"] == 1 and etat["erreurs"] == []
    ctx.close()


def test_selecteur_barre_envoie_au_profil(navigateur):
    ctx, p, etat = ouvre(navigateur, PAGE_BARRE, profil=None)
    p.wait_for_selector("#sbx-langue", timeout=15000)
    with p.expect_navigation():
        p.select_option("#sbx-langue", "de-DE")
    p.wait_for_selector("#sbx-langue")
    assert {"langue": "de-DE"} in etat["posts"]
    assert p.evaluate("localStorage.getItem('sbx_lang')") == "de-DE" and etat["erreurs"] == []
    ctx.close()
