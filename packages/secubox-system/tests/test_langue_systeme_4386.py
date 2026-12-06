# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4386 — Système › Langue : « Ma langue » (profil) et « Langue par défaut de la box » ; ordre de repli de i18n.js :
profil > sbx_lang > défaut de la box > navigateur > fr-FR."""
import json
import os
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
DEPOT = RACINE.parents[1]
PAGE = (RACINE / "www" / "system" / "index.html").read_text(encoding="utf-8")
I18N_JS = (DEPOT / "packages" / "secubox-hub" / "www" / "shared" / "i18n.js").read_text(encoding="utf-8")
CATS = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (RACINE / "www" / "system" / "i18n").glob("*.json")}
CLES = ["pan.langue", "lg.moi", "lg.moi.btn", "lg.moi.note", "lg.box", "lg.box.note", "lg.box.aucune", "lg.box.ok",
        "lg.box.retiree", "lg.box.refus"]
CAPTURES = Path(os.environ.get("SBX_CAPTURES", "/tmp/claude-1000/s/515633057397/scratchpad/captures"))


def test_cles_dans_les_quatre_catalogues():
    for l in ("en-US", "de-DE", "es-ES", "it-IT"):
        for k in CLES:
            assert k in CATS[l], (l, k)
    assert "{l}" in CATS["de-DE"]["lg.box.ok"]


def test_six_langues_nommees_dans_leur_langue():
    for code, nom in [("fr-FR", "Français"), ("en-US", "English (US)"), ("en-GB", "English (UK)"),
                      ("de-DE", "Deutsch"), ("es-ES", "Español"), ("it-IT", "Italiano")]:
        assert f"['{code}', '{nom}']" in PAGE


playwright = pytest.importorskip("playwright.sync_api")

ORIGINE = "http://sbx.test"
SQUELETTE = '<!doctype html><html><head><meta charset="utf-8"></head><body><p data-i18n="t">Bonjour</p>' \
            '<script src="/shared/i18n.js"></script><script>window.PRET = sbxI18n.charger("essai");</script></body></html>'


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def _ouvrir(navigateur, url, page_html, locale="fr-FR", stockage=None, profil=None, defaut=None, etat=None):
    """Bouchonne /shared/i18n.js, les catalogues et les deux routes de langue. `etat` reçoit les POST vus."""
    etat = etat if etat is not None else {}
    ctx = navigateur.new_context(locale=locale, viewport={"width": 1280, "height": 1400})
    if stockage:
        ctx.add_init_script("".join("localStorage.setItem(%s,%s);" % (json.dumps(k), json.dumps(v)) for k, v in stockage.items()))
    p = ctx.new_page()
    erreurs = []
    p.on("pageerror", lambda e: erreurs.append(str(e)))

    def route(r, *_):
        u = r.request.url.split(ORIGINE, 1)[1].split("?")[0]
        m = r.request.method
        if u == url:
            return r.fulfill(status=200, content_type="text/html", body=page_html)
        if u == "/shared/i18n.js":
            return r.fulfill(status=200, content_type="application/javascript", body=I18N_JS)
        if u == "/api/v1/auth/langue":
            if m == "POST":
                etat.setdefault("profil", []).append(json.loads(r.request.post_data))
                return r.fulfill(status=200, content_type="application/json", body=r.request.post_data)
            if profil is None:
                return r.fulfill(status=401, content_type="application/json", body='{"detail":"x"}')
            return r.fulfill(status=200, content_type="application/json", body=json.dumps({"langue": profil}))
        if u == "/api/v1/auth/langue/defaut":
            if m == "POST":
                corps = json.loads(r.request.post_data)
                etat.setdefault("defaut", []).append(corps)
                if not (r.request.headers.get("authorization") or "").startswith("Bearer adm"):
                    return r.fulfill(status=401, content_type="application/json", body='{"detail":"x"}')
                return r.fulfill(status=200, content_type="application/json", body=json.dumps(corps))
            return r.fulfill(status=200, content_type="application/json", body=json.dumps({"langue": defaut}))
        if u.startswith("/essai/i18n/") or u.startswith("/system/i18n/"):
            l = u.rsplit("/", 1)[1][:-5]
            if u.startswith("/essai/"):
                return r.fulfill(status=200, content_type="application/json", body=json.dumps({"t": "[" + l + "]"}))
            return r.fulfill(status=200, content_type="application/json", body=json.dumps(CATS.get(l, {})))
        if u.startswith("/api/"):
            return r.fulfill(status=401, content_type="application/json", body='{"detail":"x"}')
        return r.fulfill(status=404, body="")
    p.route("**/*", route)
    p.goto(ORIGINE + url)
    return ctx, p, erreurs, etat


@pytest.mark.parametrize("cas, attendu", [
    (dict(profil="it-IT", stockage={"sbx_lang": "de-DE"}, defaut="es-ES", locale="en-US"), "it-IT"),   # profil d'abord
    (dict(profil=None, stockage={"sbx_lang": "de-DE"}, defaut="es-ES", locale="en-US"), "de-DE"),     # puis sbx_lang
    (dict(profil=None, stockage=None, defaut="es-ES", locale="en-US"), "es-ES"),                     # puis la box
    (dict(profil=None, stockage=None, defaut=None, locale="de-DE"), "de-DE"),                        # puis le navigateur
    (dict(profil=None, stockage=None, defaut=None, locale="pt-BR"), "fr-FR"),                        # sinon français
])
def test_ordre_de_repli(navigateur, cas, attendu):
    ctx, p, erreurs, _ = _ouvrir(navigateur, "/essai/", SQUELETTE, **cas)
    assert p.evaluate("window.PRET") == attendu
    assert p.text_content("p") == ("Bonjour" if attendu == "fr-FR" else "[" + attendu + "]")
    if cas["defaut"]:
        assert p.evaluate("localStorage.getItem('sbx_lang_box')") == cas["defaut"]
    assert erreurs == []
    ctx.close()


def test_defaut_retire_vide_le_cache(navigateur):
    ctx, p, _, _ = _ouvrir(navigateur, "/essai/", SQUELETTE, stockage={"sbx_lang_box": "it-IT"}, defaut=None, locale="de-DE")
    assert p.evaluate("window.PRET") == "de-DE"
    assert p.evaluate("localStorage.getItem('sbx_lang_box')") is None
    ctx.close()


def _page_systeme():
    # La barre latérale n'est pas servie (404) : la page charge i18n.js elle-même pour l'essai.
    return PAGE.replace('<script src="/shared/sidebar.js"></script>', '<script src="/shared/i18n.js"></script>')


def test_section_langue(navigateur):
    CAPTURES.mkdir(parents=True, exist_ok=True)
    etat = {}
    ctx, p, erreurs, etat = _ouvrir(navigateur, "/system/", _page_systeme(), profil="fr-FR", defaut="de-DE",
                                    stockage={"sbx_token": "adm.jeton"}, etat=etat)
    p.wait_for_function("document.querySelector('#lgBox').options.length === 7 && document.querySelector('#lgBox').value === 'de-DE'")
    assert p.eval_on_selector_all("#lgMoi option", "o => o.map(x => x.textContent)") == \
        ["Français", "English (US)", "English (UK)", "Deutsch", "Español", "Italiano"]
    assert p.input_value("#lgMoi") == "fr-FR"
    p.locator("#pLangue").screenshot(path=str(CAPTURES / "systeme-langue-fr.png"))
    # Défaut de la box : écrit par POST, liste blanche côté serveur ; null = langue du navigateur.
    p.select_option("#lgBox", "it-IT")
    p.click("#fLangueBox button")
    p.wait_for_function("!document.querySelector('#rLangue').hidden")
    assert etat["defaut"][-1] == {"langue": "it-IT"}
    assert "Italiano" in p.text_content("#rLangue")
    assert p.evaluate("localStorage.getItem('sbx_lang_box')") == "it-IT"
    p.select_option("#lgBox", "")
    p.click("#fLangueBox button")
    p.wait_for_function("document.querySelector('#rLangue').textContent.includes('retirée')")
    assert etat["defaut"][-1] == {"langue": None}
    # Ma langue : envoyée au profil par sbxI18n.choisir, puis la page recharge dans la nouvelle langue.
    with p.expect_navigation():
        p.select_option("#lgMoi", "en-US")
        p.click("#fLangueMoi button")
    assert etat["profil"][-1] == {"langue": "en-US"}
    ctx.close()
    ctx, p, erreurs2, _ = _ouvrir(navigateur, "/system/", _page_systeme(), profil="en-US", defaut="de-DE",
                                  stockage={"sbx_token": "adm.jeton"})
    p.wait_for_function("document.querySelector('#pLangue h3').textContent === 'Language'")
    assert p.text_content("#fLangueBox label span") == "Box default language"
    p.wait_for_function("document.querySelector('#lgBox').options.length === 7")
    p.locator("#pLangue").screenshot(path=str(CAPTURES / "systeme-langue-en.png"))
    assert erreurs == [] and erreurs2 == []
    ctx.close()


def test_defaut_sans_droits_refuse(navigateur):
    ctx, p, _, etat = _ouvrir(navigateur, "/system/", _page_systeme(), profil=None, defaut=None)
    p.wait_for_function("document.querySelector('#lgBox').options.length === 7")
    p.select_option("#lgBox", "es-ES")
    p.click("#fLangueBox button")
    p.wait_for_function("!document.querySelector('#rLangue').hidden")
    assert "administrateurs" in p.text_content("#rLangue")
    ctx.close()
