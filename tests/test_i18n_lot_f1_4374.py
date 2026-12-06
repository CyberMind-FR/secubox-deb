# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4374 (bêta 3, épopée #4332) — lot F1 : pages d'erreur du hub et page de connexion.

- `secubox-hub/www/shared/{error,wrong-domain,unknown-module}.html` : servies par nginx (error_page, @fallback, vhost par
  défaut), toujours sous une racine où /shared/ existe ; elles chargent /shared/i18n.js et le catalogue COMMUN
  /shared/i18n/ (clés erreur.*, domaine.*, inconnu.*), contrôlé aussi par scripts/i18n-completude.py (PAGES_LIMITEES).
- `secubox-portal/www/login.html` : page de connexion, servie à la racine d'admin.<box> ; catalogue du module portal
  (/portal/i18n/, clés connexion.*), lu ici seulement (la page n'est pas dans www/portal/). Sélecteur de langue :
  `sbxI18n.choisir`. La validation de ?redirect= et le traitement des jetons ne changent pas.
- `secubox-hub/www/portal/login.html` : relais qui quitte la page aussitôt ; rien de durable à traduire (exclu).
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
HUB = DEPOT / "packages" / "secubox-hub" / "www"
PORTAL = DEPOT / "packages" / "secubox-portal" / "www"
LANGUES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
PAGES_SHARED = {"error.html": "erreur.", "wrong-domain.html": "domaine.", "unknown-module.html": "inconnu."}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(dossier, langue):
    return json.loads((dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def _verifie(cles, dossier):
    en = _cat(dossier, "en-US")
    for langue in LANGUES:
        d = _cat(dossier, langue)
        assert set(d) == set(en), langue
        for k, fr in cles.items():
            assert k in d and d[k].strip(), (langue, k)
            assert set(VAR.findall(d[k])) == set(VAR.findall(fr or d[k])) == set(VAR.findall(en[k])), (langue, k)
    gb = _cat(dossier, "en-GB")
    assert set(gb) <= set(en)


@pytest.mark.parametrize("page", sorted(PAGES_SHARED))
def test_pages_erreur_hub_traduites(page):
    texte = (HUB / "shared" / page).read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in texte and "charger('shared')" in texte
    assert '<html lang="fr">' in texte
    cles = C.cles_page(texte)
    assert len(cles) >= 8 and all(k.startswith(PAGES_SHARED[page]) for k in cles)
    assert page in C.PAGES_LIMITEES["shared"]
    _verifie(cles, HUB / "shared")


def test_error_html_sans_injection():
    """Aucun innerHTML : le chemin demandé et les textes de catalogue passent par textContent / nœuds texte ; rendu borné."""
    t = (HUB / "shared" / "error.html").read_text(encoding="utf-8")
    assert "innerHTML" not in t
    assert "c.textContent = uri;" in t and "setTimeout(ok, 1500)" in t
    for langue in LANGUES:
        assert not any("<" in v for k, v in _cat(HUB / "shared", langue).items() if k.startswith("erreur.")), langue


def test_login_portal_traduit():
    t = (PORTAL / "login.html").read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in t and "charger('portal')" in t
    cles = C.cles_page(t)
    assert len(cles) >= 50 and all(k.startswith("connexion.") for k in cles)
    _verifie(cles, PORTAL / "portal")
    assert "sbxI18n.choisir(this.value)" in t


def test_login_securite_inchangee():
    """Garde-fous de connexion intacts : redirection de même origine seulement, jetons, aucun texte d'API traduit."""
    t = (PORTAL / "login.html").read_text(encoding="utf-8")
    assert r"if (p && /^\/(?![\/\\])/.test(p) && !/[\u0000-\u001f\u007f]/.test(p)) return p;" in t
    assert "fetch('/api/v1/auth/login'," in t and "localStorage.setItem('sbx_token', token);" in t
    assert "(d && d.detail) || repli" in t
    assert t.count("<script") == 2            # i18n.js + le script de la page, rien d'autre


def test_relais_hub_reste_exclu():
    t = (HUB / "portal" / "login.html").read_text(encoding="utf-8")
    assert "/shared/i18n.js" not in t


def test_completude_globale():
    assert C.verifier(DEPOT, None) == []


def test_pages_erreur_en_allemand_dans_un_navigateur():
    """Vrai navigateur (de-DE), vrais fichiers : titre et message traduits, chemin demandé affiché en texte (jamais en HTML)."""
    pw = pytest.importorskip("playwright.sync_api")

    def servir(r, *_):
        ch = r.request.url.split("http://sbx.test", 1)[1].split("?")[0]
        f = HUB / ch.lstrip("/")
        if ch.startswith("/api/"):
            r.fulfill(status=401, body="{}", content_type="application/json")
        elif f.is_file():
            types = {".js": "application/javascript", ".json": "application/json", ".css": "text/css"}
            r.fulfill(status=200, body=f.read_bytes(), content_type=types.get(f.suffix, "text/html"))
        else:
            r.fulfill(status=200, body=(HUB / "shared" / "unknown-module.html").read_bytes(), content_type="text/html")

    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        c = b.new_context(locale="de-DE")
        page = c.new_page()
        erreurs = []
        page.on("pageerror", lambda e: erreurs.append(str(e)))
        page.route("http://sbx.test/**", servir)
        page.goto("http://sbx.test/shared/error.html?code=404&uri=/x<b>y")
        page.wait_for_function("document.getElementById('error-title').textContent === 'Seite nicht gefunden'")
        assert page.inner_text("#error-message") == "Die Seite /x<b>y existiert nicht. Vielleicht ist sie weggelaufen?"
        assert page.locator("#error-message b").count() == 0
        page.goto("http://sbx.test/inexistant/")
        page.wait_for_function("document.title === 'Modul „inexistant“ nicht gefunden - SecuBox'")
        page.goto("http://sbx.test/shared/wrong-domain.html")
        page.wait_for_function("document.querySelector('.error-title').textContent === 'Falsche Domain'")
        assert erreurs == []
        b.close()
