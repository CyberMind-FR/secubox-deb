# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#3532 — /devwatch/admin.html au profil Aurora : test statique + vrai navigateur (file://, démonstration)."""
import os
import re
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[1] / "www" / "devwatch" / "admin.html"
SRC = PAGE.read_text(encoding="utf-8")
CAPTURES = os.environ.get("DEVWATCH_CAPTURES")


def test_page_autonome_sans_dialogue_natif():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in SRC
    assert re.findall(r'<script src="([^"]+)"', SRC) == ["/shared/i18n.js", "/shared/sidebar.js"]  # i18n bêta 3 (#4373)
    assert "googleapis" not in SRC and "gstatic" not in SRC
    for interdit in ("confirm(", "alert(", "prompt(", "innerHTML", "onclick="):
        assert interdit not in SRC
    assert "lorem" not in SRC.lower() and "Math.random" not in SRC
    assert "sbxVue" in SRC and "onglet: 'devwatch-admin'" in SRC
    assert "DEMO" in SRC and "Q.get('embed')" in SRC
    assert 'href="index.html"' in SRC
    assert "localStorage.getItem('sbx_token')" in SRC and "Bearer" in SRC


def test_routes_d_ecriture_identiques():
    # mêmes routes, méthodes, en-têtes et corps que l'ancienne page (#1370)
    for appel in (
        "fetch(API + '/flows', { method: 'POST', headers: hdr(true), credentials: 'include', body: JSON.stringify(body) })",
        "fetch(API + '/config', { method: 'POST', headers: hdr(true), credentials: 'include', body: JSON.stringify(body) })",
        "fetch(API + '/config/token', { method: 'POST', headers: hdr(true), credentials: 'include', body: JSON.stringify({ token: tok }) })",
        "fetch(API + '/refresh', { method: 'POST', headers: hdr(false), credentials: 'include' })",
        "fetch(API + '/auth/logout', { method: 'POST', headers: hdr(false), credentials: 'include' })",
        "fetch(API + '/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'include',",
        "body: JSON.stringify({ username: u, password: p })",
    ):
        assert appel in SRC, appel
    for champ in ("depenses_cumulees: num('depenses_cumulees')", "sponsor_recu: num('sponsor_recu')",
                  "abonnement_mensuel: num('abonnement_mensuel')", "note: $('note').value",
                  "owner: $('owner').value.trim()", "repo: $('repo').value.trim()",
                  "refresh_minutes: num('refresh_minutes')", "min_par_commit: num('min_par_commit')",
                  "tarif_horaire: num('tarif_horaire')", "co2_kg_par_heure: num('co2_kg_par_heure')"):
        assert champ in SRC, champ
    # aucune route inventée
    assert sorted(set(re.findall(r"API \+ '([^']+)'", SRC))) == sorted(
        ["/auth/login", "/auth/logout", "/config", "/config/token", "/flows", "/health", "/refresh"])
    assert SRC.count("method: 'POST'") == 6 and "DELETE" not in SRC and "PUT" not in SRC


def test_jeton_github_jamais_affiche():
    # le champ est en écriture seule : la page ne le remplit jamais, n'affiche que has_token
    assert "$('token').value = ''" in SRC
    assert "$('token').value =" not in SRC.replace("$('token').value = ''", "")
    assert 'id="token" type="password"' in SRC and "has_token" in SRC


playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, requete, largeur, hauteur=900):
    ctx = navigateur.new_context(viewport={"width": largeur, "height": hauteur})
    p = ctx.new_page()
    erreurs = []
    p.on("pageerror", lambda e: erreurs.append(str(e)))
    p.goto(PAGE.as_uri() + requete)
    p.wait_for_timeout(300)
    return ctx, p, erreurs


def sans_debordement(p):
    return p.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")


@pytest.mark.parametrize("largeur", [1400, 420])
def test_demonstration_sans_erreur_ni_debordement(navigateur, largeur):
    ctx, p, err = ouvre(navigateur, "?demo=1", largeur)
    assert p.is_visible("#demo") and p.is_visible("#reglages") and not p.is_visible("#connexion")
    assert p.inner_text("#etat") == "DÉMONSTRATION"
    assert p.inner_text("#tJeton") == "configuré" and p.inner_text("#tCamp") == "18 %"
    assert p.input_value("#token") == ""
    # action inerte en démonstration, confirmation intégrée
    p.click("#clear-token")
    assert p.is_visible("#confRetrait")
    p.click("#confOui")
    assert "démonstration" in p.inner_text("#token-msg")
    p.click("[data-save=flows]")
    assert "démonstration" in p.inner_text("#flows-msg")
    assert sans_debordement(p) and err == []
    if CAPTURES:
        p.screenshot(path=os.path.join(CAPTURES, f"devwatch-admin-demo-{largeur}.png"), full_page=True)
    ctx.close()


@pytest.mark.parametrize("largeur", [1400, 420])
def test_sans_session_bandeau_et_tirets(navigateur, largeur):
    ctx, p, err = ouvre(navigateur, "", largeur)
    p.wait_for_selector("#session:not([hidden])")
    assert p.inner_text("#etat") == "SESSION REQUISE" and p.is_visible("#connexion") and not p.is_visible("#reglages")
    assert [p.inner_text(i) for i in ("#tQuota", "#tPasse", "#tJeton", "#tCamp")] == ["—"] * 4
    assert sans_debordement(p) and err == []
    if CAPTURES:
        p.screenshot(path=os.path.join(CAPTURES, f"devwatch-admin-session-{largeur}.png"), full_page=True)
    ctx.close()


def test_embed_sans_menu(navigateur):
    ctx, p, err = ouvre(navigateur, "?demo=1&embed=1", 420)
    assert p.evaluate("document.body.classList.contains('emb')") and sans_debordement(p) and err == []
    ctx.close()
