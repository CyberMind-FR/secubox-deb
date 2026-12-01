# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4160 — onglet « Visibilité » de /vhost/ : page autonome au profil Aurora (statique § 11 + vrai navigateur, API simulée)."""
import json
import os
import re
from pathlib import Path

import pytest

WWW = Path(__file__).resolve().parents[1] / "www" / "vhost"
SRC = (WWW / "visibilite.html").read_text(encoding="utf-8")
HOTE = (WWW / "index.html").read_text(encoding="utf-8")


def test_page_autonome_aurora():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in SRC
    assert re.findall(r'<script src="([^"]+)"', SRC) == ["/shared/sidebar.js"]
    assert not re.search(r"""(src|href|url\()\s*=?\s*["']?(https?:)?//""", SRC)
    assert not re.search(r"fetch\(\s*['\"]https?:", SRC)
    for interdit in ("confirm(", "alert(", "prompt(", "innerHTML", "onclick="):
        assert interdit not in SRC
    assert "lorem" not in SRC.lower()
    assert "sbxVue" in SRC and "onglet: 'visibilite'" in SRC and "demo" in SRC and "embed" in SRC and "sbx_token" in SRC
    assert "example.org" in SRC and "DONNÉES DE DÉMONSTRATION" in SRC
    assert "Comment le score est calculé" in SRC and "40 points" in SRC              # formule écrite dans la page


def test_routes_lues_et_ecrites():
    assert "const API = '/api/v1/waf'" in SRC and "API + '/visibilite'" in SRC and "API + '/visibilite/relancer'" in SRC
    assert SRC.count("method: '") == 1 and "method: 'POST'" in SRC                   # une seule action
    assert "if (DEMO) { retour(false" in SRC


def test_hote_encadre_l_onglet():
    assert 'id="o-visibilite"' in HOTE and "/vhost/visibilite.html?embed=1" in HOTE and 'id="fVisibilite"' in HOTE
    assert "{ annonce: 'fAnnonce', visibilite: 'fVisibilite' }[e.data.onglet]" in HOTE


playwright = pytest.importorskip("playwright.sync_api")


def site(nom, **o):
    ok = {"etat": "ok", "motif": "conforme"}
    base = {"site": nom, "reglage_ia": "refuser", "reglage_moteurs": "admettre", "teste": True, "searxng": "ok",
            "fichiers": {"robots": ok, "tdmrep": ok, "security": {"etat": "sans_objet", "motif": "aucun contact"},
                         "entete_tdm": ok, "plan": ok},
            "moteurs": {"google": 3, "bing": 1, "duckduckgo": 0, "qwant": 2, "brave": None}, "muets": ["brave"],
            "indexes": 3, "pages": 4, "fuites": [], "score": 84, "partiel": False, "non_mesure": [],
            "resultats": [{"url": f"https://{nom}/", "titre": "Accueil " + nom, "extrait": "Extrait vu par Google",
                           "moteurs": ["google", "qwant"]}],
            "recommandations": [{"niveau": "conseil", "texte": "Moteur(s) qui ignorent le site : DuckDuckGo."}]}
    base.update(o)
    return base


HIST = [{"semaine": f"2026-S{40 + i}", "genere_le": f"2026-10-{1 + i:02d}T03:00:00+00:00", "etat": "complete",
         "sites": {"a.example.org": {"score": 60 + 2 * i, "indexes": 3, "pages": 4, "fuites": 0}}} for i in range(12)]
VUE = {"en_cours": False, "moteurs": ["google", "bing", "duckduckgo", "qwant", "brave"], "historique": HIST,
       "ia": {"ia_vues_7j": 41, "contournements_7j": 3, "ia_par_jour": [1, 2, 3, 5, 8, 10, 12],
              "contournements_par_jour": [0, 0, 1, 0, 0, 2, 0]},
       "releve": {"etat": "complete", "genere_le": "2026-12-01T03:00:00+00:00", "motifs": [], "requetes_searxng": 2,
                  "plafond": 40, "sites": [site("a.example.org"),
                                           site("b.example.org", score=50, fuites=[{"url": "https://b.example.org/api/x",
                                                                                    "motif": "chemin privé (/api/)",
                                                                                    "moteurs": ["google"]}])]}}


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, url, lecture=(200, VUE), ecriture=(200, {"ok": True, "en_cours": True}), taille=None):
    ctx = navigateur.new_context(viewport=taille or {"width": 1400, "height": 900})
    p = ctx.new_page()
    erreurs, appels = [], []
    p.on("pageerror", lambda e: erreurs.append(str(e)))

    def fichier(r, *_):
        chemin = r.request.url.split("http://sbx.test/", 1)[1].split("?")[0]
        if chemin.startswith("shared/"):
            r.fulfill(status=200, content_type="text/css" if chemin.endswith(".css") else "application/javascript", body="")
        elif chemin == "vhost/visibilite.html":
            r.fulfill(status=200, content_type="text/html", body=SRC)
        elif chemin == "vhost/":
            r.fulfill(status=200, content_type="text/html", body=HOTE)
        else:
            r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", fichier)

    def api(r, *_):
        appels.append((r.request.method, r.request.url.split("/api/v1", 1)[1]))
        statut, corps = ecriture if r.request.method == "POST" else lecture
        r.fulfill(status=statut, content_type="application/json", body=json.dumps(corps))
    p.route("http://sbx.test/api/v1/**", api)
    p.goto(url)
    return ctx, p, erreurs, appels


def capture(p, nom):
    dossier = os.environ.get("SECUBOX_CAPTURES")
    if dossier:
        p.screenshot(path=str(Path(dossier) / nom), full_page=True)


def test_tableau_tuiles_tendance_et_detail(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html")
    p.wait_for_function("document.getElementById('tIa').textContent === '41'")
    assert [p.inner_text(i) for i in ("#tSites", "#tScore", "#tFuites", "#tCont")] == ["2", "67", "1", "3"]
    assert p.inner_text("#etat") == "À JOUR" and p.locator("#gScore rect").count() == 12
    assert "▲" in p.inner_text("#dScore")                                         # tendance chiffrée
    lignes = p.locator("details.site")
    assert lignes.count() == 2
    a = lignes.nth(0)
    assert a.locator(".past").count() == 5 and a.locator(".past.muet").count() == 1   # Brave muet : « — », pas 0
    assert "3/5" in a.inner_text() and a.locator(".puce.ok").count() >= 4
    a.locator(":scope > summary").click()
    assert "DuckDuckGo" in a.locator(".reco").inner_text()
    a.locator("details.moteur").nth(4).locator(":scope > summary").click()
    assert "ce n’est pas un zéro" in a.inner_text()
    a.locator("details.moteur").nth(0).locator(":scope > summary").click()
    assert "Accueil a.example.org" in a.inner_text() and "Extrait vu par Google" in a.inner_text()
    b = lignes.nth(1)
    b.locator(":scope > summary").click()
    b.locator("details.moteur").nth(0).locator(":scope > summary").click()
    assert p.locator("#multiples .multiple").count() == 4
    capture(p, "visibilite_1400.png")
    assert err == [] and appels == [("GET", "/waf/visibilite")]
    ctx.close()


def test_relancer_confirmation_integree(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html")
    p.wait_for_function("document.getElementById('etat').textContent === 'À JOUR'")
    p.click("#relancer")
    assert p.is_visible("#conf") and not [a for a in appels if a[0] == "POST"]
    p.locator("#conf").get_by_text("Annuler").click()
    assert not p.is_visible("#conf") and not [a for a in appels if a[0] == "POST"]
    p.click("#relancer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('Passe lancée')")
    assert [a for a in appels if a[0] == "POST"] == [("POST", "/waf/visibilite/relancer")]
    assert p.inner_text("#etat") == "PASSE EN COURS" and p.is_disabled("#relancer") and err == []
    ctx.close()


def test_relance_refusee_dans_la_page(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html", ecriture=(403, {"detail": "admin"}))
    p.wait_for_function("document.getElementById('etat').textContent === 'À JOUR'")
    p.click("#relancer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('Refusé')")
    assert err == []
    ctx.close()


def test_passe_degradee_gardee_et_jamais_mesure(navigateur):
    vue = json.loads(json.dumps(VUE))
    vue["releve"]["tentative"] = {"genere_le": "2026-12-02T03:00:00+00:00", "etat": "degradee",
                                  "motifs": ["SearXNG sans réponse pour 2 site(s)"]}
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html", lecture=(200, vue))
    p.wait_for_selector("#tentative:not([hidden])")
    assert "SearXNG sans réponse" in p.inner_text("#tentative") and "gardé" in p.inner_text("#tentative") and err == []
    ctx.close()
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html",
                           lecture=(200, {**VUE, "releve": None, "historique": [], "ia": {"ia_vues_7j": None, "contournements_7j": None}}))
    p.wait_for_function("document.getElementById('etat').textContent === 'JAMAIS MESURÉ'")
    assert [p.inner_text(i) for i in ("#tSites", "#tScore", "#tIdx", "#tFuites", "#tIa", "#tCont")] == ["—"] * 6
    assert "Relancer" in p.inner_text("#lSites") and err == []
    ctx.close()


def test_sans_session_tirets(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html", lecture=(401, {"detail": "jeton requis"}))
    p.wait_for_selector("#session:not([hidden])")
    assert p.inner_text("#etat") == "SESSION REQUISE" and p.is_disabled("#relancer")
    assert [p.inner_text(i) for i in ("#tSites", "#tScore", "#tIdx", "#tFuites", "#tIa", "#tCont")] == ["—"] * 6 and err == []
    ctx.close()


def test_demonstration_inerte_et_telephone(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html?embed=1&demo=1", taille={"width": 420, "height": 800})
    p.wait_for_function("document.getElementById('tIa').textContent === '214'")
    assert p.is_visible("#demo") and not p.is_visible("#sidebar")
    for i in range(p.locator("details.site").count()):
        p.locator("details.site").nth(i).locator(":scope > summary").click()
    p.locator("details.moteur").first.locator(":scope > summary").click()
    p.click("#relancer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('inerte')")
    assert appels == [] and err == []
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    capture(p, "visibilite_420.png")
    ctx.close()


def test_integration_onglet_dans_vhost(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/?demo=1")
    assert p.get_attribute("#fVisibilite", "src") is None
    p.click("#o-visibilite")
    assert p.get_attribute("#fVisibilite", "src") == "/vhost/visibilite.html?embed=1&demo=1" and p.is_visible("#fVisibilite")
    p.frame_locator("#fVisibilite").locator("#tIa").filter(has_text="214").wait_for()
    p.wait_for_function("parseInt(document.getElementById('fVisibilite').style.height) > 300")
    p.click("#o-annonce")
    assert not p.is_visible("#fVisibilite") and err == [] and appels == []
    ctx.close()


def test_raison_des_muets_et_valeurs_reprises_4163(navigateur):
    """#4163 : la raison donnée par SearXNG s'affiche (« Brave : CAPTCHA »), et un site non interrogé cette passe
    montre la date de ses valeurs reprises, jamais comme fraîches."""
    s = site("a.example.org", raisons_muets={"brave": "CAPTCHA"}, teste=False,
             reprise_du="2026-11-17T03:00:00+00:00", searxng="reprise du 2026-11-17 (rotation)")
    vue = {**VUE, "releve": {**VUE["releve"], "sites": [s]}}
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/visibilite.html", lecture=(200, vue))
    p.wait_for_function("document.querySelectorAll('details.site').length === 1")
    a = p.locator("details.site").nth(0)
    assert a.locator(".past.muet").get_attribute("title").endswith("— CAPTCHA (valeur du 17/11/2026)")
    a.locator(":scope > summary").click()
    assert "valeurs reprises de l’interrogation du 17/11/2026" in a.inner_text()
    a.locator("details.moteur").nth(4).locator(":scope > summary").click()
    assert "— Brave : CAPTCHA" in a.inner_text() and err == []
    ctx.close()
