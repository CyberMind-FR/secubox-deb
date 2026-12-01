# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4159 — onglet « Annonce publique » de /vhost/ : page autonome au profil Aurora (statique + vrai navigateur, API simulée)."""
import json
import re
from pathlib import Path

import pytest

WWW = Path(__file__).resolve().parents[1] / "www" / "vhost"
SRC = (WWW / "annonce.html").read_text(encoding="utf-8")
HOTE = (WWW / "index.html").read_text(encoding="utf-8")


def test_page_autonome_aurora():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in SRC
    assert re.findall(r'<script src="([^"]+)"', SRC) == ["/shared/sidebar.js"]
    assert not re.search(r"""(src|href|url\()\s*=?\s*["']?(https?:)?//""", SRC)            # aucune ressource externe
    assert not re.search(r"fetch\(\s*['\"]https?:", SRC)
    for interdit in ("confirm(", "alert(", "prompt(", "innerHTML", "onclick="):
        assert interdit not in SRC
    assert "lorem" not in SRC.lower()
    assert "sbxVue" in SRC and "onglet: 'annonce'" in SRC and "demo" in SRC and "embed" in SRC and "sbx_token" in SRC


def test_routes_lues_et_ecrites():
    assert "API + '/publics'" in SRC and "API + '/publics/apercu?'" in SRC and "const API = '/api/v1/waf'" in SRC
    assert "method: 'POST'" in SRC and SRC.count("method: '") == 1                    # une seule écriture
    assert "if (DEMO) { retour(false" in SRC                                          # inerte en démonstration


def test_hote_encadre_l_onglet():
    assert 'id="o-annonce"' in HOTE and "/vhost/annonce.html?embed=1" in HOTE
    assert "e.origin !== location.origin" in HOTE and "{ annonce: 'fAnnonce', visibilite: 'fVisibilite' }[e.data.onglet]" in HOTE


playwright = pytest.importorskip("playwright.sync_api")

REGLAGES = {"ia": "refuser", "moteurs": "admettre", "contact": ["mailto:secu@example.net"], "langues": "fr, en",
            "humains": "", "vhosts": {"blog.example.net": {"ia": "admettre"}}}
VUE = {"present": True, "valide": True, "erreur": None, "reglages": REGLAGES, "robots_ia": ["GPTBot"],
       "compteurs": {"ia_vues_7j": 41, "contournements_7j": 3, "ia_par_jour": [1, 2, 3, 5, 8, 10, 12],
                     "contournements_par_jour": [0, 0, 1, 0, 0, 2, 0], "genere_le": "2026-12-01T09:00:00+00:00"}}


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, url, lecture=(200, VUE), ecriture=(200, None), taille=None):
    ctx = navigateur.new_context(viewport=taille or {"width": 1300, "height": 900})
    p = ctx.new_page()
    erreurs, appels = [], []
    p.on("pageerror", lambda e: erreurs.append(str(e)))

    def fichier(r, *_):
        chemin = r.request.url.split("http://sbx.test/", 1)[1].split("?")[0]
        if chemin.startswith("shared/"):
            r.fulfill(status=200, content_type="text/css" if chemin.endswith(".css") else "application/javascript", body="")
        elif chemin == "vhost/annonce.html":
            r.fulfill(status=200, content_type="text/html", body=SRC)
        elif chemin == "vhost/":
            r.fulfill(status=200, content_type="text/html", body=HOTE)
        else:
            r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", fichier)

    def api(r, *_):
        u = r.request.url
        appels.append((r.request.method, u.split("/api/v1", 1)[1], r.request.post_data))
        if "/publics/apercu" in u:
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(u).query)
            rg = json.loads(q["reglages"][0])
            corps = {"hote": q["hote"][0], "fichiers": {"robots.txt": "IA=" + rg["ia"] + " moteurs=" + rg["moteurs"] + " pour " + q["hote"][0],
                                                       "security.txt": None if not rg["contact"] else "Contact: " + rg["contact"][0],
                                                       "humans.txt": "Nom : " + q["hote"][0],
                                                       "tdmrep.json": None if rg["ia"] == "admettre" else '[{"location":"/*","tdm-reservation":1}]'}}
            r.fulfill(status=200, content_type="application/json", body=json.dumps(corps))
        elif "/vhost/vhosts" in u:
            r.fulfill(status=200, content_type="application/json", body=json.dumps({"vhosts": [{"domain": "wiki.example.net"}, {"domain": "blog.example.net"}]}))
        elif r.request.method == "POST":
            statut, corps = ecriture
            r.fulfill(status=statut, content_type="application/json", body=json.dumps(corps if corps is not None else {**VUE, "reglages": json.loads(r.request.post_data)}))
        else:
            statut, corps = lecture
            r.fulfill(status=statut, content_type="application/json", body=json.dumps(corps))
    p.route("http://sbx.test/api/v1/**", api)
    p.goto(url)
    return ctx, p, erreurs, appels


def test_lecture_tuiles_et_apercu(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/annonce.html")
    p.wait_for_function("document.getElementById('tVues').textContent === '41'")
    assert [p.inner_text(i) for i in ("#tIa", "#tMoteurs", "#tContact", "#tExc", "#tCont")] == ["Refusés", "Admis", "1", "1", "3"]
    assert p.inner_text("#etat") == "RÉGLÉ" and p.locator("#gVues rect").count() == 7
    p.wait_for_function("document.getElementById('apercu').textContent.startsWith('IA=refuser')")
    p.select_option("#hote", "blog.example.net")
    p.wait_for_function("document.getElementById('apercu').textContent.includes('pour blog.example.net')")
    p.click(".fichiers [data-f='security.txt']")
    assert p.inner_text("#apercu") == "Contact: mailto:secu@example.net"
    p.click(".fichiers [data-f='tdmrep.json']")
    assert "tdm-reservation" in p.inner_text("#apercu") and "réserve juridique" in p.inner_text("#declarations")
    assert p.is_disabled("#enregistrer") and err == []
    ctx.close()


def test_modifier_puis_confirmer_dans_la_page(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/annonce.html")
    p.wait_for_function("document.getElementById('tIa').textContent === 'Refusés'")
    p.check("input[name=ia][value=admettre]")
    p.fill("#contact", "securite@example.net\nhttps://example.net/secu")
    p.wait_for_function("document.getElementById('apercu').textContent.startsWith('IA=admettre')")
    p.click("#ajout")
    p.locator("#bExc tr").nth(1).locator("select").nth(1).select_option("refuser")
    p.click("#enregistrer")
    assert not [a for a in appels if a[0] == "POST"] and p.is_visible("#conf")
    p.locator("#conf").get_by_text("Annuler").click()
    assert not p.is_visible("#conf") and not [a for a in appels if a[0] == "POST"]
    p.click("#enregistrer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('enregistrée')")
    post = [a for a in appels if a[0] == "POST"]
    assert len(post) == 1 and post[0][1] == "/waf/publics"
    assert json.loads(post[0][2]) == {"ia": "admettre", "moteurs": "admettre",
                                      "contact": ["mailto:securite@example.net", "https://example.net/secu"],
                                      "langues": "fr, en", "humains": "", "politique_tdm": "",
                                      "vhosts": {"blog.example.net": {"ia": "admettre"}, "nouveau.site": {"moteurs": "refuser"}}}
    assert p.is_disabled("#enregistrer") and err == []
    ctx.close()


def test_refus_affiche_dans_la_page(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/annonce.html",
                           ecriture=(422, {"detail": {"motif": "refus", "erreur": "contact : mailto:, https:// ou tel:"}}))
    p.wait_for_function("document.getElementById('tIa').textContent === 'Refusés'")
    p.fill("#langues", "fr")
    p.click("#enregistrer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('Refusé')")
    assert "mailto:" in p.inner_text("#retour") and not p.is_disabled("#enregistrer") and err == []
    ctx.close()


def test_sans_session_tirets(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/annonce.html", lecture=(401, {"detail": "jeton requis"}))
    p.wait_for_selector("#session:not([hidden])")
    assert p.inner_text("#etat") == "SESSION REQUISE"
    assert [p.inner_text(i) for i in ("#tIa", "#tMoteurs", "#tContact", "#tExc", "#tVues", "#tCont")] == ["—"] * 6 and err == []
    ctx.close()


def test_fichier_invalide_signale(navigateur):
    ctx, p, err, _ = ouvre(navigateur, "http://sbx.test/vhost/annonce.html",
                           lecture=(200, {**VUE, "valide": False, "erreur": "ligne 1 : ia"}))
    p.wait_for_selector("#invalide:not([hidden])")
    assert p.inner_text("#etat") == "FICHIER INVALIDE" and "garde son réglage précédent" in p.inner_text("#invalide") and err == []
    ctx.close()


def test_demonstration_inerte_et_telephone(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/annonce.html?embed=1&demo=1", taille={"width": 420, "height": 800})
    p.wait_for_function("document.getElementById('tVues').textContent === '214'")
    assert p.is_visible("#demo") and not p.is_visible("#sidebar")
    p.check("input[name=moteurs][value=refuser]")
    p.click("#enregistrer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('inerte')")
    assert appels == [] and err == []
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    ctx.close()


def test_integration_onglet_dans_vhost(navigateur):
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/?demo=1")
    assert p.get_attribute("#fAnnonce", "src") is None                                # chargée au premier affichage
    p.click("#o-annonce")
    assert p.get_attribute("#fAnnonce", "src") == "/vhost/annonce.html?embed=1&demo=1" and p.is_visible("#fAnnonce")
    cadre = p.frame_locator("#fAnnonce")
    cadre.locator("#tVues").filter(has_text="214").wait_for()
    p.wait_for_function("parseInt(document.getElementById('fAnnonce').style.height) > 300")
    p.click("#o-vhosts")
    assert not p.is_visible("#fAnnonce") and err == [] and appels == []
    ctx.close()


# #4163 point 6 : l'état initial reflète la valeur LUE, et rien ne part avec une valeur que l'utilisateur n'a pas
# choisie (gk2 : `ia = "admettre"` enregistré le 2026-12-01, choix voulu du propriétaire).
@pytest.mark.parametrize("lu, present", [("admettre", True), ("refuser", True), ("refuser", False)])
def test_etat_initial_reflete_la_valeur_lue_4163(navigateur, lu, present):
    vue = {**VUE, "present": present, "reglages": {**REGLAGES, "ia": lu, "vhosts": {}}}
    ctx, p, err, appels = ouvre(navigateur, "http://sbx.test/vhost/annonce.html", lecture=(200, vue))
    p.wait_for_function("document.getElementById('tIa').textContent === %s" % json.dumps("Admis" if lu == "admettre" else "Refusés"))
    assert p.is_checked(f"input[name=ia][value={lu}]")
    assert not p.is_checked("input[name=ia][value=%s]" % ("refuser" if lu == "admettre" else "admettre"))
    assert p.is_disabled("#enregistrer")                                   # aucune modification : rien à envoyer
    # Seul le choix des moteurs change : l'envoi garde la valeur IA lue, telle quelle.
    p.check("input[name=moteurs][value=refuser]")
    p.click("#enregistrer")
    p.locator("#conf").get_by_text("Confirmer").click()
    p.wait_for_function("document.getElementById('retour').textContent.includes('enregistrée')")
    post = [json.loads(a[2]) for a in appels if a[0] == "POST"]
    assert len(post) == 1 and post[0]["ia"] == lu and post[0]["moteurs"] == "refuser" and err == []
    ctx.close()
