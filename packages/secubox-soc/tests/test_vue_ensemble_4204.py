# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Vigie SOC, « Vue d'ensemble » (#4204) : page statique branchée sur les routes RÉELLES, aucun geste inventé.

Statique : SPDX, scripts, interdits, chaque route citée existe dans le code des API, seules deux routes d'écriture (SADE,
gardées par require_jwt). Navigateur : démonstration à 1600 et 420 px, absence de session (« — »), compte à rebours du
geste par défaut (horloge simulée) : exécuté à 30 s, annulé par « Écarter », suspendu par l'interrupteur.
"""
import json
import re
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent
PAQ = ICI.parent
PKGS = PAQ.parent
WWW = PAQ / "www" / "soc"
PAGE = (WWW / "vue-ensemble.html").read_text(encoding="utf-8")
WAF = PKGS / "secubox-waf-ng" / "composants" / "waf" / "api" / "main.py"
HUB = PKGS / "secubox-hub" / "api" / "main.py"
SOC = PAQ / "api"

# route citée par la page → (fichier d'API, décorateur qui la déclare)
ROUTES = {
    "/api/v1/waf/stats": (WAF, '@app.get("/stats"'),
    "/api/v1/waf/status": (WAF, '@app.get("/status"'),
    "/api/v1/waf/alerts": (WAF, '@app.get("/alerts"'),
    "/api/v1/waf/visits": (WAF, '@app.get("/visits"'),
    "/api/v1/waf/history": (WAF, '@app.get("/history"'),
    "/api/v1/soc/situations": (SOC / "situations.py", '@router.get("/situations")'),
    "/api/v1/soc/siem": (SOC / "siem.py", '@router.get("")'),
    "/api/v1/soc/defense/status": (SOC / "defense.py", '@router.get("/status"'),
    "/api/v1/soc/defense/proposals": (SOC / "defense.py", '@router.get("/proposals"'),
    "/api/v1/soc/defense/approve": (SOC / "defense.py", '@router.post("/approve")'),
    "/api/v1/soc/defense/refuse": (SOC / "defense.py", '@router.post("/refuse")'),
    "/api/v1/hub/netstats/summary": (HUB, '@router.get("/netstats/summary")'),
    "/api/v1/soc/mesures": (SOC / "mesures.py", '@router.get("/mesures"'),
    "/api/v1/hub/netstats/series": (HUB, '@router.get("/netstats/series")'),
}
ECRITURE = {"/api/v1/soc/defense/approve", "/api/v1/soc/defense/refuse"}


def test_page_statique():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in PAGE
    assert re.findall(r"<script[^>]*src=\"([^\"]+)\"", PAGE) == ["/shared/i18n.js", "/shared/dernier-releve.js"]
    assert len(re.findall(r"<script>", PAGE)) == 1 and "<link" not in PAGE
    for interdit in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "eval(", "confirm(", "alert(", "prompt(",
                     "scrollHeight", "100vh", "lorem"):
        assert interdit not in PAGE, interdit
    assert set(re.findall(r"https?://[^'\"\s]+", PAGE)) == {"http://www.w3.org/2000/svg"}     # aucune autre origine
    # chargements dynamiques : le seul script ajouté est le menu commun, hors embed et hors démonstration
    assert re.findall(r"\.src='([^']+)'", PAGE) == ["/shared/sidebar.js"] and "if(!EMB&&!DEMO)" in PAGE
    assert "onglet:'vue-ensemble'" in PAGE and "sbxVue:" in PAGE and "location.origin" in PAGE
    assert "Q.has('demo')" in PAGE and "Q.has('embed')" in PAGE and "@container a (min-width:900px)" in PAGE
    assert "credentials:'same-origin'" in PAGE and "localStorage.getItem('sbx_token')" in PAGE
    assert "if(!document.hidden)charger();},30000)" in PAGE and 'id="rafraichir"' in PAGE


def test_routes_citees_existent_et_ecritures_seulement_sade():
    citees = {re.split(r"[?']", m)[0] for m in re.findall(r"'(/api/v1/[^']+)'", PAGE)}
    assert citees == set(ROUTES), citees ^ set(ROUTES)
    for route, (fichier, deco) in ROUTES.items():
        assert deco in fichier.read_text(encoding="utf-8"), route
    # les deux seules écritures : routes d'action existantes, gardées par require_jwt (gardes inchangées)
    d = (SOC / "defense.py").read_text(encoding="utf-8")
    for nom in ("approve", "refuse"):
        assert re.search(r'@router\.post\("/%s"\)\nasync def \w+\(corps: Dict\[str, Any\], request: Request, payload: Dict\[str, Any\] = Depends\(require_jwt\)\)' % nom, d)
    assert PAGE.count("method:'POST'") == 1 and "A_APPROUVER='/api/v1/soc/defense/approve'" in PAGE and "A_ECARTER='/api/v1/soc/defense/refuse'" in PAGE
    assert {r for r in ROUTES if "approve" in r or "refuse" in r} == ECRITURE


def test_navigation_menu_d():
    m = json.loads((PAQ / "menu.d" / "101-soc-vue-ensemble.json").read_text(encoding="utf-8"))
    assert m["path"] == "/soc/vue-ensemble.html" and m["id"] != "soc"


# ── Navigateur ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def nav():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def deborde(p):
    return p.evaluate("document.documentElement.scrollWidth>window.innerWidth+1")


@pytest.mark.parametrize("largeur", [1600, 420])
def test_demo_file_sans_erreur_ni_debordement(nav, largeur, tmp_path):
    ctx = nav.new_context(viewport={"width": largeur, "height": 1000}, locale="fr-FR")
    p = ctx.new_page()
    err, ecrit = [], []
    p.on("pageerror", lambda e: err.append(str(e)))
    p.on("request", lambda r: ecrit.append(r.url) if r.method != "GET" else None)
    p.goto((WWW / "vue-ensemble.html").as_uri() + "?demo=1")
    p.wait_for_selector("#tuiles .tuile")
    assert p.locator("#demo").is_visible() and p.locator("#tuiles .tuile").count() == 5
    t = p.inner_text("#tuiles").replace(" ", " ").replace("\xa0", " ")
    assert "18 427" in t and "6 912 retenues · 11 515 observées" in t and "1 284" in t
    assert p.locator("#tuiles .tuile svg").count() == 1          # une seule série servie : menaces retenues par heure
    assert p.locator("#sit .geste").count() == 1 and "exécution automatique dans" in p.inner_text("#sit")
    assert p.locator("#monde circle").count() > 10 and p.locator("#al tr").count() == 8
    p.click("#sit .geste")
    p.wait_for_selector("#sit .fait")
    assert "démonstration" in p.inner_text("#sit .fait")
    assert not deborde(p) and err == [] and ecrit == []
    p.close()
    ctx.close()


def ouvre(nav, reps, url="vue-ensemble.html", horloge=False):
    ctx = nav.new_context(viewport={"width": 1400, "height": 1000}, locale="fr-FR")
    p = ctx.new_page()
    p.erreurs, p.appels = [], []
    p.on("pageerror", lambda e: p.erreurs.append(str(e)))
    if horloge:
        p.clock.install()

    def sert(r):
        u = r.request.url.split("http://sbx.test", 1)[1].split("#")[0]
        if u.startswith("/api/"):
            p.appels.append(r.request.method + " " + u + (" " + (r.request.post_data or "") if r.request.method == "POST" else ""))
            c = reps(r.request.method, u.split("?")[0])
            if isinstance(c, int):
                return r.fulfill(status=c, content_type="application/json", body="{}")
            return r.fulfill(status=200, content_type="application/json", body=json.dumps(c))
        f = WWW / u.split("?")[0][len("/soc/"):] if u.startswith("/soc/") else None
        if f is not None and f.is_file():
            return r.fulfill(status=200, content_type="text/html", body=f.read_text(encoding="utf-8"))
        return r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", sert)
    p.goto("http://sbx.test/soc/" + url)
    return p


def test_sans_session_tirets_et_aucune_erreur(nav):
    p = ouvre(nav, lambda m, u: 401)
    p.wait_for_function("!document.querySelector('#session').hidden")
    vals = p.locator("#tuiles .v").all_inner_texts()
    assert vals == ["—", "—", "—", "—", "—"] and p.locator("#tuiles svg").count() == 0
    assert "Session requise." in p.inner_text("#sit") and p.inner_text("#tEv") == "—" and p.locator("#sit .geste").count() == 0
    assert p.erreurs == [] and not any(a.startswith("POST") for a in p.appels)
    p.context.close()


EMP = ["c" * 64, "d" * 64]


def reponses(m, u):
    if m == "POST":
        return {"etat": "approuve", "resultat": "ok"}
    return {
        "/api/v1/soc/situations": {"situations": [
            {"id": "sade", "titre": "Propositions de SADE", "sous_titre": "2 gestes proposés", "etiquettes": [["à décider", "r"]], "urgence": 90,
             "geste": {"libelle": "Ouvrir les propositions", "href": "/soc/#tdef", "note": "", "genre": "r"}},
            {"id": "population:x", "titre": "<img src=x onerror=window.xss=1>", "sous_titre": "", "etiquettes": [], "urgence": 50,
             "geste": {"libelle": "Ouvrir la campagne dans le WAF", "href": "/waf/#campaigns", "note": "", "genre": ""}}],
            "chiffres": {"en_cours": 2, "en_cours_partiel": False, "a_decider": 1}},
        "/api/v1/soc/defense/proposals": {"admin": True, "propositions": [
            {"id": "1", "geste": "ban", "etat": "en_attente", "executable": True, "empreinte": EMP[0]},
            {"id": "2", "geste": "limiter", "etat": "en_attente", "executable": True, "empreinte": EMP[1]},
            {"id": "3", "geste": "ban", "etat": "approuve", "executable": True, "empreinte": "e" * 64}]},
        "/api/v1/waf/stats": {"total_threats": 10, "observed_threats": 5, "menaces_24h": 7, "hourly_blocks": [0] * 21 + [2, 4, 1]},
    }.get(u, 404)


def posts(p):
    return [a for a in p.appels if a.startswith("POST")]


def test_geste_par_defaut_execute_a_30_s(nav):
    p = ouvre(nav, reponses, horloge=True)
    p.wait_for_selector("#sit .geste")
    assert p.evaluate("window.xss") is None and p.locator("#sit a.lien").count() == 1
    v = p.locator("#tuiles .v").all_inner_texts()
    assert v[0] == "15" and v[1] == "7" and v[3] == "2"
    p.clock.run_for(25_000)
    assert posts(p) == [] and "exécution automatique dans 5 s" in p.inner_text("#sit")
    p.clock.run_for(6_000)
    p.wait_for_selector("#sit .fait")
    ps = posts(p)
    assert len(ps) == 2 and all(a.startswith("POST /api/v1/soc/defense/approve ") for a in ps)
    assert {json.loads(a.split(" ", 2)[2])["empreinte"] for a in ps} == set(EMP) and all(json.loads(a.split(" ", 2)[2])["simuler"] is False for a in ps)
    assert "2 gestes validés" in p.inner_text("#sit .fait") and p.erreurs == []
    p.context.close()


def test_ecarter_annule_et_refuse(nav):
    p = ouvre(nav, reponses, horloge=True)
    p.wait_for_selector("#sit .ecart")
    p.clock.run_for(10_000)
    p.click("#sit .ecart")
    p.wait_for_function("document.querySelector('#sit').textContent.includes('Écartée')")
    p.clock.run_for(40_000)
    ps = posts(p)
    assert len(ps) == 2 and all(a.startswith("POST /api/v1/soc/defense/refuse ") for a in ps) and p.erreurs == []
    p.context.close()


def test_interrupteur_suspend_et_se_souvient(nav):
    p = ouvre(nav, reponses, horloge=True)
    p.wait_for_selector("#sit .geste")
    assert p.inner_text("#auto") == "Validation automatique : active"
    p.click("#auto")
    assert p.inner_text("#auto") == "Validation automatique : suspendue" and p.evaluate("localStorage.getItem('sbx-soc-vue-auto')") == "0"
    p.clock.run_for(45_000)
    assert posts(p) == [] and "validation automatique suspendue" in p.inner_text("#sit")
    p.reload()
    p.wait_for_selector("#sit .geste")
    assert p.inner_text("#auto") == "Validation automatique : suspendue"
    p.click("#sit .geste")                     # le clic exécute tout de suite, même suspendu
    p.wait_for_selector("#sit .fait")
    assert len(posts(p)) == 2 and p.erreurs == []
    p.context.close()


def test_sans_route_pas_de_bouton(nav):
    def r(m, u):
        d = reponses(m, u)
        return {"admin": False, "propositions": [{"id": "1", "geste": "ban", "etat": "en_attente", "executable": True}]} if u.endswith("/proposals") else d
    p = ouvre(nav, r, horloge=True)
    p.wait_for_selector("#sit a.lien")
    assert p.locator("#sit .geste").count() == 0 and p.locator("#sit a.lien").count() == 2
    p.clock.run_for(40_000)
    assert posts(p) == [] and p.erreurs == []
    p.context.close()
