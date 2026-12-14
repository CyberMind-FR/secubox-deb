# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4362 — /waf/ : onglets regroupés en quatre familles, « Tromperie », une phrase d'aide par onglet.

Les fragments hérités (#overview, #attackers, #sites:<nom>, #modes:<vue>…) ouvrent la bonne famille et le bon onglet.
Statique + vrai navigateur (Playwright, mode démo, aucune API).
"""
import re
from pathlib import Path

import pytest

W = Path(__file__).resolve().parents[1] / "composants" / "waf" / "www" / "waf"
INDEX = (W / "index.html").read_text(encoding="utf-8")
FAMILLES = {
    "synthese": ["vue", "sites"],
    "menaces": ["overview", "attackers", "campaigns", "history"],
    "trafic": ["visits", "recon"],
    "defense": ["decoys", "deception", "captures", "botnets", "filtresia", "modes", "config"],
}


def test_familles_et_onglets_statiques():
    fam = re.findall(r'class="waf-fam[^"]*"[^>]*data-famille="([a-z]+)">([^<]+)<', INDEX)
    assert fam == [("synthese", "Synthèse"), ("menaces", "Menaces"), ("trafic", "Trafic"), ("defense", "Défense")]
    onglets = re.findall(r'data-famille="([a-z]+)" data-tab="([a-z]+)"', INDEX)
    assert {f: [t for g, t in onglets if g == f] for f in FAMILLES} == FAMILLES
    assert 'data-tab="deception"' in INDEX and ">Tromperie</button>" in INDEX and ">Deception<" not in INDEX
    assert 'role="tablist"' in INDEX and 'id="wafAide"' in INDEX and "min-height:44px" in INDEX


def test_une_aide_par_onglet():
    bloc = INDEX[INDEX.index("const AIDES = {"):INDEX.index("};", INDEX.index("const AIDES = {"))]
    cles = re.findall(r"^\s+([a-z]+): \"", bloc, re.M)
    assert sorted(cles) == sorted(t for ts in FAMILLES.values() for t in ts)
    assert "Temps réel" in bloc and "un an" in bloc and "7 rotations" in bloc


playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(navigateur, fragment="", taille=None):
    ctx = navigateur.new_context(viewport=taille or {"width": 1300, "height": 900})
    p = ctx.new_page()
    p.set_default_timeout(6000)
    err = []
    p.on("pageerror", lambda e: err.append(str(e)))

    def servir(r):
        u = r.request.url.split("?")[0].split("#")[0].split("g.test")[1]
        f = W / (u[len("/waf/"):] or "index.html")
        if u.startswith("/waf/") and f.is_file() and f.suffix in (".html", ".js"):
            return r.fulfill(status=200, content_type="text/javascript" if u.endswith(".js") else "text/html", body=f.read_text(encoding="utf-8"))
        return r.fulfill(status=404, body="")
    p.route("http://g.test/**", servir)
    p.goto("http://g.test/waf/?demo=1" + fragment)
    return ctx, p, err


def etat(p):
    return p.evaluate("""() => ({
        famille: document.querySelector('#wafFamilles [aria-selected="true"]').dataset.famille,
        onglet: document.querySelector('#wafTabs [aria-selected="true"]').dataset.tab,
        visibles: Array.from(document.querySelectorAll('#wafTabs .waf-tab')).filter(b => !b.hidden).map(b => b.dataset.tab),
        aide: document.getElementById('wafAide').textContent})""")


@pytest.mark.parametrize("fragment,famille,onglet", [
    ("", "synthese", "vue"), ("#vue", "synthese", "vue"), ("#sites:www.example.org", "synthese", "sites"),
    ("#overview", "menaces", "overview"), ("#attackers", "menaces", "attackers"), ("#history", "menaces", "history"),
    ("#campaigns", "menaces", "campaigns"), ("#visits", "trafic", "visits"), ("#recon", "trafic", "recon"),
    ("#decoys", "defense", "decoys"), ("#deception", "defense", "deception"), ("#filtresia", "defense", "filtresia"),
    ("#modes:php", "defense", "modes"), ("#config", "defense", "config"), ("#inconnu", "synthese", "vue"),
])
def test_fragment_herite_ouvre_famille_et_onglet(navigateur, fragment, famille, onglet):
    ctx, p, err = ouvre(navigateur, fragment)
    e = etat(p)
    assert (e["famille"], e["onglet"]) == (famille, onglet)
    assert e["visibles"] == FAMILLES[famille] and e["aide"]
    assert err == []
    ctx.close()


def test_famille_clavier_et_dernier_onglet(navigateur):
    ctx, p, err = ouvre(navigateur)
    p.click('#wafFamilles [data-famille="menaces"]')
    assert etat(p)["onglet"] == "overview" and "Temps réel" in etat(p)["aide"]
    p.click('#wafTabs [data-tab="history"]')
    assert "un an" in etat(p)["aide"]
    p.focus('#wafTabs [data-tab="history"]')
    p.keyboard.press("ArrowLeft")
    assert etat(p)["onglet"] == "campaigns" and p.evaluate("document.activeElement.dataset.tab") == "campaigns"
    p.keyboard.press("End")
    assert etat(p)["onglet"] == "history"
    p.focus('#wafFamilles [data-famille="menaces"]')
    p.keyboard.press("ArrowRight")
    assert etat(p)["famille"] == "trafic" and p.evaluate("document.activeElement.dataset.famille") == "trafic"
    p.keyboard.press("ArrowLeft")
    assert etat(p)["onglet"] == "history"   # la famille rouvre son dernier onglet
    assert p.evaluate("location.hash") == "#history"
    p.click('#wafFamilles [data-famille="defense"]')
    p.click('#wafTabs [data-tab="deception"]')
    assert p.inner_text('#wafTabs [aria-selected="true"]') == "Tromperie"
    assert err == []
    ctx.close()


def test_telephone_390_sans_debordement_cibles_44(navigateur):
    ctx, p, err = ouvre(navigateur, "#config", {"width": 390, "height": 844})
    for f in FAMILLES:
        p.click(f'#wafFamilles [data-famille="{f}"]')
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), f
        h = p.evaluate("Array.from(document.querySelectorAll('#wafFamilles .waf-fam, #wafTabs .waf-tab')).filter(b => !b.hidden).map(b => b.getBoundingClientRect().height)")
        assert min(h) >= 44, (f, h)
    assert err == []
    ctx.close()
