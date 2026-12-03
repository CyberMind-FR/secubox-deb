# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4194 : /shared/sidebar.js garde le dernier relevé de chaque GET /api/ ; chargement lent sans flou ni note (#4257), repli annoncé en panne."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

SIDEBAR = (Path(__file__).resolve().parents[1] / "www" / "shared" / "sidebar.js").read_text(encoding="utf-8")
playwright = pytest.importorskip("playwright.sync_api")
O = "http://box.test"
PAGE = """<!doctype html><html><head><script src="/shared/sidebar.js"></script></head><body>
<div id="v">vide</div><button id="rafraichir">Rafraîchir</button><script>
var n=0;function charge(){fetch('/api/v1/x/etat').then(function(r){return r.ok?r.json():null}).then(function(d){n++;document.getElementById('v').textContent=d?d.val:'hors ligne';});}
document.getElementById('rafraichir').addEventListener('click',charge);charge();
</script></body></html>"""


def _page(pw, mode, ancien=True, chemin="/api/v1/x/etat"):
    b = pw.chromium.launch()
    p = b.new_page()
    err = []
    p.on("pageerror", lambda e: err.append(str(e)))

    def route(rt):
        u = rt.request.url
        if u.endswith("/shared/sidebar.js"):
            return rt.fulfill(body=SIDEBAR, content_type="application/javascript; charset=utf-8")
        if u.endswith("/page"):
            return rt.fulfill(body=PAGE.replace("/api/v1/x/etat", chemin), content_type="text/html; charset=utf-8")
        if "/api/v1/x/" in u or "/api/v1/auth/" in u:
            if mode == "lent":
                return rt.fulfill(body=json.dumps({"val": "frais"}), content_type="application/json")
            if mode == "panne":
                return rt.fulfill(status=502, body="")
            if mode == "401":
                return rt.fulfill(status=401, body="")
        return rt.fulfill(status=404, body="")
    p.route("**/*", route)
    if ancien:
        cle = "sbx-dr:" + chemin
        v = json.dumps({"t": int(time.time() * 1000) - 600000, "ct": "application/json", "b": json.dumps({"val": "ancien"})})
        p.add_init_script(f"try{{localStorage.setItem({json.dumps(cle)},{json.dumps(v)})}}catch(e){{}}")
    if mode == "lent":   # réseau lent simulé dans la page (le fetch d'origine que sidebar.js enveloppe)
        p.add_init_script("(function(){var f=window.fetch.bind(window);window.fetch=function(u,i){return new Promise(function(ok){setTimeout(ok,1200)}).then(function(){return f(u,i)})}})()")
    p.goto(O + "/page")
    return b, p, err


def test_lent_montre_l_ancien_sans_flou_ni_note_puis_le_frais():
    """#4257 : API lente au chargement, le dernier relevé s'affiche tel quel ; les valeurs fraîches le remplacent sans bruit."""
    with playwright.sync_playwright() as pw:
        b, p, err = _page(pw, "lent")
        p.wait_for_timeout(700)
        assert p.inner_text("#v") == "ancien"
        assert "sbx-ancien" not in p.evaluate("document.documentElement.className")
        assert p.query_selector("#sbx-dr-note") is None
        p.wait_for_timeout(3500)
        assert p.inner_text("#v") == "frais" and "sbx-ancien" not in p.evaluate("document.documentElement.className")
        assert p.query_selector("#sbx-dr-note") is None
        assert err == []
        b.close()


def test_panne_rend_l_ancien_annonce():
    with playwright.sync_playwright() as pw:
        b, p, err = _page(pw, "panne")
        p.wait_for_timeout(800)
        assert p.inner_text("#v") == "ancien" and "injoignable" in p.inner_text("#sbx-dr-note")
        assert err == []
        b.close()


def test_401_jamais_servi_du_cache():
    with playwright.sync_playwright() as pw:
        b, p, err = _page(pw, "401")
        p.wait_for_timeout(800)
        assert p.inner_text("#v") == "hors ligne"
        b.close()


def test_route_d_authentification_jamais_gardee():
    with playwright.sync_playwright() as pw:
        b, p, err = _page(pw, "panne", chemin="/api/v1/auth/etat")
        p.wait_for_timeout(800)
        assert p.inner_text("#v") == "hors ligne"
        b.close()
