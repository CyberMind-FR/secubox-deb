# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4190 — onglet « Salle » de la posture : salle de supervision de la box, lue sur ses API locales, lecture seule."""
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
DOSSIER = PKG / "www" / "security-posture"
SALLE = (DOSSIER / "salle.html").read_text(encoding="utf-8")
INDEX = (DOSSIER / "index.html").read_text(encoding="utf-8")


def test_salle_statique():
    assert SALLE.startswith("<!DOCTYPE html>") and "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in SALLE
    assert re.findall(r"<script[^>]+src=", SALLE) == []                  # aucun script externe ; sidebar.js posé par le JS
    assert "<link" not in SALLE and "googleapis" not in SALLE and "hybrid-dark" not in SALLE
    for interdit in ("confirm(", "alert(", "prompt(", "innerHTML", "insertAdjacentHTML", "onclick=", "POST", "method:",
                     "Math.random", "setItem", "lorem"):
        assert interdit not in SALLE, interdit
    for route in ("WAF + '/stats'", "WAF + '/bans'", "WAF + '/campaigns'", "WAF + '/alerts?limit=500'", "WAF + '/populations'",
                  "API_SP + '/overview'", "'/api/v1/waf'", "'/api/v1/security-posture'"):
        assert route in SALLE, route
    assert "sbxVue" in SALLE and "onglet: 'salle'" in SALLE and "location.origin" in SALLE
    assert "Q.get('demo')" in SALLE and "Q.get('embed')" in SALLE and "'/shared/sidebar.js'" in SALLE
    assert "localStorage.getItem('sbx_token')" in SALLE and "credentials: 'same-origin'" in SALLE and "cache: 'no-store'" in SALLE
    assert "500 dernières alertes" in SALLE and "RFC 5737" in SALLE and "!document.hidden" in SALLE
    assert not re.search(r"\b(?:10|172|192\.168)\.\d+\.\d+\.\d+\b", SALLE)      # démo : adresses de documentation seulement
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", SALLE):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip


def test_onglet_dans_index():
    assert 'role="tablist"' in INDEX and 'id="oSalle"' in INDEX and 'id="oPosture"' in INDEX and "aria-selected" in INDEX
    assert "'salle.html?embed=1'" in INDEX and "'#salle'" in INDEX
    assert "e.origin !== location.origin" in INDEX and "d.onglet !== 'salle'" in INDEX
    assert "Math.max(300, Math.min(4000, d.sbxVue))" in INDEX


def test_paquet_copie_tout_le_dossier():
    regles = (PKG / "debian" / "rules").read_text(encoding="utf-8")
    assert "cp -r www/security-posture/* $(DESTDIR)/usr/share/secubox/www/security-posture/" in regles


playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def _ouvre(navigateur, url, largeur, hauteur=900):
    ctx = navigateur.new_context(viewport={"width": largeur, "height": hauteur})
    p = ctx.new_page()
    erreurs = []
    p.on("pageerror", lambda e: erreurs.append(str(e)))
    p.goto(url)
    return ctx, p, erreurs


@pytest.mark.parametrize("largeur", [1400, 420])
def test_demo_sans_erreur_ni_debordement(navigateur, largeur):
    ctx, p, err = _ouvre(navigateur, (DOSSIER / "salle.html").as_uri() + "?demo=1", largeur)
    p.wait_for_selector("#frise svg")
    assert p.is_visible("#demo") and p.inner_text("#etat") == "DÉMONSTRATION"
    assert p.locator("#kpis .skpi").count() == 7 and p.locator("#radar svg circle").count() > 10
    assert p.locator("#incidents tbody tr").count() > 0 and "non mesuré" in p.text_content("#frise")
    assert p.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert err == []
    ctx.close()


def test_sans_session_tirets_sans_erreur(navigateur):
    ctx, p, err = _ouvre(navigateur, (DOSSIER / "salle.html").as_uri() + "?embed=1", 1400)
    p.wait_for_selector("#session:not([hidden])")
    assert p.inner_text("#etat") == "SESSION REQUISE"
    assert {p.inner_text(f"#kpis .skpi >> nth={i} >> b") for i in range(7)} == {"—"}
    assert err == []
    ctx.close()


# ---- Vraies routes simulées : calculs refaits côté page, onglet encadré dans index.html ----
def _iso(dt_s):
    return datetime.fromtimestamp(dt_s, timezone.utc).isoformat()


def _routes(maintenant):
    alertes = [{"timestamp": _iso(maintenant - 60 * i), "client_ip": "198.51.100.%d" % (i % 3), "category": "scanners" if i % 2 else "auth_smtp:sasl_failed",
                "severity": "high" if i % 2 else "medium", "host": "h<b>x</b>", "path": "/", "action": "detect"} for i in range(30)]
    return {
        "/api/v1/waf/stats": (200, {"threats_today": 42, "observed_today": 99, "by_category": {"scanners": 15, "auth_smtp:sasl_failed": 15}}),
        "/api/v1/waf/bans": (200, {"bans": [{"ip": "198.51.100.1", "reason": "scanners"}], "total": 1}),
        "/api/v1/waf/campaigns": (200, {"available": True, "attaquants": 3, "campagnes": [{"signature": "abc", "outil": "nuclei", "nb_attaquants": 3}]}),
        "/api/v1/waf/alerts": (200, {"alerts": alertes, "aggregated": False}),
        "/api/v1/security-posture/overview": (200, {"overall": {"score": 81.5, "level": 4, "name": "Elevated"}, "coverage": 0.7,
                                                    "domains": [], "findings": [], "cspn": None, "tpn": None}),
        "/api/v1/waf/populations": (500, {}),
    }


def _servir(p, routes, appels):
    def gerer(r, *_):
        url = r.request.url.split("http://sbx.test", 1)[1]
        chemin = url.split("?")[0].split("#")[0]
        if chemin.startswith("/api/"):
            appels.append((r.request.method, url))
            statut, corps = routes.get(chemin, (404, {}))
            r.fulfill(status=statut, content_type="application/json", body=json.dumps(corps))
        elif chemin == "/security-posture/salle.html":
            r.fulfill(status=200, content_type="text/html", body=SALLE)
        elif chemin in ("/security-posture/", "/security-posture/index.html"):
            r.fulfill(status=200, content_type="text/html", body=INDEX)
        elif chemin.startswith("/shared/"):
            r.fulfill(status=200, content_type="application/javascript", body="")
        else:
            r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", gerer)


def test_salle_calcule_depuis_les_routes_de_la_box(navigateur):
    ctx = navigateur.new_context(viewport={"width": 1400, "height": 900})
    p = ctx.new_page()
    err, appels = [], []
    p.on("pageerror", lambda e: err.append(str(e)))
    _servir(p, _routes(time.time()), appels)
    p.goto("http://sbx.test/security-posture/salle.html?embed=1")
    p.wait_for_selector("#incidents tbody tr")
    vals = [p.inner_text(f"#kpis .skpi >> nth={i} >> b") for i in range(7)]
    assert vals == ["42", "30", "1", "3", "1", "81,5", "—"]          # populations en panne : « — », pas de panne générale
    assert p.inner_text("#etat") == "EN LIGNE" and p.is_hidden("#session")
    assert "h<b>x</b>" in p.inner_text("#incidents") and p.locator("#incidents b").count() == 0
    assert "banni" in p.inner_text("#incidents")                    # 198.51.100.1 est dans les bans actifs
    assert {m for m, _ in appels} == {"GET"} and any("/api/v1/waf/alerts?limit=500" == u for _, u in appels)
    assert err == []
    ctx.close()


def test_onglet_salle_dans_index(navigateur):
    ctx = navigateur.new_context(viewport={"width": 1400, "height": 900})
    p = ctx.new_page()
    err, appels = [], []
    p.on("pageerror", lambda e: err.append(str(e)))
    _servir(p, _routes(time.time()), appels)
    p.goto("http://sbx.test/security-posture/")
    p.wait_for_function("document.getElementById('etat').textContent === 'DEFCON 4'")
    assert p.get_attribute("#oPosture", "aria-selected") == "true" and p.is_hidden("#vSalle")
    assert p.get_attribute("#cadreSalle", "src") is None
    p.click("#oSalle")
    assert p.get_attribute("#oSalle", "aria-selected") == "true" and p.is_hidden("#vPosture") and p.url.endswith("#salle")
    assert p.get_attribute("#cadreSalle", "src") == "salle.html?embed=1"
    p.wait_for_function("parseInt(document.getElementById('cadreSalle').style.height) > 0")
    h = int(p.evaluate("parseInt(document.getElementById('cadreSalle').style.height)"))
    assert 304 <= h <= 4004
    p.click("#oPosture")
    assert p.is_visible("#vPosture") and not p.url.endswith("#salle")
    p.goto("http://sbx.test/security-posture/#salle")
    p.wait_for_selector("#vSalle:not([hidden])")
    assert err == []
    ctx.close()
