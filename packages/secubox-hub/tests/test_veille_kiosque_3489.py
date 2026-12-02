# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#3489 : le dé SecuBox plein écran pendant la veille du kiosque (/shared/veille-kiosque.js).

Texte (SPDX, aucun HTML injecté, actif seulement sur 9078, mouvement réduit), puis vrai Chromium avec horloge simulée."""
import json
import re
from pathlib import Path

import pytest

HUB = Path(__file__).resolve().parents[1]
JS = (HUB / "www" / "shared" / "veille-kiosque.js").read_text(encoding="utf-8")
CODE = re.sub(r"(?m)^\s*//.*$", "", re.sub(r"/\*.*?\*/", "", JS, flags=re.S))
SIDEBAR = (HUB / "www" / "shared" / "sidebar.js").read_text(encoding="utf-8")
DE = HUB.parent / "secubox-webos" / "www" / "hall" / "sbx-dice.js"


def test_texte_conforme():
    assert JS.startswith("// SPDX-License-Identifier: LicenseRef-CMSD-1.0")
    for interdit in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert interdit not in CODE, interdit
    assert "location.port) !== '9078'" in CODE                    # actif seulement dans le kiosque
    assert "prefers-reduced-motion: reduce" in CODE and "'paused'" in CODE
    assert "/api/v1/system/kiosk/status" in CODE
    for ev in ("pointermove", "keydown", "touchstart", "wheel"):
        assert ev in CODE


def test_sidebar_le_charge_seulement_sur_9078():
    m = re.search(r"function chargerVeilleKiosque\(\) \{(.*?)\}\)\(\);", SIDEBAR, re.S)
    assert m and "'9078'" in m.group(1) and "/shared/veille-kiosque.js" in m.group(1)


playwright = pytest.importorskip("playwright.sync_api")

PAGE = "<!doctype html><html><head><meta charset=utf-8><title>t</title></head><body><main>admin</main>" \
       "<script src='/shared/veille-kiosque.js'></script></body></html>"


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def _ouvre(navigateur, port, veille, reduit=False):
    ctx = navigateur.new_context(viewport={"width": 800, "height": 480}, reduced_motion="reduce" if reduit else "no-preference")
    p = ctx.new_page()
    p.clock.install()
    base = f"http://sbx.test:{port}"
    p.route(f"{base}/", lambda r: r.fulfill(status=200, content_type="text/html", body=PAGE))
    p.route(f"{base}/shared/veille-kiosque.js", lambda r: r.fulfill(status=200, content_type="application/javascript", body=JS))
    p.route(f"{base}/shared/sbx-dice.js", lambda r: r.fulfill(status=200, content_type="application/javascript",
                                                             body=DE.read_text(encoding="utf-8")))
    p.route(f"{base}/shared/dice/**", lambda r: r.fulfill(status=404, body=""))
    p.route(f"{base}/api/v1/system/kiosk/status", lambda r: r.fulfill(
        status=200, content_type="application/json", body=json.dumps({"enabled": True, "veille": veille})))
    p.goto(f"{base}/")
    p.wait_for_load_state("load")
    p.clock.run_for(1000)                                           # lecture du statut
    return ctx, p


def _calque(p):
    return p.evaluate("!!document.getElementById('sbx-veille-kiosque')")


VEILLE = {"actif": True, "ecran_min": 1, "arret_min": 30, "etat": "eveil"}


def test_de_pose_avant_le_gel_puis_retire_a_l_entree(navigateur):
    ctx, p = _ouvre(navigateur, 9078, VEILLE)
    try:
        p.clock.run_for(35_000)
        assert not _calque(p)
        p.clock.run_for(10_000)                                     # 60 s - 20 s d'avance = 40 s
        assert _calque(p)
        assert p.evaluate("document.querySelector('#sbx-veille-kiosque sbx-dice') !== null")
        assert p.evaluate("getComputedStyle(document.getElementById('sbx-veille-kiosque')).zIndex") == "2147483647"
        p.mouse.move(10, 10)
        p.mouse.move(50, 60)
        assert not _calque(p)
        p.clock.run_for(30_000)
        assert not _calque(p)                                       # minuterie réarmée par l'entrée
        p.keyboard.press("a")
        p.clock.run_for(20_000)
        assert not _calque(p)
    finally:
        ctx.close()


def test_mouvement_reduit_de_immobile(navigateur):
    ctx, p = _ouvre(navigateur, 9078, VEILLE, reduit=True)
    try:
        p.clock.run_for(45_000)
        assert p.evaluate("document.querySelector('#sbx-veille-kiosque sbx-dice').hasAttribute('paused')")
    finally:
        ctx.close()


def test_rien_hors_kiosque_ni_veille_inactive(navigateur):
    ctx, p = _ouvre(navigateur, 9080, VEILLE)
    try:
        p.clock.run_for(120_000)
        assert not _calque(p) and p.evaluate("window.SbxVeilleKiosque === undefined")
    finally:
        ctx.close()
    ctx, p = _ouvre(navigateur, 9078, {"actif": False, "ecran_min": 1, "arret_min": 30})
    try:
        p.clock.run_for(120_000)
        assert not _calque(p)
    finally:
        ctx.close()
