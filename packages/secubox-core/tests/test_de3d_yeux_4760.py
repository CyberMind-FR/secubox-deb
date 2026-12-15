# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4760 — accueil de nœud en « multi yeux » : les quatre cercles des coins de la mire montrent le même dé, chacun de sa caméra.

Vérifié : un seul contexte WebGL (les yeux sont des canvas 2D), quatre vues distinctes et non vides, au plus ~15 images/s pour
les yeux, orbite qui avance puis fixe sous prefers-reduced-motion, pause onglet caché, repli sans WebGL 2 (mires seules, sans
erreur), placement dans les cercles r=92 et les six langues identiques sur ce point."""
import os

import pytest

from banc_noeud import PKG

PAGES = sorted((PKG / "www" / "noeud").glob("index*.html"))


def test_six_langues_portent_les_yeux():
    assert len(PAGES) == 6
    for p in PAGES:
        t = p.read_text(encoding="utf-8")
        assert t.count('<div class="oeil" aria-hidden="true"><canvas></canvas></div>') == 4, p.name
        assert "yeux:yeux.map(" in t and ".etroit .oeil{display:none}" in t, p.name


from test_de3d_3938 import FIGE, SANS_GL, Ouverte, attend, pixels, playwright  # noqa: E402


@pytest.fixture(scope="module")
def nav():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch(args=["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"])
        yield b
        b.close()

COMPTE = ("window.__ctx=[];const g_=HTMLCanvasElement.prototype.getContext;HTMLCanvasElement.prototype.getContext=function(t,...a){"
          "const r=g_.call(this,t,...a);if(r&&!window.__ctx.some(x=>x[1]===r))window.__ctx.push([t,r]);return r};"
          "window.__dess=0;const D=WebGL2RenderingContext.prototype.drawArrays;WebGL2RenderingContext.prototype.drawArrays=function(...a){"
          "window.__dess++;return D.apply(this,a)};")


def _yeux(o):
    return o.p.evaluate("""[...document.querySelectorAll('.oeil')].map(e=>{const r=e.getBoundingClientRect(),c=e.firstChild;
      return {x:r.left+r.width/2,y:r.top+r.height/2,w:r.width,cw:c.width,op:getComputedStyle(e).opacity,cache:e.hidden}})""")


def test_quatre_yeux_un_seul_contexte_webgl(nav):
    with Ouverte(nav, 1280, 900, init=COMPTE) as o:
        o.p.wait_for_timeout(1500)
        assert o.p.evaluate("__ctx.filter(x=>x[0]==='webgl2').length") == 1
        assert o.p.evaluate("__ctx.filter(x=>x[0]!=='2d'&&x[0]!=='webgl2').length") == 0
        y = _yeux(o)
        e = o.p.evaluate("(()=>{const m=document.getElementById('rond').getScreenCTM();return [m.a,m.e,m.f]})()")
        for k, v in enumerate(y):
            assert not v["cache"] and float(v["op"]) == 1 and v["cw"] >= 24
            assert abs(v["x"] - ((1010 if k % 2 else 190) * e[0] + e[1])) < 1.5
            assert abs(v["y"] - ((170 if k < 2 else 630) * e[0] + e[2])) < 1.5 and abs(v["w"] - 176 * e[0]) < 1.5
        im = o.image()
        vues = [im.crop((int(v["x"] - v["w"] * .3), int(v["y"] - v["w"] * .3), int(v["x"] + v["w"] * .3), int(v["y"] + v["w"] * .3)))
                for v in y]
        for v in vues:
            assert len(set(pixels(v))) > 300                      # une scène, pas un disque vide
        assert len({v.tobytes() for v in vues}) == 4                 # quatre points de vue distincts
        # le dé central reste dessiné après les yeux (caméra principale intacte)
        r = o.p.evaluate("(()=>{const r=document.getElementById('de3d').getBoundingClientRect();return [r.left,r.top,r.width]})()")
        centre = im.crop((int(r[0] + r[2] * .3), int(r[1] + r[2] * .2), int(r[0] + r[2] * .7), int(r[1] + r[2] * .6)))
        assert len(set(pixels(centre))) > 2000
        # cadence : sur ~1 s, au plus ~16 passes des yeux (4 dessins chacune) en plus des images principales
        a, t0 = o.p.evaluate("[sbxDe3d.etat(),performance.now()]")
        o.p.wait_for_timeout(1000)
        b, t1 = o.p.evaluate("[sbxDe3d.etat(),performance.now()]")
        assert b["orbite"] != a["orbite"]
        assert 1 <= b["passes"] - a["passes"] <= (t1 - t0) / 66.7 + 2, (a, b)   # au plus ~15 passes des yeux par seconde
        assert o.erreurs == []
        if os.environ.get("SBX_NOEUD_CAPTURES"):
            im.save(os.path.join(os.environ["SBX_NOEUD_CAPTURES"], "de3d-multi.png"))
        # onglet caché : tout s'arrête, yeux compris
        o.p.evaluate("Object.defineProperty(document,'hidden',{get:()=>true,configurable:true});document.dispatchEvent(new Event('visibilitychange'))")
        o.p.evaluate("__dess=0")
        o.p.wait_for_timeout(400)
        assert o.p.evaluate("__dess") == 0 and o.p.evaluate("sbxDe3d.etat().marche") is False


def test_yeux_fixes_sous_mouvement_reduit_et_fige(nav):
    with Ouverte(nav, 1024, 768, reduced_motion="reduce") as o:
        o.p.wait_for_timeout(800)
        assert o.p.evaluate("sbxDe3d.etat().orbite") == 0
        assert all(v["cw"] >= 24 for v in _yeux(o)) and o.erreurs == []
    with Ouverte(nav, 1024, 768, init=FIGE) as o:
        o.p.wait_for_timeout(300)
        im = o.image()
        for v in _yeux(o):                                           # figé : les yeux sont quand même dessinés, une fois
            c = im.crop((int(v["x"] - 20), int(v["y"] - 20), int(v["x"] + 20), int(v["y"] + 20)))
            assert len(set(pixels(c))) > 30


def test_sans_webgl_les_mires_restent_seules(nav):
    with Ouverte(nav, 1280, 900, init=SANS_GL, pret=False) as o:
        attend(o.p, "!!document.querySelector('#scene.repli sbx-dice')", 30)
        assert all(v["cache"] for v in _yeux(o)) and o.erreurs == []
        assert o.p.evaluate("document.querySelectorAll('.mire use').length") == 4


def test_ecran_etroit_sans_yeux(nav):
    with Ouverte(nav, 400, 850, init=FIGE) as o:
        assert all(v["w"] == 0 for v in _yeux(o))
