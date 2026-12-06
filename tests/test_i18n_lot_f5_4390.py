# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4375/#4390 (bêta 3, épopée #4332) — lot F5 : pages embarquées dans un démon Go (go:embed).

MetaNews et Radio sont servies sur des vhosts publics où `/shared/` n'est ouvert qu'au LAN : un visiteur public
n'aurait pas `/shared/i18n.js`. Chaque démon embarque donc une COPIE du mécanisme (`static/i18n.js`, servie en
`/static/i18n.js`, même origine : admise par `script-src 'self'`, aucune CSP touchée) et ses catalogues
(`static/i18n/<langue>.json`, `charger("static")`). Ce test garantit que les copies restent identiques à l'original.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
ORIGINAL = DEPOT / "packages/secubox-hub/www/shared/i18n.js"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
LOT = {
    "metanews": (DEPOT / "packages/secubox-metanews/internal/web/static", ["index.html", "micro.html"]),
    "radio": (DEPOT / "packages/secubox-radio/internal/web/static", ["index.html", "radio.js", "radio-aide.js", "radio-tooltip.js"]),
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


@pytest.mark.parametrize("module", sorted(LOT))
def test_copie_i18n_identique(module):
    assert (LOT[module][0] / "i18n.js").read_bytes() == ORIGINAL.read_bytes()


@pytest.mark.parametrize("module", sorted(LOT))
def test_pages_chargent_la_copie_embarquee(module):
    d, pages = LOT[module]
    html = [p for p in pages if p.endswith(".html")]
    for p in html:
        t = (d / p).read_text(encoding="utf-8")
        assert '<script src="/static/i18n.js"></script>' in t, p
        assert "/shared/i18n.js\"" not in t, p   # /shared/ est réservé au LAN sur ces vhosts
    tout = "".join((d / p).read_text(encoding="utf-8") for p in pages)
    # langue passée explicitement : sur ce vhost public, ni /api/v1/auth/langue ni /langue/defaut (#4411)
    assert 'charger("static", window.sbxI18n.detecter())' in tout
    assert 'charger("static")' not in tout


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets(module):
    d, pages = LOT[module]
    cles = {}
    for p in pages:
        cles.update(C.cles_page((d / p).read_text(encoding="utf-8")))
    assert len(cles) >= 30
    en = json.loads((d / "i18n" / "en-US.json").read_text(encoding="utf-8"))
    for lg in LANGUES_COMPLETES:
        cat = json.loads((d / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        assert set(cat) == set(en) and set(cles) <= set(cat), lg
        for k, v in cat.items():
            assert v.strip() and set(VAR.findall(v)) == set(VAR.findall(en[k])), (lg, k)
    gb = json.loads((d / "i18n" / "en-GB.json").read_text(encoding="utf-8"))
    assert gb and set(gb) <= set(en)


def test_completude_ignore_la_copie_du_mecanisme():
    assert C.verifier(DEPOT, None) == [] or all("static/i18n" not in e for e in C.verifier(DEPOT, None))
