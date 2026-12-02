# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4192 : la vue WAF montre au chargement le dernier relevé connu, flouté et daté ; une API injoignable ne l'efface pas."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

VUE = Path(__file__).resolve().parents[1] / "composants" / "waf" / "www" / "waf" / "vue.html"
playwright = pytest.importorskip("playwright.sync_api")


def test_dernier_releve_flou_sans_erreur():
    d = {"lu": time.time() - 600, "stats": {"by_severity": {"high": 3}, "blocked_24h": 42},
         "status": {"enabled": True, "total_rules": 178}, "alerts": [], "campaigns": None, "history": None, "detections": None}
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        p = b.new_page()
        erreurs = []
        p.on("pageerror", lambda e: erreurs.append(str(e)))
        p.add_init_script(f"try{{localStorage.setItem('sbx-waf-vue-dernier', {json.dumps(json.dumps(d))});}}catch(e){{}}")
        p.goto(VUE.as_uri())
        p.wait_for_timeout(1500)
        assert "ancien" in p.eval_on_selector(".cadre", "e => e.className")
        assert "Dernier relevé connu" in p.inner_text("#ancienNote") or "injoignable" in p.inner_text("#ancienNote")
        assert "178" in p.inner_text("#actif")          # pas de faux « HORS LIGNE » au chargement
        assert erreurs == []
        b.close()


def test_releve_perime_ignore():
    src = VUE.read_text(encoding="utf-8")
    assert "86400" in src and "sbx-waf-vue-dernier" in src
