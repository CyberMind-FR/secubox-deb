# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4372 (bêta 3, épopée #4332) — lot E6 : console du WAF et pages de synthèse (catalogue unique "waf")."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
WAF = DEPOT / "packages" / "secubox-waf-ng"
DOSSIER = WAF / "composants" / "waf" / "www" / "waf"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
PAGES = ["index.html", "vue.html", "tableau.html", "menaces.html", "micro.html", "surfaces.html", "visites.html"]
CONSTRUITES = (
    [f"index.aide.{x}" for x in ("vue", "sites", "overview", "attackers", "campaigns", "history", "visits", "recon",
                                 "decoys", "deception", "filtresia", "modes", "config")]
    + [f"vue.type.{x}" for x in ("inj", "xss", "trav", "leurre", "bot", "brute", "scan", "autre")]
    + [f"vue.grav.{x}" for x in ("critical", "high", "medium", "low", "info", "audit")]
    + [f"vue.act.{x}" for x in ("robot", "banned", "blocked", "block", "warning", "log", "captured", "limited")]
    + [f"micro.cat.{x}" for x in ("robots", "scanners", "recon_crawler", "honeypot", "host_anomaly:unrouted",
                                  "host_anomaly:ip_literal", "sqli", "xss", "traversal", "bruteforce")]
)
# Ancienne console hors waf/ : non installée par debian/rules, non servie (#4372).
EXCLUES = [WAF / "composants" / "waf" / "www" / "index.html"]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _pages():
    return "".join((DOSSIER / p).read_text(encoding="utf-8") for p in PAGES)


def _cat(langue):
    return json.loads((DOSSIER / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def test_catalogues_complets_et_coherents():
    tout = _pages()
    cles = C.cles_page(tout)
    assert len(cles) >= 100
    en = _cat("en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(CONSTRUITES) <= set(d), (langue, sorted(set(CONSTRUITES) - set(d)))
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat("en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("page", PAGES)
def test_chaque_page_charge_i18n_et_le_module_waf(page):
    s = (DOSSIER / page).read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in s
    assert re.search(r"""charger\(\s*["']waf["']""", s)
    assert re.search(r"T\(\s*\"" + re.escape(page[:-5]) + r"\.", s)


def test_cles_construites_utilisees_par_la_page():
    tout = _pages()
    for k in CONSTRUITES:
        assert k.rsplit(".", 1)[-1] in tout, k


def test_catalogues_installes():
    rules = (WAF / "debian" / "rules").read_text(encoding="utf-8")
    assert "cp -r composants/waf/www/waf/. debian/secubox-waf-ng/usr/share/secubox/www/waf/" in rules


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES, ids=lambda p: p.name)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in page.read_text(encoding="utf-8")


def test_pas_de_locale_fr_en_dur():
    for ligne in _pages().splitlines():
        assert not re.search(r"""(toLocale\w*|Format)\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
