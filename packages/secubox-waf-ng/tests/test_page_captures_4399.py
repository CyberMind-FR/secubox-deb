# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4399 : onglet Captures du sas telnet — lecture seule, contenu des robots jamais interprété en HTML."""
import json
import re
from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "composants/waf/www/waf"
PAGE = (WWW / "captures.html").read_text(encoding="utf-8")
INDEX = (WWW / "index.html").read_text(encoding="utf-8")


def test_jamais_innerhtml_ni_geste():
    assert "innerHTML" not in PAGE and "insertAdjacentHTML" not in PAGE and "outerHTML" not in PAGE
    assert PAGE.count("method:'POST'") == 1 and "X-SBX-Geste" in PAGE and "confirm(" in PAGE
    assert "/api/v1/sas-telnet/" in PAGE


def test_onglet_defense():
    assert 'data-famille="defense" data-tab="captures"' in INDEX
    assert "captures: 'captures'" in INDEX
    assert 'captures: "Sas telnet' in INDEX


def test_cles_dans_les_catalogues():
    cles = set(re.findall(r'(?:data-i18n="|T\(")(captures\.[^"]+)"', PAGE)) | {"index.onglet.captures", "index.aide.captures"}
    for f in WWW.glob("i18n/*.json"):
        cat = json.loads(f.read_text(encoding="utf-8"))
        assert not cles - cat.keys(), (f.name, cles - cat.keys())


def test_liste_masque_les_sources():
    liste = PAGE[PAGE.index("function liste()"):PAGE.index("function ligne(")]
    assert "masque(s.src)" in liste and liste.count("s.src") == 1


def test_confirmation_dans_les_deux_sens():
    g = PAGE[PAGE.index("function geste("):PAGE.index("function statut(")]
    assert "if(!confirm(q))return;" in g and "captures.sw.conf.redir.off" in g and "captures.sw.conf.collecte.off" in g
    assert "if(actif&&!confirm" not in g
