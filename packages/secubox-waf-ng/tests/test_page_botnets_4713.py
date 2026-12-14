# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Page « Botnets » du WAF gk2 (#4713) : lecture seule, onglet branché, clés traduites partout."""
import json
import re
from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "composants" / "waf" / "www" / "waf"
PAGE = (WWW / "botnets.html").read_text()


def _cles() -> set[str]:
    k = set(re.findall(r'data-i18n="([\w.]+)"', PAGE))
    k |= set(re.findall(r"T\('([\w.]+)'", PAGE))
    k |= set(re.findall(r"'(botnets\.etat\.\w+)'", PAGE))
    return k | {"index.onglet.botnets", "index.aide.botnets"}


def test_lecture_seule_et_sure():
    assert "innerHTML" not in PAGE and "confirm(" not in PAGE and "alert(" not in PAGE
    assert "method:" not in PAGE and "POST" not in PAGE  # aucun geste : réglages sur le banc gk6
    assert "/api/v1/sas-analyse/" in PAGE and "SPDX-License-Identifier" in PAGE


def test_onglet_branche():
    idx = (WWW / "index.html").read_text()
    assert 'data-tab="botnets"' in idx and "botnets: 'botnets'" in idx and "HAUTEUR_MAX.botnets" in idx


def test_cles_traduites():
    for lang in ("en-US", "de-DE", "es-ES", "it-IT"):
        cat = json.loads((WWW / "i18n" / f"{lang}.json").read_text())
        manque = sorted(_cles() - set(cat))
        assert not manque, (lang, manque)
