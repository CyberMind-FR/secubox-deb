# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4155 — lire un fichier public n'est pas une attaque : aucune règle livrée ne vise robots.txt, sitemap.xml, security.txt,
humans.txt, favicon ni /.well-known/ (robots légitimes bannis 24 h sur gk2, 01/12). Les vraies sondes restent visées."""
import json
import re
from pathlib import Path

REGLES = json.loads((Path(__file__).resolve().parents[1] / "config" / "waf-rules.json").read_text())["categories"]
PUBLICS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt", "/humans.txt", "/favicon.ico",
           "/.well-known/acme-challenge/x", "/.well-known/openid-configuration")
SONDES = ("/.svn/entries", "/.hg/store", "/crossdomain.xml", "/CHANGELOG.md")


def _touches(chemin):
    out = []
    for nom, c in REGLES.items():
        if not c.get("enabled", True):
            continue
        for m in c.get("patterns", []):
            if isinstance(m, dict) and m.get("pattern"):
                try:
                    if re.search(m["pattern"], chemin, re.I):
                        out.append((nom, m["id"]))
                except re.error:
                    pass
    return out


def test_fichiers_publics_hors_de_toute_regle():
    assert {c: _touches(c) for c in PUBLICS if _touches(c)} == {}


def test_les_vraies_sondes_restent_visees():
    for c in SONDES:
        assert any(nom == "recon_crawler" for nom, _ in _touches(c)), c
