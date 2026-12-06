# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4413 (bêta 3, épopée #4332) — lot F7 : pages publiques du BBS (gabarits Go html/template), traduites CÔTÉ SERVEUR.

bbs.<domaine> est public, sans /shared/, et sa CSP n'admet que des scripts de même origine : aucun script n'est ajouté,
la CSP n'est pas touchée. Chaque gabarit est compilé une fois par langue avec `{{tr "clé" "français" …}}` ; la langue
vient d'Accept-Language (repli fr-FR). Les quelques textes des scripts statiques passent par l'attribut
`data-sbx-textes` (JSON échappé par html/template), lu par `tx('clé', 'français')`. Les textes fixes posés par le code Go
(titres, messages ?err=/?msg=) passent par la table fermée `textesFixes`/`prefixesFixes` d'i18n.go.

Ce test complète scripts/i18n-completude.py, qui ne lit que la syntaxe `T(…)`/`data-i18n` des pages www/ :
catalogues en-US, de-DE, es-ES, it-IT complets et cohérents, en-GB en surcharge partielle de en-US.
"""
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
WEB = DEPOT / "packages" / "secubox-bbs" / "internal" / "web"
COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
TR = re.compile(r'\{\{tr "([^"]+)" ("(?:[^"\\]|\\.)*")')
TX = re.compile(r"""\btx\(\s*['"]([\w.\-]+)['"]\s*,\s*(['"])((?:(?!\2).)*)\2""")
FIXE = re.compile(r'^\t"((?:[^"\\]|\\.)*)":\s+"(bbs\.go\.[^"]+)",$', re.M)
PREFIXE = re.compile(r'^\t\{"((?:[^"\\]|\\.)*)",\s+"(bbs\.go\.pre\.[^"]+)"\},$', re.M)


def _cles():
    cles = {}
    for p in sorted((WEB / "templates").glob("*.html")):
        for k, fr in TR.findall(p.read_text(encoding="utf-8")):
            fr = json.loads(fr)
            assert cles.get(k, fr) == fr, f"clé {k} : deux textes français différents"
            cles[k] = fr
    for p in sorted((WEB / "static").glob("*.js")):
        for k, _q, fr in TX.findall(p.read_text(encoding="utf-8")):
            cles.setdefault(k, fr)
    go = (WEB / "i18n.go").read_text(encoding="utf-8")
    for fr, k in FIXE.findall(go) + PREFIXE.findall(go):
        cles[k] = json.loads(f'"{fr}"')
    return cles


def _cat(langue):
    return json.loads((WEB / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def test_gabarits_balises():
    cles = _cles()
    assert len(cles) >= 500, len(cles)
    assert any(k.startswith("js.") for k in cles) and any(k.startswith("bbs.go.") for k in cles)


@pytest.mark.parametrize("langue", COMPLETES)
def test_catalogue_complet_et_coherent(langue):
    cles, d, en = _cles(), _cat(langue), _cat("en-US")
    assert set(d) == set(en), langue
    assert set(cles) <= set(d), sorted(set(cles) - set(d))[:10]
    for k, v in d.items():
        assert isinstance(v, str) and v.strip(), (langue, k)
        if k in cles:
            assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)


def test_en_gb_surcharge_partielle():
    gb, en = _cat("en-GB"), _cat("en-US")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


def test_aucun_script_ajoute_ni_identifiant_traduit():
    """La traduction n'ajoute aucune balise script ; routes, attributs techniques et valeurs de formulaire restent hors tr."""
    for p in (WEB / "templates").glob("*.html"):
        s = re.sub(r"\{\{/\*.*?\*/\}\}|<!--.*?-->", "", p.read_text(encoding="utf-8"), flags=re.S)
        assert "<script>" not in s and "<script >" not in s, p.name   # aucun script en ligne
        assert not re.search(r'(?:href|src|action|name|value|class|id|data-[\w-]+)="\{\{tr ', s), p.name
        for k, fr in TR.findall(s):
            assert not json.loads(fr).startswith(("/", "http")), (p.name, k)


def test_textes_des_scripts_lus_depuis_l_attribut():
    """Les scripts lisent data-sbx-textes (aucun catalogue chargé par le réseau) ; chaque page qui les charge le porte."""
    for js in ("coquille.js", "editeur.js", "newsroom.js", "micro-aide.js"):
        s = (WEB / "static" / js).read_text(encoding="utf-8")
        assert "data-sbx-textes" in s and "fetch(" not in s.split("function tx")[0], js
    for p in (WEB / "templates").glob("*.html"):
        s = p.read_text(encoding="utf-8")
        for m in re.finditer(r"<html\b[^>]*>", s):
            assert 'lang="{{langue}}"' in m.group(0) and 'data-sbx-textes="{{textesJS}}"' in m.group(0), p.name
