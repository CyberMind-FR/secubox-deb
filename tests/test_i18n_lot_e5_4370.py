# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4370 (bêta 3, épopée #4332) — lot E5 : composants de secubox-p2p, -qos, -repo, -routes, -tor, -ytsas."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
PKG = DEPOT / "packages"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# T('clé', …) en guillemets simples : invisible de scripts/i18n-completude.py, contrôlé ici.
T_SIMPLE = re.compile(r"""\bT\(\s*'([A-Za-z0-9_.\-]+)'\s*,""")
# module d'URL -> (paquet, dossier de la page)
LOT = {
    "meshname": ("secubox-p2p", "composants/meshname/www/meshname"),
    "nettweak": ("secubox-qos", "composants/nettweak/www/nettweak"),
    "traffic": ("secubox-qos", "composants/traffic/www/traffic"),
    "releases": ("secubox-repo", "composants/release/www/releases"),
    "netdiag": ("secubox-routes", "composants/netdiag/www/netdiag"),
    "proxypac": ("secubox-tor", "composants/proxypac/www/proxypac"),
    "torrent": ("secubox-ytsas", "composants/torrent/www/torrent"),
}
CONSTRUITES = {
    "traffic": [f"preset.{p}{s}" for p in ("gaming", "streaming", "work_from_home") for s in ("", ".d")],
    "netdiag": [f"direct.groupe.{g}" for g in ("Interfaces", "Tunnels", "Conteneurs")],
}
# Copie servie dans le conteneur torrent, sans /shared/ : reste autonome.
EXCLUES = [("secubox-ytsas", "composants/torrent/lxc/www/index.html")]
# Installation des catalogues : motif attendu dans debian/rules du paquet.
INSTALLE = {
    "meshname": "cp -r composants/meshname/www/meshname/.",
    "nettweak": "cp -r composants/nettweak/www/.",
    "traffic": "composants/traffic/www/traffic/i18n/*.json",
    "releases": "cp -r composants/release/www/releases/*",
    "netdiag": "cp -r composants/netdiag/www/.",
    "proxypac": "cp -r composants/proxypac/www/.",
    "torrent": "cp -r composants/torrent/www/torrent/.",
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _page(module):
    paquet, dossier = LOT[module]
    return (PKG / paquet / dossier / "index.html").read_text(encoding="utf-8")


def _cat(module, langue):
    paquet, dossier = LOT[module]
    return json.loads((PKG / paquet / dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    page = _page(module)
    cles = C.cles_page(page)
    simples = set(T_SIMPLE.findall(page))
    assert len(cles) + len(simples) >= 10
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert simples <= set(d), (langue, sorted(simples - set(d))[:10])
        assert set(CONSTRUITES.get(module, [])) <= set(d), langue
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("module", sorted(LOT))
def test_page_charge_i18n_et_son_module(module):
    s = _page(module)
    assert "/shared/i18n.js" in s
    assert re.search(r"""charger\(\s*["']%s["']""" % re.escape(module), s)


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    page = _page(module)
    for k in CONSTRUITES[module]:
        assert k.split(".")[0] + "." in page and k.split(".")[-1] in page, k


@pytest.mark.parametrize("module", sorted(INSTALLE))
def test_catalogues_installes(module):
    rules = (PKG / LOT[module][0] / "debian" / "rules").read_text(encoding="utf-8")
    assert INSTALLE[module] in rules


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("paquet,page", EXCLUES)
def test_pages_exclues_restent_autonomes(paquet, page):
    assert "/shared/i18n.js" not in (PKG / paquet / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for ligne in _page(module).splitlines():
        assert not re.search(r"""toLocale\w*\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
