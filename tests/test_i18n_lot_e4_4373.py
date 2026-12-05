# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4373 (bêta 3, épopée #4332) — lot E4 : composants de mail, matrix, metablogizer, metanews, mqtt."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
P = DEPOT / "packages"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> (dossier servi, pages)
LOT = {
    "smtp-relay": (P / "secubox-mail/composants/smtp-relay/www/smtp-relay", ["index.html"]),
    "jabber": (P / "secubox-matrix/composants/jabber/www/jabber", ["index.html"]),
    "droplet": (P / "secubox-metablogizer/composants/droplet/www/droplet", ["index.html"]),
    "publish": (P / "secubox-metablogizer/composants/publish/www/publish", ["index.html"]),
    "devwatch": (P / "secubox-metanews/composants/devwatch/www/devwatch", ["index.html", "admin.html", "micro.html"]),
    "searxng": (P / "secubox-metanews/composants/searxng/www/searxng", ["index.html"]),
    "zigbee": (P / "secubox-mqtt/composants/zigbee/www/zigbee", ["index.html"]),
}
CONSTRUITES = {
    "devwatch": [f"index.evo.{x}" for x in ("major", "minor", "patch", "pre")]
                + [f"index.prio.{x}" for x in ("hi", "md", "lo", "new")],
    "searxng": [f"etat.{e}" for e in ("running", "stopped", "absent", "degraded", "unknown")]
               + [f"global.{c}" for c in ("green", "yellow", "red")]
               + [f"issue.{i}" for i in ("applique", "refuse", "retour-arriere", "conteneur-arrete", "occupe", "en-cours",
                                         "echec")],
    "zigbee": [f"etat.{e}" for e in ("running", "stopped", "present", "absent", "online", "offline")]
              + [f"nom.{n}" for n in ("lxc", "device", "daemon", "bridge")]
              + [f"portee.{p}" for p in ("public", "lan", "lan-mqtt")]
              + [f"global.{c}" for c in ("green", "yellow", "red")],
}
# depot.html : PAGE PUBLIQUE autonome (vhost depot.<domaine>), sans /shared/ : reste en français.
EXCLUES = [P / "secubox-metablogizer/composants/droplet/www/droplet/depot.html"]
# catalogue -> (debian/rules, motif attendu : cp -r du dossier www ou ligne explicite)
INSTALLES = {
    "smtp-relay": ("secubox-mail", "cp -r composants/smtp-relay/www/."),
    "jabber": ("secubox-matrix", "composants/jabber/www/jabber/i18n/*.json"),
    "droplet": ("secubox-metablogizer", "cp -r composants/droplet/www/."),
    "publish": ("secubox-metablogizer", "cp -r composants/publish/www/publish/."),
    "devwatch": ("secubox-metanews", "cp -r composants/devwatch/www/."),
    "searxng": ("secubox-metanews", "composants/searxng/www/searxng/i18n/*.json"),
    "zigbee": ("secubox-mqtt", "cp -r composants/zigbee/www/."),
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _pages(module):
    dossier, pages = LOT[module]
    return "".join((dossier / p).read_text(encoding="utf-8") for p in pages)


def _cat(module, langue):
    return json.loads((LOT[module][0] / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    tout = _pages(module)
    cles = C.cles_page(tout)
    assert len(cles) >= 10
    en = _cat(module, "en-US")
    construites = CONSTRUITES.get(module, [])
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(construites) <= set(d), (langue, sorted(set(construites) - set(d)))
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("module,page", [(m, p) for m in sorted(LOT) for p in LOT[m][1]])
def test_chaque_page_charge_i18n_et_son_module(module, page):
    s = (LOT[module][0] / page).read_text(encoding="utf-8")
    assert "/shared/i18n.js" in s
    assert re.search(r"""charger\(\s*["']""" + re.escape(module) + r"""["']""", s)


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    tout = _pages(module)
    for k in CONSTRUITES[module]:
        assert k in tout or k.rsplit(".", 1)[-1] in tout, k


@pytest.mark.parametrize("module", sorted(INSTALLES))
def test_catalogues_installes(module):
    paquet, motif = INSTALLES[module]
    assert motif in (P / paquet / "debian" / "rules").read_text(encoding="utf-8")


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES, ids=lambda p: p.name)
def test_pages_exclues_restent_autonomes(page):
    s = page.read_text(encoding="utf-8")
    assert "/shared/" not in s and "sbxI18n" not in s


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for ligne in _pages(module).splitlines():
        assert not re.search(r"""toLocale\w*\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
        assert not re.search(r"""Intl\.\w+\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
