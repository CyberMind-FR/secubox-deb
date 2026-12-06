# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4369 (bêta 3, épopée #4332) — lot E3 : haproxy (exposure, vhost), health (watchdog), ipblock (cyberfeed,
vortex-firewall), jitsi (turn)."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
P = DEPOT / "packages"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> (paquet, dossier, pages)
LOT = {
    "exposure": ("secubox-haproxy", "composants/exposure/www/exposure", ["index.html"]),
    "vhost": ("secubox-haproxy", "composants/vhost/www/vhost", ["index.html", "annonce.html", "visibilite.html"]),
    "watchdog": ("secubox-health", "composants/watchdog/www/watchdog", ["index.html"]),
    "cyberfeed": ("secubox-ipblock", "composants/cyberfeed/www/cyberfeed", ["index.html"]),
    "vortex-firewall": ("secubox-ipblock", "composants/vortex-firewall/www/vortex-firewall", ["index.html"]),
    "turn": ("secubox-jitsi", "composants/turn/www/turn", ["index.html"]),
}
CONSTRUITES = {
    "watchdog": [f"evt.{e}" for e in ("container_down", "container_up", "service_down", "service_up", "endpoint_down",
                                      "endpoint_up", "recovery_attempted", "recovery_success", "recovery_failed")],
    "cyberfeed": [f"type.{t}" for t in ("ip", "domain", "url", "hash", "mixed")]
                 + [f"etat.{e}" for e in ("active", "error", "updating", "disabled")],
    "vortex-firewall": [f"action.{a}" for a in ("drop", "reject", "log")] + [f"sens.{s}" for s in ("both", "in", "out")],
}
# Page de renvoi (meta refresh vers /cdn/), sans /shared/ ni script : reste autonome.
EXCLUES = ["secubox-cdn/composants/mirror/www/mirror/index.html"]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _dossier(module):
    paquet, dossier, _ = LOT[module]
    return P / paquet / dossier


def _pages(module):
    return "".join((_dossier(module) / p).read_text(encoding="utf-8") for p in LOT[module][2])


def _cat(module, langue):
    return json.loads((_dossier(module) / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    cles = C.cles_page(_pages(module))
    assert len(cles) >= 10
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(CONSTRUITES.get(module, [])) <= set(d), (langue, sorted(set(CONSTRUITES.get(module, [])) - set(d)))
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("module", sorted(LOT))
def test_chaque_page_charge_i18n_et_son_module(module):
    for p in LOT[module][2]:
        s = (_dossier(module) / p).read_text(encoding="utf-8")
        assert "/shared/i18n.js" in s, p
        assert re.search(r"""charger\(\s*["']""" + re.escape(module) + r"""["']""", s), p


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    tout = _pages(module)
    for k in CONSTRUITES[module]:
        assert k in tout or k.rsplit(".", 1)[-1] in tout, k


def test_catalogues_installes():
    rules = (P / "secubox-haproxy" / "debian" / "rules").read_text(encoding="utf-8")
    assert "composants/exposure/www/exposure/i18n/*.json" in rules
    assert "cp -r composants/vhost/www/." in rules
    assert "cp -r composants/watchdog/www/watchdog/." in (P / "secubox-health" / "debian" / "rules").read_text(encoding="utf-8")
    ip = (P / "secubox-ipblock" / "debian" / "rules").read_text(encoding="utf-8")
    assert "cp -r composants/cyberfeed/www/cyberfeed/." in ip and "cp -r composants/vortex-firewall/www/vortex-firewall/." in ip
    assert "cp -r composants/turn/www/." in (P / "secubox-jitsi" / "debian" / "rules").read_text(encoding="utf-8")


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in (P / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for ligne in _pages(module).splitlines():
        assert not re.search(r"""toLocale\w*\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
