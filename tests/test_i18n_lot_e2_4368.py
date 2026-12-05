# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4368 (bêta 3, épopée #4332) — lot E2 : ai-gateway (localrecall, mcp-server), auth (identite, users),
backup (cloner), dns (dns-provider), dns-guard (network-anomaly)."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
P = DEPOT / "packages"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> (dossier servi, debian/rules du paquet, motif d'installation des catalogues)
LOT = {
    "localrecall": ("secubox-ai-gateway/composants/localrecall/www/localrecall", "secubox-ai-gateway",
                    "cp -r composants/localrecall/www/localrecall/."),
    "mcp-server": ("secubox-ai-gateway/composants/mcp-server/www/mcp-server", "secubox-ai-gateway",
                   "cp -r composants/mcp-server/www/mcp-server/."),
    "identite": ("secubox-auth/composants/sbxid/www/identite", "secubox-auth", "composants/sbxid/www/identite/i18n/*.json"),
    "users": ("secubox-auth/composants/users/www/users", "secubox-auth", "cp -r composants/users/www/users/."),
    "cloner": ("secubox-backup/composants/cloner/www/cloner", "secubox-backup", "composants/cloner/www/cloner/i18n/*.json"),
    "dns-provider": ("secubox-dns/composants/dns-provider/www/dns-provider", "secubox-dns",
                     "cp -r composants/dns-provider/www/dns-provider/."),
    "network-anomaly": ("secubox-dns-guard/composants/network-anomaly/www/network-anomaly", "secubox-dns-guard",
                        "cp -r composants/network-anomaly/www/network-anomaly/."),
}
_roles = [f"role.{r}" for r in ("guest", "member", "subscriber", "beta_tester", "moderator", "sbx_operator")]
CONSTRUITES = {
    "localrecall": [],
    "mcp-server": [],
    "identite": _roles + [f"komrole.{r}" for r in ("owner", "moderator", "member")]
    + [f"etat.{e}" for e in ("guest", "invitation_requested", "invited", "member", "community_assigned", "node_admin",
                             "suspended")],
    "users": _roles + [f"otp.mode.{m}" for m in ("defaut", "hors_lan", "toujours", "jamais")]
    + [f"svc.etat.{e}" for e in ("marche", "veille", "arret")],
    "cloner": [f"plan.{x}" for x in ("daily", "weekly", "monthly")] + [f"u.{x}" for x in ("B", "KB", "MB", "GB", "TB")],
    "dns-provider": [f"statut.{x}" for x in ("gere", "gerable", "externe")],
    "network-anomaly": [f"type.{x}" for x in ("bandwidth_spike", "connection_flood", "port_scan", "dns_anomaly",
                                              "protocol_anomaly")]
    + [f"grav.{x}" for x in ("critical", "high", "medium", "low", "info")],
}
# sbxid/index.html : page de renvoi de 23 lignes, sans /shared/ — reste autonome.
EXCLUES = ["secubox-auth/composants/sbxid/www/sbxid/index.html"]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _page(module):
    return (P / LOT[module][0] / "index.html").read_text(encoding="utf-8")


def _cat(module, langue):
    return json.loads((P / LOT[module][0] / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    cles = C.cles_page(_page(module))
    assert len(cles) >= 10
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(CONSTRUITES[module]) <= set(d), (langue, sorted(set(CONSTRUITES[module]) - set(d)))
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
    s = _page(module)
    assert "/shared/i18n.js" in s
    assert re.search(r"""charger\(\s*["']""" + re.escape(module) + r"""["']""", s)


@pytest.mark.parametrize("module", sorted(m for m in CONSTRUITES if CONSTRUITES[m]))
def test_cles_construites_utilisees_par_la_page(module):
    s = _page(module)
    for k in CONSTRUITES[module]:
        assert k in s or k.rsplit(".", 1)[-1] in s, k


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_installes(module):
    _, paquet, motif = LOT[module]
    assert motif in (P / paquet / "debian" / "rules").read_text(encoding="utf-8")


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    s = (P / page).read_text(encoding="utf-8")
    assert "/shared/i18n.js" not in s and "/shared/" not in s


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for ligne in _page(module).splitlines():
        assert not re.search(r"""toLocale\w*\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
