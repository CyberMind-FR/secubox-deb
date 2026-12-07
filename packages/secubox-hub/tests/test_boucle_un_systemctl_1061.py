# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Boucle de fond du hub (#1061) : un seul `systemctl list-units` par cycle, cadence 15-20 s."""
import asyncio
import importlib
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
main = importlib.import_module("main")

TOUTES = """secubox-hub.service   loaded active   running Hub
secubox-dpi.service   loaded inactive dead    DPI
secubox-waf.service   loaded failed   failed  WAF
"""


class _FinCycle(Exception):
    pass


@pytest.fixture
def lancements(monkeypatch):
    vus = []

    def faux_run(args, **kw):
        vus.append(list(args))
        if args[:2] == ["systemctl", "list-units"]:
            return subprocess.CompletedProcess(args, 0, TOUTES, "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", faux_run)
    monkeypatch.setattr(main, "_socket_ecoute", lambda p: False)
    monkeypatch.setattr(main, "_load_sleepable_modules", lambda: set())
    monkeypatch.setattr(main, "_refresh_system_stats", lambda: None)
    monkeypatch.setattr(main, "_refresh_package_versions", lambda: None)
    # Copies isolées, rendues après le test : sinon le list-units « frais » déborderait sur les suivants.
    # Relevé « au repos » périmé : il doit lui aussi réutiliser le list-units du cycle.
    monkeypatch.setattr(main, "_au_repos", dict(main._au_repos, ts=0))
    cache = {k: v for k, v in main._cache.items() if k not in ("units_brut", "etats_units")}
    cache.update(units_ts=0, services={})
    monkeypatch.setattr(main, "_cache", cache)
    return vus


def _un_cycle(monkeypatch, pauses):
    async def fin(pause):
        pauses.append(pause)
        raise _FinCycle

    monkeypatch.setattr(main, "_attend_lecteur", fin)
    with pytest.raises(_FinCycle):
        asyncio.run(main._background_cache_refresh())


def test_un_seul_list_units_par_cycle_de_la_boucle(lancements, monkeypatch):
    pauses = []
    _un_cycle(monkeypatch, pauses)
    assert sum(1 for a in lancements if a[:2] == ["systemctl", "list-units"]) == 1
    # Les deux caches sont servis par cette unique marche, au format habituel.
    assert main._cache["services"]  # services_cache rempli
    hb = main._cache["health_batch"]
    assert set(hb) == {"modules", "count"} and hb["count"] == len(hb["modules"])
    assert hb["modules"]["hub"]["status"] == "ok"
    assert pauses == [main.CACHE_TTL]


def test_cadence_raisonnable():
    assert 15 <= main.CACHE_TTL <= 20
    # Versions des paquets toujours environ toutes les 60 s.
    assert 45 <= main.CACHE_TTL * main.CYCLES_VERSIONS <= 80
