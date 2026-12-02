# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4183 : la liste de blocage DNS se lit sur `blocklist_size` ; la pression DNS est une part des requêtes."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "api"), str(Path(__file__).resolve().parents[3] / "common")]

from posture import collectors, sources  # noqa: E402

GK2 = {"blocklist_count": 0, "blocklist_size": 678380, "alerts_24h": 246, "queries_24h": 17051}


def _ind(monkeypatch, dg, fonction, *args):
    async def faux(nom, chemin, timeout=3.0):
        return (True, dict(dg)) if nom == "dns-guard" else (False, None)
    monkeypatch.setattr(sources, "socket_get", faux)
    return {i.id: i for i in asyncio.run(fonction(*args))}


def test_liste_de_blocage_taille_reelle(monkeypatch):
    i = _ind(monkeypatch, GK2, collectors.collect_mesh, collectors.Probe())["dns_blocklist"]
    assert i.value == 1.0 and "678380" in i.detail


def test_pression_dns_proportionnelle(monkeypatch):
    i = _ind(monkeypatch, GK2, collectors.collect_mind, collectors.Probe())["dns_anomaly"]
    assert 0.6 < i.value < 0.8 and "1.4 %" in i.detail
