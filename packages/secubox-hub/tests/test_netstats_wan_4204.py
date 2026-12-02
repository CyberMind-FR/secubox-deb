# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4204 — /netstats/summary nomme l'interface WAN : route par défaut IPv4 de plus petite métrique, None si aucune."""
import asyncio
import importlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
main = importlib.import_module("main")
netstats = importlib.import_module("netstats")


def test_wan_plus_petite_metrique():
    r = [{"dst": "default", "dev": "wg0", "metric": 600}, {"dst": "default", "dev": "eth2", "metric": 100},
         {"dst": "10.0.0.0/8", "dev": "br0"}]
    assert main.wan_par_defaut(r) == "eth2"
    assert main.wan_par_defaut([{"dst": "default", "dev": "eth1"}]) == "eth1"


def test_wan_absent():
    assert main.wan_par_defaut(None) is None
    assert main.wan_par_defaut([]) is None
    assert main.wan_par_defaut([{"dst": "default"}, "x"]) is None


def test_summary_porte_wan(tmp_path, monkeypatch):
    snap = tmp_path / "netstats.json"
    snap.write_text(json.dumps({"updated": 0, "interfaces": {}}))
    monkeypatch.setattr(netstats, "SNAP_PATH", snap)
    monkeypatch.setattr(main, "_routes_defaut", lambda: [{"dst": "default", "dev": "eth2", "metric": 0}])
    assert asyncio.run(main.netstats_summary())["wan"] == "eth2"
    monkeypatch.setattr(main, "_routes_defaut", lambda: None)
    assert asyncio.run(main.netstats_summary())["wan"] is None
