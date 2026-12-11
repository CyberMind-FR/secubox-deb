# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX C2 Catcher V3 (#4661) : chronologie par agent (agent_id iothunt, node id DHT) bâtie sur flux.jsonl du puits."""
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
from sas_banc import agents  # noqa: E402
from sas_banc import clone  # noqa: E402

N = "ab" * 20


def iot(t, verbe, agent="00ff", dest="203.0.113.7/agent/" + "x", **k):
    return {"t": t, "proto": "http", "dest": dest, "port": 80, "verdict": "emule", "raison": "c2_iothunt_" + verbe,
            "agent_id": agent, **k}


def test_agregat_iothunt_et_dht():
    flux = [iot("2026-12-11T10:00:00Z", "checkin", arch="mips"), iot("2026-12-11T10:01:00Z", "poll"),
            iot("2026-12-11T10:02:00Z", "poll"),
            {"t": "2026-12-11T10:00:30Z", "proto": "udp", "dest": "198.51.100.4", "port": 0, "verdict": "puits",
             "krpc": "q_get_peers", "node_id": N, "info_hash": "01" * 20},
            {"t": "2026-12-11T10:00:00Z", "proto": "tcp", "dest": "1.2.3.4", "port": 23, "verdict": "puits"}]
    a = agents.agreger(flux)
    assert [x["famille"] for x in a] == ["iothunt", "dht"]
    i = a[0]
    assert i["agent"] == "00ff" and i["premier"] == "2026-12-11T10:00:00Z" and i["dernier"] == "2026-12-11T10:02:00Z"
    assert i["duree_s"] == 120 and i["intervalle_s"] == 60 and i["appels"] == {"checkin": 1, "poll": 2}
    assert i["total"] == 3 and i["destinations"] == ["203.0.113.7/agent/x"] and i["arch"] == "mips"
    d = a[1]
    assert d["agent"] == N and d["appels"] == {"q_get_peers": 1} and d["info_hash"] == ["01" * 20]
    assert d["intervalle_s"] is None


def test_agregat_borne_et_valide():
    flux = [iot("2026-12-11T10:00:00Z", "checkin", agent="zz"),  # non hexadécimal
            iot("pas une date", "poll"), iot("2026-12-11T10:00:00Z", "rm -rf"),
            {"proto": "udp", "krpc": "q_ping", "node_id": "court", "t": "2026-12-11T10:00:00Z"}, "x", None]
    assert agents.agreger(flux) == []
    beaucoup = [iot("2026-12-11T10:00:00Z", "poll", agent=f"{i:x}", dest=f"h{i}") for i in range(500)]
    assert len(agents.agreger(beaucoup)) == agents.AGENTS_MAX
    un = [iot("2026-12-11T10:00:00Z", "poll", dest=f"h{i}") for i in range(100)]
    assert len(agents.agreger(un)[0]["destinations"]) == agents.DESTINATIONS_MAX


def test_reglage_adaptateurs_transmis_au_puits(tmp_path):
    c = tmp_path / "sas-banc.toml"
    c.write_text("[c2]\nadaptateurs = false\n")
    assert clone.lire_c2(c)["adaptateurs"] is False
    c.write_text("[c2]\nadaptateurs = \"non\"\n")
    assert "adaptateurs" not in clone.lire_c2(c)
