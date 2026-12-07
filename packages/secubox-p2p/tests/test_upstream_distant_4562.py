# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4562 : le parent (mesh.json upstream) d'un pair d'un autre site est l'IP maillage du maître, jamais son LAN."""
from pathlib import Path

from api import main

JOIN = Path(__file__).resolve().parents[1] / "scripts" / "sbx-mesh-join"


def test_distant_retient_ip_maillage():
    r = {"wg": {"master_mesh_ip": "10.10.0.1"}}
    assert main._upstream_jonction("192.168.1.200", r, True) == "10.10.0.1"


def test_meme_site_garde_adresse_jointe():
    r = {"wg": {"master_mesh_ip": "10.10.0.1"}}
    assert main._upstream_jonction("192.168.1.200", r, False) == "192.168.1.200"


def test_offre_absente_ou_invalide_garde_adresse_jointe():
    assert main._upstream_jonction("192.168.1.200", {}, True) == "192.168.1.200"
    assert main._upstream_jonction("192.168.1.200", {"wg": {"master_mesh_ip": "x\n[Peer]"}}, True) == "192.168.1.200"


def test_script_reecrit_le_parent_distant():
    s = JOIN.read_text(encoding="utf-8")
    assert '{"upstream":"$parent"' in s
    assert 'save_config "$MESH_IP"' in s
