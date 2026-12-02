# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#3528 : WAN et rôles des interfaces déduits du matériel réel, jamais d'un schéma MOCHAbin."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "common"))

from api import reseau_lecture as lect  # noqa: E402

PHYS = ["eth0", "eth1", "eth2", "lan0", "lan1"]


def test_wan_suit_la_route_par_defaut_de_plus_petite_metrique():
    routes = [{"dev": "wg0", "metric": 0}, {"dev": "eth0", "metric": 200}, {"dev": "eth2", "metric": 100}]
    assert lect.wan_reel(routes, PHYS) == "eth2"
    assert lect.wan_reel([{"dev": "enp3s0"}], ["enp3s0", "enp4s0"]) == "enp3s0"


def test_wan_sans_route_repli_eth2_seulement_s_il_existe():
    assert lect.wan_reel(None, PHYS) == "eth2"
    assert lect.wan_reel([], ["enp3s0"]) is None


def test_roles_d_une_vm_x86_sans_switch():
    inter = [{"nom": "enp1s0", "genre": "filaire"}, {"nom": "enp2s0", "genre": "filaire"}, {"nom": "wlp3s0", "genre": "wifi"}]
    link = [{"ifname": "enp2s0", "master": "br-lan"}]
    assert lect.roles_reels(inter, "enp1s0", link) == {"enp1s0": "wan", "enp2s0": "lan", "wlp3s0": "wifi"}


def test_roles_mochabin_inchanges_hors_sfp():
    inter = [{"nom": "eth0", "genre": "filaire"}, {"nom": "eth1", "genre": "conduit_switch"},
             {"nom": "eth2", "genre": "filaire"}, {"nom": "lan0", "genre": "port_switch"}]
    assert lect.roles_reels(inter, "eth2") == {"eth0": "filaire", "eth1": "conduit", "eth2": "wan", "lan0": "lan"}


def test_sans_lecture_materiel_table_historique():
    assert lect.roles_reels(None, "eth2") == lect.ROLES


def test_ports_n_inventent_aucune_interface():
    link = [{"ifname": "enp2s0", "flags": ["UP"], "master": "br-lan"}]
    p = lect.ports(link, [], {}, set(), set(), set(), {"enp2s0": "lan", "lan0": "lan"})
    assert [x["nom"] for x in p] == ["enp2s0"]
