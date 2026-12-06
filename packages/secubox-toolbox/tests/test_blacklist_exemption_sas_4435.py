# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4435 : une seule exemption dans secubox_blacklist enforce, étroite, avant les drops."""
import shutil
import subprocess
from pathlib import Path

import pytest

NFT = Path(__file__).resolve().parents[1] / "nftables.d/secubox-blacklist.nft"
REGLE = 'oifname "br-sas" ip daddr 10.231.23.2 tcp dport 2323 ct status dnat ct direction original accept'


def test_exemption_etroite_avant_les_drops():
    enforce = NFT.read_text().split("chain enforce")[1].split("}")[0]
    lignes = [x.strip() for x in enforce.splitlines() if x.strip() and not x.strip().startswith("#")]
    accepts = [x for x in lignes if " accept" in x and "policy" not in x]
    assert len(accepts) == 2 and accepts[0].startswith(REGLE)
    assert accepts[1].startswith('iifname "br-sas" ip saddr 10.231.23.2 tcp sport 2323 ct status dnat ct direction reply accept')
    assert lignes.index(accepts[0]) < min(i for i, x in enumerate(lignes) if x.endswith("drop"))
    assert sum(1 for x in lignes if x.endswith("drop")) == 6


def test_nft_c():
    if not shutil.which("nft"):
        pytest.skip("nft absent")
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(NFT)], capture_output=True, text=True)
    if r.returncode != 0 and "password" in r.stderr:
        pytest.skip("sudo indisponible")
    assert r.returncode == 0, r.stderr


def test_aucune_interface_wan_en_dur_4489():
    """#4489 : fichier chargé sur toutes les box : aucune interface WAN nommée (gk2 = eth2, une autre box : autre)."""
    regles = [x for x in NFT.read_text().splitlines() if x.strip() and not x.strip().startswith("#")]
    assert not [x for x in regles if "eth" in x or "wan" in x.lower().split("comment")[0]]
