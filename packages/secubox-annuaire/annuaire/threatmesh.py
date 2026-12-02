# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: secubox-annuaire :: threatmesh apply (#768)

Turns the federated ban union (verbs.banned_ips) into a self-contained nft table
`inet secubox_meshban` that DROPs banned sources. It owns its own table (like
secubox-metrics) and NEVER edits the main firewall, so it has no board-wide blast
radius. The applier flushes + rebuilds the set each run, so directory-expired /
revoked bans fall out automatically. IPv4 and IPv6 (#4093). What reaches this module has
already passed `garde_bans` (member author, public address, capped lifetime).
"""
from __future__ import annotations

import ipaddress
import subprocess
from typing import List


def is_ipv4(addr: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(addr), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_ipv6(addr: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(addr), ipaddress.IPv6Address)
    except ValueError:
        return False


def _set(nom: str, genre: str, elements: List[str]) -> str:
    elems = f"\n        elements = {{ {', '.join(elements)} }}" if elements else ""
    return f"    set {nom} {{\n        type {genre}{elems}\n    }}\n"


def meshban_ruleset(ips: List[str]) -> str:
    """Render the self-contained nft table dropping the given sources (IPv4 and IPv6, #4093)."""
    v4 = sorted({i for i in ips if is_ipv4(i)}, key=ipaddress.ip_address)
    v6 = sorted({str(ipaddress.ip_address(i)) for i in ips if is_ipv6(i)}, key=ipaddress.ip_address)
    return (
        "table inet secubox_meshban {\n"
        + _set("banned", "ipv4_addr", v4)
        + _set("banned6", "ipv6_addr", v6)
        + "    chain input {\n"
        "        type filter hook input priority -5; policy accept;\n"
        # #4217 : jamais le WireGuard du maillage d'un pair connu (bit posé par secubox-p2p, priorité -200).
        "        meta mark & 0x00100000 == 0 ip saddr @banned drop\n"
        "        meta mark & 0x00100000 == 0 ip6 saddr @banned6 drop\n"
        "    }\n"
        "}\n"
    )


def apply_bans(ips: List[str]) -> dict:
    """(Re)build the secubox_meshban table from the union. Validated, atomic."""
    ruleset = meshban_ruleset(ips)
    v4 = [i for i in ips if is_ipv4(i) or is_ipv6(i)]
    try:
        chk = subprocess.run(["nft", "-c", "-f", "-"], input=ruleset,
                             text=True, capture_output=True, timeout=15)
        if chk.returncode != 0:
            return {"ok": False, "count": len(v4), "error": chk.stderr.strip()}
        # Une seule transaction (#4093) : créer si absente, retirer, reposer. L'ancien « delete » séparé laissait un
        # instant sans aucun ban, et une table absente si le second appel échouait.
        atomique = "table inet secubox_meshban { }\ndelete table inet secubox_meshban\n" + ruleset
        r = subprocess.run(["nft", "-f", "-"], input=atomique,
                          text=True, capture_output=True, timeout=15)
        return {"ok": r.returncode == 0, "count": len(v4),
                "error": None if r.returncode == 0 else r.stderr.strip()}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "count": len(v4), "error": str(e)}
