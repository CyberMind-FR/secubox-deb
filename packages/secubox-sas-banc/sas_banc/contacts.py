# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Contacts sortants du clone, lus dans flux.pcap (#4574).

La capture est prise sur le veth du clone, AVANT la redirection nft vers le puits : elle porte donc les destinations
D'ORIGINE (postes de commande du botnet, pairs DHT, cibles de balayage), UDP compris, que le puits ne connaît pas
(REDIRECT ne rend pas la destination d'un datagramme). Lecture pcap classique (Ethernet, IPv4) en pur Python, bornée.
"""
from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path

CLONE = "10.101.0.2"
CONTACTS_MAX = 500
PAQUETS_MAX = 200_000
_PROTO = {6: "tcp", 17: "udp", 1: "icmp"}


def contacts_pcap(chemin: Path) -> list[dict]:
    """[{proto, dest, port, paquets, octets, premier, syn}] des flux émis par le clone, triés par premier contact."""
    try:
        data = Path(chemin).read_bytes()
    except OSError:
        return []
    if len(data) < 24:
        return []
    magie = data[:4]
    if magie in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        bo = "<"
    elif magie in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        bo = ">"
    else:
        return []
    nano = magie in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    lien = struct.unpack(bo + "I", data[20:24])[0]
    vus: dict[tuple, dict] = {}
    i, n = 24, 0
    while i + 16 <= len(data) and n < PAQUETS_MAX:
        sec, frac, incl, _orig = struct.unpack(bo + "IIII", data[i:i + 16])
        p = data[i + 16:i + 16 + incl]
        i += 16 + incl
        n += 1
        if lien == 1:  # Ethernet
            if len(p) < 14 or p[12:14] != b"\x08\x00":
                continue
            ip = p[14:]
        elif lien in (101, 228):  # IPv4 brut
            ip = p
        else:
            return []
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 15) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        proto = ip[9]
        src = ".".join(map(str, ip[12:16]))
        dst = ".".join(map(str, ip[16:20]))
        if src != CLONE:
            continue
        port, syn = 0, False
        if proto in (6, 17) and len(ip) >= ihl + 4:
            port = struct.unpack(">H", ip[ihl + 2:ihl + 4])[0]
            if proto == 6 and len(ip) >= ihl + 14:
                syn = bool(ip[ihl + 13] & 0x02) and not ip[ihl + 13] & 0x10
        cle = (_PROTO.get(proto, str(proto)), dst, port)
        t = sec + frac / (1e9 if nano else 1e6)
        e = vus.get(cle)
        if e is None:
            if len(vus) >= CONTACTS_MAX:
                continue
            e = vus[cle] = {"proto": cle[0], "dest": dst, "port": port, "paquets": 0, "octets": 0, "syn": 0,
                            "premier": datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
        e["paquets"] += 1
        e["octets"] += total
        e["syn"] += int(syn)
    return sorted(vus.values(), key=lambda x: x["premier"])
