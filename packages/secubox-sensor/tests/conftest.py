# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Tests SecuBox Sensor (#4604) : faux arbre /sys et /proc, aucune socket réelle."""
import json
import struct
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from api import mesures  # noqa: E402


def ecrire(chemin: Path, contenu) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(contenu, bytes):
        chemin.write_bytes(contenu)
    else:
        chemin.write_text(str(contenu))


def interface(sysr: Path, nom: str, maitre=None, ports=None, carrier=1, speed=1000, **compteurs):
    d = sysr / "class" / "net" / nom
    ecrire(d / "operstate", "up\n")
    ecrire(d / "carrier", f"{carrier}\n")
    ecrire(d / "speed", f"{speed}\n")
    ecrire(d / "mtu", "1500\n")
    for c in mesures.COMPTEURS:
        ecrire(d / "statistics" / c, f"{compteurs.get(c, 0)}\n")
    if maitre:
        (sysr / "class" / "net" / maitre).mkdir(parents=True, exist_ok=True)
        (d / "master").symlink_to(sysr / "class" / "net" / maitre)
    for i, p in enumerate(ports or [], start=1):
        ecrire(d / "brif" / p / "port_no", f"0x{i:x}\n")


def entree_fdb(mac: str, port: int, locale: bool, age_cs: int) -> bytes:
    return struct.pack("=6sBBIBBH", bytes(int(x, 16) for x in mac.split(":")), port & 0xFF, int(locale), age_cs,
                       port >> 8, 0, 0)


@pytest.fixture
def faux(tmp_path, monkeypatch):
    sysr, procr, runr = tmp_path / "sys", tmp_path / "proc", tmp_path / "run"
    for nom, maitre in (("wan", "br-lan"), ("veth-a", "br-lan"), ("lan0", "br-tap"), ("veth-b", "br-tap")):
        interface(sysr, nom, maitre=maitre, rx_bytes=1000, tx_bytes=2000)
    interface(sysr, "br-lan", ports=["veth-a", "wan"], speed=-1)
    interface(sysr, "br-tap", ports=["lan0", "veth-b"], speed=-1)
    # br-tap : lan0 = port 1, veth-b = port 2
    ecrire(sysr / "class" / "net" / "br-tap" / "brforward",
           entree_fdb("00:00:5e:00:53:01", 1, False, 150) + entree_fdb("02:00:5e:00:53:02", 1, False, 300)
           + entree_fdb("00:00:5e:00:53:fe", 2, False, 20) + entree_fdb("00:00:5e:00:53:aa", 1, True, 0))
    ecrire(procr / "uptime", "3600.5 100.0\n")
    ecrire(procr / "loadavg", "0.42 0.38 0.35 1/120 999\n")
    ecrire(procr / "meminfo", "MemTotal:        1000000 kB\nMemAvailable:     600000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
    ecrire(procr / "stat", "cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\n")
    ecrire(procr / "net" / "arp", "IP address       HW type     Flags       HW address            Mask     Device\n"
           "192.168.1.20     0x1         0x2         00:00:5e:00:53:01     *        br-lan\n"
           "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        br-lan\n")
    ecrire(procr / "net" / "route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
           "br-lan\t00000000\tFE01A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
           "br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
    ecrire(procr / "net" / "fib_trie", "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.168.1.45\n        /32 host LOCAL\n"
           "     |-- 127.0.0.1\n        /32 host LOCAL\n")
    ecrire(procr / "net" / "if_inet6", "20010db8000000000000000000000045 03 40 00 80 br-lan\n"
           "fe800000000000000000000000000001 03 40 20 80 br-lan\n")
    ecrire(runr / "p2p" / "wg-mesh-handshakes.json", json.dumps({"written_at": 10_000, "handshakes": {
        "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=": 9_950, "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=": 1}}))
    monkeypatch.setattr(mesures, "SYS", sysr)
    monkeypatch.setattr(mesures, "PROC", procr)
    monkeypatch.setattr(mesures, "RUN", runr)
    monkeypatch.setattr(mesures, "OUI", tmp_path / "oui.txt")
    return {"sys": sysr, "proc": procr, "run": runr, "racine": tmp_path}
