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

import json
import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

CLONE = "10.101.0.2"
CONTACTS_MAX = 500
PAQUETS_MAX = 200_000
_PROTO = {6: "tcp", 17: "udp", 1: "icmp"}


GROUPE_EXEMPLES = 5
CHRONO_MAX = 600  # secondes gardées dans la chronologie (passage borné à 120 s, marge pour l'échéance et le relevé)


def _heure(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def contacts_pcap(chemin: Path) -> list[dict]:
    """[{proto, dest, port, paquets, octets, premier, syn}] des flux émis par le clone, triés par premier contact
    (les CONTACTS_MAX premiers ; le compte complet est dans analyser_pcap)."""
    return analyser_pcap(chemin)["contacts"]


def analyser_pcap(chemin: Path) -> dict:
    """{contacts (bornés à CONTACTS_MAX), contacts_total (tous les (proto, dest, port) distincts), contacts_groupes
    (TOUS les contacts, par (proto, port) : destinations distinctes, paquets, octets, syn, premier, dernier, 5 exemples,
    triés par destinations puis paquets décroissants), pcap_tronque (PAQUETS_MAX atteint)} (#4574, terrain 08/12 :
    un bot Mozi vivant atteignait les 500 contacts en quelques minutes)."""
    vide = {"contacts": [], "contacts_total": 0, "contacts_groupes": [], "pcap_tronque": False, "chronologie": None}
    try:
        data = Path(chemin).read_bytes()
    except OSError:
        return vide
    if len(data) < 24:
        return vide
    magie = data[:4]
    if magie in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        bo = "<"
    elif magie in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        bo = ">"
    else:
        return vide
    nano = magie in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    lien = struct.unpack(bo + "I", data[20:24])[0]
    vus: dict[tuple, dict] = {}
    tous: set[tuple] = set()
    groupes: dict[tuple, dict] = {}
    t0: float | None = None
    sec_paquets: dict[int, int] = {}
    sec_syn: dict[int, int] = {}
    sec_nouveaux: dict[int, int] = {}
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
            return vide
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
        nom = _PROTO.get(proto, str(proto))
        cle = (nom, dst, port)
        t = sec + frac / (1e9 if nano else 1e6)
        if t0 is None:
            t0 = t
        k = int(t - t0)
        if 0 <= k < CHRONO_MAX:
            sec_paquets[k] = sec_paquets.get(k, 0) + 1
            sec_syn[k] = sec_syn.get(k, 0) + int(syn)
            if cle not in tous:
                sec_nouveaux[k] = sec_nouveaux.get(k, 0) + 1
        tous.add(cle)
        g = groupes.get((nom, port))
        if g is None:
            g = groupes[(nom, port)] = {"proto": nom, "port": port, "destinations": 0, "paquets": 0, "octets": 0,
                                        "syn": 0, "premier": t, "dernier": t, "exemples": [], "_d": set()}
        if dst not in g["_d"]:
            g["_d"].add(dst)
            if len(g["exemples"]) < GROUPE_EXEMPLES:
                g["exemples"].append(dst)
        g["paquets"] += 1
        g["octets"] += total
        g["syn"] += int(syn)
        g["premier"], g["dernier"] = min(g["premier"], t), max(g["dernier"], t)
        e = vus.get(cle)
        if e is None:
            if len(vus) >= CONTACTS_MAX:
                continue
            e = vus[cle] = {"proto": nom, "dest": dst, "port": port, "paquets": 0, "octets": 0, "syn": 0,
                            "premier": _heure(t)}
        e["paquets"] += 1
        e["octets"] += total
        e["syn"] += int(syn)
    for g in groupes.values():
        g["destinations"] = len(g.pop("_d"))
        g["premier"], g["dernier"] = _heure(g["premier"]), _heure(g["dernier"])
    return {"contacts": sorted(vus.values(), key=lambda x: x["premier"]), "contacts_total": len(tous),
            "contacts_groupes": sorted(groupes.values(), key=lambda g: (-g["destinations"], -g["paquets"],
                                                                         g["proto"], g["port"])),
            "pcap_tronque": n >= PAQUETS_MAX and i + 16 <= len(data),
            "chronologie": _chronologie(t0, sec_paquets, sec_syn, sec_nouveaux)}


def _chronologie(t0, paquets: dict, syn: dict, nouveaux: dict) -> dict | None:
    """Compte par seconde depuis le premier paquet émis par le clone (#4574, analyste) : paquets, SYN, contacts neufs."""
    if t0 is None:
        return None
    n = max(paquets) + 1 if paquets else 0
    return {"debut": _heure(t0), "pas_s": 1, "paquets": [paquets.get(k, 0) for k in range(n)],
            "syn": [syn.get(k, 0) for k in range(n)], "contacts": [nouveaux.get(k, 0) for k in range(n)]}


C2_GROUPES_FICHIER = "c2_groupes.json"
C2_GROUPES_OCTETS = 1 << 20
SIGNATURE_MAX = 120
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_HOTE = re.compile(r"(?i)\bhost\s*:\s*\S+")


def signature_propre(s) -> str:
    """ASCII imprimable, sans adresse IPv4 ni en-tête Host, 120 caractères au plus ; « ? » si rien ne reste."""
    s = "".join(c for c in str(s or "") if " " <= c <= "~")
    s = _IPV4.sub("<ip>", _HOTE.sub("Host: <hote>", s)).strip()
    return s[:SIGNATURE_MAX] or "?"


def lire_c2_groupes(dossier: Path) -> tuple[list[dict], int | None]:
    """(groupes, total) de passages/<id>/c2_groupes.json écrit par le puits ; ([], None) si absent ou illisible.
    Lu sans suivre de lien, borné, chaque groupe revalidé (le fichier vient du puits, ses champs des bots)."""
    try:
        fd = os.open(Path(dossier) / C2_GROUPES_FICHIER, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return [], None
    with os.fdopen(fd, "rb") as f:
        brut = f.read(C2_GROUPES_OCTETS + 1)
    try:
        d = json.loads(brut) if len(brut) <= C2_GROUPES_OCTETS else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or d.get("format") != "secubox-sas-banc/c2-groupes/1":
        return [], None
    groupes = []
    for g in d.get("groupes") or []:
        if not isinstance(g, dict) or g.get("proto") not in ("tcp", "udp"):
            continue
        try:
            port, flux = int(g.get("port")), int(g.get("flux"))
        except (TypeError, ValueError):
            continue
        if not 0 <= port <= 65535 or flux < 0:
            continue
        groupes.append({"proto": g["proto"], "port": port, "signature": signature_propre(g.get("signature")),
                        "flux": flux, "octets": max(0, int(g.get("octets") or 0)),
                        "destinations": max(0, int(g.get("destinations") or 0)),
                        "exemples": [str(x)[:64] for x in (g.get("exemples") or [])[:5]],
                        "premier": str(g.get("premier") or "")[:40], "dernier": str(g.get("dernier") or "")[:40]})
    groupes.sort(key=lambda g: (-g["flux"], g["port"], g["signature"]))
    try:
        total = max(0, int(d.get("total")))
    except (TypeError, ValueError):
        total = sum(g["flux"] for g in groupes)
    return groupes, total
