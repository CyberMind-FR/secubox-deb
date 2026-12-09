# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SecuBox Sensor (#4604) : mesures locales lues en fichiers seulement (/sys, /proc, /run/secubox).

Aucune commande, aucun netlink, aucun privilège : compteurs des interfaces (/sys/class/net), table d'acheminement des
ponts (`brforward`, lisible par tous), adresses (/proc/net/fib_trie, /proc/net/route, /proc/net/if_inet6), voisins IPv4
(/proc/net/arp), système (/proc/uptime, loadavg, meminfo, thermal) et poignées de main du maillage déposées par le
minuteur root de secubox-p2p (/run/secubox/p2p/wg-mesh-handshakes.json : clés PUBLIQUES et horodatages).

Les racines sont des attributs du module (SYS, PROC, RUN, OUI) : les tests les remplacent par un faux arbre.
"""
from __future__ import annotations

import ipaddress
import json
import struct
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional

SYS = Path("/sys")
PROC = Path("/proc")
RUN = Path("/run/secubox")
OUI = Path("/usr/share/ieee-data/oui.txt")

#: Interfaces de la sonde en coupure (gk5) : br-lan = wan + veth-a (IP d'administration), br-tap = lan0 + veth-b.
INTERFACES = ("wan", "lan0", "veth-a", "veth-b", "br-lan", "br-tap")
PONTS = ("br-lan", "br-tap")
PONT_APPAREILS = "br-tap"
PORT_APPAREILS = "lan0"
MAILLAGE = "wg-mesh"
COMPTEURS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors")
HISTORIQUE = 60                 # points gardés par série (60 × 3 s = 3 min)
FDB_MAX = 4096                  # entrées lues au plus dans brforward
POIGNEE_VIVANTE_S = 180         # même seuil que secubox-p2p (LIVENESS_MAX_AGE)
POIGNEES_PERIMEES_S = 120       # fichier plus vieux : la mesure manque (HANDSHAKES_MAX_STALENESS)
OUI_MAX = 1024


def _lire(chemin: Path, taille: int = 65536) -> Optional[str]:
    try:
        with open(chemin, "r", encoding="utf-8", errors="replace") as f:
            return f.read(taille)
    except OSError:
        return None


def _entier(chemin: Path) -> Optional[int]:
    t = _lire(chemin, 64)
    if t is None:
        return None
    try:
        return int(t.strip(), 0)
    except ValueError:
        return None


# --- interfaces -----------------------------------------------------------------------------------------------------

def interface(nom: str) -> Dict[str, Any]:
    d = SYS / "class" / "net" / nom
    if not d.exists():
        return {"nom": nom, "presente": False}
    res: Dict[str, Any] = {"nom": nom, "presente": True}
    res["etat"] = (_lire(d / "operstate", 32) or "").strip() or None
    porteuse = _entier(d / "carrier")          # EINVAL quand l'interface est administrativement éteinte : None
    res["porteuse"] = None if porteuse is None else porteuse == 1
    vitesse = _entier(d / "speed")
    res["vitesse_mbps"] = vitesse if vitesse is not None and vitesse > 0 else None
    res["mtu"] = _entier(d / "mtu")
    try:
        res["maitre"] = (d / "master").resolve().name if (d / "master").exists() else None
    except OSError:
        res["maitre"] = None
    try:
        res["ports"] = sorted(p.name for p in (d / "brif").iterdir()) if (d / "brif").is_dir() else None
    except OSError:
        res["ports"] = None
    res["compteurs"] = {c: _entier(d / "statistics" / c) for c in COMPTEURS}
    return res


class Echantillonneur:
    """Débits par différence de compteurs, à pas fixe ; historique court borné (deque) par interface et pour le système."""

    def __init__(self, interfaces=INTERFACES, historique: int = HISTORIQUE, horloge=time.monotonic) -> None:
        self.interfaces = tuple(interfaces)
        self.horloge = horloge
        self.precedent: Dict[str, tuple] = {}
        self.debits: Dict[str, Dict[str, Optional[float]]] = {}
        self.series: Dict[str, deque] = {n: deque(maxlen=historique) for n in self.interfaces}
        self.charge: deque = deque(maxlen=historique)
        self.dernier: Optional[float] = None

    def tic(self) -> None:
        t = self.horloge()
        for nom in self.interfaces:
            i = interface(nom)
            c = i.get("compteurs") or {}
            avant = self.precedent.get(nom)
            debit: Dict[str, Optional[float]] = {k: None for k in ("rx_bps", "tx_bps", "rx_pps", "tx_pps", "pertes_ps")}
            if avant is not None and t > avant[0]:
                dt = t - avant[0]

                def delta(k):
                    a, b = avant[1].get(k), c.get(k)
                    if a is None or b is None or b < a:     # compteur absent ou remis à zéro : pas de débit inventé
                        return None
                    return (b - a) / dt
                rx, tx = delta("rx_bytes"), delta("tx_bytes")
                debit = {"rx_bps": None if rx is None else rx * 8, "tx_bps": None if tx is None else tx * 8,
                         "rx_pps": delta("rx_packets"), "tx_pps": delta("tx_packets")}
                pr, pt = delta("rx_dropped"), delta("tx_dropped")
                debit["pertes_ps"] = None if pr is None or pt is None else pr + pt
                if rx is not None and tx is not None:
                    self.series[nom].append([round(debit["rx_bps"]), round(debit["tx_bps"]),
                                             round(debit["pertes_ps"] or 0, 2)])
            self.debits[nom] = debit
            if i.get("presente"):
                self.precedent[nom] = (t, c)
            else:
                self.precedent.pop(nom, None)
        ch = charge()
        if ch:
            self.charge.append(ch[0])
        self.dernier = time.time()

    def instantane(self) -> Dict[str, Any]:
        res = {}
        for nom in self.interfaces:
            i = interface(nom)
            i["debit"] = self.debits.get(nom) or {}
            i["historique"] = list(self.series.get(nom) or [])
            res[nom] = i
        return res


# --- ponts : table d'acheminement --------------------------------------------------------------------------------------

def ports_du_pont(pont: str) -> Dict[int, str]:
    d = SYS / "class" / "net" / pont / "brif"
    res: Dict[int, str] = {}
    try:
        for p in d.iterdir():
            n = _entier(p / "port_no")
            if n is not None:
                res[n] = p.name
    except OSError:
        pass
    return res


def fdb(pont: str) -> List[Dict[str, Any]]:
    """Entrées de `brforward` (struct __fdb_entry, 16 octets) : MAC, port, locale, âge (centièmes de seconde)."""
    try:
        with open(SYS / "class" / "net" / pont / "brforward", "rb") as f:
            brut = f.read(16 * FDB_MAX)
    except OSError:
        return []
    ports = ports_du_pont(pont)
    res = []
    for i in range(0, len(brut) - 15, 16):
        mac, port_no, locale, age, port_hi = struct.unpack_from("=6sBBIB", brut, i)
        port = (port_hi << 8) | port_no
        res.append({"mac": ":".join(f"{b:02x}" for b in mac), "port": ports.get(port, str(port)),
                    "locale": bool(locale), "age_s": round(age / 100, 1)})
    return res


def mac_aleatoire(mac: str) -> bool:
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


class Fabricants:
    """Fabricant par préfixe OUI, depuis le fichier local d'ieee-data s'il est installé (jamais de réseau).
    Cache borné ; le fichier n'est relu que pour des préfixes inconnus, au plus une fois par minute."""

    def __init__(self) -> None:
        self.cache: Dict[str, Optional[str]] = {}
        self.dernier_balayage = 0.0

    def nommer(self, macs) -> Dict[str, Optional[str]]:
        prefixes = {m[:8].upper().replace(":", "-") for m in macs if not mac_aleatoire(m)}
        manquants = prefixes - set(self.cache)
        if manquants and time.monotonic() - self.dernier_balayage > 60 and OUI.is_file():
            self.dernier_balayage = time.monotonic()
            trouves: Dict[str, str] = {}
            try:
                with open(OUI, "r", encoding="utf-8", errors="replace") as f:
                    for ligne in f:
                        if "(hex)" in ligne and ligne[:8] in manquants:
                            trouves[ligne[:8]] = ligne.split("(hex)", 1)[1].strip()[:64]
            except OSError:
                pass
            for p in manquants:
                if len(self.cache) >= OUI_MAX:
                    self.cache.clear()
                self.cache[p] = trouves.get(p)
        return {m: (None if mac_aleatoire(m) else self.cache.get(m[:8].upper().replace(":", "-"))) for m in macs}


def voisins_ipv4() -> Dict[str, List[str]]:
    """MAC → adresses IPv4, d'après /proc/net/arp (seuls les hôtes avec qui la box a parlé, et ceux qu'elle a vus en ARP)."""
    t = _lire(PROC / "net" / "arp", 1 << 20) or ""
    res: Dict[str, List[str]] = {}
    for ligne in t.splitlines()[1:]:
        c = ligne.split()
        if len(c) >= 6 and c[2] != "0x0" and c[3] != "00:00:00:00:00:00":
            res.setdefault(c[3].lower(), []).append(c[0])
    return res


# --- adresses -------------------------------------------------------------------------------------------------------

def _hex_ip(h: str) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(struct.pack("<I", int(h, 16)))
    except (ValueError, struct.error):
        return None


def adresses() -> Dict[str, Any]:
    """IPv4 locales par interface (fib_trie « host LOCAL » rapprochées des routes), passerelle par défaut, IPv6."""
    routes = []
    passerelle = None
    for ligne in (_lire(PROC / "net" / "route", 1 << 20) or "").splitlines()[1:]:
        c = ligne.split()
        if len(c) < 8:
            continue
        dest, gw, masque = _hex_ip(c[1]), _hex_ip(c[2]), _hex_ip(c[7])
        if dest is None or masque is None:
            continue
        if int(masque) == 0 and gw is not None and int(gw):
            passerelle = {"interface": c[0], "adresse": str(gw)}
        elif int(masque):
            try:
                routes.append((c[0], ipaddress.IPv4Network(f"{dest}/{masque}", strict=False)))
            except ValueError:
                pass
    locales = set()
    precedente = None
    for ligne in (_lire(PROC / "net" / "fib_trie", 1 << 20) or "").splitlines():
        s = ligne.strip()
        if s.startswith("|--"):
            precedente = s[3:].strip()
        elif "host LOCAL" in s and precedente:
            locales.add(precedente)
    ipv4: Dict[str, List[str]] = {}
    for a in sorted(locales):
        try:
            ip = ipaddress.IPv4Address(a)
        except ValueError:
            continue
        if ip.is_loopback:
            continue
        for iface, reseau in routes:
            if ip in reseau:
                ipv4.setdefault(iface, []).append(f"{ip}/{reseau.prefixlen}")
                break
    ipv6: Dict[str, List[str]] = {}
    for ligne in (_lire(PROC / "net" / "if_inet6", 1 << 20) or "").splitlines():
        c = ligne.split()
        if len(c) == 6 and c[5] != "lo" and c[3] == "00":    # portée globale seulement
            try:
                ip = ipaddress.IPv6Address(int(c[0], 16))
                ipv6.setdefault(c[5], []).append(f"{ip}/{int(c[2], 16)}")
            except ValueError:
                pass
    return {"ipv4": {k: sorted(set(v)) for k, v in ipv4.items()}, "ipv6": ipv6, "passerelle": passerelle}


# --- système --------------------------------------------------------------------------------------------------------

def charge() -> Optional[List[float]]:
    t = _lire(PROC / "loadavg", 256)
    try:
        return [float(x) for x in t.split()[:3]] if t else None
    except ValueError:
        return None


def systeme() -> Dict[str, Any]:
    res: Dict[str, Any] = {"duree_s": None, "charge": charge(), "memoire": None, "temperature_c": None, "processeurs": None}
    t = _lire(PROC / "uptime", 128)
    try:
        res["duree_s"] = int(float(t.split()[0])) if t else None
    except (ValueError, IndexError):
        pass
    mem = {}
    for ligne in (_lire(PROC / "meminfo", 1 << 16) or "").splitlines():
        k, _, v = ligne.partition(":")
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            try:
                mem[k] = int(v.split()[0]) * 1024
            except (ValueError, IndexError):
                pass
    if "MemTotal" in mem:
        res["memoire"] = {"totale": mem["MemTotal"], "disponible": mem.get("MemAvailable"),
                          "echange_total": mem.get("SwapTotal"), "echange_libre": mem.get("SwapFree")}
    temp = _entier(SYS / "class" / "thermal" / "thermal_zone0" / "temp")
    if temp is not None:
        res["temperature_c"] = round(temp / 1000, 1)
    cpus = 0
    for ligne in (_lire(PROC / "stat", 1 << 16) or "").splitlines():
        if ligne.startswith("cpu") and ligne[3:4].isdigit():
            cpus += 1
    res["processeurs"] = cpus or None
    return res


# --- maillage -------------------------------------------------------------------------------------------------------

def maillage(maintenant: Optional[float] = None) -> Dict[str, Any]:
    """Pairs wg-mesh et âge de leur dernière poignée de main ; `mesure: false` si le fichier du minuteur manque ou est
    périmé (on ne dit alors ni « en ligne » ni « hors ligne »)."""
    maintenant = time.time() if maintenant is None else maintenant
    iface = interface(MAILLAGE)
    res: Dict[str, Any] = {"interface": MAILLAGE, "presente": iface.get("presente", False), "etat": iface.get("etat"),
                           "mesure": False, "pairs": [], "vivants": None}
    try:
        doc = json.loads(_lire(RUN / "p2p" / "wg-mesh-handshakes.json", 1 << 18) or "")
        ecrit = float(doc.get("written_at", 0))
        poignees = {str(k): int(v) for k, v in (doc.get("handshakes") or {}).items()}
    except (ValueError, TypeError, AttributeError):
        return res
    if maintenant - ecrit > POIGNEES_PERIMEES_S:
        res["perime_depuis_s"] = int(maintenant - ecrit)
        return res
    pairs = []
    for cle, ts in poignees.items():
        age = None if ts <= 0 else max(0, int(maintenant - ts))
        pairs.append({"cle": cle[:8] + "…", "age_s": age, "vivant": age is not None and age < POIGNEE_VIVANTE_S})
    pairs.sort(key=lambda p: (p["age_s"] is None, p["age_s"] or 0))
    res.update(mesure=True, pairs=pairs[:64], vivants=sum(1 for p in pairs if p["vivant"]))
    return res


def mode_pont(ifaces: Dict[str, Dict[str, Any]]) -> str:
    tap = ifaces.get("br-tap") or {}
    lan = ifaces.get("br-lan") or {}
    ports_tap, ports_lan = set(tap.get("ports") or []), set(lan.get("ports") or [])
    if {"lan0", "veth-b"} <= ports_tap and {"wan", "veth-a"} <= ports_lan:
        return "coupure"            # sonde en coupure, la paire veth force le passage par le processeur
    if tap.get("presente") or lan.get("presente"):
        return "partiel"
    return "absent"
