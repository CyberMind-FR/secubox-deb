# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rejeu réseau d'une session du sas telnet vers la victime de DeviceLab (#4637).

Les commandes de l'attaquant sont envoyées TELLES QUELLES sur une socket telnet brute vers la victime (br-devlab,
10.102.0.0/24) ; rien n'est interprété ni exécuté sur l'hôte. La cible est un argument : l'appelant (passage) ne
fournit que l'adresse d'une victime du pont fermé, jamais Internet ni un vrai C2. Le scénario produit suit le format
`secubox-sas-banc/scenario/1` (celui de `sas_banc.rejeu.scenario`). Le masquage des adresses est fait à la LECTURE
par l'API, pas ici : le scénario garde le brut.

Ce module ne tient pas le Clone : la durée de vie totale de la victime est armée par l'orchestrateur (passage).
Ici, `duree` borne seulement le rejeu (connexion + toutes les étapes).
"""
from __future__ import annotations

import ipaddress
import socket
import time

from sas_banc.rejeu import _horodater, separer_strace

SORTIE_MAX = 64 << 10      # octets conservés par commande
CONNEXION_DELAI = 3.0      # s
SILENCE = 0.4              # s sans octet : la réponse d'une commande est finie
ATTENTE_MAX = 5.0          # s max par commande
PONT = ipaddress.ip_network("10.102.0.0/24")  # br-devlab, jamais br-banc
PASSERELLE = ipaddress.ip_address("10.102.0.1")  # l'hôte : jamais une victime
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def _uptime() -> float:
    try:
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return time.monotonic()


def _nettoyer(s: socket.socket, donnees: bytes) -> bytes:
    """Retire la négociation telnet (IAC) et la refuse (DO -> WONT, WILL -> DONT)."""
    sortie = bytearray()
    i, n = 0, len(donnees)
    while i < n:
        b = donnees[i]
        if b != IAC:
            sortie.append(b)
            i += 1
        elif i + 1 < n and donnees[i + 1] == IAC:
            sortie.append(IAC)
            i += 2
        elif i + 2 < n and donnees[i + 1] in (DO, DONT, WILL, WONT):
            try:
                if donnees[i + 1] == DO:
                    s.sendall(bytes([IAC, WONT, donnees[i + 2]]))
                elif donnees[i + 1] == WILL:
                    s.sendall(bytes([IAC, DONT, donnees[i + 2]]))
            except OSError:
                pass
            i += 3
        elif i + 1 < n and donnees[i + 1] == SB:
            j = donnees.find(bytes([IAC, SE]), i)
            i = n if j < 0 else j + 2
        else:
            i += 2
    return bytes(sortie).replace(b"\r\x00", b"\r")


def _lire(s: socket.socket, fin: float) -> bytes:
    """Lit jusqu'au silence, au plafond d'octets ou à l'échéance `fin` (monotonic)."""
    tampon = b""
    while len(tampon) < SORTIE_MAX:
        reste = min(fin, time.monotonic() + ATTENTE_MAX) - time.monotonic()
        if reste <= 0:
            break
        s.settimeout(min(SILENCE, reste))
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        except OSError:
            break
        if not d:
            break
        tampon += _nettoyer(s, d)
    return tampon[:SORTIE_MAX]


def _tenir(s: socket.socket, fin: float) -> bytes:
    """Garde la session ouverte jusqu'à `fin` (monotonic) ou la fermeture par la victime ; sortie bornée."""
    tampon = b""
    while time.monotonic() < fin:
        s.settimeout(max(0.05, min(1.0, fin - time.monotonic())))
        try:
            d = s.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if not d:
            break
        if len(tampon) < SORTIE_MAX:
            tampon += _nettoyer(s, d)
    return tampon[:SORTIE_MAX]


def _etape(c: dict) -> dict:
    return {"n": c["n"], "commande": c["commande"], "t_session": c.get("t"), "jouee": False,
            "debut": None, "fin": None, "code": None, "sortie": "", "strace_lignes": 0, "flux": []}


def _cible_ok(hote) -> bool:
    """Adresse IPv4 littérale d'une victime du pont : aucun nom (pas de DNS), ni passerelle, réseau, diffusion."""
    try:
        ip = ipaddress.ip_address(hote)
    except ValueError:
        return False
    return (ip.version == PONT.version and ip in PONT and ip != PASSERELLE
            and ip not in (PONT.network_address, PONT.broadcast_address))


def rejouer(cible: tuple[str, int], info: dict, duree: int, repere: tuple[float, float], tenir: float = 0.0) -> dict:
    """Joue info["commandes"] sur la victime `cible` ; `duree` (s) borne tout le rejeu. `tenir` (s, #4655) : session
    gardée ouverte après la dernière commande (sa sortie suit), pour qu'une chaîne en cours (téléchargement puis
    exécution de la charge) ne meure pas avec le shell à la fermeture de telnet ; bornée aussi par `duree`."""
    if not (isinstance(cible, tuple) and len(cible) == 2 and isinstance(cible[0], str) and _cible_ok(cible[0])):
        return {"erreur": "cible_hors_pont", "etapes": []}  # avant toute socket
    limite = time.monotonic() + max(1, duree)
    try:
        s = socket.create_connection(cible, timeout=min(CONNEXION_DELAI, max(1, duree)))
    except OSError:
        return {"erreur": "cible_injoignable", "etapes": []}
    etapes = [_etape(c) for c in info["commandes"]]
    with s:
        _lire(s, min(limite, time.monotonic() + 1.0))  # bannière et invite de connexion
        for c, e in zip(info["commandes"], etapes):
            if time.monotonic() >= limite:
                break
            cmd = c["commande"]
            if "\n" in cmd or "\r" in cmd or "\x00" in cmd:  # une ligne = une commande ; sinon étape non jouée
                continue
            debut = _uptime()
            try:
                s.settimeout(CONNEXION_DELAI)
                s.sendall(cmd.encode("utf-8", "replace") + b"\r\n")
            except OSError:
                break
            brut = _lire(s, limite)
            e["jouee"] = True
            e["debut"], e["fin"] = _horodater(debut, repere), _horodater(_uptime(), repere)
            e["sortie"], e["strace_lignes"] = separer_strace(brut.decode("utf-8", "replace"))
        derniere = next((e for e in reversed(etapes) if e["jouee"]), None)
        tenue = 0.0
        if tenir > 0 and derniere is not None:
            t0 = time.monotonic()
            suite = _tenir(s, min(limite, t0 + tenir))
            tenue = time.monotonic() - t0
            if suite:
                sortie, n = separer_strace(suite.decode("utf-8", "replace"))
                derniere["sortie"] = (derniere["sortie"] + sortie)[:SORTIE_MAX]
                derniere["strace_lignes"] += n
                derniere["fin"] = _horodater(_uptime(), repere)
    return {"format": "secubox-sas-banc/scenario/1", "session": info.get("session"), "decor": info.get("decor"),
            "debut_session": info.get("debut"), "etapes": etapes,
            "interrompu_a": next((e["n"] for e in etapes if not e["jouee"]), None), "tenue": round(tenue, 1)}
