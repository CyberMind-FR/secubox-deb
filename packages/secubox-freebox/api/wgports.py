# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: freebox :: ports UDP des tunnels WireGuard créés depuis la webui (#4773, suite #4771)

Demande publiée par wgctl (root) dans /etc/secubox/wireguard-ports.json : ports seuls, aucune clé. Lecture seule, bornée :
seuls 51820 (tunnel d'accès) et 51840-51899 (tunnels de site) sont retenus, jamais un autre port. Fichier absent = aucun
tunnel créé ici (rien à rediriger) ; illisible ou malformé = voulu None (aucune action n'en découle).
"""
import json
import os

DEMANDE = "/etc/secubox/wireguard-ports.json"
TAILLE_MAX = 16 * 1024
PORTS_PERMIS = frozenset([51820] + list(range(51840, 51900)))


def etat(chemin=DEMANDE):
    """{"lisible", "voulu", "ports"} ; voulu None si la demande est illisible."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return {"lisible": True, "voulu": False, "ports": []}
    except OSError:
        return {"lisible": False, "voulu": None, "ports": []}
    try:
        with os.fdopen(fd, "rb") as f:
            brut = f.read(TAILLE_MAX + 1)
        if len(brut) > TAILLE_MAX:
            raise ValueError("trop grand")
        d = json.loads(brut.decode("utf-8"))
        liste = d.get("ports") if isinstance(d, dict) else None
        if not isinstance(liste, list):
            raise ValueError("ports absents")
    except (OSError, ValueError, UnicodeDecodeError):
        return {"lisible": False, "voulu": None, "ports": []}
    ports = sorted({p for p in liste if isinstance(p, int) and not isinstance(p, bool) and p in PORTS_PERMIS})
    return {"lisible": True, "voulu": bool(ports), "ports": ports}
