# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: freebox :: maillage automatique, redirection UDP du port wg-mesh (#4566, suite de #4562)

Ce que le maillage demande à la Freebox : le port UDP d'écoute de wg-mesh, ouvert vers la box elle-même, pour qu'un pair
distant la joigne par son WAN. Lu dans la configuration de secubox-p2p (/etc/secubox/p2p.toml, sans secret, lecture seule,
jamais d'écriture) et dans l'état du noyau (interface et socket UDP, fichiers /proc/net) : on suit la DEMANDE, pas un
battement. Le fichier existant maillage.py (#3742) traite le rendez-vous public ; celui-ci traite toute box derrière une
Freebox pilotée, sans DMZ vers elle.

Réglage : [automesh] freebox_redirection = true|false (défaut true, clé absente = true) dans p2p.toml.
"""
import os
import tomllib

CHEMIN_P2P = os.environ.get("SECUBOX_P2P_TOML", "/etc/secubox/p2p.toml")
TAILLE_MAX = 64 * 1024
INTERFACE = "wg-mesh"
PORT_DEFAUT = 51822
PORT_MIN, PORT_MAX = 1024, 65535


def _lire_toml(chemin):
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        brut = f.read(TAILLE_MAX + 1)
    if len(brut) > TAILLE_MAX:
        raise ValueError("trop grand")
    return tomllib.loads(brut.decode("utf-8"))


def _lire_proc(chemin):
    try:
        with open(chemin, "rb") as f:
            return f.read(4 * 1024 * 1024).decode("ascii", "replace")
    except OSError:
        return ""


def interface_presente(lire=_lire_proc, nom=INTERFACE):
    """wg-mesh existe-t-elle ? (/proc/net/dev : lisible par le service, sans sysfs ni netlink)."""
    return any(ligne.split(":", 1)[0].strip() == nom for ligne in lire("/proc/net/dev").splitlines() if ":" in ligne)


def port_ecoute(port, lire=_lire_proc):
    """Un socket UDP écoute-t-il ce port (état 07, /proc/net/udp et udp6) ? Le port réel de wg-mesh, pas seulement celui déclaré."""
    hexa = ":%04X" % port
    for chemin in ("/proc/net/udp", "/proc/net/udp6"):
        for ligne in lire(chemin).splitlines()[1:]:
            c = ligne.split()
            if len(c) > 3 and c[1].upper().endswith(hexa) and c[3] == "07":
                return True
    return False


def etat(conf=CHEMIN_P2P, lire=_lire_proc):
    """{"wg_mesh", "reglage", "port", "ecoute", "voulu", "raison"} ; voulu = None si rien ne peut être décidé (aucune action n'en découle).
    voulu True  : réglage vrai (défaut), wg-mesh présente, port déclaré dans 1024-65535 et réellement écouté en UDP.
    voulu False : réglage faux, ou wg-mesh absente ⇒ SEULE notre redirection est retirée."""
    try:
        c = _lire_toml(conf)
    except FileNotFoundError:
        c = {}
    except (OSError, ValueError, UnicodeDecodeError):
        return {"wg_mesh": None, "reglage": None, "port": None, "ecoute": None, "voulu": None, "raison": "p2p.toml illisible"}
    section = c.get("automesh") if isinstance(c.get("automesh"), dict) else {}
    reglage = section.get("freebox_redirection", True)
    if not isinstance(reglage, bool):
        return {"wg_mesh": None, "reglage": None, "port": None, "ecoute": None, "voulu": None,
                "raison": "[automesh] freebox_redirection doit être true ou false"}
    present = interface_presente(lire)
    if not reglage or not present:
        return {"wg_mesh": present, "reglage": reglage, "port": None, "ecoute": None, "voulu": False,
                "raison": "réglage désactivé" if not reglage else "wg-mesh absente"}
    wg = c.get("wireguard") if isinstance(c.get("wireguard"), dict) else {}
    port = wg.get("listen_port", PORT_DEFAUT)
    if isinstance(port, bool) or not isinstance(port, int) or not PORT_MIN <= port <= PORT_MAX:
        return {"wg_mesh": True, "reglage": True, "port": None, "ecoute": None, "voulu": None,
                "raison": "port d'écoute de wg-mesh hors de %d-%d" % (PORT_MIN, PORT_MAX)}
    ecoute = port_ecoute(port, lire)
    if not ecoute:
        return {"wg_mesh": True, "reglage": True, "port": port, "ecoute": False, "voulu": None,
                "raison": "aucun socket UDP n'écoute le port %d : rien n'est posé" % port}
    return {"wg_mesh": True, "reglage": True, "port": port, "ecoute": True, "voulu": True, "raison": "wg-mesh écoute le port %d" % port}
