# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: secubox-nac — politique d'admission configurable (#4537).

Fichier DÉCLARATIF, /etc/secubox/nac-politique.toml (écrit par l'API en double tampon) :

    default_zone = "quarantine"   # zone d'un NOUVEL appareil (une zone NAC existante)
    auto_approve = false          # true : un nouvel appareil en quarantaine est approuvé aussitôt (zone ZONE_APPROBATION)
    quarantine_timeout = 0        # secondes, 0 = jamais ; sinon un appareil EN ATTENTE depuis plus longtemps est approuvé

Fichier absent : repli sur la section [nac] de secubox.conf, puis sur les défauts (quarantaine, non, 0) — le
comportement d'avant #4537, à l'identique.

Application (`Admission`, appelée par le collecteur) :
- un appareil vu pour la première fois est placé dans `default_zone` (rien n'est écrit quand c'est la quarantaine :
  c'est déjà la zone implicite d'un appareil inconnu) ;
- `auto_approve` / `quarantine_timeout` n'approuvent que des appareils EN ATTENTE : jamais placés (aucune
  affectation explicite, ni zone d'interface), jamais bannis ni refusés. Une quarantaine posée par un
  administrateur ou par la quarantaine automatique (#2274) est une affectation explicite : jamais levée ici ;
- approuver = la zone de l'action « Approuver » existante (`approve_client`, zone `lan` par défaut) ;
- jamais un conteneur LXC, un routeur / équipement OpenWrt, ni une adresse d'infrastructure (box amont, maillage).

Module PUR (bibliothèque standard seule).
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import time
import tomllib
from pathlib import Path
from typing import Callable, Iterable, Optional

CHEMIN = Path(os.environ.get("NAC_POLITIQUE_TOML", "/etc/secubox/nac-politique.toml"))
DEFAUTS = {"default_zone": "quarantine", "auto_approve": False, "quarantine_timeout": 0}
TIMEOUT_MAX = 30 * 86400
ZONE_APPROBATION = "lan"
# Routeurs locaux et infrastructure : jamais déplacés, quelle que soit la politique.
ADRESSES_PROTEGEES = (ipaddress.ip_network("192.168.1.254/32"), ipaddress.ip_network("10.6.2.0/24"),
                      ipaddress.ip_network("10.10.0.0/24"))


def valider(brut: dict, zones: Iterable[str]) -> dict:
    """Politique propre, ou ValueError (message lisible)."""
    if not isinstance(brut, dict):
        raise ValueError("politique : table attendue")
    zones = set(zones)
    p = dict(DEFAUTS)
    p.update({k: brut[k] for k in DEFAUTS if k in brut})
    if not isinstance(p["default_zone"], str) or p["default_zone"] not in zones:
        raise ValueError(f"default_zone inconnue : {p['default_zone']!r}")
    if not isinstance(p["auto_approve"], bool):
        raise ValueError("auto_approve : booléen attendu")
    t = p["quarantine_timeout"]
    if isinstance(t, bool) or not isinstance(t, int) or not 0 <= t <= TIMEOUT_MAX:
        raise ValueError(f"quarantine_timeout : entier de 0 à {TIMEOUT_MAX} secondes")
    return p


def lire(zones: Iterable[str], repli: Optional[dict] = None, chemin: Optional[Path] = None) -> dict:
    """Politique en vigueur : le fichier, sinon `repli` ([nac] de secubox.conf), sinon les défauts.
    Une valeur invalide n'est jamais appliquée : on retombe sur les défauts."""
    zones = list(zones)
    chemin = chemin or CHEMIN
    try:
        return valider(tomllib.loads(chemin.read_text()), zones)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        return dict(DEFAUTS)
    try:
        return valider({k: v for k, v in (repli or {}).items() if k in DEFAUTS}, zones)
    except ValueError:
        return dict(DEFAUTS)


def _toml(p: dict) -> str:
    return ("# SecuBox NAC — politique d'admission (#4537). Écrit par l'API NAC ; éditer par la page NAC.\n"
            f'default_zone = "{p["default_zone"]}"\n'
            f'auto_approve = {"true" if p["auto_approve"] else "false"}\n'
            f'quarantine_timeout = {int(p["quarantine_timeout"])}\n')


def ecrire(brut: dict, zones: Iterable[str], chemin: Optional[Path] = None) -> dict:
    """Double tampon : ombre écrite, RELUE et revalidée, ancien gardé en .prev, bascule atomique."""
    zones = list(zones)
    chemin = chemin or CHEMIN
    propre = valider(brut, zones)
    ombre = chemin.with_name(chemin.name + ".shadow")
    ombre.write_text(_toml(propre))
    try:
        if valider(tomllib.loads(ombre.read_text()), zones) != propre:
            raise ValueError("relecture de l'ombre différente : rien n'est basculé")
        if chemin.exists():
            shutil.copy2(chemin, chemin.with_name(chemin.name + ".prev"))
        os.replace(ombre, chemin)
    finally:
        ombre.unlink(missing_ok=True)
    return propre


def adresse_protegee(ip: str) -> bool:
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return any(a in n for n in ADRESSES_PROTEGEES)


class Admission:
    """Applique la politique aux appareils, depuis le collecteur. Tout est injecté (testable sans nft ni API).

    politique()            -> dict validé
    affectation(mac)       -> zone explicite (nft voulu / JSON) ou None ; « en attente » = None
    bannie(mac)            -> bool (ensemble blocked)
    zone_interface(iface)  -> zone d'interface (br-lxc → lxc) ou None
    est_lxc(mac, ip, iface)-> bool
    placer(mac, zone, raison)
    """

    def __init__(self, politique: Callable[[], dict], affectation: Callable[[str], Optional[str]],
                 bannie: Callable[[str], bool], zone_interface: Callable[[str], Optional[str]],
                 est_lxc: Callable[[str, str, str], bool], placer: Callable[[str, str, str], None],
                 horloge: Callable[[], float] = time.time):
        self.politique = politique
        self.affectation = affectation
        self.bannie = bannie
        self.zone_interface = zone_interface
        self.est_lxc = est_lxc
        self.placer = placer
        self.horloge = horloge

    def _exclu(self, dev: dict) -> bool:
        mac, ip, iface = dev.get("mac") or "", dev.get("ip") or "", dev.get("interface") or ""
        return bool(not mac or adresse_protegee(ip) or dev.get("is_router") or dev.get("is_openwrt")
                    or self.est_lxc(mac, ip, iface) or (iface and self.zone_interface(iface))
                    or dev.get("allow_state") == "deny")

    def _en_attente(self, dev: dict) -> bool:
        mac = dev["mac"]
        return not self._exclu(dev) and self.affectation(mac) is None and not self.bannie(mac)

    def nouveau(self, dev: dict) -> Optional[str]:
        """Appareil vu pour la première fois. Rend la zone posée, ou None (laissé en attente / exclu)."""
        if not self._en_attente(dev):
            return None
        p = self.politique()
        zone = p["default_zone"]
        if zone == "quarantine":
            if not p["auto_approve"]:
                return None                      # comportement d'origine : quarantaine implicite, en attente
            zone, raison = ZONE_APPROBATION, "auto_approve"
        else:
            raison = "default_zone"
        self.placer(dev["mac"], zone, raison)
        return zone

    def tick(self, appareils: Iterable[dict]) -> list:
        """Délai de quarantaine : approuve les appareils en attente depuis plus de quarantine_timeout. Rend les MAC approuvées."""
        p = self.politique()
        delai = p["quarantine_timeout"]
        if delai <= 0:
            return []
        maintenant = self.horloge()
        faits = []
        for dev in appareils:
            vu = dev.get("first_seen")
            if not isinstance(vu, (int, float)) or maintenant - vu < delai or not self._en_attente(dev):
                continue
            self.placer(dev["mac"], ZONE_APPROBATION, "quarantine_timeout")
            faits.append(dev["mac"])
        return faits
