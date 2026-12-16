# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Baux DHCP fixes du LAN : modèle validé, TOML et rendu dnsmasq, purs (sans effet de bord).

Stockés à côté de la configuration du mode routeur (/etc/secubox/netmodes/baux-fixes.toml), jamais dans routeur.toml :
un retour arrière du mode routeur ne les efface pas. Rendus dans dhcp.d/baux-fixes.conf (arbre root seul, un
`dhcp-host=<mac>,<ip>[,<nom>]` par bail), comme les fragments des ports isolés : dnsmasq ne le relit qu'à son
démarrage. `dhcp-hostsfile=` (relu sur SIGHUP) est écarté : dnsmasq le relit APRÈS sa descente vers l'utilisateur
dnsmasq, qui ne traverse pas /var/lib/secubox-netmodes (0700 root) ; le sortir de cet arbre rouvrirait la
substitution que l'arbre root seul empêche. Le contrôleur root (netmodesctl) écrit ; ce module ne touche à rien."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address, IPv4Interface
from pathlib import Path

from .routeur_config import ErreurConfig
from .routeur_rendu import MARQUE

MAX_BAUX = 256
NOTE_MAX = 80
TOML = "/etc/secubox/netmodes/baux-fixes.toml"
CONF = "/var/lib/secubox-netmodes/dhcp.d/baux-fixes.conf"
CHEMINS = {"toml": TOML, "conf": CONF}
CLES = ("mac", "ip", "nom", "note")

_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_NOM = re.compile(r"^[a-z0-9-]{1,63}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_ENTETE = f"# SPDX-License-Identifier: LicenseRef-CMSD-1.0\n# {MARQUE}\n"


@dataclass(frozen=True)
class Bail:
    mac: str
    ip: IPv4Address
    nom: str = ""
    note: str = ""

    def en_dict(self) -> dict:
        return {"mac": self.mac, "ip": str(self.ip), "nom": self.nom, "note": self.note}


def normaliser_mac(valeur) -> str:
    if not isinstance(valeur, str):
        raise ErreurConfig("mac : chaîne attendue (aa:bb:cc:dd:ee:ff)")
    mac = valeur.strip().lower()
    if not _MAC.fullmatch(mac):
        raise ErreurConfig(f"mac « {valeur[:40]} » invalide : attendu aa:bb:cc:dd:ee:ff")
    if int(mac[:2], 16) & 1:                                # bit I/G : multidiffusion, diffusion comprise
        raise ErreurConfig(f"mac {mac} refusée : adresse de multidiffusion ou de diffusion")
    if mac == "00:00:00:00:00:00":
        raise ErreurConfig("mac 00:00:00:00:00:00 refusée")
    return mac


def bail_depuis_dict(d, lan: IPv4Interface) -> Bail:
    """Un bail validé contre le LAN `lan` (adresse du pont et son réseau)."""
    if not isinstance(d, dict):
        raise ErreurConfig("un bail doit être un objet {mac, ip, nom, note}")
    inconnues = sorted(set(d) - set(CLES))
    if inconnues:
        raise ErreurConfig(f"clé inconnue : {', '.join(str(k)[:20] for k in inconnues)}")
    mac = normaliser_mac(d.get("mac"))
    try:
        ip = IPv4Address(str(d.get("ip", "")).strip())
    except (AddressValueError, ValueError) as exc:
        raise ErreurConfig(f"ip « {str(d.get('ip'))[:40]} » n'est pas une adresse IPv4 valide") from exc
    reseau = lan.network
    if ip not in reseau:
        raise ErreurConfig(f"ip {ip} est hors du réseau du LAN {reseau}")
    if ip in (reseau.network_address, reseau.broadcast_address):
        raise ErreurConfig(f"ip {ip} est l'adresse de réseau ou de diffusion de {reseau}")
    if ip == lan.ip:
        raise ErreurConfig(f"ip {ip} est l'adresse de la box")
    nom = d.get("nom") or ""
    if not isinstance(nom, str) or (nom and not _NOM.fullmatch(nom)):
        raise ErreurConfig("nom invalide : minuscules, chiffres et tiret, 63 au plus")
    note = d.get("note") or ""
    if not isinstance(note, str) or len(note) > NOTE_MAX or _CONTROLE.search(note):
        raise ErreurConfig(f"note invalide : texte de {NOTE_MAX} caractères au plus, sans caractère de contrôle")
    return Bail(mac, ip, nom, note.strip())


def verifier_liste(baux: list[Bail]) -> None:
    if len(baux) > MAX_BAUX:
        raise ErreurConfig(f"{MAX_BAUX} baux fixes au plus")
    for cle, dit in (("mac", "MAC"), ("ip", "adresse")):
        vus: set = set()
        for b in baux:
            v = getattr(b, cle)
            if v in vus:
                raise ErreurConfig(f"{dit} {v} déjà fixée par un autre bail")
            vus.add(v)
    noms = [b.nom for b in baux if b.nom]
    if len(set(noms)) != len(noms):
        raise ErreurConfig("nom déjà donné à un autre bail")


def liste_depuis(donnees, lan: IPv4Interface) -> list[Bail]:
    if not isinstance(donnees, list):
        raise ErreurConfig("baux : liste attendue")
    if len(donnees) > MAX_BAUX:
        raise ErreurConfig(f"{MAX_BAUX} baux fixes au plus")
    baux = [bail_depuis_dict(d, lan) for d in donnees]
    verifier_liste(baux)
    return trier(baux)


def trier(baux: list[Bail]) -> list[Bail]:
    return sorted(baux, key=lambda b: (int(b.ip), b.mac))


def _chaine_toml(s: str) -> str:
    # #4785 : routeur_ctl y passe aussi des baux bruts non revalidés : tout caractère de contrôle est échappé.
    out = []
    for c in s:
        if c == "\\" or c == '"':
            out.append("\\" + c)
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\u{ord(c):04X}")
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def en_toml(baux: list[Bail]) -> str:
    sortie = [_ENTETE]
    for b in trier(baux):
        sortie.append(f'\n[[bail]]\nmac = "{b.mac}"\nip = "{b.ip}"\nnom = {_chaine_toml(b.nom)}\n'
                      f"note = {_chaine_toml(b.note)}\n")
    return "".join(sortie)


def lire_brut(chemin: Path) -> list[dict]:
    """Baux du TOML, non revalidés (le réseau du LAN peut avoir changé) ; absent : aucun. Défaut : ErreurConfig."""
    try:
        with open(chemin, "rb") as f:
            donnees = tomllib.load(f)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ErreurConfig(f"lecture de {chemin} impossible : {exc.strerror or exc}") from exc
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise ErreurConfig(f"{chemin} n'est pas un TOML valide : {exc}") from exc
    baux = donnees.get("bail", [])
    if not isinstance(baux, list) or not all(isinstance(b, dict) for b in baux):
        raise ErreurConfig(f"{chemin} : [[bail]] attendu")
    return baux


def rendre(baux: list[Bail]) -> str:
    """Fragment dnsmasq, déterministe (trié par adresse puis MAC)."""
    return _ENTETE + "".join(f"dhcp-host={b.mac},{b.ip}{',' + b.nom if b.nom else ''}\n" for b in trier(baux))
