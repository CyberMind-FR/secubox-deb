# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Endpoint du MAÎTRE côté pair (#4562, incident gk1 du 07/12).

Constat : gk1, enrôlé sur le LAN de gk2 puis installé sur un autre site, gardait l'endpoint LAN du maître
(192.168.1.200:51822) dans wg_mesh.json et wg-mesh.conf. Toute réapplication de la conf (wg syncconf) le remettait :
gk1 perdait gk2 jusqu'à ce que gk2 relance la poignée de main.

  - jonction : même site (adresse du maître privée ET sur un réseau directement relié au pair) -> endpoint LAN ;
    sinon -> annonce publique du maître (jamais son adresse LAN) ;
  - réparation : endpoint configuré privé et HORS des réseaux locaux du pair, alors que wg voit le maître sur une IP
    publique avec une poignée de main récente -> l'endpoint persistant devient cet endpoint vu. Idempotente.

Aucune clé n'est jamais lue ni modifiée ici. Stdlib seulement (lu aussi par des scripts root)."""
import ipaddress
import os
import socket
import struct

from . import mesh

ROUTES = "/proc/net/route"            # lisible sans privilège ni socket netlink (le service n'a que AF_INET/AF_UNIX)
POIGNEE_RECENTE_S = 180
_PRIVES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _ipv4(valeur):
    try:
        return ipaddress.IPv4Address(str(valeur))
    except ValueError:
        return None


def _endpoint_v4(valeur):
    """(IPv4Address, port) d'un « a.b.c.d:port » strict, sinon None (nom, IPv6, « (none) »…)."""
    if not isinstance(valeur, str) or valeur.count(":") != 1:
        return None
    hote, _, port = valeur.partition(":")
    ip = _ipv4(hote)
    if ip is None or not port.isdigit() or not 1 <= int(port) <= 65535 or str(ip) != hote:
        return None
    return ip, int(port)


def est_privee(ip) -> bool:
    ip = _ipv4(ip)
    return ip is not None and any(ip in r for r in _PRIVES)


def est_publique(ip) -> bool:
    ip = _ipv4(ip)
    return ip is not None and ip.is_global and not ip.is_multicast and not est_privee(ip)


def reseaux_locaux(chemin=None) -> list:
    """Réseaux IPv4 DIRECTEMENT reliés (routes sans passerelle, hors route par défaut) d'après /proc/net/route.
    Fichier illisible : liste vide (rien n'est alors « local » : on ne suppose jamais le même site).
    SBX_P2P_ROUTES : surcharge réservée aux tests."""
    chemin = chemin or os.environ.get("SBX_P2P_ROUTES") or ROUTES
    reseaux = []
    try:
        with open(chemin, encoding="ascii") as f:
            lignes = f.read().splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        return reseaux
    for ligne in lignes:
        champs = ligne.split()
        if len(champs) < 8 or champs[2] != "00000000" or champs[7] == "00000000":
            continue
        try:
            dest = socket.inet_ntoa(struct.pack("<L", int(champs[1], 16)))
            masque = socket.inet_ntoa(struct.pack("<L", int(champs[7], 16)))
            reseaux.append(ipaddress.IPv4Network(f"{dest}/{masque}", strict=False))
        except (ValueError, struct.error, OSError):
            continue
    return reseaux


def sur_reseau_local(ip, reseaux) -> bool:
    ip = _ipv4(ip)
    return ip is not None and any(ip in r for r in reseaux or [])


def meme_site(adresse_maitre, reseaux) -> bool:
    """Le maître est-il sur le même site que ce pair ? Seulement si son adresse jointe est une IPv4 PRIVÉE posée sur un
    réseau directement relié. Un nom, une IP publique ou une adresse privée routée ailleurs : autre site."""
    return est_privee(adresse_maitre) and sur_reseau_local(adresse_maitre, reseaux)


def endpoint_pour_jonction(offre: dict, adresse_jointe: str, reseaux) -> str:
    """Endpoint du maître à écrire chez le pair à la jonction.
    Même site -> « adresse jointe:port » (LAN, comportement inchangé). Autre site -> l'annonce publique remise par le
    maître (master_endpoint, sinon master_endpoint_public) ; à défaut, l'adresse jointe si elle est publique (IPv4 globale ou
    nom DNS).
    Autre site sans aucune adresse publique : ValueError (jamais d'adresse LAN d'un autre site)."""
    offre = offre or {}
    port = int(offre["master_port"])
    if not 1 <= port <= 65535:
        raise ValueError("port du maître invalide")
    if meme_site(adresse_jointe, reseaux):
        return "%s:%d" % (adresse_jointe, port)
    for champ in ("master_endpoint", "master_endpoint_public"):
        annonce = mesh.public_endpoint_valide(offre.get(champ))
        if annonce:
            return annonce
    if _ipv4(adresse_jointe) is not None:
        if est_publique(adresse_jointe):
            return "%s:%d" % (adresse_jointe, port)
    elif isinstance(adresse_jointe, str) and "." in adresse_jointe:
        nom = mesh.public_endpoint_valide("%s:%d" % (adresse_jointe, port))     # nom DNS joint (jonction par Internet)
        if nom:
            return nom
    raise ValueError("maître hors du réseau local et sans annonce publique : endpoint LAN refusé "
                     "(sur le maître : [wireguard] public_endpoint dans p2p.toml)")


def reparation(etat, endpoints_vus, poignees, reseaux, maintenant, cle_ancre=None):
    """(clé, ancien, nouveau) si l'endpoint PERSISTANT du maître doit devenir celui que wg voit, sinon None.
    Conditions cumulées : entrée « master » (non directe, de la clé de l'ancre si elle est connue) ; endpoint configuré
    IPv4 PRIVÉ et hors des réseaux locaux du pair ; endpoint vu IPv4 PUBLIC ; poignée de main de moins de 180 s.
    Déjà bon (configuré == vu, ou configuré public/nommé) : None — rien n'est réécrit."""
    maitre = mesh.pair_maitre(etat or {})
    if maitre is None or (etat or {}).get("role") != "peer":
        return None
    cle = maitre.get("public_key")
    if not mesh.valid_wg_key(cle) or (cle_ancre is not None and cle != cle_ancre):
        return None
    conf = _endpoint_v4(maitre.get("endpoint"))
    if conf is None or not est_privee(conf[0]) or sur_reseau_local(conf[0], reseaux):
        return None
    vu = _endpoint_v4((endpoints_vus or {}).get(cle))
    if vu is None or not est_publique(vu[0]):
        return None
    t = (poignees or {}).get(cle)
    if isinstance(t, bool) or not isinstance(t, int) or t <= 0 or not 0 <= maintenant - t < POIGNEE_RECENTE_S:
        return None
    nouveau = "%s:%d" % vu
    if nouveau == maitre.get("endpoint"):
        return None
    return cle, maitre.get("endpoint"), nouveau


def avec_endpoint_maitre(etat: dict, cle: str, endpoint: str) -> dict:
    """Copie de l'état où SEUL l'endpoint de l'entrée maître de clé `cle` change (clés, adresses, autres pairs intacts)."""
    import copy
    nouvel = copy.deepcopy(etat)
    for p in nouvel.get("peers") or []:
        if isinstance(p, dict) and p.get("name") == "master" and not p.get("direct") and p.get("public_key") == cle:
            p["endpoint"] = endpoint
    return nouvel
