# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Filtre de secubox-blacklist-sync (#4478) : une plage n'entre dans nft que si elle passe TROIS garde-fous
permanents, appliqués à la lecture (threat_intel n'est jamais modifié) :
1. ni privée, ni réservée, ni boucle, lien local, multicast, CGNAT, non spécifiée ;
2. préfixe /16 ou plus étroit en IPv4, /32 ou plus étroit en IPv6 ;
3. aucun recouvrement avec la liste d'exclusion (/etc/secubox/blacklist-sync.toml, clé `exclure`) : LAN, maillage,
   adresse publique du site. Fichier absent ou illisible : valeurs par défaut ; jamais une liste vide par erreur.
Usage : python3 -I blacklist_filtre.py v4|v6 [conf] < plages > plages_retenues ; écartées sur stderr."""
from __future__ import annotations

import ipaddress
import sys
import tomllib

CONF = "/etc/secubox/blacklist-sync.toml"
EXCLURE_DEFAUT = ("192.168.1.0/24", "10.10.0.0/24", "192.168.42.0/24", "82.67.100.75/32")
PREFIXE_MIN = {4: 16, 6: 32}
CGNAT = ipaddress.ip_network("100.64.0.0/10")
ULA = ipaddress.ip_network("fc00::/7")


def exclusions(chemin: str = CONF) -> list:
    valeurs = list(EXCLURE_DEFAUT)
    try:
        with open(chemin, "rb") as f:
            lu = tomllib.load(f).get("exclure")
        if isinstance(lu, list) and lu:
            valeurs = [str(x) for x in lu] + list(EXCLURE_DEFAUT)  # les défauts restent toujours exclus
    except (OSError, ValueError):
        pass
    out = []
    for v in valeurs:
        try:
            out.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            print(f"exclusion illisible ignoree : {v}", file=sys.stderr)
    return out


def motif_refus(n, excl) -> str | None:
    if (n.is_private or n.is_loopback or n.is_link_local or n.is_multicast or n.is_reserved or n.is_unspecified
            or (n.version == 4 and n.overlaps(CGNAT)) or (n.version == 6 and n.overlaps(ULA))):
        return "prive"
    if n.prefixlen < PREFIXE_MIN[n.version]:
        return "trop-large"
    for e in excl:
        if e.version == n.version and n.overlaps(e):
            return "exclue"
    return None


def filtrer(lignes, famille: str, excl) -> tuple[list[str], list[str]]:
    version = 4 if famille == "v4" else 6
    gardees, refus = [], []
    for ligne in lignes:
        ligne = ligne.strip()
        if not ligne:
            continue
        try:
            n = ipaddress.ip_network(ligne, strict=False)
        except ValueError:
            continue
        if n.version != version:
            continue
        m = motif_refus(n, excl)
        if m:
            refus.append(f"skip-{m} {n}")
        else:
            gardees.append(n)
    # Fusion des voisins, puis redécoupage : aucune plage plus large que PREFIXE_MIN ne sort, même par fusion.
    nets = []
    for n in ipaddress.collapse_addresses(gardees):
        nets.extend(n.subnets(new_prefix=PREFIXE_MIN[version]) if n.prefixlen < PREFIXE_MIN[version] else [n])
    out = [n.with_prefixlen if n.prefixlen != n.max_prefixlen else str(n.network_address) for n in nets]
    return out, refus


def main(argv) -> int:
    if len(argv) < 2 or argv[1] not in ("v4", "v6"):
        print("usage : blacklist_filtre.py v4|v6 [conf]", file=sys.stderr)
        return 2
    out, refus = filtrer(sys.stdin, argv[1], exclusions(argv[2] if len(argv) > 2 else CONF))
    for r in refus:
        print(r, file=sys.stderr)
    for x in out:
        print(x)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
