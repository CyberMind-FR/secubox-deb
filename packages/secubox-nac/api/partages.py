# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: secubox-nac — partages d'un appareil du LAN avec un pair du maillage (#4218).

Liste DÉCLARATIVE, dans /etc/secubox/nac-partages.toml :

    [[partage]]
    nom = "brother"            # nom de la file chez le pair ([a-z0-9-], 1-32)
    appareil = "192.168.1.120" # IPv4 privée du LAN, hors maillage
    service = "ipp"            # SERVICES ci-dessous, et rien d'autre
    pair = "10.10.0.2"         # IP maillée du pair (wg-mesh)
    port_relais = 16631        # port d'arrivée sur l'IP maillée de cette box (16000-16999)
    actif = true

Module PUR (bibliothèque standard seule) : importé par l'API (sans privilège, écrit le TOML en
double tampon) et par le ctl root `secubox-nac-partages` (relit, revalide, rend la table nft).
Un seul service ouvrable par partage, jamais l'interface web, 9100 ni SNMP de l'appareil.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import tomllib
from pathlib import Path

CHEMIN = Path(os.environ.get("NAC_PARTAGES_TOML", "/etc/secubox/nac-partages.toml"))
# Service -> port TCP de l'appareil. Ajouter un service ici est une décision de sécurité.
SERVICES = {"ipp": 631}
PORT_RELAIS_MIN, PORT_RELAIS_MAX = 16000, 16999
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
INTERFACE_MAILLAGE = "wg-mesh"
TABLE = "secubox_nac_partages"
NOM_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
CLES = ("nom", "appareil", "service", "pair", "port_relais", "actif")


def _ipv4(valeur, champ: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.IPv4Address(str(valeur).strip())
    except ValueError:
        raise ValueError(f"{champ} : adresse IPv4 invalide « {valeur} »") from None
    return ip


def valider_partage(brut: dict) -> dict:
    """Une entrée normalisée, ou ValueError. Aucune clé inconnue n'est gardée."""
    if not isinstance(brut, dict):
        raise ValueError("partage : table attendue")
    nom = str(brut.get("nom", "")).strip().lower()
    if not NOM_RE.match(nom):
        raise ValueError(f"nom invalide « {nom} » (attendu [a-z0-9-], 1 à 32)")
    app = _ipv4(brut.get("appareil", ""), "appareil")
    if not app.is_private or app.is_loopback or app.is_link_local or app.is_multicast \
            or app.is_unspecified or app in MAILLAGE:
        raise ValueError(f"appareil {app} : IPv4 privée du LAN attendue (hors maillage)")
    service = str(brut.get("service", "")).strip().lower()
    if service not in SERVICES:
        raise ValueError(f"service inconnu « {service} » (connus : {', '.join(sorted(SERVICES))})")
    pair = _ipv4(brut.get("pair", ""), "pair")
    if pair not in MAILLAGE or pair in (MAILLAGE.network_address, MAILLAGE.broadcast_address):
        raise ValueError(f"pair {pair} : IP maillée 10.10.0.1-254 attendue")
    port = brut.get("port_relais", PORT_RELAIS_MIN + SERVICES[service])
    if isinstance(port, bool) or not isinstance(port, int) or not PORT_RELAIS_MIN <= port <= PORT_RELAIS_MAX:
        raise ValueError(f"port_relais {port!r} : entier {PORT_RELAIS_MIN}-{PORT_RELAIS_MAX} attendu")
    actif = brut.get("actif", False)
    if not isinstance(actif, bool):
        raise ValueError("actif : booléen attendu")
    return {"nom": nom, "appareil": str(app), "service": service, "pair": str(pair),
            "port_relais": port, "actif": actif}


def valider(liste) -> list[dict]:
    """Toute la liste, ou ValueError : noms uniques, port relais unique par partage actif."""
    if not isinstance(liste, list):
        raise ValueError("liste de partages attendue")
    out = [valider_partage(p) for p in liste]
    noms = [p["nom"] for p in out]
    if len(noms) != len(set(noms)):
        raise ValueError("nom de partage en double")
    ports = [p["port_relais"] for p in out if p["actif"]]
    if len(ports) != len(set(ports)):
        raise ValueError("port_relais en double parmi les partages actifs")
    return out


def lire(chemin: Path | None = None) -> list[dict]:
    """Partages validés ; fichier absent = aucun partage ; fichier invalide = ValueError."""
    chemin = chemin or CHEMIN
    try:
        brut = tomllib.loads(chemin.read_text())
    except FileNotFoundError:
        return []
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ValueError(f"{chemin} illisible : {e}") from None
    return valider(brut.get("partage", []))


def _toml(partages: list[dict]) -> str:
    lignes = ["# SecuBox NAC — partages vers le maillage (#4218). Écrit par l'API NAC, appliqué par",
              "# secubox-nac-partages (root). Éditer par la page NAC de préférence."]
    for p in partages:
        lignes += ["", "[[partage]]",
                   f'nom = "{p["nom"]}"', f'appareil = "{p["appareil"]}"', f'service = "{p["service"]}"',
                   f'pair = "{p["pair"]}"', f'port_relais = {p["port_relais"]}',
                   f'actif = {"true" if p["actif"] else "false"}']
    return "\n".join(lignes) + "\n"


def ecrire(partages: list[dict], chemin: Path | None = None) -> list[dict]:
    """Double tampon : ombre écrite, RELUE et revalidée, ancien gardé en .prev, bascule atomique."""
    chemin = chemin or CHEMIN
    propre = valider(partages)
    ombre = chemin.with_name(chemin.name + ".shadow")
    ombre.write_text(_toml(propre))
    try:
        if lire(ombre) != propre:
            raise ValueError("relecture de l'ombre différente : rien n'est basculé")
        if chemin.exists():
            shutil.copy2(chemin, chemin.with_name(chemin.name + ".prev"))
        os.replace(ombre, chemin)
    finally:
        ombre.unlink(missing_ok=True)
    return propre


def rendu_nft(partages: list[dict]) -> str:
    """Table nft des partages ACTIFS (chaîne vide s'il n'y en a aucun).

    Pour chacun, rien d'autre que : pair -> <IP maillée d'ici>:port_relais (tcp) -> appareil:port du service.
    Le masquerade fait revenir la réponse par cette box (l'appareil ne connaît pas le maillage).
    Le forward refuse tout autre flux du maillage vers un appareil partagé.
    """
    actifs = [p for p in valider(partages) if p["actif"]]
    if not actifs:
        return ""
    m = INTERFACE_MAILLAGE
    pre, post, fwd = [], [], []
    for p in actifs:
        port = SERVICES[p["service"]]
        c = f'comment "nac-partage {p["nom"]}"'
        pre.append(f'iifname "{m}" ip saddr {p["pair"]} tcp dport {p["port_relais"]} '
                   f'counter dnat ip to {p["appareil"]}:{port} {c}')
        post.append(f'iifname "{m}" ip saddr {p["pair"]} ip daddr {p["appareil"]} tcp dport {port} '
                    f'ct status dnat counter masquerade {c}')
        fwd.append(f'iifname "{m}" ip saddr {p["pair"]} ip daddr {p["appareil"]} tcp dport {port} '
                   f'ct status dnat accept {c}')
    for app in sorted({p["appareil"] for p in actifs}, key=ipaddress.IPv4Address):
        fwd.append(f'iifname "{m}" ip daddr {app} counter drop comment "nac-partage : seul le service partagé"')

    def chaine(nom, entete, regles):
        return [f"    chain {nom} {{", f"        {entete}"] + [f"        {r}" for r in regles] + ["    }"]

    lignes = [f"table inet {TABLE} {{"]
    lignes += chaine("prerouting", "type nat hook prerouting priority dstnat; policy accept;", pre)
    lignes += chaine("postrouting", "type nat hook postrouting priority srcnat; policy accept;", post)
    lignes += chaine("forward", "type filter hook forward priority filter - 1; policy accept;", fwd)
    lignes.append("}")
    return "\n".join(lignes) + "\n"


def cle(p: dict) -> str:
    """Identité d'une ouverture (pour l'audit des ouvertures/fermetures)."""
    return f'{p["nom"]}|{p["appareil"]}|{p["service"]}|{p["pair"]}|{p["port_relais"]}'
