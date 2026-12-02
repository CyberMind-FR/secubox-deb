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
    service = "ipp"            # SERVICES ci-dessous (ipp, http, https), et rien d'autre
    pair = "10.10.0.2"         # IP maillée du pair (wg-mesh)
    port_relais = 16631        # port d'arrivée sur l'IP maillée de cette box (16000-16999)
    actif = true

    [[renvoi]]                 # sens inverse (#4239) : un port d'ARRIVÉE côté LAN de cette box…
    nom = "dmz-waf"
    port_entree = 8443         # 8000-8999 (hors 8085), redirigé par la box Internet vers cette box
    pair = "10.10.0.8"         # … renvoyé au pair du maillage (son HAProxy/WAF)…
    port_pair = 443            # … sur 80, 443 ou son entrée maillée dédiée (1024-65535 hors 8085, #4246)
    actif = true

Module PUR (bibliothèque standard seule) : importé par l'API (sans privilège, écrit le TOML en
double tampon) et par le ctl root `secubox-nac-partages` (relit, revalide, rend la table nft).
Un seul service ouvrable par partage (IPP, ou HTTP/HTTPS déclaré explicitement, #4239), jamais 9100 ni SNMP.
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
# http/https (#4239) : interface web d'un appareil du LAN (ex. FreedomBox en DMZ) servie au public par le WAF d'un
# pair ; le pair seul atteint le port, jamais le reste du maillage. Les étapes CUPS (file-poser) restent IPP seul.
SERVICES = {"ipp": 631, "http": 80, "https": 443}
PORT_RELAIS_MIN, PORT_RELAIS_MAX = 16000, 16999
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
INTERFACE_MAILLAGE = "wg-mesh"
TABLE = "secubox_nac_partages"
NOM_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
CLES = ("nom", "appareil", "service", "pair", "port_relais", "actif")
# Renvois (#4239) : port d'arrivée côté LAN -> pair:port_pair. Rien d'autre n'est renvoyé.
PORT_ENTREE_MIN, PORT_ENTREE_MAX = 8000, 8999
PORTS_ENTREE_RESERVES = {8085}       # sbxwaf
PORTS_PAIR = {80, 443}               # le frontal HAProxy du pair…
# … ou son entrée maillée dédiée (#4246, haproxy [[entree_maillage]]) : port non privilégié, jamais sbxwaf.
PORT_PAIR_MIN, PORT_PAIR_MAX = 1024, 65535
PORTS_PAIR_RESERVES = {8085}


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
    pair = _pair(brut.get("pair", ""))
    port = brut.get("port_relais", PORT_RELAIS_MIN + SERVICES[service])
    if isinstance(port, bool) or not isinstance(port, int) or not PORT_RELAIS_MIN <= port <= PORT_RELAIS_MAX:
        raise ValueError(f"port_relais {port!r} : entier {PORT_RELAIS_MIN}-{PORT_RELAIS_MAX} attendu")
    actif = brut.get("actif", False)
    if not isinstance(actif, bool):
        raise ValueError("actif : booléen attendu")
    return {"nom": nom, "appareil": str(app), "service": service, "pair": str(pair),
            "port_relais": port, "actif": actif}


def _pair(valeur) -> ipaddress.IPv4Address:
    pair = _ipv4(valeur, "pair")
    if pair not in MAILLAGE or pair in (MAILLAGE.network_address, MAILLAGE.broadcast_address):
        raise ValueError(f"pair {pair} : IP maillée 10.10.0.1-254 attendue")
    return pair


def valider_renvoi(brut: dict) -> dict:
    """Un renvoi normalisé (port d'arrivée LAN -> pair:port_pair), ou ValueError."""
    if not isinstance(brut, dict):
        raise ValueError("renvoi : table attendue")
    nom = str(brut.get("nom", "")).strip().lower()
    if not NOM_RE.match(nom):
        raise ValueError(f"nom invalide « {nom} » (attendu [a-z0-9-], 1 à 32)")
    entree = brut.get("port_entree")
    if isinstance(entree, bool) or not isinstance(entree, int) \
            or not PORT_ENTREE_MIN <= entree <= PORT_ENTREE_MAX or entree in PORTS_ENTREE_RESERVES:
        raise ValueError(f"port_entree {entree!r} : entier {PORT_ENTREE_MIN}-{PORT_ENTREE_MAX} hors 8085 attendu")
    pair = _pair(brut.get("pair", ""))
    port_pair = brut.get("port_pair", 443)
    if isinstance(port_pair, bool) or not isinstance(port_pair, int) or not (
            port_pair in PORTS_PAIR
            or (PORT_PAIR_MIN <= port_pair <= PORT_PAIR_MAX and port_pair not in PORTS_PAIR_RESERVES)):
        raise ValueError(f"port_pair {port_pair!r} : 80, 443 ou 1024-65535 hors 8085 attendu")
    actif = brut.get("actif", False)
    if not isinstance(actif, bool):
        raise ValueError("actif : booléen attendu")
    return {"nom": nom, "port_entree": entree, "pair": str(pair), "port_pair": port_pair, "actif": actif}


def valider_renvois(liste) -> list[dict]:
    if not isinstance(liste, list):
        raise ValueError("liste de renvois attendue")
    out = [valider_renvoi(r) for r in liste]
    if len({r["nom"] for r in out}) != len(out):
        raise ValueError("nom de renvoi en double")
    ports = [r["port_entree"] for r in out if r["actif"]]
    if len(ports) != len(set(ports)):
        raise ValueError("port_entree en double parmi les renvois actifs")
    return out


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


def lire_renvois(chemin: Path | None = None) -> list[dict]:
    """Renvois validés (#4239) ; fichier absent = aucun ; invalide = ValueError."""
    chemin = chemin or CHEMIN
    try:
        brut = tomllib.loads(chemin.read_text())
    except FileNotFoundError:
        return []
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ValueError(f"{chemin} illisible : {e}") from None
    return valider_renvois(brut.get("renvoi", []))


def _toml(partages: list[dict], renvois: list[dict] = ()) -> str:
    lignes = ["# SecuBox NAC — partages vers le maillage (#4218). Écrit par l'API NAC, appliqué par",
              "# secubox-nac-partages (root). Éditer par la page NAC de préférence."]
    for p in partages:
        lignes += ["", "[[partage]]",
                   f'nom = "{p["nom"]}"', f'appareil = "{p["appareil"]}"', f'service = "{p["service"]}"',
                   f'pair = "{p["pair"]}"', f'port_relais = {p["port_relais"]}',
                   f'actif = {"true" if p["actif"] else "false"}']
    for r in renvois:
        lignes += ["", "[[renvoi]]", f'nom = "{r["nom"]}"', f'port_entree = {r["port_entree"]}',
                   f'pair = "{r["pair"]}"', f'port_pair = {r["port_pair"]}',
                   f'actif = {"true" if r["actif"] else "false"}']
    return "\n".join(lignes) + "\n"


def ecrire(partages: list[dict], chemin: Path | None = None, renvois: list[dict] | None = None) -> list[dict]:
    """Double tampon : ombre écrite, RELUE et revalidée, ancien gardé en .prev, bascule atomique.

    renvois=None garde les renvois déjà déclarés (l'API des partages ne les touche jamais).
    """
    chemin = chemin or CHEMIN
    propre = valider(partages)
    rv = valider_renvois(lire_renvois(chemin) if renvois is None else renvois)
    ombre = chemin.with_name(chemin.name + ".shadow")
    ombre.write_text(_toml(propre, rv))
    try:
        if lire(ombre) != propre or lire_renvois(ombre) != rv:
            raise ValueError("relecture de l'ombre différente : rien n'est basculé")
        if chemin.exists():
            shutil.copy2(chemin, chemin.with_name(chemin.name + ".prev"))
        os.replace(ombre, chemin)
    finally:
        ombre.unlink(missing_ok=True)
    return propre


def rendu_nft(partages: list[dict], renvois: list[dict] = ()) -> str:
    """Table nft des partages ACTIFS (chaîne vide s'il n'y en a aucun).

    Pour chacun, rien d'autre que : pair -> <IP maillée d'ici>:port_relais (tcp) -> appareil:port du service.
    Le masquerade fait revenir la réponse par cette box (l'appareil ne connaît pas le maillage).
    Le forward refuse tout autre flux du maillage vers un appareil partagé.
    Renvois (#4239) : un port d'arrivée côté LAN (pas depuis le maillage) -> pair:port_pair, masquerade
    pour que la réponse revienne par cette box ; rien d'autre n'est renvoyé.
    """
    actifs = [p for p in valider(partages) if p["actif"]]
    rv = [r for r in valider_renvois(list(renvois)) if r["actif"]]
    if not actifs and not rv:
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
    for r in rv:
        c = f'comment "nac-renvoi {r["nom"]}"'
        pre.append(f'iifname != "{m}" fib daddr type local tcp dport {r["port_entree"]} '
                   f'counter dnat ip to {r["pair"]}:{r["port_pair"]} {c}')
        post.append(f'oifname "{m}" ip daddr {r["pair"]} tcp dport {r["port_pair"]} '
                    f'ct status dnat counter masquerade {c}')
        fwd.append(f'oifname "{m}" ip daddr {r["pair"]} tcp dport {r["port_pair"]} '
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


def cle_renvoi(r: dict) -> str:
    return f'{r["nom"]}|{r["port_entree"]}|{r["pair"]}|{r["port_pair"]}'
