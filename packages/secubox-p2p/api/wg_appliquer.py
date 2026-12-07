# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Application À CHAUD de wg-mesh par `wg set` ciblés, pair par pair (#4562). Remplace `wg syncconf`.

`wg syncconf` réimposait l'endpoint ÉCRIT de chaque pair, y compris celui du maître : un endpoint LAN périmé (gk1 sur
un autre site, 07/12) écrasait l'endpoint public appris par le roaming WireGuard et coupait le maître ~1 min.
Ici, d'après la conf rendue par sbx-mesh-up et l'état vivant (`wg show wg-mesh dump`) :
  - un pair absent de l'interface est ajouté avec endpoint, AllowedIPs et keepalive ;
  - un pair présent ne reçoit QUE ce qui diffère ; l'endpoint du MAÎTRE (entrée qui route plus qu'un /32) n'est pas
    réimposé tant que sa poignée de main a moins de 180 s : l'endpoint appris est gardé ;
  - un pair vivant absent de la conf est retiré, SAUF un pair qui route plus qu'un /32 (le maître n'est jamais retiré) ;
  - le port d'écoute est réaligné s'il diffère. Les clés ne sont JAMAIS touchées (ni lues : la colonne clé privée du
    dump est ignorée). Jamais de down/up, jamais de MTU, jamais setconf/syncconf.
Stdlib seulement, lancé en root par sbx-mesh-up."""
import ipaddress
import subprocess
import sys
import time

IFACE = "wg-mesh"
POIGNEE_RECENTE_S = 180


def _ips(valeur) -> frozenset:
    if not valeur or valeur == "(none)":
        return frozenset()
    res = set()
    for x in str(valeur).split(","):
        x = x.strip()
        if x:
            res.add(str(ipaddress.ip_network(x, strict=False)))
    return frozenset(res)


def _route_le_reseau(ips) -> bool:
    """Le pair route plus qu'une adresse (entrée « master » : tout le réseau maillé)."""
    return any(ipaddress.ip_network(x).prefixlen < ipaddress.ip_network(x).max_prefixlen for x in ips)


def lire_conf(texte: str) -> tuple:
    """(listen_port | None, [pairs {public_key, endpoint, allowed_ips, keepalive}]) d'une conf wg-quick rendue."""
    port, pairs, courant, section = None, [], None, None
    for brut in texte.splitlines():
        ligne = brut.strip()
        if not ligne or ligne.startswith("#"):
            continue
        if ligne.startswith("["):
            section = ligne.lower()
            if section == "[peer]":
                courant = {"public_key": None, "endpoint": None, "allowed_ips": frozenset(), "keepalive": 0}
                pairs.append(courant)
            continue
        if "=" not in ligne:
            continue
        cle, val = (x.strip() for x in ligne.split("=", 1))
        cle = cle.lower()
        if section == "[interface]" and cle == "listenport":
            port = int(val)
        elif section == "[peer]" and courant is not None:
            if cle == "publickey":
                courant["public_key"] = val
            elif cle == "endpoint":
                courant["endpoint"] = val
            elif cle == "allowedips":
                courant["allowed_ips"] = _ips(val)
            elif cle == "persistentkeepalive":
                courant["keepalive"] = 0 if val == "off" else int(val)
    return port, [p for p in pairs if p["public_key"]]


def lire_dump(texte: str) -> tuple:
    """(listen_port | None, {clé: {endpoint, allowed_ips, handshake, keepalive}}) de `wg show <iface> dump`.
    La première ligne (interface) n'est lue que pour le port : la clé privée qu'elle porte est ignorée."""
    lignes = [x for x in texte.splitlines() if x.strip()]
    port, pairs = None, {}
    if lignes:
        champs = lignes[0].split("\t")
        if len(champs) >= 3 and champs[2].isdigit():
            port = int(champs[2])
    for ligne in lignes[1:]:
        c = ligne.split("\t")
        if len(c) < 8:
            continue
        pairs[c[0]] = {"endpoint": None if c[2] == "(none)" else c[2], "allowed_ips": _ips(c[3]),
                       "handshake": int(c[4]) if c[4].isdigit() else 0,
                       "keepalive": 0 if c[7] == "off" else int(c[7]) if c[7].isdigit() else 0}
    return port, pairs


def commandes(conf_texte: str, dump_texte: str, maintenant: float = None) -> list:
    """Liste des `wg set` à exécuter (listes d'arguments), dans l'ordre. Jamais setconf/syncconf, jamais une clé."""
    maintenant = time.time() if maintenant is None else maintenant
    port_voulu, voulus = lire_conf(conf_texte)
    port_vif, vifs = lire_dump(dump_texte)
    cmds = []
    if port_voulu is not None and port_vif is not None and port_voulu != port_vif:
        cmds.append(["wg", "set", IFACE, "listen-port", str(port_voulu)])
    cles_voulues = set()
    for p in voulus:
        cle = p["public_key"]
        cles_voulues.add(cle)
        vif = vifs.get(cle)
        args = []
        if vif is None:
            if p["endpoint"]:
                args += ["endpoint", p["endpoint"]]
            args += ["allowed-ips", ",".join(sorted(p["allowed_ips"])),
                     "persistent-keepalive", str(p["keepalive"]) if p["keepalive"] else "off"]
        else:
            maitre_vivant = (_route_le_reseau(p["allowed_ips"]) and vif["endpoint"] and vif["handshake"] > 0
                             and 0 <= maintenant - vif["handshake"] < POIGNEE_RECENTE_S)
            if p["endpoint"] and p["endpoint"] != vif["endpoint"] and not maitre_vivant:
                args += ["endpoint", p["endpoint"]]
            if p["allowed_ips"] != vif["allowed_ips"]:
                args += ["allowed-ips", ",".join(sorted(p["allowed_ips"]))]
            if p["keepalive"] != vif["keepalive"]:
                args += ["persistent-keepalive", str(p["keepalive"]) if p["keepalive"] else "off"]
        if args:
            cmds.append(["wg", "set", IFACE, "peer", cle] + args)
    for cle, vif in vifs.items():
        if cle not in cles_voulues and not _route_le_reseau(vif["allowed_ips"]):
            cmds.append(["wg", "set", IFACE, "peer", cle, "remove"])
    return cmds


def main(conf="/etc/wireguard/wg-mesh.conf", executer=subprocess.run) -> int:
    with open(conf, encoding="utf-8") as f:
        texte = f.read()
    dump = executer(["wg", "show", IFACE, "dump"], capture_output=True, text=True, check=True, timeout=10).stdout
    rc = 0
    for cmd in commandes(texte, dump):
        try:
            executer(cmd, capture_output=True, text=True, check=True, timeout=15)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            print("wg set %s… : échec (%s)" % (" ".join(cmd[3:5])[:40], str(getattr(e, "stderr", "") or e)[:160]),
                  file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
