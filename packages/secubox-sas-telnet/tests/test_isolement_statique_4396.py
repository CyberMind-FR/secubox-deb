# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Invariants d'isolement du sas telnet (#4396), figés sur les fichiers livrés. La preuve réelle se fait sur la box
(`secubox-sas-telnetctl preuve-isolement`) ; ces tests empêchent qu'une modification les défasse sans le dire."""
from __future__ import annotations

import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
NFT = (RACINE / "nft/secubox-sas-telnet.nft").read_text()
LXC = (RACINE / "lxc/config.in").read_text()
TOML = (RACINE / "conf/sas-telnet.toml").read_text()
SERVICE = (RACINE / "systemd/secubox-sas-telnet.service").read_text()


def _regles(texte: str) -> list[str]:
    return [ligne.strip() for ligne in texte.splitlines() if ligne.strip() and not ligne.strip().startswith("#")]


def test_table_inet_et_drops_finaux():
    assert "table inet secubox_sas_telnet {" in NFT
    for chaine, motif in (("entree", 'iifname "br-sas" counter drop'), ("transit", 'iifname "br-sas" counter drop'),
                          ("transit", 'oifname "br-sas" counter drop'), ("sortie", 'oifname "br-sas" counter drop')):
        bloc = NFT.split(f"chain {chaine} {{", 1)[1].split("\n\t}", 1)[0]
        assert motif in bloc, (chaine, motif)
        assert "priority -200" in bloc


def test_pas_de_related_ni_accept_large():
    # Chaînes du sas seulement : celle du collecteur (#4428), hors du sas et sous son uid, est vérifiée à part.
    for r in _regles(NFT.split("ct helper tftp-collecte")[0]):
        assert "related" not in r, r
        if r.endswith("accept") or " accept " in r:
            assert "10.231.23.2" in r, f"accept sans cible précise : {r}"


def test_redirection_conditionnee():
    r = next(x for x in _regles(NFT) if "dnat ip to" in x)
    for c in ('iifname "@WAN@"', "tcp dport @actif", "fib daddr type local", "192.168.0.0/16",
              "10.0.0.0/8", "add @vus4", "meta nfproto ipv4"):
        assert c in r, c
    assert "priority -120" in NFT
    assert "elements" not in NFT, "la redirection ne doit jamais être active au chargement"


def test_conteneur_confine():
    attendu = ["lxc.no_new_privs = 1", "lxc.cap.keep = none", "lxc.init.uid = 1000",
               "lxc.apparmor.profile = generated", "lxc.apparmor.raw = deny network inet6,",
               "lxc.apparmor.raw = deny network raw,", "lxc.apparmor.raw = deny /capture/** mx,",
               "lxc.seccomp.profile = /usr/share/secubox-sas-telnet/seccomp", "lxc.cgroup2.memory.max = 64M",
               "lxc.cgroup2.pids.max = 64",
               "lxc.mount.auto = proc:mixed sys:ro"]
    for a in attendu:
        assert a in LXC, a
    # Passerelle obligatoire (#4396, constat terrain du 06/12) : sans elle, aucun SYN-ACK vers un robot.
    assert "lxc.net.0.ipv4.gateway = 10.231.23.1" in LXC
    assert "noexec" in next(x for x in _regles(LXC) if x.startswith("lxc.mount.entry"))
    for m in re.findall(r"lxc.idmap = [ug] 0 (\d+) ", LXC):
        assert m != "100000", "plage idmap partagée avec les autres conteneurs"


def test_defaut_redirection_gardee_par_la_preuve():
    # Décision du propriétaire (06/12) : active par défaut, conditionnée à une preuve d'isolement fraîche.
    assert re.search(r"(?m)^redirection_wan = true$", TOML)
    hote = (RACINE / "cmd/sbx-sas-hote/main.go").read_text()
    assert "if !preuveFraiche() {" in hote and "2*time.Hour" in hote
    assert re.search(r'(?m)^mode = "observation"$', TOML)


def test_service_hote_non_root():
    assert "User=secubox-sas-telnet" in SERVICE
    assert "CapabilityBoundingSet=CAP_NET_ADMIN" in SERVICE
    assert "AppArmorProfile=secubox-sas-telnet" in SERVICE
    assert "UMask=0027" in SERVICE


def test_service_hote_ecrit_ses_rapports_4397():
    """ProtectSystem=strict sans ReadWritePaths : analyse.json jamais écrit, vue Captures vide (06/12)."""
    assert "ProtectSystem=strict" in SERVICE
    rw = [l for l in SERVICE.splitlines() if l.startswith("ReadWritePaths=")]
    assert rw, "ReadWritePaths manquant"
    chemins = rw[0].split("=", 1)[1].split()
    assert "/var/lib/secubox-sas-telnet/hote" in chemins
    assert "/var/log/secubox/sas-telnet" in chemins


def test_collecteur_borne_4428():
    c = NFT.split("chain collecte")[1]
    regles = [x.strip() for x in c.splitlines() if x.strip() and not x.strip().startswith("#")]
    assert regles[2] == 'meta skuid != "secubox-sas-collecte" accept'
    assert regles[-3].startswith("counter drop")
    for plage in ("10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7"):
        assert plage in c
    assert "tcp dport { 80, 443, 8080, 1024-65535 } ct state new accept" in c
    assert not any(p in c for p in (" 25,", " 465", " 587", " 22,")) and "udp dport 69 ct state new" in c
    # FTP anonyme de la collecte par rebond (#4574) : 21 seul en port bas en plus, jamais de helper ftp.
    assert "tcp dport 21 ct state new accept" in c and 'type "ftp"' not in c


def test_bannis_rediriges_port_23_seulement_4428():
    r = next(x for x in _regles(NFT) if "dnat ip to" in x)
    assert "@bannis4" not in r and "tcp dport @actif" in r


def test_tmpfiles_gestes_4399():
    t = (RACINE / "systemd/secubox-sas-telnet.tmpfiles").read_text()
    assert "d /run/secubox-sas-telnet-geste 1770 root secubox-sas-telnet -" in t
    assert "d /run/secubox-sas-telnet-geste-r 0750 root secubox-sas-telnet -" in t
