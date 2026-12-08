# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# Tests du modèle LXC et du pont isolé du banc simulateur (#4574, HG-06 tâche 1).
import re
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
CONFIG = (PKG / "lxc" / "config.in").read_text()
NFT = (PKG / "nft" / "secubox-sas-banc.nft").read_text()
PREP = PKG / "sbin" / "secubox-sas-banc-prep"


def _lignes(texte):
    return [l.strip() for l in texte.splitlines() if l.strip() and not l.strip().startswith("#")]


def test_config_reseau_seul_br_banc():
    reseau = [l for l in _lignes(CONFIG) if l.startswith("lxc.net.")]
    assert any(re.fullmatch(r"lxc\.net\.0\.type = veth", l) for l in reseau)
    assert any(re.fullmatch(r"lxc\.net\.0\.link = br-banc", l) for l in reseau)
    # aucune seconde interface, ni phys/macvlan/none
    assert not any(l.startswith("lxc.net.1") for l in reseau)
    assert sum(1 for l in reseau if ".type" in l) == 1
    assert not any(re.search(r"\.type = (phys|macvlan|ipvlan|vlan)", l) for l in reseau)
    assert "lxc.net.0.ipv4.gateway = 10.101.0.1" in _lignes(CONFIG)


def test_config_rootfs_lecture_seule():
    cfg = _lignes(CONFIG)
    assert any(l.startswith("lxc.rootfs.path = dir:/data/lxc/sas-banc-modele/rootfs") for l in cfg)
    assert "lxc.mount.auto = proc:mixed sys:ro" in cfg
    assert "lxc.no_new_privs = 1" in cfg and "lxc.cap.keep = none" in cfg
    # tmpfs de 64 Mo pour les écritures du clone
    assert any("tmpfs" in l and "size=64M" in l for l in cfg if l.startswith("lxc.mount.entry"))
    assert any(l.startswith("lxc.seccomp.profile") for l in cfg)
    assert "lxc.apparmor.profile = generated" in cfg


def test_config_limites():
    cfg = _lignes(CONFIG)
    assert "lxc.cgroup2.memory.max = 256M" in cfg
    assert "lxc.cgroup2.pids.max = 128" in cfg
    assert "lxc.cgroup2.memory.swap.max = 0" in cfg


def test_nft_drop_par_defaut_et_seul_le_puits():
    assert "table inet secubox_sas_banc" in NFT
    assert not re.search(r"masquerade|snat\b", "\n".join(_lignes(NFT)))
    m = re.search(r"chain forward \{(.*?)\n\t\}", NFT, re.S)
    assert m and "policy drop" in m.group(1)
    # rien ne sort ni n'entre en transit par le pont
    assert re.search(r'iifname "br-banc" (counter )?drop', m.group(1)) and re.search(r'oifname "br-banc" (counter )?drop', m.group(1))


PORTS_PUITS = {15353, 18080, 18443, 12121, 16969, 19999}
PORTS_HOTE = {53, 80, 443, 21, 69, 22, 23, 25, 8085, 9999}


def test_nft_redirection_vers_ports_dedies():
    nat = re.search(r"chain redirection \{(.*?)\n\t\}", NFT, re.S).group(1)
    assert "type nat hook prerouting" in nat
    for regle in ("udp dport 53 dnat ip to 10.101.0.1:15353", "tcp dport 53 dnat ip to 10.101.0.1:15353",
                  "tcp dport 80 dnat ip to 10.101.0.1:18080", "tcp dport 443 dnat ip to 10.101.0.1:18443",
                  "tcp dport 21 dnat ip to 10.101.0.1:12121", "udp dport 69 dnat ip to 10.101.0.1:16969",
                  "l4proto tcp dnat ip to 10.101.0.1:19999", "l4proto udp dnat ip to 10.101.0.1:19999"):
        assert regle in nat, regle
    dnat = [l for l in nat.splitlines() if "dnat" in l]
    assert all('iifname "br-banc"' in l and "ip saddr 10.101.0.0/24" in l for l in dnat)
    # jamais un port de l'hôte comme destination de redirection
    cibles = {int(m) for l in dnat for m in re.findall(r"to 10\.101\.0\.1:(\d+)", l)}
    assert cibles == PORTS_PUITS
    assert not (cibles & PORTS_HOTE)
    # aucune redirection vers une autre adresse que le puits
    assert all(re.search(r"to 10\.101\.0\.1:\d+$", l.strip()) for l in dnat)


def test_nft_entree_limitee_aux_six_ports():
    entree = re.search(r"chain entree \{(.*?)\n\t\}", NFT, re.S).group(1)
    ports = set()
    for l in entree.splitlines():
        if "dport" in l and "accept" in l:
            assert 'iifname "br-banc"' in l and "ip daddr 10.101.0.1" in l and "ip saddr 10.101.0.0/24" in l
            assert "icmp" not in l
            ports |= {int(p) for p in re.findall(r"\d+", l.split("dport", 1)[1].split("accept")[0])}
    assert ports == PORTS_PUITS
    assert re.search(r'iifname "br-banc" (counter )?drop', entree)
    # la dernière règle jette tout le reste du pont
    regles = [l.strip() for l in entree.splitlines() if l.strip().startswith("iifname")]
    assert "drop" in regles[-1]


def test_pont_isole_et_arp(tmp_path):
    assert _prep(tmp_path).returncode == 0
    voulu = (tmp_path / "run/secubox-sas-banc/sysctl.voulu").read_text().split()
    assert "net.ipv4.conf.br-banc.arp_ignore=1" in voulu
    assert "net.ipv4.conf.br-banc.arp_announce=2" in voulu
    assert "net.ipv6.conf.br-banc.disable_ipv6=1" in voulu
    # port du clone en mode isolated, via le hook
    assert "lxc.net.0.script.up = /usr/share/secubox-sas-banc/hook-isole" in _lignes(CONFIG)
    isole = (PKG / "sbin" / "secubox-sas-banc-isole").read_text()
    assert "bridge link set dev" in isole and "isolated on" in isole
    assert "sudo" in (PKG / "lxc" / "hook-isole").read_text()
    sudoers = (PKG / "debian" / "secubox-sas-banc.sudoers").read_text()
    assert "secubox-sas-banc ALL=(root) NOPASSWD: /usr/sbin/secubox-sas-banc-isole veth*" in sudoers
    r = subprocess.run([str(PKG / "sbin" / "secubox-sas-banc-isole"), "eth0;rm"], capture_output=True, text=True)
    assert r.returncode == 2


def test_idmap_et_utilisateur_dedie():
    cfg = _lignes(CONFIG)
    assert "lxc.idmap = u 0 1325000 2000" in cfg and "lxc.idmap = g 0 1325000 2000" in cfg
    post = (PKG / "debian" / "postinst").read_text()
    assert "secubox-sas-banc:1325000:2000" in post and "root:1325000" not in post
    assert "secubox-sas-banc veth br-banc" in post
    unite = (PKG / "systemd" / "secubox-sas-banc@.service").read_text()
    assert "User=secubox-sas-banc" in unite and "Delegate=yes" in unite
    assert "AssertPathExists=/run/secubox-sas-banc/puits-pret" in unite
    assert "User=root" not in unite


def _prep(racine):
    return subprocess.run([str(PREP), "--essai", str(racine)], capture_output=True, text=True)


def _arbre(racine):
    return sorted((str(p.relative_to(racine)), p.stat().st_mode, p.read_bytes() if p.is_file() else b"")
                  for p in racine.rglob("*"))


def test_prep_idempotent(tmp_path):
    r1 = _prep(tmp_path)
    assert r1.returncode == 0, r1.stderr
    avant = _arbre(tmp_path)
    r2 = _prep(tmp_path)
    assert r2.returncode == 0, r2.stderr
    assert _arbre(tmp_path) == avant
    cfg = tmp_path / "data/lxc/sas-banc-modele/config"
    assert cfg.is_file()
    assert "lxc.net.0.link = br-banc" in cfg.read_text()
    rootfs = tmp_path / "data/lxc/sas-banc-modele/rootfs"
    for p in [rootfs, *rootfs.rglob("*")]:
        if not p.is_symlink():
            assert not (p.stat().st_mode & 0o022), p


def test_prep_refuse_option_inconnue(tmp_path):
    r = subprocess.run([str(PREP), "--bidon"], capture_output=True, text=True)
    assert r.returncode == 2
