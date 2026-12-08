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
    assert 'iifname "br-banc" drop' in m.group(1) and 'oifname "br-banc" drop' in m.group(1)
    # seule destination acceptée depuis le pont : le puits
    entree = re.search(r"chain entree \{(.*?)\n\t\}", NFT, re.S).group(1)
    acceptes = [l for l in entree.splitlines() if "accept" in l and "br-banc" in l]
    assert acceptes and all("ip daddr 10.101.0.1" in l for l in acceptes)
    assert 'iifname "br-banc" drop' in entree
    # aucune règle qui accepte avec une autre adresse de destination du pont
    assert not re.search(r"br-banc[^\n]*ip daddr (?!10\.101\.0\.1)\S+[^\n]*accept", NFT)


def test_nft_redirection_vers_le_puits():
    nat = re.search(r"chain redirection \{(.*?)\n\t\}", NFT, re.S).group(1)
    assert "type nat hook prerouting" in nat
    for regle in ("udp dport 53 dnat ip to 10.101.0.1:53", "tcp dport 53 dnat ip to 10.101.0.1:53",
                  "tcp dport 80 dnat ip to 10.101.0.1:80", "tcp dport 443 dnat ip to 10.101.0.1:443",
                  "tcp dport 21 dnat ip to 10.101.0.1:21", "udp dport 69 dnat ip to 10.101.0.1:69"):
        assert regle in nat, regle
    assert "l4proto tcp dnat ip to 10.101.0.1:9999" in nat and "l4proto udp dnat ip to 10.101.0.1:9999" in nat
    # toute règle de redirection est limitée au pont
    assert all('iifname "br-banc"' in l for l in nat.splitlines() if "dnat" in l)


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
