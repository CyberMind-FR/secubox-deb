# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# Tests du modèle LXC et du pont isolé du banc simulateur (#4574, HG-06 tâche 1).
import re
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
CONFIG = (PKG / "lxc" / "commun.conf").read_text() + (PKG / "lxc" / "config.in").read_text()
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
                  "l4proto tcp dnat ip to 10.101.0.1:19999"):
        assert regle in nat, regle
    # #4666 Partie B : l'UDP « autre » n'est plus en DNAT (il perdrait le port d'origine) mais en TPROXY (chain adhesion).
    assert "l4proto udp dnat" not in nat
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
    # Revue finale #4574 : root n'écrit plus rien dans /run/secubox-sas-banc (répertoire de secubox-sas-banc).
    assert not (tmp_path / "run/secubox-sas-banc").exists()
    prep = (PKG / "sbin" / "secubox-sas-banc-prep").read_text()
    sysctls = re.search(r'^SYSCTLS="([^"]+)"', prep, re.M).group(1).split()
    assert "net.ipv4.conf.br-banc.arp_ignore=1" in sysctls
    assert "net.ipv4.conf.br-banc.arp_announce=2" in sysctls
    assert "net.ipv6.conf.br-banc.disable_ipv6=1" in sysctls
    assert "sysctl.voulu" not in prep.replace("« sysctl.voulu »", "")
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
    assert "secubox-sas-banc:1325000:2000" in post and "root:1325000:2000" in post  # clones lancés par root (0.4.2)
    assert "secubox-sas-banc veth br-banc" in post
    unite = (PKG / "systemd" / "secubox-sas-banc@.service").read_text()
    # gk6 (#4574) : userns non privilégiés interdits par le durcissement ; lxc-start en root, le clone reste non
    # privilégié par lxc.idmap ci-dessus (jamais d'uid 0 de l'hôte dans le clone).
    assert "User=" not in unite and "Delegate=yes" in unite
    assert "AssertPathExists=/run/secubox-sas-banc/puits-pret" in unite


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
    assert "lxc.include = /usr/share/secubox-sas-banc/commun.conf" in cfg.read_text()
    rootfs = tmp_path / "data/lxc/sas-banc-modele/rootfs"
    # résolveur = le puits (sinon aucun nom résolu dans le clone, constaté sur gk6)
    assert (rootfs / "etc/resolv.conf").read_text() == "nameserver 10.101.0.1\n"
    for p in [rootfs, *rootfs.rglob("*")]:
        if not p.is_symlink():
            assert not (p.stat().st_mode & 0o022), p


def test_prep_refuse_option_inconnue(tmp_path):
    r = subprocess.run([str(PREP), "--bidon"], capture_output=True, text=True)
    assert r.returncode == 2


VERIFIE = PKG / "sbin" / "secubox-sas-banc-verifie"
INC = "lxc.include = /usr/share/secubox-sas-banc/commun.conf"
LOWER = "/data/lxc/sas-banc-modele/rootfs"


def _verifie(tmp_path, lignes):
    conf = tmp_path / "clone1" / "config"
    conf.parent.mkdir(exist_ok=True)
    conf.write_text("\n".join(lignes) + "\n")
    audit = tmp_path / "audit.log"
    r = subprocess.run([str(VERIFIE), str(conf), "--audit", str(audit)], capture_output=True, text=True)
    return r, audit.read_text() if audit.exists() else ""


def test_verifie_refuse_repertoire_du_clone_en_lien(tmp_path):
    # Revue finale #4574 : banc-<id> remplacé par un lien vers un arbre portant une config conforme ⇒ refus.
    r, _ = _verifie(tmp_path, BASE)
    assert r.returncode == 0
    ailleurs = tmp_path / "ailleurs"
    ailleurs.mkdir()
    (ailleurs / "config").write_text("\n".join(BASE) + "\n")
    lien = tmp_path / "clone2"
    lien.symlink_to(ailleurs)
    audit = tmp_path / "audit.log"
    r = subprocess.run([str(VERIFIE), str(lien / "config"), "--audit", str(audit)], capture_output=True, text=True)
    assert r.returncode == 1 and "repertoire du clone absent ou lien" in audit.read_text()


BASE = [INC, "lxc.uts.name = banc", f"lxc.rootfs.path = overlay:{LOWER}:/data/lxc/sas-banc-clones/clone1/delta0",
        "lxc.net.0.hwaddr = 02:5a:54:00:00:01"]


def test_verifie_config_conforme_acceptee(tmp_path):
    r, audit = _verifie(tmp_path, ["# commentaire", ""] + BASE)
    assert r.returncode == 0, r.stderr
    assert audit == ""
    # le modèle lui-même est conforme
    r, _ = _verifie(tmp_path, (PKG / "lxc" / "config.in").read_text().splitlines())
    assert r.returncode == 0, r.stderr


def test_verifie_refuse_toute_autre_cle(tmp_path):
    for extra in ("lxc.net.0.type = none", "lxc.seccomp.profile =", "lxc.cgroup2.memory.max = max",
                  "lxc.mount.entry = /etc etc none bind 0 0", "lxc.net.1.type = phys", "lxc.cap.keep =",
                  "lxc.include = /tmp/autre.conf", "lxc.apparmor.profile = unconfined"):
        r, audit = _verifie(tmp_path, BASE + [extra])
        assert r.returncode == 1, extra
        assert '"event":"banc_refus"' in audit and '"clone":"clone1"' in audit


def test_verifie_refuse_include_absent_ou_rootfs_hors_modele(tmp_path):
    r, audit = _verifie(tmp_path, BASE[1:])
    assert r.returncode == 1 and "banc_refus" in audit
    for rootfs in ("lxc.rootfs.path = dir:/", "lxc.rootfs.path = dir:/data/lxc/autre/rootfs",
                   f"lxc.rootfs.path = overlay:{LOWER}:/data/lxc/sas-banc-clones/../x",
                   f"lxc.rootfs.path = overlay:/:/data/lxc/sas-banc-clones/c"):
        r, _ = _verifie(tmp_path, [INC, "lxc.uts.name = banc", rootfs])
        assert r.returncode == 1, rootfs
    r, _ = _verifie(tmp_path, BASE + [INC])
    assert r.returncode == 1  # include en double


def test_unite_verifie_en_root_avant_demarrage():
    unite = (PKG / "systemd" / "secubox-sas-banc@.service").read_text()
    pre = [l for l in unite.splitlines() if l.startswith("ExecStartPre=")]
    assert any(l.startswith("ExecStartPre=+/usr/sbin/secubox-sas-banc-verifie /data/lxc/sas-banc-clones/%i/config") for l in pre)
    # la config de sécurité vit hors de portée de l'utilisateur
    assert "lxc.cgroup2.memory.max = 256M" not in (PKG / "lxc" / "config.in").read_text()
    assert "/usr/share/secubox-sas-banc/commun.conf" in (PKG / "lxc" / "config.in").read_text()
    assert "/usr/share/secubox-sas-banc/commun.conf" in (PKG / "debian" / "rules").read_text()


def test_prep_reseau_seul_et_ordre_des_unites(tmp_path):
    # Revue finale #4574 : --reseau ne construit pas le modèle ; prep (unité) → puits → clone, liés.
    r = subprocess.run([str(PREP), "--reseau", "--essai", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "data").exists() and not (tmp_path / "run").exists()
    sd = PKG / "systemd"
    prep = (sd / "secubox-sas-banc-prep.service").read_text()
    for ligne in ("Type=oneshot", "RemainAfterExit=yes", "PartOf=nftables.service", "After=nftables.service",
              "ExecStart=/usr/sbin/secubox-sas-banc-prep --reseau", "WantedBy=multi-user.target"):
        assert ligne in prep
    puits = (sd / "secubox-sas-banc-puits.service").read_text()
    for ligne in ("Requires=secubox-sas-banc-prep.service", "BindsTo=secubox-sas-banc-prep.service",
              "StartLimitBurst=5", "StartLimitIntervalSec=600"):
        assert ligne in puits
    assert re.search(r"^After=secubox-sas-banc-prep\.service", puits, re.M)
    clone = (sd / "secubox-sas-banc@.service").read_text()
    assert "BindsTo=secubox-sas-banc-puits.service" in clone and "Requisite=secubox-sas-banc-puits.service" in clone
    prerm = (PKG / "debian" / "prerm").read_text()
    ordre = ["secubox-sas-banc-file.timer", "'secubox-sas-banc@*.service'", "captures-orphelines",
             "secubox-sas-banc-puits.service", "secubox-sas-banc-prep.service"]
    assert [prerm.index(x) for x in ordre] == sorted(prerm.index(x) for x in ordre)
    f = (sd / "secubox-sas-banc-file.service").read_text()
    for ligne in ("AppArmorProfile=secubox-sas-banc-file", "ProtectSystem=strict", "IPAddressDeny=any",
              "IPAddressAllow=10.10.0.0/24", "PrivateDevices=yes"):
        assert ligne in f
    aa = (PKG / "apparmor" / "secubox-sas-banc-file").read_text()
    assert "complain" not in aa and "deny /var/lib/secubox-sas-banc/** x," in aa


def test_ctl_umask_fixe_et_clones_traversables():
    """gk6 (#4574) : umask hérité 0077 ⇒ racine du clone 0700 ; clones en 0750 ⇒ root du clone bloqué."""
    ctl = (PKG / "sbin/secubox-sas-bancctl").read_text().splitlines()
    assert "umask 022" in ctl and ctl.index("umask 022") < next(i for i, x in enumerate(ctl) if x.startswith("case "))
    assert 'install -d -m 0751 "$LXCP/sas-banc-clones"' in (PKG / "sbin/secubox-sas-banc-prep").read_text()


def test_nft_marque_udp_restreinte_au_tftp():
    """#4661/#4666 : la marque (adresse d'origine) ne sert plus QUE le TFTP (dport 69, SO_RCVMARK). L'UDP « autre »
    passe par TPROXY (chain adhesion), qui préserve IP:port sans DNAT. La marque ne fait que marquer (pas d'accept)."""
    m = re.search(r"chain marque_udp \{(.*?)\n\t\}", NFT, re.S)
    assert m, "chaîne marque_udp absente"
    regles = [l.strip() for l in m.group(1).splitlines() if l.strip() and not l.strip().startswith("#")]
    assert regles[0] == "type filter hook prerouting priority -150; policy accept;"
    assert regles[1:] == ['iifname "br-banc" ip saddr 10.101.0.0/24 udp dport 69 meta mark set ip daddr']
    assert "marque_tftp" not in NFT


def test_nft_adhesion_tproxy_borne():
    """#4666 Partie B : l'UDP « autre » (hors DNS 53, hors TFTP 69) est livré par TPROXY à 10.101.0.1:19999 (socket
    transparente du puits), marque 0x1 pour le routage local. Aucune sortie n'est ouverte ici ; le DNS et le TFTP
    restent en DNAT. La route locale (fwmark 0x1 → table 100) est posée par le prep, pas par la table nft."""
    m = re.search(r"chain adhesion \{(.*?)\n\t\}", NFT, re.S)
    assert m, "chaîne adhesion absente"
    regles = [l.strip() for l in m.group(1).splitlines() if l.strip() and not l.strip().startswith("#")]
    assert regles[0] == "type filter hook prerouting priority -150; policy accept;"
    corps = regles[1:]
    assert any("socket transparent 1" in l and "meta mark set 0x1" in l and l.endswith("accept") for l in corps)
    tp = [l for l in corps if "tproxy" in l]
    assert len(tp) == 1
    assert 'iifname "br-banc"' in tp[0] and "ip saddr 10.101.0.0/24" in tp[0]
    assert "udp dport != { 53, 69 }" in tp[0]
    assert "tproxy ip to 10.101.0.1:19999" in tp[0] and "meta mark set 0x1" in tp[0]
    # jamais vers une autre adresse ni un port de l'hôte
    assert not re.search(r"tproxy ip to (?!10\.101\.0\.1:19999)", "\n".join(corps))
    # la route locale vit dans le prep (fwmark 0x1 → table 100), jamais une route vers Internet
    prep = (PKG / "sbin" / "secubox-sas-banc-prep").read_text()
    assert "fwmark 0x1 lookup 100" in prep and "ip route replace local 0.0.0.0/0 dev lo table 100" in prep
    # L'UDP tproxy garde son dport d'origine : la chaîne entree doit l'accepter (marque 0x1) AVANT le drop du pont,
    # sinon il serait jeté avant d'atteindre la socket. L'accept précède le drop final.
    entree = re.search(r"chain entree \{(.*?)\n\t\}", NFT, re.S).group(1)
    lignes_e = [l.strip() for l in entree.splitlines() if l.strip().startswith("iifname")]
    assert any("meta mark 0x1" in l and "accept" in l for l in lignes_e)
    assert "drop" in lignes_e[-1] and "meta mark 0x1" not in lignes_e[-1]
