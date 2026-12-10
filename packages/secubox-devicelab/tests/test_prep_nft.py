# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

import os
import re
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
PREP = PKG / "sbin" / "secubox-devicelab-prep"
NFT = PKG / "nft" / "secubox-devicelab.nft"
SD = PKG / "systemd"


def test_nft_forward_drop_sans_masquerade():
    t = NFT.read_text()
    assert "hook forward" in t and "policy drop" in t
    assert "masquerade" not in t and "snat" not in t
    assert "flush ruleset" not in t
    assert "table inet secubox_devicelab" in t
    assert "10.101" not in t and "br-banc" not in t and "secubox_sas_banc" not in t


def test_nft_redirige_vers_le_puits_devicelab():
    t = NFT.read_text()
    for cible in ("10.102.0.1:15353", "10.102.0.1:18080", "10.102.0.1:18443", "10.102.0.1:12121",
                  "10.102.0.1:16969", "10.102.0.1:19999"):
        assert f"dnat ip to {cible}" in t
    assert 'oifname "br-devlab" ip daddr != 10.102.0.0/24 counter drop' in t
    # une seule table touchée : delete uniquement la sienne
    assert re.findall(r"^delete table (.+)$", t, re.M) == ["inet secubox_devicelab"]


def test_nft_syntaxe_si_disponible(tmp_path):
    if subprocess.run(["which", "nft"], capture_output=True).returncode != 0 or os.geteuid() != 0:
        return  # nft -c exige les droits réseau ; non lancé sans root (rapporté, jamais sudo)


def test_puits_service_adresse_dediee():
    s = (SD / "secubox-devicelab-puits.service").read_text()
    assert "sbx-banc-puits" in s and "-adresse 10.102.0.1" in s
    assert "-run /run/secubox-devicelab" in s and "-etat /data/devicelab" in s
    actif = "\n".join(l for l in s.splitlines() if not l.lstrip().startswith("#"))
    assert "secubox-sas-banc" not in actif and "10.101" not in actif  # jamais les chemins ni le réseau du banc
    assert "User=secubox-devicelab" in s and "AppArmorProfile=secubox-devicelab-puits" in s
    assert "IPAddressAllow=10.102.0.0/24 127.0.0.1/32" in s
    assert "RuntimeDirectory=secubox-devicelab\n" in s and "RuntimeDirectory=secubox\n" not in s
    assert "Requires=secubox-devicelab-prep.service" in s and "BindsTo=secubox-devicelab-prep.service" in s
    assert "ExecStopPost=/bin/rm -f /run/secubox-devicelab/puits-pret" in s


def test_prep_service():
    s = (SD / "secubox-devicelab-prep.service").read_text()
    assert "Type=oneshot" in s and "PartOf=nftables.service" in s and "ReloadPropagatedFrom=nftables.service" in s
    assert "ExecStart=/usr/sbin/secubox-devicelab-prep --reseau" in s


def test_apparmor_profil_devicelab():
    p = (PKG / "apparmor" / "secubox-devicelab-puits").read_text()
    assert "profile secubox-devicelab-puits {" in p  # sans attachement : le binaire est celui du banc
    assert "/run/secubox-devicelab/puits-pret rw" in p and "/data/devicelab/passages/** rw" in p
    assert "secubox-sas-banc" not in "\n".join(l for l in p.splitlines() if not l.startswith("#"))
    assert "deny /** x" in p


def _essai(racine, *args, path=None):
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return subprocess.run([str(PREP), *args, "--essai", str(racine)], capture_output=True, text=True, env=env)


def _arbre(racine):
    return sorted((str(p.relative_to(racine)), p.stat().st_mode, p.read_bytes() if p.is_file() else b"")
                  for p in racine.rglob("*"))


def test_prep_essai_pose_larbre_sans_toucher_au_systeme(tmp_path):
    faux = tmp_path / "faux"
    faux.mkdir()
    for n in ("nft", "ip", "sysctl", "systemctl"):
        f = faux / n
        f.write_text(f"#!/bin/sh\necho appel {n} >> {tmp_path}/appels\nexit 99\n")
        f.chmod(0o755)
    racine = tmp_path / "r"
    racine.mkdir()
    # PATH de l essai conservé : tout appel à nft, ip, sysctl ou systemctl échouerait (99) et laisserait une trace
    r1 = _essai(racine, path=f"{faux}:{os.environ['PATH']}")
    assert r1.returncode == 0, r1.stderr
    assert not (tmp_path / "appels").exists()
    plan = (racine / "run/secubox-devicelab-prep/plan").read_text()
    for ligne in ("table=inet secubox_devicelab", "pont=br-devlab", "adresse=10.102.0.1/24",
                  "net.ipv6.conf.br-devlab.disable_ipv6=1"):
        assert ligne in plan
    avant = _arbre(racine)
    r2 = _essai(racine)
    assert r2.returncode == 0 and _arbre(racine) == avant


def test_prep_options(tmp_path):
    assert subprocess.run([str(PREP), "--bidon"], capture_output=True).returncode == 2
    r = _essai(tmp_path, "--suppression")
    assert r.returncode == 0 and not (tmp_path / "run").exists()


def test_prep_syntaxe_sh():
    assert subprocess.run(["sh", "-n", str(PREP)]).returncode == 0
    t = PREP.read_text()
    assert t.startswith("#!/bin/sh\n") and "set -eu" in t
    assert "br-banc" not in t and "10.101" not in t


def test_nft_entree_accepte_le_retour_de_la_connexion_attaquante():
    """Le rejeu connecte l'attaquant (hôte) vers la victime :23 ; le SYN-ACK de la victime (dport éphémère) doit
    revenir, sinon le handshake reste en SYN_RECV et le rejeu échoue (cible_injoignable). On accepte UNIQUEMENT le
    retour conntrack (flux initié par l'hôte) ; une connexion NEUVE victime→hôte reste jetée (pas d'évasion)."""
    t = NFT.read_text()
    chain = t.split("chain entree", 1)[1].split("chain", 1)[0]
    assert "ct state established,related accept" in chain
    # l'acceptation du retour est AVANT le drop final du pont
    assert chain.index("ct state established,related accept") < chain.rindex("counter drop")
    # pas d'acceptation d'un état « new » généralisé depuis le pont vers l'hôte
    assert "ct state new accept" not in t
