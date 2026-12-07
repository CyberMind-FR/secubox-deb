# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Faux SSH du sas (#4509) : invariants figés sur les fichiers livrés (nft, LXC, TOML, construction) et sur l'API."""
from __future__ import annotations

import json
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
NFT = (RACINE / "nft/secubox-sas-telnet.nft").read_text()
LXC = (RACINE / "lxc/config.in").read_text()
TOML = (RACINE / "conf/sas-telnet.toml").read_text()
RULES = (RACINE / "debian/rules").read_text()
PRIVEES = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
           "192.168.0.0/16", "224.0.0.0/3")


def _regles() -> list[str]:
    return [x.strip() for x in NFT.splitlines() if x.strip() and not x.strip().startswith("#")]


def _bloc(chaine: str) -> str:
    return NFT.split(f"chain {chaine} {{", 1)[1].split("\n\t}", 1)[0]


def test_dnat_22_wan_sources_publiques_seulement():
    r = [x for x in _regles() if "dnat ip to 10.231.23.2:2222" in x]
    assert len(r) == 1, r
    r = r[0]
    assert r in _bloc("redirection")
    for c in ('iifname "@WAN@"', "meta nfproto ipv4", "fib daddr type local", "tcp dport 22", "tcp dport @actif_ssh",
              "ip saddr != @bannis4", "add @vus4"):
        assert c in r, c
    exclues = r.split("ip saddr != {", 1)[1].split("}", 1)[0]
    for p in PRIVEES:  # LAN 192.168.0.0/16, 10.0.0.0/8 (maillage 10.10.0.0/24 compris) : jamais redirigés
        assert p in exclues, p
    # Aucune autre interface (br-lan, wg-mesh) ni aucun autre port ne mène au faux SSH.
    for x in _regles():
        if "dnat ip to" in x and ("2222" in x or "dport 22 " in x):
            assert x == r
    assert "br-lan" not in NFT and "wg-mesh" not in NFT
    assert "elements" not in NFT, "aucune redirection active au chargement"


def test_repli_drop_jamais_sshd():
    r = [x for x in _regles() if x.endswith('comment "repli ssh : 22 public du WAN non redirige, jamais le vrai sshd (#4509)"')]
    assert len(r) == 1
    r = r[0]
    assert r in _bloc("entree") and "priority -200" in _bloc("entree")
    for c in ('iifname "@WAN@"', "tcp dport @voulu_ssh", "tcp dport 22", "counter drop"):
        assert c in r, c
    exclues = r.split("ip saddr != {", 1)[1].split("}", 1)[0]
    for p in PRIVEES:  # le drop ne coupe jamais l'administration depuis le LAN ou le maillage
        assert p in exclues, p
    assert "set voulu_ssh {" in NFT and "set actif_ssh {" in NFT
    assert "flags timeout" in NFT.split("set actif_ssh {", 1)[1].split("}", 1)[0]
    assert "timeout" not in NFT.split("set voulu_ssh {", 1)[1].split("}", 1)[0]


def test_transit_et_sortie_bornes_au_faux_ssh():
    for chaine in ("transit", "sortie"):
        for x in _bloc(chaine).splitlines():
            if "2222" in x:
                assert "10.231.23.2" in x and "tcp" in x, x
    assert 'tcp dport { 2323, 2222 } ct status dnat ct direction original accept' in _bloc("transit")


def test_interrupteur_coupe_par_defaut():
    assert re.search(r"(?m)^redirection_ssh = false$", TOML)


def test_conteneur_cle_du_leurre():
    assert "--ssh-ecoute 10.231.23.2:2222 --cles /cle" in LXC
    m = [x for x in LXC.splitlines() if x.startswith("lxc.mount.entry") and " cle " in x]
    assert len(m) == 1 and "/var/lib/secubox-sas-telnet/capture/.cle-ssh" in m[0] and "noexec" in m[0]
    assert not any("/etc/ssh" in x for x in LXC.splitlines() if not x.lstrip().startswith("#"))
    assert "lxc.apparmor.raw = deny /cle/** mx," in LXC
    prep = (RACINE / "sbin/secubox-sas-telnet-prep").read_text()
    assert 'install -d -m 0700 -o "$UID_SAS" -g "$UID_SAS" "$CLE"' in prep
    assert "flush set inet secubox_sas_telnet actif_ssh" in prep
    assert "CLE=$MNT/.cle-ssh" in prep  # image loop de taille fixe, jamais la racine de l'hôte
    # Échec fermé : l'interrupteur est reposé dans la transaction qui recrée la table.
    assert "add element inet secubox_sas_telnet voulu_ssh { 22 }" in prep and prep.index("voulu_ssh { 22 }") < prep.index('nft -c -f "$tmp"')
    assert "lxc.environment = GOMEMLIMIT=40MiB" in LXC


def test_construction_vendorisee():
    assert "export GOFLAGS = -mod=vendor" in RULES and "export GOPROXY = off" in RULES
    modules = (RACINE / "vendor/modules.txt").read_text()
    assert "# golang.org/x/crypto v0.23.0" in modules


def test_status_ssh(monkeypatch, tmp_path):
    from api import main
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_lecture

    (tmp_path / "etat.json").write_text(json.dumps({"mode": "observation", "redirection_ssh_demandee": True,
                                                    "redirection_ssh_active": False, "sonde_ssh_ok": True}))
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat.json")
    monkeypatch.setattr(main, "HOTE", tmp_path)
    monkeypatch.setattr(main, "PREUVE", tmp_path / "absente.json")
    monkeypatch.setattr(main, "ECHANTILLONS", tmp_path)
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "t"}
    try:
        r = TestClient(main.app).get("/status").json()
    finally:
        main.app.dependency_overrides.clear()
    assert r["redirection_ssh_demandee"] is True and r["redirection_ssh_active"] is False and r["sonde_ssh_ok"] is True
