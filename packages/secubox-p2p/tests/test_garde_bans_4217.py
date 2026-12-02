# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4217 — un ban ne coupe jamais le WireGuard du maillage d'un pair connu."""
import importlib.machinery
import importlib.util
import json
import pathlib
import shutil
import subprocess

import pytest

RACINE = pathlib.Path(__file__).resolve().parents[1]
CHEMIN = RACINE / "scripts" / "sbx-mesh-garde-bans"
_l = importlib.machinery.SourceFileLoader("sbx_mesh_garde_bans", str(CHEMIN))
G = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(G)

ENDPOINTS = ("k1=\t82.65.224.119:51822\n"
             "k2=\t192.168.1.9:13606\n"
             "k3=\t[2a01:e0a:1:2::7]:51822\n"
             "k4=\t(none)\n"
             "k5=\t[::ffff:203.0.113.9]:51822\n"
             "k6=\tpas-une-ip:51822\n")


def test_adresses_pairs_v4_v6_none_et_mappees():
    v4, v6 = G.adresses_pairs(ENDPOINTS)
    assert v4 == ["82.65.224.119", "192.168.1.9", "203.0.113.9"]
    assert v6 == ["2a01:e0a:1:2::7"]
    assert G.adresses_pairs("") == ([], [])
    assert G.port_ecoute("51822\n") == 51822 and G.port_ecoute("") is None and G.port_ecoute("0") is None


def test_regles_sans_verdict_ni_autre_port():
    t = G.regles(51822, ["82.65.224.119"], ["2a01:e0a:1:2::7"])
    assert "priority -200; policy accept;" in t
    assert t.count("udp dport 51822") == 2 and t.count("dport") == 2     # aucun autre port
    for verdict in ("accept\n", " drop", " jump", " goto", " return"):
        assert verdict not in t.replace("policy accept;", "")             # marque seulement, n'ouvre rien
    assert "meta mark set meta mark | 0x00100000" in t
    vide = G.regles(51822, [], [])
    assert "elements" not in vide


class Faux:
    """wg simulé ; nft simulé avec la table posée gardée en JSON."""
    def __init__(self, endpoints=ENDPOINTS, port="51822\n"):
        self.endpoints, self.port, self.table, self.poses = endpoints, port, None, 0

    def __call__(self, argv, input=None, **_):
        def r(rc=0, out=""):
            return subprocess.CompletedProcess(argv, rc, out, "")
        if argv[:3] == ["wg", "show", "wg-mesh"]:
            if self.port is None:
                return r(1)
            return r(0, self.port if argv[3] == "listen-port" else self.endpoints)
        if argv[:3] == ["nft", "-j", "list"]:
            return r(1) if self.table is None else r(0, self.table)
        if argv[:3] == ["nft", "-c", "-f"]:
            return r(0)
        if argv[:2] == ["nft", "-f"]:
            self.poses += 1
            port, v4, v6 = self.attendu
            regle = lambda fam: {"rule": {"chain": "marque", "expr": [  # noqa: E731
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": port}},
                {"match": {"op": "==", "left": {"payload": {"protocol": fam, "field": "saddr"}}, "right": "@x"}},
                {"mangle": {}}]}}
            self.table = json.dumps({"nftables": [{"set": {"name": "pairs4", "elem": v4}},
                                                  {"set": {"name": "pairs6", "elem": v6}},
                                                  regle("ip"), regle("ip6")]})
            return r(0)
        raise AssertionError(argv)


def test_pose_puis_idempotent_puis_changement(tmp_path, monkeypatch):
    monkeypatch.setattr(G, "AUDIT_LOG", str(tmp_path / "audit.log"))
    f = Faux()
    f.attendu = (51822, *G.adresses_pairs(ENDPOINTS))
    assert G.main(f) == 0 and f.poses == 1
    assert G.main(f) == 0 and f.poses == 1                       # rien ne change : aucune pose, aucun audit
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 1
    f.endpoints = "k1=\t82.65.224.120:51822\n"
    f.attendu = (51822, ["82.65.224.120"], [])
    assert G.main(f) == 0 and f.poses == 2
    ligne = json.loads((tmp_path / "audit.log").read_text().splitlines()[-1])
    assert ligne["action"] == "maillage-garde-bans" and "82.65.224.120" in ligne["detail"]
    assert "82.65.224.119" in ligne["detail"].split("retirés")[1]


def test_sans_wg_mesh_rien(tmp_path, monkeypatch):
    monkeypatch.setattr(G, "AUDIT_LOG", str(tmp_path / "audit.log"))
    f = Faux(port=None)
    assert G.main(f) == 0 and f.poses == 0


def _nft_netns():
    nft = shutil.which("nft") or "/usr/sbin/nft"
    if not pathlib.Path(nft).exists():
        pytest.skip("nft absent")
    r = subprocess.run(["unshare", "-rn", nft, "list", "ruleset"], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        pytest.skip("unshare -rn refusé sur ce poste : essai au banc")
    return nft


def test_vrai_nft_pose_relue_idempotente(tmp_path):
    """Dans un espace de noms réseau : la table posée est relue à l'identique (2e passage = aucune pose)."""
    nft = _nft_netns()
    wgfaux = tmp_path / "wg"
    wgfaux.write_text("#!/bin/sh\n[ \"$3\" = listen-port ] && echo 51822 && exit 0\n"
                      "printf 'k1=\\t82.65.224.119:51822\\nk3=\\t[2a01:e0a:1:2::7]:51822\\nk4=\\t(none)\\n'\n")
    wgfaux.chmod(0o755)
    script = (f"export PATH={tmp_path}:$(dirname {nft}):$PATH SBX_AUDIT_LOG={tmp_path}/audit.log; "
              f"python3 {CHEMIN} && python3 {CHEMIN} && nft list table inet secubox_maillage_garde")
    r = subprocess.run(["unshare", "-rn", "sh", "-c", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("épargnés") == 1                        # une seule pose sur deux passages
    assert "82.65.224.119" in r.stdout and "2a01:e0a:1:2::7" in r.stdout
    assert "priority -200" in r.stdout and "udp dport 51822 ip6 saddr @pairs6" in r.stdout
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 1


def test_marque_avant_tous_les_bans():
    """Priorité -200 : avant blocs (-101), waf_drop (-100) et meshban (-5), qui ignorent tous ce bit."""
    depot = RACINE.parent
    assert "priority -101" in (depot / "secubox-waf-ng/composants/waf/config/blocs.nft").read_text()
    assert "meta mark & 0x00100000 == 0 ip saddr @blocs4" in (
        depot / "secubox-waf-ng/composants/waf/config/blocs.nft").read_text()
    go = (depot / "secubox-toolbox-ng/cmd/sbxwaf/nftban.go").read_text()
    assert 'MarqueMaillage = "0x00100000"' in go and "priority -100" in go
    assert "meta mark & 0x00100000 == 0 ip saddr @banned drop" in (
        depot / "secubox-annuaire/annuaire/threatmesh.py").read_text()


def test_paquet_installe_et_active():
    rules = (RACINE / "debian/rules").read_text()
    assert "scripts/sbx-mesh-garde-bans" in rules and "secubox-p2p-mesh-garde-bans.timer" in rules
    assert "systemctl enable secubox-p2p-mesh-garde-bans.timer" in (RACINE / "debian/postinst").read_text()


def test_paquet_reel_wireguard_passe_le_reste_reste_banni(tmp_path):
    """Preuve au paquet (espace de noms, lo) : source bannie par une chaîne façon waf_drop ; seul udp/51822
    depuis un pair marqué passe, udp/51823 depuis la même adresse reste jeté."""
    nft = _nft_netns()
    regles = G.regles(51822, ["127.0.0.1"], []) + (
        "table inet secubox {\n set waf_ban { type ipv4_addr; flags timeout; elements = { 127.0.0.1 } }\n"
        " chain waf_drop {\n  type filter hook input priority -100; policy accept;\n"
        "  meta mark & 0x00100000 == 0 udp dport { 51822, 51823 } ip saddr @waf_ban counter drop\n }\n}\n"
        "table inet compte {\n chain c {\n  type filter hook input priority 100; policy accept;\n"
        "  udp dport 51822 counter\n  udp dport 51823 counter\n }\n}\n")
    (tmp_path / "r.nft").write_text(regles)
    envoi = "import socket,sys;s=socket.socket(2,2);s.sendto(b'x',('127.0.0.1',int(sys.argv[1])))"
    script = (f"set -e; ip link set lo up; {nft} -f {tmp_path}/r.nft; python3 -c \"{envoi}\" 51822; "
              f"python3 -c \"{envoi}\" 51823; {nft} list chain inet compte c; {nft} list chain inet secubox waf_drop")
    r = subprocess.run(["unshare", "-rn", "sh", "-c", script], capture_output=True, text=True, timeout=60)
    if r.returncode != 0 and "ip" in r.stderr and "not found" in r.stderr:
        pytest.skip("iproute2 absent")
    assert r.returncode == 0, r.stderr
    assert "udp dport 51822 counter packets 1 " in r.stdout                # le WireGuard du pair passe
    assert "udp dport 51823 counter packets 0 " in r.stdout                # le reste de l'adresse bannie, non
    assert "counter packets 1 " in r.stdout.split("waf_drop")[1]           # et c'est bien le ban qui l'a jeté
