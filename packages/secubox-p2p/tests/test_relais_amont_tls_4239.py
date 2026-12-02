# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4239 — `amont` : route sbxwaf seule vers un pair du maillage, en HTTPS déclaré (auto-signé pour cette route
seule), hôte = nom ou IPv4 (POC sans nom). Le vrai script tourne sous racine substituée (doublures du #3126)."""
import json

from .test_relais_exclusion_pilotage_3126 import IP5, Relais


def _audit(rl):
    f = rl.r / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_amont_tls_pose_puis_retire(tmp_path):
    rl = Relais(tmp_path)
    tls = rl.r / "etc/secubox/waf/amonts-tls.json"
    r = rl.lancer("amont", "192.0.2.10", IP5, "16443", "--tls", "--certificat-non-verifie")
    assert r.returncode == 0, r.stderr
    assert rl.table()["192.0.2.10"] == [IP5, 16443]
    assert rl.table()["hall.gk2.secubox.in"] == ["127.0.0.1", 9080]          # voisines intactes
    assert json.loads(tls.read_text()) == {"192.0.2.10": {"verifier": False}}
    a = _audit(rl)[-1]
    assert a["evenement"] == "amont_pose" and a["tls"] is True and a["verifier"] is False and a["port"] == 16443
    assert rl.lancer("retirer-amont", "192.0.2.10").returncode == 0
    assert "192.0.2.10" not in rl.table() and json.loads(tls.read_text()) == {}
    assert _audit(rl)[-1]["evenement"] == "amont_retire"


def test_amont_http_simple_et_sni(tmp_path):
    rl = Relais(tmp_path)
    tls = rl.r / "etc/secubox/waf/amonts-tls.json"
    assert rl.lancer("amont", "dmz.gk7.secubox.in", IP5, "16080").returncode == 0
    assert not tls.exists() or "dmz.gk7.secubox.in" not in json.loads(tls.read_text())
    assert rl.lancer("amont", "Dmz.Gk7.Secubox.In", IP5, "16443", "--tls", "--sni", "lgm2-w.lan").returncode == 0
    assert json.loads(tls.read_text())["dmz.gk7.secubox.in"] == {"verifier": True, "sni": "lgm2-w.lan"}


def test_amont_refus(tmp_path):
    rl = Relais(tmp_path)
    avant = rl.table()
    for args in (("x y", IP5, "443"), ("a.b", "192.168.1.24", "443"), ("a.b", IP5, "0"),
                 ("a.b", "10.10.0.77", "443"),                         # pas un pair de wg-mesh
                 ("a.b", IP5, "443", "--certificat-non-verifie"),      # exige --tls
                 ("a.b", IP5, "443", "--tls", "--sni", "x;y"), ("a.b", IP5, "443", "--autre")):
        assert rl.lancer("amont", *args).returncode != 0, args
    assert rl.table() == avant
