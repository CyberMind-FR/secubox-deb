# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX-SIEM v1 (#4116) : sources, normalisation, corrélation, angles morts prouvés, aucune adresse en clair."""
import json
import os
import time
from pathlib import Path

import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import siem as S  # noqa: E402

NOW = 1_800_000_000.0


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RACINE", tmp_path)

    def poser(chemin, lignes=None, texte=None, age=0):
        f = tmp_path / chemin.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(texte if texte is not None else "".join(json.dumps(x) + "\n" for x in lignes or []))
        os.utime(f, (NOW - age, NOW - age))
        return f
    return poser


def iso(dt):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - dt))


def test_sources_vivante_muette_absente_vide(box):
    box("/var/log/secubox/waf/waf-threats.log", [{"x": 1}], age=60)
    box("/var/lib/secubox/sentinel/overlay", texte="x", age=7 * 86400)
    box("/var/lib/secubox/siem/haproxy.jsonl", texte="")
    s = {x["id"]: x["etat"] for x in S.etat_sources(NOW)}
    assert s["waf"] == "vivante" and s["sentinel"] == "muette" and s["haproxy"] == "vide" and s["volume"] == "absente"
    assert s["dns"] == "non_applicable"  # #4767 : dns-guard non installé


def test_normalisation_et_correlation_sans_adresse(box):
    ip = "8.8.8.8"
    box("/var/log/secubox/waf/waf-threats.log", [
        {"timestamp": iso(60), "client_ip": ip, "host": "gitea.exemple", "category": "aspirateur_ua", "severity": "high"},
        {"timestamp": iso(120), "client_ip": ip, "category": "ssh_echec", "severity": "medium"},
        {"timestamp": iso(30), "client_ip": "1.1.1.1", "category": "scanners", "severity": "low"},
        {"timestamp": iso(30), "client_ip": "192.168.1.5", "category": "scanners", "severity": "low"},
        {"timestamp": iso(9 * 3600), "client_ip": ip, "category": "vieux", "severity": "low"}], age=10)
    box("/var/lib/secubox/waf/bans.jsonl", [{"ip": ip, "cat": "aspirateur_ua", "sev": "high", "at": NOW - 50, "action": "ban"}])
    box("/var/log/secubox/audit.log", texte='{"ts": "' + iso(40) + '", "module": "waf", "action": "x"}\n\x00\x01octets\n')
    v = S.lire(NOW)
    assert v["volumes"] == {"audit": 1, "authwatch": 1, "nft": 1, "sbxwaf": 3}       # la ligne de 9 h est hors fenêtre
    inc = v["incidents"]
    assert len(inc) == 1 and inc[0]["sources"] == ["authwatch", "nft", "sbxwaf"] and inc[0]["ip"] == "8.8.•.•"
    assert inc[0]["gravite"] == "haute"
    texte = json.dumps(v)
    assert "8.8.8.8" not in texte and "1.1.1.1" not in texte and "192.168.1.5" not in texte
    assert any(e["ip"] == "LAN" for e in v["evenements"])


def test_angles_morts_prouves_et_refermes(box):
    ids = {a["id"] for a in S.angles_morts(S.etat_sources(NOW))}
    assert {"ssh_reussi", "auditd_conf", "sudo", "paquets", "integrite", "haproxy", "drops_nft"} <= ids
    box("/var/lib/secubox/siem/config.jsonl", texte="")
    box("/var/lib/secubox/siem/haproxy.jsonl", texte="ligne\n", age=10)
    ids = {a["id"] for a in S.angles_morts(S.etat_sources(NOW))}
    assert "auditd_conf" not in ids and "haproxy" not in ids


def test_couverture_et_diagnostic(box):
    box("/var/log/secubox/waf/waf-threats.log", [{"x": 1}], age=10)
    v = S.lire(NOW)
    couches = {c["niveau"]: c["pct"] for c in v["couverture"]}
    assert set(couches) == {"N0", "N1", "N2", "N3", "N4", "N5"} and all(0 <= p <= 100 for p in couches.values())
    assert couches["N0"] < 50                                                 # le système est la couche la moins vue
    assert any(d["type"] == "À FAIRE" and "SSH" in d["texte"] for d in v["diagnostic"])


def test_route_protegee():
    from fastapi.testclient import TestClient
    from api.main import app
    r = TestClient(app).get("/siem")
    assert r.status_code in (401, 403)


def test_dossier_reserve_a_root_jamais_fatal(box, tmp_path):
    """gk2 : /etc/audit/rules.d est en 0750 root — le SOC (compte secubox) ne peut pas le lire."""
    d = tmp_path / "etc/audit/rules.d"
    d.mkdir(parents=True)
    d.chmod(0o000)
    try:
        if os.geteuid() == 0:
            pytest.skip("root lit tout")
        ids = {a["id"] for a in S.angles_morts(S.etat_sources(NOW))}
        assert "auditd_conf" in ids                                  # non livré par un paquet : dit, pas deviné
        box("/var/lib/secubox/siem/config.jsonl", texte="")
        assert "auditd_conf" not in {a["id"] for a in S.angles_morts(S.etat_sources(NOW))}
    finally:
        d.chmod(0o755)
