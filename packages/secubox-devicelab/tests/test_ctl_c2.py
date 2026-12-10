# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Verbes c2 du ctl root (compteurs, c2-armer, c2-desarmer, c2-emuler) et audit étendu (ref #4650).
Le ctl tourne en mode essai : un faux `nft` (dans $R/bin) journalise chaque appel, lit son script sur l'entrée
standard et rend un JSON fixe pour les listes. Un refus ne doit appeler aucun nft ni écrire d'audit."""
import json
import os
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-devicelabctl"
ID = "20261210120000-0123abcd"

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")

COMPTEURS = {"nftables": [
    {"metainfo": {"version": "1.1.1"}},
    {"counter": {"family": "inet", "name": "devlab_forward_sortant", "table": "secubox_devicelab",
                 "packets": 3, "bytes": 180}},
    {"counter": {"family": "inet", "name": "devlab_hors_pont", "table": "secubox_devicelab",
                 "packets": 0, "bytes": 0}},
    {"counter": {"family": "inet", "name": "devlab_tor_c2", "table": "secubox_devicelab",
                 "packets": 7, "bytes": 900}},
]}
QUOTA = {"nftables": [
    {"metainfo": {"version": "1.1.1"}},
    {"quota": {"family": "inet", "name": "devlab_quota_tor", "table": "secubox_devicelab",
               "bytes": 2097152, "used": 900, "inv": True}},
]}


def _ctl(tmp_path, *args):
    r = tmp_path / "essai"
    (r / "bin").mkdir(parents=True, exist_ok=True)
    (tmp_path / "compteurs.json").write_text(json.dumps(COMPTEURS))
    (tmp_path / "quota.json").write_text(json.dumps(QUOTA))
    trace = tmp_path / "nft.jsonl"
    nft = r / "bin" / "nft"
    nft.write_text(
        "#!/usr/bin/python3 -I\n"
        "import json, sys\n"
        "a = sys.argv[1:]\n"
        "e = sys.stdin.read() if a[-2:] == ['-f', '-'] else ''\n"
        f"open({str(trace)!r}, 'a').write(json.dumps({{'args': a, 'stdin': e}}) + '\\n')\n"
        "if 'counters' in a:\n"
        f"    print(open({str(tmp_path / 'compteurs.json')!r}).read())\n"
        "elif 'quota' in a and 'list' in a:\n"
        f"    print(open({str(tmp_path / 'quota.json')!r}).read())\n")
    nft.chmod(0o755)
    env = {"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin"}
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    lignes = [json.loads(x) for x in audit.read_text().splitlines()] if audit.exists() else []
    appels = [json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []
    return p, lignes, appels, r


def test_ctl_compteurs_json(tmp_path):
    p, audit, appels, _ = _ctl(tmp_path, "compteurs")
    assert p.returncode == 0, p.stderr
    o = json.loads(p.stdout)
    assert o["devlab_forward_sortant"] == {"paquets": 3, "octets": 180}
    assert o["devlab_hors_pont"] == {"paquets": 0, "octets": 0}
    assert o["devlab_tor_c2"] == {"paquets": 7, "octets": 900}
    assert o["devlab_quota_tor"] == {"utilise": 900, "plafond": 2097152}
    assert ["-j", "list", "counters", "table", "inet", "secubox_devicelab"] in [a["args"] for a in appels]
    assert audit == []


def test_ctl_armer_ecrit_jeu_et_audite(tmp_path):
    p, audit, appels, r = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23")
    assert p.returncode == 0, p.stderr
    args = [a["args"] for a in appels]
    # Remise à zéro du quota et des compteurs AVANT la pose ; jeu vidé puis une seule entrée, dans un même lot.
    i_quota = args.index(["reset", "quota", "inet", "secubox_devicelab", "devlab_quota_tor"])
    i_cpt = args.index(["reset", "counters", "table", "inet", "secubox_devicelab"])
    i_lot = args.index(["-f", "-"])
    assert i_quota < i_lot and i_cpt < i_lot
    lot = appels[i_lot]["stdin"]
    assert lot.index("flush set inet secubox_devicelab c2_canal") < lot.index("add element")
    assert "add element inet secubox_devicelab c2_canal { 203.0.113.7 . 23 }" in lot
    aut = r / "run/secubox-devicelab" / f"c2-autorise-{ID}.json"
    d = json.loads(aut.read_text())
    assert d["passage"] == ID and d["destination"] == "203.0.113.7:23" and isinstance(d["arme_a"], int)
    assert oct(aut.stat().st_mode & 0o777) == "0o640"
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_capture_armee", ID, "203.0.113.7:23")]


def test_ctl_armer_remplace_l_autorisation_sans_suivre_de_lien(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab").mkdir(parents=True)
    cible = tmp_path / "victime.txt"
    cible.write_text("intact")
    (r / "run/secubox-devicelab" / f"c2-autorise-{ID}.json").symlink_to(cible)
    p, _, _, _ = _ctl(tmp_path, "c2-armer", ID, "203.0.113.7:23")
    assert p.returncode == 0, p.stderr
    assert cible.read_text() == "intact"
    assert not (r / "run/secubox-devicelab" / f"c2-autorise-{ID}.json").is_symlink()


def test_ctl_desarmer_vide_jeu_et_audite(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-devicelab").mkdir(parents=True)
    aut = r / "run/secubox-devicelab" / f"c2-autorise-{ID}.json"
    aut.write_text("{}")
    p, audit, appels, _ = _ctl(tmp_path, "c2-desarmer", ID, "fin_de_passage")
    assert p.returncode == 0, p.stderr
    assert ["flush", "set", "inet", "secubox_devicelab", "c2_canal"] in [a["args"] for a in appels]
    assert not aut.exists()
    assert [(x["event"], x["passage"], x["raison"]) for x in audit] == \
        [("devicelab_c2_desarme", ID, "fin_de_passage")]


def test_ctl_emuler_audite_sans_nft(tmp_path):
    p, audit, appels, _ = _ctl(tmp_path, "c2-emuler", ID)
    assert p.returncode == 0, p.stderr
    assert appels == []
    assert [(x["event"], x["passage"]) for x in audit] == [("devicelab_c2_emule", ID)]


MAUVAIS = [
    ["c2-armer", ID, "203.0.113.7:23\nflush ruleset"],
    ["c2-armer", ID, "203.0.113.7:23\r"],
    ["c2-armer", ID, "203.0.113.7:23;reboot"],
    ["c2-armer", ID, "203.0.113.7:23 } ; flush ruleset ; add element x { 1.1.1.1 . 1"],
    ["c2-armer", ID, "$(id):23"],
    ["c2-armer", ID + "\nx", "203.0.113.7:23"],
    ["c2-armer", ID, "203.0.113.256:23"],
    ["c2-armer", ID, "203.0.113.7:0"],
    ["c2-armer", ID, "203.0.113.7:65536"],
    ["c2-armer", ID, "203.0.113.7:023"],
    ["c2-armer", ID, "203.0.113.07:23"],
    ["c2-armer", ID, "203.0.113.7"],
    ["c2-armer", ID, "c2.example.org:23"],
    ["c2-armer", ID, "[2001:db8::1]:23"],
    ["c2-armer", ID, "127.0.0.1:9050"],
    ["c2-armer", ID, "127.1.2.3:80"],
    ["c2-armer", ID, "10.102.0.1:19998"],
    ["c2-armer", ID, "10.102.0.77:23"],
    ["c2-armer", ID, "0.0.0.0:23"],
    ["c2-armer", ID, "255.255.255.255:23"],
    ["c2-armer", ID, "224.0.0.1:23"],
    ["c2-armer", ID],
    ["c2-armer", ID, "203.0.113.7:23", "en-trop"],
    ["c2-desarmer", ID, "fin\nx"],
    ["c2-desarmer", ID, "Raison Libre"],
    ["c2-desarmer", ID + "\n", "fin"],
    ["c2-desarmer", "../x", "fin"],
    ["c2-emuler", ID + "\n"],
    ["c2-emuler", ID, "en-trop"],
    ["compteurs", "en-trop"],
]


@pytest.mark.parametrize("args", MAUVAIS, ids=range(len(MAUVAIS)))
def test_ctl_refuse_argument_multiligne(tmp_path, args):
    """Review Focus 1 : destination/session multiligne ou à métacaractères ⇒ rc≠0, aucun appel nft, aucun audit."""
    p, audit, appels, r = _ctl(tmp_path, *args)
    assert p.returncode != 0
    assert appels == []
    assert audit == []
    assert not list((r / "run").rglob("c2-autorise-*")) if (r / "run").exists() else True


@pytest.mark.parametrize("ev", ["devicelab_c2_inconnu", "devicelab_c2_capture_armee\n", "banc_refus", "autre"])
def test_ctl_audit_rejette_evenement_inconnu(tmp_path, ev):
    p, audit, appels, _ = _ctl(tmp_path, "audit", ev, ID, "raison")
    assert p.returncode != 0
    assert audit == [] and appels == []


@pytest.mark.parametrize("ev", ["devicelab_c2_capture_armee", "devicelab_c2_desarme", "devicelab_c2_emule",
                                "devicelab_refus", "devicelab_passage", "devicelab_alerte"])
def test_ctl_audit_liste_blanche_etendue(tmp_path, ev):
    p, audit, _, _ = _ctl(tmp_path, "audit", ev, ID, "raison")
    assert p.returncode == 0, p.stderr
    assert [x["event"] for x in audit] == [ev]
