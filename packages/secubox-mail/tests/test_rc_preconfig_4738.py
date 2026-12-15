# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4738 — préconfiguration ident_switch : Gmail + boîtes déclarées (#4729), preconfig_only, valeurs filtrées."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
SRC = PKG / "lib" / "mail" / "rc_preconfig.py"
spec = importlib.util.spec_from_file_location("rc_preconfig", SRC)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def lancer(donnees) -> str:
    return subprocess.run([sys.executable, "-I", str(SRC)], input=json.dumps(donnees), capture_output=True,
                          text=True, check=True).stdout


def test_gmail_toujours_et_preconfig_only():
    out = lancer({"externes": []})
    assert "'gmail.com' => [" in out and "'imap_host' => 'ssl://imap.gmail.com:993'" in out
    assert "'smtp_host' => 'ssl://smtp.gmail.com:465'" in out
    assert "$config['ident_switch.preconfig_only'] = true;" in out
    assert "'readonly' => true" in out


def test_boite_ovh_declaree():
    out = lancer({"externes": [{"adresse": "moi@exemple.fr", "profil": "ovh", "host": "ssl0.ovh.net", "port": 993,
                                "smtp_host": "ssl0.ovh.net", "smtp_port": 465}]})
    assert "'exemple.fr' => [" in out
    assert "'imap_host' => 'ssl://ssl0.ovh.net:993'" in out and "'smtp_host' => 'ssl://ssl0.ovh.net:465'" in out


def test_valeurs_hors_motif_ecartees():
    conf = M.entrees([{"adresse": "a@x.fr", "host": "evil';phpinfo();//"},
                      {"adresse": "b@127.0.0.1", "host": "mail.y.fr"},
                      {"adresse": "c@gmail.com", "host": "autre.example.com"}])
    assert set(conf) == {"gmail.com", "googlemail.com"}


def test_entree_illisible_donne_gmail_seul():
    out = subprocess.run([sys.executable, "-I", str(SRC)], input="pas du json", capture_output=True, text=True,
                         check=True).stdout
    assert "gmail.com" in out and "preconfig_only" in out
