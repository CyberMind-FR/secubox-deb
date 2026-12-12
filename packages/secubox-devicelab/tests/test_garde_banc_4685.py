# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4685 : garde gk6 — la détonation (seconde-executer) est refusée sans le marqueur de banc, audité."""
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-devicelabctl"
ID = "20261210201518-98f4f999"
SHA = "0" * 64


def _env(r):
    return {"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin"}


def _racine(tmp_path, banc: bool):
    r = tmp_path / "r"
    (r / "data/lxc/devicelab-clones" / ("devlab-" + ID)).mkdir(parents=True)
    (r / "var/log/secubox").mkdir(parents=True)
    if banc:
        d = r / "etc/secubox/devicelab"
        d.mkdir(parents=True)
        (d / "banc").write_text("gk6\n")
    return r


def _executer(r):
    return subprocess.run([str(CTL), "seconde-executer", "devlab-" + ID, ID, SHA, "Mozi.m"],
                          capture_output=True, text=True, env=_env(r))


def test_refus_sans_marqueur(tmp_path):
    r = _racine(tmp_path, banc=False)
    p = _executer(r)
    assert p.returncode == 1 and "hors_banc" in p.stderr
    audit = (r / "var/log/secubox/audit.log").read_text()
    assert "devicelab_refus" in audit and "hors_banc" in audit


def test_marqueur_laisse_passer_la_garde(tmp_path):
    # Avec le marqueur, la garde ne refuse plus : l'échec vient d'ailleurs (passage/secondes absents), jamais hors_banc.
    r = _racine(tmp_path, banc=True)
    p = _executer(r)
    assert "hors_banc" not in p.stderr
    audit_p = r / "var/log/secubox/audit.log"
    assert "hors_banc" not in (audit_p.read_text() if audit_p.exists() else "")


def test_marqueur_lien_refuse(tmp_path):
    # Un lien symbolique à la place du marqueur ne vaut pas marqueur (jamais suivi).
    r = _racine(tmp_path, banc=False)
    d = r / "etc/secubox/devicelab"
    d.mkdir(parents=True)
    import os
    os.symlink(tmp_path / "ailleurs", d / "banc")
    (tmp_path / "ailleurs").write_text("gk6\n")
    p = _executer(r)
    assert p.returncode == 1 and "hors_banc" in p.stderr
