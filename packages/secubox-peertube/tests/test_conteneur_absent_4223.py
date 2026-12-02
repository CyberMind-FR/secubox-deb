# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""#4223 : conteneur PeerTube arrêté ou absent (service migré) : le relevé du backlog est sauté, jamais en échec."""
import os
import subprocess
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_unite_backlog_a_une_execcondition():
    u = (RACINE / "debian/peertube-backlog.service").read_text(encoding="utf-8")
    assert "ExecCondition=/usr/sbin/peertubectl conteneur-actif" in u


def test_conteneur_absent_rend_1_avec_une_note(tmp_path):
    faux = tmp_path / "bin"
    faux.mkdir()
    (faux / "lxc-info").write_text("#!/bin/sh\nexit 1\n")
    (faux / "lxc-info").chmod(0o755)
    env = dict(os.environ, PATH=f"{faux}:{os.environ['PATH']}", PEERTUBE_CONFIG=str(tmp_path / "absent.toml"))
    r = subprocess.run(["bash", str(RACINE / "sbin/peertubectl"), "conteneur-actif"], env=env,
                       capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 1 and "absent" in r.stderr and "sauté" in r.stderr
