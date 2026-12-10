# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Fixtures communes : racine substituée et faux sudo (ref #4637)."""
import json
import os
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parent / "secubox-sas-banc"))
FAUX = Path(__file__).with_name("faux_ctl.py")


@pytest.fixture
def chemins(tmp_path):
    from devicelab.clone import Chemins
    racine = tmp_path / "racine"
    (racine / "run/secubox-devicelab").mkdir(parents=True)
    (racine / "run/secubox-devicelab/puits-pret").touch()
    (racine / "data/lxc/devicelab-clones").mkdir(parents=True)
    return Chemins(racine)


@pytest.fixture
def faux_ctl(tmp_path, chemins, monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "sudo").symlink_to(FAUX)
    FAUX.chmod(0o755)
    faux = tmp_path / "faux"
    faux.mkdir()
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.setenv("FAUX_DIR", str(faux))
    monkeypatch.setenv("FAUX_RACINE", str(chemins.racine))

    class F:
        @staticmethod
        def appels():
            f = faux / "appels.jsonl"
            return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

        verbes = property(lambda self: [a["args"][2:] for a in self.appels() if a["cmd"] == "sudo"])

    return F()
