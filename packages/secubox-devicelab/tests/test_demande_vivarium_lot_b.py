# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Lot B (vivarium → DeviceLab) — l'orchestrateur root accepte la demande LOT 1 `{acteur: vivarium, modele, session}`
du pont du banc (passage ordinaire : rejeu de la session, aucun mode C2) ; la refuse proprement (`session_absente`) si
la session n'a pas été exportée. Mode essai (refusé root)."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
OUTIL = PKG / "sbin" / "secubox-devicelab-demande"
SESSION = "20261211120000-0123abcd"  # = passage du vivarium (session = passage)
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")


@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "r"
    (r / "run/secubox-devicelab").mkdir(parents=True)
    m = r / "etc/secubox/devicelab/modeles.d"
    m.mkdir(parents=True)
    shutil.copy(PKG / "modeles.d/camera-arm-openipc.toml", m)
    (r / "var/lib/secubox-devicelab-sessions").mkdir(parents=True)
    faux = tmp_path / "faux-passer"
    faux.write_text("#!/bin/sh\n{ echo \"$@\"; cat \"$FAUX_AUDIT\" 2>/dev/null; } > \"$FAUX_SORTIE\"\nexit 0\n")
    faux.chmod(0o755)
    return r


def _exporter_session(r):
    (r / "var/lib/secubox-devicelab-sessions" / f"{SESSION}.jsonl").write_text(
        json.dumps({"type": "debut", "session": "20261211T110844Z-b5d620e25890", "origine": "vivarium"}) + "\n"
        + json.dumps({"type": "commande", "session": "20261211T110844Z-b5d620e25890", "commande": "sh"}) + "\n")


def _deposer(r, demande):
    (r / "run/secubox-devicelab" / "demande-file").write_text(json.dumps(demande))


def _lancer(r):
    sortie = r.parent / "sortie"
    env = {"PATH": "/usr/bin:/bin", "SBX_DEVICELAB_ESSAI": str(r),
           "SBX_DEVICELAB_ESSAI_PASSER": str(r.parent / "faux-passer"),
           "FAUX_SORTIE": str(sortie), "FAUX_AUDIT": str(r / "var/log/secubox/audit.log")}
    p = subprocess.run([sys.executable, "-I", str(OUTIL)], capture_output=True, text=True, env=env)
    return p, sortie


def _audit(r):
    f = r / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


VIVARIUM = {"acteur": "vivarium", "modele": "camera-arm-openipc", "session": SESSION}


def test_demande_vivarium_acceptee(racine):
    _exporter_session(racine)
    _deposer(racine, VIVARIUM)
    p, sortie = _lancer(racine)
    assert p.returncode == 0, p.stderr
    assert not (racine / "run/secubox-devicelab/demande-file").exists()  # consommée une fois
    lignes = sortie.read_text().splitlines()
    # passer MODELE SESSION (lot 1 : aucun mode C2, aucun catalogue émulé)
    assert lignes[0] == f"camera-arm-openipc {racine}/var/lib/secubox-devicelab-sessions/{SESSION}.jsonl"
    ev = json.loads(lignes[1])  # audité AVANT le lancement
    assert ev["event"] == "devicelab_demande" and ev["acteur"] == "vivarium"
    assert "mode" not in ev and ev["session"] == SESSION


def test_session_vivarium_absente_refus(racine):
    # Session non exportée par le pont → refus net, aucun passage lancé.
    _deposer(racine, VIVARIUM)
    p, sortie = _lancer(racine)
    assert p.returncode == 1 and not sortie.exists()
    assert not (racine / "run/secubox-devicelab/demande-file").exists()
    ev = _audit(racine)[-1]
    assert ev["event"] == "devicelab_refus" and ev["raison"] == "session_absente" and ev["acteur"] == "vivarium"
