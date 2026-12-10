# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4646 : secubox-sas-bancctl refuse toute valeur sur plusieurs lignes (LF ou CR). grep -x validait ligne par
ligne : « 20261209120000-0123abcd\\n../x » passait, et une RAISON à LF forgeait une ligne JSON dans audit.log."""
import os
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-sas-bancctl"
ID = "20261209120000-0123abcd"
NOM = "banc-" + ID
OUTILS = ("lxc-copy", "lxc-info", "lxc-attach", "lxc-start", "lxc-stop", "lxc-destroy", "lxc-wait",
          "tcpdump", "prlimit", "nsenter", "ip")

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")


def _ctl(tmp_path, *args):
    r = tmp_path / "essai"
    (r / "bin").mkdir(parents=True, exist_ok=True)
    (r / "data/lxc/sas-banc-clones" / NOM).mkdir(parents=True, exist_ok=True)
    trace = tmp_path / "appels"
    for o in OUTILS:  # tout outil appelé laisse une trace : un refus n'en appelle aucun
        f = r / "bin" / o
        f.write_text(f'#!/bin/sh\necho {o} >> "{trace}"\n')
        f.chmod(0o755)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(r))
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    return p, (audit.read_text() if audit.exists() else ""), (trace.read_text() if trace.exists() else "")


SEP = {"lf": "\n", "cr": "\r"}


def _cas(s):
    return [
        ("creer", [NOM + s + "../x"]),
        ("etat", [NOM + s + "x"]),
        ("veth", [NOM + s + "x"]),
        ("deposer", [NOM + s + "../x"]),
        ("executer", [NOM + s + "x", "arm"]),
        ("executer", [NOM, "arm", "invite" + s + "racine"]),
        ("tuer", [NOM + s + "x"]),
        ("tuer", [NOM, "invite" + s]),
        ("relever", [NOM + s + "x"]),
        ("couche-haute", [NOM + s + "x"]),
        ("demarrer", [NOM + s + "x"]),
        ("arreter", [NOM + s + "x"]),
        ("detruire", [NOM + s + "../x"]),
        ("capture-debut", [ID + s + "../x", "vethabc"]),
        ("capture-debut", [ID, "vethabc" + s + "x"]),
        ("capture-fin", [ID + s + "../x"]),
        ("audit", ["banc_refus", ID + s + "x", "raison"]),
        ("audit", ["banc_refus", ID, 'raison' + s + '{"ts":"x","event":"forge"}']),
        ("audit", ["banc_refus", "-", "raison" + s + "autre"]),
    ]


@pytest.mark.parametrize("sep", sorted(SEP))
@pytest.mark.parametrize("i", range(len(_cas(""))))
def test_valeur_multiligne_refusee(tmp_path, sep, i):
    verbe, args = _cas(SEP[sep])[i]
    p, audit, appels = _ctl(tmp_path, verbe, *args)
    assert p.returncode == 2, (verbe, args, p.stderr)
    assert audit == ""
    assert appels == ""


def test_audit_valide_ecrit_une_ligne(tmp_path):
    p, audit, _ = _ctl(tmp_path, "audit", "banc_refus", ID, "raison_valide")
    assert p.returncode == 0, p.stderr
    lignes = audit.splitlines()
    assert len(lignes) == 1 and '"raison_valide"' in lignes[0]


def test_capture_fin_valide_passe_le_controle(tmp_path):
    p, _, _ = _ctl(tmp_path, "capture-fin", ID)
    assert p.returncode == 0, p.stderr
