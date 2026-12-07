# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""appliquer repasse quand le réglage change pendant la passe (#4505)."""
import importlib.machinery
import importlib.util
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]


def _module(tmp_path):
    ch = importlib.machinery.SourceFileLoader("dmzctl_4505", str(ICI / "sbin" / "secubox-dmzctl"))
    spec = importlib.util.spec_from_loader("dmzctl_4505", ch)
    m = importlib.util.module_from_spec(spec)
    ch.exec_module(m)
    m.CONF = tmp_path / "dmz.toml"
    m.CONF.write_text("v1\n")
    m.log = lambda *a, **k: None
    return m


def test_geste_pendant_la_passe_relance(tmp_path):
    m = _module(tmp_path)
    vus = []

    def appliquer():
        vus.append(m.CONF.read_text())
        if len(vus) == 1:
            m.CONF.write_text("v2\n")      # « activer » écrit pendant la première passe
        return 0
    assert m.appliquer_jusqu_a_stable(appliquer) == 0
    assert vus == ["v1\n", "v2\n"]


def test_reglage_stable_une_seule_passe(tmp_path):
    m = _module(tmp_path)
    n = []
    assert m.appliquer_jusqu_a_stable(lambda: n.append(1) or 0) == 0
    assert n == [1]


def test_borne_et_echec(tmp_path):
    m = _module(tmp_path)
    n = []

    def toujours():
        n.append(1)
        m.CONF.write_text(f"x{len(n)}\n")
        return 0
    m.appliquer_jusqu_a_stable(toujours)
    assert len(n) == m.PASSES_MAX
    assert m.appliquer_jusqu_a_stable(lambda: 1) == 1
