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
    m.VERROU = tmp_path / "verrou"
    return m


def test_geste_pendant_la_passe_relance(tmp_path):
    m = _module(tmp_path)
    vus = []

    def appliquer():
        vus.append(m.CONF.read_text())
        if len(vus) == 1:
            m.CONF.write_text("v2\n")      # « activer » écrit pendant la première passe
        return 0
    assert m.appliquer_jusqu_a_stable(appliquer, 0) == 0
    assert vus == ["v1\n", "v2\n"]


def test_reglage_stable_une_seule_passe(tmp_path):
    m = _module(tmp_path)
    n = []
    assert m.appliquer_jusqu_a_stable(lambda: n.append(1) or 0, 0) == 0
    assert n == [1]


def test_borne_et_echec(tmp_path):
    m = _module(tmp_path)
    n = []

    def toujours():
        n.append(1)
        m.CONF.write_text(f"x{len(n)}\n")
        return 0
    m.appliquer_jusqu_a_stable(toujours, 0)
    assert len(n) == m.PASSES_MAX
    assert m.appliquer_jusqu_a_stable(lambda: 1, 0) == 1


def test_geste_en_attente_du_verrou_vu(tmp_path):
    """Le cas réel de gk1 : « couper » attend le verrou pendant la passe et écrit juste après sa libération."""
    import fcntl
    import threading
    m = _module(tmp_path)
    vus, pret = [], threading.Event()

    def geste():
        pret.wait()
        with open(m.VERROU, "a+") as v:
            fcntl.flock(v, fcntl.LOCK_EX)
            m.CONF.write_text("v2\n")

    t = threading.Thread(target=geste)
    t.start()

    def appliquer():
        vus.append(m.CONF.read_text())
        pret.set()                      # le geste est lancé et bloque sur le verrou tenu par la passe
        return 0
    assert m.appliquer_jusqu_a_stable(appliquer, 0.3) == 0
    t.join(5)
    assert vus == ["v1\n", "v2\n"]
