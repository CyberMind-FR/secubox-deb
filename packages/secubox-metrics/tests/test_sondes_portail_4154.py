# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4154 — Portail gk2 : « 0 conteneur LXC actif » (lxc-ls exige root, le service tourne sous secubox) et HAProxy « en erreur »
quand systemctl dépasse son délai sous charge. Comptage par cgroup v2 ; repli sur le pidfile de HAProxy."""
import os

import pytest


@pytest.fixture
def main(monkeypatch):
    from secubox_core import config as _c
    if _c._CONFIG is None:  # poste de dev : /etc/secubox/secubox.conf illisible
        monkeypatch.setattr(_c, "_CONFIG", {})
    from api import main as m
    return m


def test_conteneurs_comptes_par_cgroup(main, tmp_path):
    for n in ("gitea", "searxng", "mqtt"):
        (tmp_path / f"lxc.payload.{n}").mkdir()
    (tmp_path / "lxc.monitor.gitea").mkdir()          # moniteur, pas un conteneur
    (tmp_path / "system.slice").mkdir()
    assert main.conteneurs_actifs(tmp_path) == 3


def test_cgroup_absent_donne_zero(main, tmp_path):
    assert main.conteneurs_actifs(tmp_path / "absent") == 0


def test_conteneur_actif_par_nom(main, tmp_path):
    (tmp_path / "lxc.payload.gitea").mkdir()
    assert main.conteneur_actif("gitea", tmp_path)
    assert not main.conteneur_actif("haproxy", tmp_path)
    assert not main.conteneur_actif("../etc", tmp_path) and not main.conteneur_actif("", tmp_path)


def test_pid_vivant(main, tmp_path):
    f = tmp_path / "haproxy.pid"
    f.write_text(f"{os.getpid()}\n")
    assert main.pid_vivant(f)
    f.write_text("999999999\n")
    assert not main.pid_vivant(f)
    f.write_text("pas un pid\n")
    assert not main.pid_vivant(f)
    assert not main.pid_vivant(tmp_path / "absent.pid")
