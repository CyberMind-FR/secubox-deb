# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Squelette du paquet secubox-devicelab : enregistrement, version, dépendances, import (ref #4637)."""
import re
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
RACINE = PKG.parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(RACINE / "packages/secubox-sas-banc"))
sys.path.insert(0, str(RACINE / "common"))


def test_paquet_enregistre():
    arbre = (RACINE / "packages/secubox-meta/arbre.yaml").read_text()
    assert "secubox-devicelab" in arbre


def test_version_trixie():
    cl = (PKG / "debian/changelog").read_text()
    assert re.match(r"secubox-devicelab \(0\.[0-9]+\.[0-9]+-1~trixie1\) trixie", cl.splitlines()[0])


def test_control_depends():
    ctl = (PKG / "debian/control").read_text()
    for dep in ("secubox-sas-banc (>= 0.17.0~)", "secubox-core (>= 1.8.61)", "lxc", "nftables", "iproute2",
                "qemu-user-static", "binwalk", "squashfs-tools", "strace", "tcpdump", "apparmor", "adduser",
                "sudo", "uidmap", "python3 (>= 3.11)", "python3-fastapi", "python3-uvicorn"):
        assert dep in ctl, dep
    assert "Standards-Version: 4.6.2" in ctl
    assert (PKG / "debian/compat").read_text().strip() == "13"


def test_import_et_reutilisation_du_banc():
    import devicelab
    import sas_banc  # noqa: F401  (réutilisé, jamais copié)
    assert devicelab.__doc__
