# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Victime synthétique telnet (busybox) de DeviceLab (T12 validation, ref #4637)."""
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))

from devicelab import victime  # noqa: E402


def _busybox(tmp_path):
    b = tmp_path / "busybox"
    b.write_bytes(b"\x7fELF" + b"\x01\x01\x01" + b"\0" * 100)  # ELF 32-bit factice (jamais exécuté au build)
    return b


def test_arbre_busybox_sert_telnet_vers_un_shell(tmp_path):
    rootfs = tmp_path / "rootfs"
    victime.arbre_busybox(rootfs, _busybox(tmp_path))
    # busybox + init + shell
    assert (rootfs / "bin/busybox").read_bytes().startswith(b"\x7fELF")
    assert os.readlink(rootfs / "sbin/init").endswith("busybox")
    for applet in ("sh", "telnetd", "echo", "wget", "cat", "mount"):
        assert (rootfs / "bin" / applet).is_symlink(), applet
    inittab = (rootfs / "etc/inittab").read_text()
    rcS = (rootfs / "etc/init.d/rcS").read_text()
    # telnetd écoute sur 23 et donne un shell DIRECT (-l /bin/sh) : le rejeu n'envoie aucun identifiant,
    # le corpus ne contient que les commandes d'APRÈS le login.
    assert "telnetd" in rcS and "-l /bin/sh" in rcS and "-p 23" in rcS
    assert "/etc/init.d/rcS" in inittab
    # répertoires que les droppers sondent en écriture
    for d in ("var/run", "tmp", "dev", "mnt", "dev/shm"):
        assert (rootfs / d).is_dir(), d


def test_construire_refuse_modele_non_declare(tmp_path, monkeypatch):
    monkeypatch.setattr(victime, "MODELES", str(tmp_path / "vide"))
    (tmp_path / "vide").mkdir()
    with pytest.raises(victime.Refus):
        victime.construire("inconnu", "1", _busybox(tmp_path), audit=str(tmp_path / "a.log"))


def test_cli_root_et_arguments(tmp_path):
    sbin = PKG / "sbin" / "secubox-devicelab-victime"
    t = sbin.read_text()
    assert t.startswith("#!/usr/bin/python3 -I\n")
    assert "geteuid() != 0" in (PKG / "devicelab/victime.py").read_text()  # garde root dans le module
    assert "secubox-devicelab-victime" not in (PKG / "debian/secubox-devicelab.sudoers").read_text()  # jamais par sudo
    r = subprocess.run([str(sbin)], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert r.returncode == 2
    if os.geteuid() != 0:
        deb = tmp_path / "bb.deb"
        deb.write_bytes(b"!<arch>\n")
        r = subprocess.run([str(sbin), "iot-telnet-busybox", "1", str(deb)], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin"})
        assert r.returncode != 0 and "root" in r.stderr


def test_assainit_lecture_seule(tmp_path):
    rootfs = tmp_path / "rootfs"
    victime.arbre_busybox(rootfs, _busybox(tmp_path))
    from devicelab import image
    image.assainir(rootfs, proprietaire=None)
    for p in [rootfs, *rootfs.rglob("*")]:
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode):
            continue
        assert not st.st_mode & 0o222, p  # aucune écriture : couche basse d'overlay immuable
    for p in rootfs.rglob("*"):
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)


def test_extraction_busybox_cherche_usr_bin():
    """busybox-static Debian récent : le binaire est dans ./usr/bin/busybox (constat gk6)."""
    src = (PKG / "devicelab/victime.py").read_text()
    assert "./usr/bin/busybox" in src and "./bin/busybox" in src
