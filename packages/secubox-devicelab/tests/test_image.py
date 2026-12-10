# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Extraction d'image (geste hors ligne) : validation des chemins, assainissement de l'arbre (ref #4637).

binwalk et unsquashfs ne sont pas lancés ici : la liste d'entrées et l'arbre sont synthétiques."""
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))

from devicelab import image  # noqa: E402

LISTE_OK = """Parallel unsquashfs: Using 4 processors
12 inodes (10 blocks) to write

drwxr-xr-x root/root                40 2026-12-09 10:00 squashfs-root
drwxr-xr-x root/root                40 2026-12-09 10:00 squashfs-root/bin
-rwsr-xr-x root/root            800000 2026-12-09 10:00 squashfs-root/bin/busybox
lrwxrwxrwx root/root                 7 2026-12-09 10:00 squashfs-root/bin/sh -> busybox
lrwxrwxrwx root/root                 8 2026-12-09 10:00 squashfs-root/var -> /tmp/var
crw-r--r-- root/root             5,  1 2026-12-09 10:00 squashfs-root/dev/console
-rw-r--r-- 0/0                      10 2026-12-09 10:00 squashfs-root/etc/fichier avec espace
"""


def test_liste_saine_acceptee():
    e = image.analyser_liste(LISTE_OK)
    chemins = {x.chemin for x in e}
    assert "bin/busybox" in chemins and "bin/sh" in chemins and "etc/fichier avec espace" in chemins
    assert [x for x in e if x.chemin == "dev/console"][0].type == "c"
    assert [x for x in e if x.chemin == "var"][0].cible == "/tmp/var"


@pytest.mark.parametrize("ligne", [
    "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/../etc/passwd",
    "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/a/../../x",
    "-rw-r--r-- root/root 1 2026-12-09 10:00 /etc/passwd",
    "-rw-r--r-- root/root 1 2026-12-09 10:00 autre-racine/x",
    "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/a -> b",  # « -> » hors d'un lien : ambigu
    "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/a\\x",
    "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/./x",
])
def test_liste_refuse_chemin_qui_sort(ligne):
    with pytest.raises(image.Refus):
        image.analyser_liste(ligne + "\n")


def test_liste_refuse_ecriture_a_travers_un_lien():
    # Attaque classique : un lien « a -> /etc » puis un fichier « a/passwd » écrit À TRAVERS le lien sur l'hôte.
    t = ("lrwxrwxrwx root/root 4 2026-12-09 10:00 squashfs-root/a -> /etc\n"
         "-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/a/passwd\n")
    with pytest.raises(image.Refus):
        image.analyser_liste(t)
    t = ("lrwxrwxrwx root/root 4 2026-12-09 10:00 squashfs-root/a -> ../..\n"
         "drwxr-xr-x root/root 1 2026-12-09 10:00 squashfs-root/a/b\n")
    with pytest.raises(image.Refus):
        image.analyser_liste(t)


def test_liste_refuse_entree_double_ou_vide():
    t = ("-rw-r--r-- root/root 1 2026-12-09 10:00 squashfs-root/x\n"
         "lrwxrwxrwx root/root 1 2026-12-09 10:00 squashfs-root/x -> /etc\n")
    with pytest.raises(image.Refus):
        image.analyser_liste(t)
    with pytest.raises(image.Refus):
        image.analyser_liste("rien\n")


@pytest.mark.parametrize("modele,version,ok", [
    ("camera-arm-openipc", "nightly-20261209", True), ("camera-arm-openipc", "1.0.2", True),
    ("Camera", "1", False), ("../x", "1", False), ("x", "..", False), ("x", ".cache", False), ("x", "a/b", False),
    ("x", "", False), ("x", "a" * 65, False), ("-x", "1", False),
])
def test_arguments(modele, version, ok):
    if ok:
        assert image.destination(modele, version) == f"/data/devicelab/images/{modele}/{version}/rootfs"
    else:
        with pytest.raises(image.Refus):
            image.destination(modele, version)


def test_decalage_squashfs(tmp_path):
    f = tmp_path / "fw.bin"
    f.write_bytes(b"\0" * 64 + b"hsqs" + b"\0" * 100)
    sortie = ("DECIMAL       HEXADECIMAL     DESCRIPTION\n"
              "------------------------------------------\n"
              "0             0x0             uImage header, header size: 64 bytes\n"
              "64            0x40            Squashfs filesystem, little endian, version 4.0, compression:xz\n")
    assert image.decalage_squashfs(f, sortie) == 64
    with pytest.raises(image.Refus):  # binwalk annonce un décalage où le magique n'est pas : refus
        image.decalage_squashfs(f, sortie.replace("64            0x40", "70            0x46"))
    with pytest.raises(image.Refus):
        image.decalage_squashfs(f, "rien\n")
    g = tmp_path / "brut.sqfs"
    g.write_bytes(b"hsqs" + b"\0" * 10)
    assert image.decalage_squashfs(g, "") == 0  # image squashfs nue : pas besoin de binwalk


def _arbre(racine):
    (racine / "bin").mkdir(parents=True)
    b = racine / "bin" / "busybox"
    b.write_bytes(b"\x7fELF")
    b.chmod(0o4755)
    (racine / "bin" / "sh").symlink_to("busybox")
    (racine / "etc").mkdir()
    (racine / "etc" / "shadow").write_text("root:x\n")
    (racine / "etc" / "shadow").chmod(0o600)
    (racine / "usr" / "bin").mkdir(parents=True)
    os.mkfifo(racine / "etc" / "tube")
    (racine / "lien-dehors").symlink_to("/etc/passwd")


def test_assainir_retire_speciaux_suid_et_ecriture(tmp_path):
    r = tmp_path / "rootfs"
    _arbre(r)
    bilan = image.assainir(r, proprietaire=None)
    assert bilan["speciaux_retires"] == 1 and bilan["suid_retires"] == 1
    assert not (r / "etc" / "tube").exists()
    for p in [r, *r.rglob("*")]:
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode):
            continue
        assert not st.st_mode & 0o7222, p  # ni suid/sgid/sticky, ni écriture
        assert st.st_mode & 0o004, p  # lisible par le root du clone (« autre » vu de l'hôte)
    assert (r / "bin" / "busybox").stat().st_mode & 0o777 == 0o555
    # les liens sont gardés tels quels (résolus dans le clone, jamais suivis sur l'hôte)
    assert os.readlink(r / "lien-dehors") == "/etc/passwd" and Path("/etc/passwd").stat().st_mode & 0o200
    for p in [r, *r.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)  # nettoyage de tmp_path


def test_injecter_qemu_sans_suivre_de_lien(tmp_path):
    r = tmp_path / "rootfs"
    _arbre(r)
    q = tmp_path / "qemu-arm-static"
    q.write_bytes(b"\x7fELF-qemu")
    image.injecter_qemu(r, q)
    assert (r / "usr/bin/qemu-arm-static").read_bytes() == b"\x7fELF-qemu"
    with pytest.raises(image.Refus):  # déjà présent : jamais écrasé
        image.injecter_qemu(r, q)
    r2 = tmp_path / "piege"
    r2.mkdir()
    cible = tmp_path / "hote-bin"
    cible.mkdir()
    (r2 / "usr").symlink_to(cible)  # usr -> répertoire de l'hôte : refus, rien écrit dehors
    with pytest.raises(image.Refus):
        image.injecter_qemu(r2, q)
    assert list(cible.iterdir()) == []


def test_qemu_par_arch():
    assert image.QEMU == {"arm": "qemu-arm-static", "aarch64": "qemu-aarch64-static",
                          "mips": "qemu-mips-static", "mipsel": "qemu-mipsel-static"}


def test_image_cli_hors_sudoers_et_root(tmp_path):
    sbin = PKG / "sbin" / "secubox-devicelab-image"
    t = sbin.read_text()
    assert "extraire" in t and "python3 -I" in t
    r = subprocess.run([str(sbin)], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert r.returncode == 2
    r = subprocess.run([str(sbin), "extraire", "/nexiste/pas", "../x", "1"], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin"})
    assert r.returncode == 2
    if os.geteuid() != 0:
        fw = tmp_path / "fw.bin"
        fw.write_bytes(b"hsqs")
        r = subprocess.run([str(sbin), "extraire", str(fw), "camera-arm-openipc", "1"], capture_output=True,
                           text=True, env={"PATH": "/usr/bin:/bin"})
        assert r.returncode == 1 and "root" in r.stderr


def test_audit_image(tmp_path):
    a = tmp_path / "audit.log"
    image.journal(a, "devicelab_image", "camera-arm-openipc", "1", "extraite", sha256="ab" * 32)
    import json
    ev = json.loads(a.read_text())
    assert ev["module"] == "devicelab" and ev["event"] == "devicelab_image" and ev["modele"] == "camera-arm-openipc"
    assert ev["sha256"] == "ab" * 32


def test_modele_lxc_porte_le_nom_du_modele(tmp_path, monkeypatch):
    """lxc-copy exige que le rootfs d'origine contienne le nom du conteneur : modèle LXC = <modele> (T12, gk6)."""
    monkeypatch.setattr(image, "LXCP", str(tmp_path))
    monkeypatch.setattr(image, "GABARIT", str(PKG / "lxc/modele.conf.in"))
    img = "/data/devicelab/images/camera-arm-openipc/v1/rootfs"
    image._modele_lxc("camera-arm-openipc", img)
    cfg = (tmp_path / "devicelab-modeles/camera-arm-openipc/config").read_text()
    assert f"lxc.rootfs.path = dir:{img}" in cfg and "camera-arm-openipc" in img
