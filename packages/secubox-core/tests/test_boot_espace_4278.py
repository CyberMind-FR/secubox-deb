# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Garde d'espace /boot avant initrd (ref #4278) : incident gk2, /boot vfat 253 Mo plein à mi-écriture, apt bloqué."""
import os
import subprocess
from pathlib import Path

PAQUET = Path(__file__).resolve().parents[1]
CROCHET = PAQUET / "usr" / "share" / "initramfs-tools" / "hooks" / "secubox-boot-espace"
MO = 1024 * 1024


def lancer(boot, libre_mo, fstype="msdos", version="6.12.113", extra=None):
    env = {"PATH": os.environ["PATH"], "SECUBOX_BOOT_DIR": str(boot), "SECUBOX_BOOT_FSTYPE": fstype,
           "SECUBOX_BOOT_LIBRE_KO": str(libre_mo * 1024), "version": version}
    env.update(extra or {})
    return subprocess.run(["sh", str(CROCHET)], env=env, capture_output=True, text=True)


def faux_boot(tmp_path, taille_mo=60, bak=False):
    (tmp_path / "initrd.img-6.12.113").write_bytes(b"\0" * (taille_mo * MO))
    if bak:
        (tmp_path / "initrd.img-6.12.113.dpkg-bak").write_bytes(b"\0" * (taille_mo * MO))
    return tmp_path


def test_vfat_sans_place_refuse_avec_message(tmp_path):
    r = lancer(faux_boot(tmp_path), libre_mo=100)  # 2 x 60 = 120 Mo requis
    assert r.returncode == 1
    assert "Initrd NON régénéré" in r.stderr and "update_initramfs=no" in r.stderr


def test_vfat_avec_place_passe(tmp_path):
    assert lancer(faux_boot(tmp_path), libre_mo=130).returncode == 0


def test_copie_de_secours_deja_faite_un_seul_initrd(tmp_path):
    assert lancer(faux_boot(tmp_path, bak=True), libre_mo=70).returncode == 0
    assert lancer(faux_boot(tmp_path, bak=True), libre_mo=50).returncode == 1


def test_hors_vfat_un_seul_initrd(tmp_path):
    assert lancer(faux_boot(tmp_path), libre_mo=70, fstype="ext2/ext3").returncode == 0


def test_nouveau_noyau_estime_sur_le_plus_gros_initrd(tmp_path):
    faux_boot(tmp_path)
    assert lancer(tmp_path, libre_mo=100, version="6.12.200").returncode == 1


def test_boot_vide_et_contournement(tmp_path):
    assert lancer(tmp_path, libre_mo=1).returncode == 0
    assert lancer(faux_boot(tmp_path), libre_mo=1, extra={"SECUBOX_BOOT_ESPACE": "ignorer"}).returncode == 0


def test_prereqs_et_vrai_df(tmp_path):
    assert subprocess.run(["sh", str(CROCHET), "prereqs"], capture_output=True).returncode == 0
    env = {"PATH": os.environ["PATH"], "SECUBOX_BOOT_DIR": str(faux_boot(tmp_path, taille_mo=1)), "version": "6.12.113"}
    assert subprocess.run(["sh", str(CROCHET)], env=env).returncode == 0


def test_installe_par_rules():
    assert "hooks/secubox-boot-espace" in (PAQUET / "debian" / "rules").read_text()
