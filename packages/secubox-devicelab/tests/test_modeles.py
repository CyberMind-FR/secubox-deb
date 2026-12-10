# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Modèles de victimes TOML : chargement et validation par liste blanche (ref #4637)."""
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))

from devicelab import modeles  # noqa: E402

BASE = {"nom": "x", "type": "camera", "socle": "lxc-firmware", "arch": "arm",
        "image": "/data/devicelab/images/x/1/rootfs", "services": [23]}


def test_charge_le_modele_camera():
    m = modeles.charger(PKG / "modeles.d")
    c = m["camera-arm-openipc"]
    assert c.type == "camera" and c.socle == "lxc-firmware" and c.arch in ("arm", "aarch64")
    assert 23 in c.services  # telnet exposé
    assert c.image.startswith("/data/devicelab/images/camera-arm-openipc/")


def test_modele_valide_minimal_avec_defauts():
    m = modeles.verifier_modele(dict(BASE))
    assert m.nom == "x" and m.versions == [] and m.duree > 0


@pytest.mark.parametrize("champ,valeur", [
    ("socle", "docker"), ("type", "frigo"), ("arch", "x86"),
    ("image", "/etc/passwd"), ("image", "/data/devicelab/images/../../etc/rootfs"),
    ("services", [0]), ("services", [70000]), ("services", ["23"]), ("services", [True]),
])
def test_refuse_valeur_invalide(champ, valeur):
    with pytest.raises(ValueError):
        modeles.verifier_modele({**BASE, champ: valeur})


def test_refuse_champ_obligatoire_absent():
    d = dict(BASE)
    del d["socle"]
    with pytest.raises(ValueError):
        modeles.verifier_modele(d)


def test_charger_refuse_nom_different_du_fichier(tmp_path):
    (tmp_path / "autre.toml").write_text(
        'nom = "x"\ntype = "camera"\nsocle = "lxc-firmware"\narch = "arm"\n'
        'image = "/data/devicelab/images/x/1/rootfs"\nservices = [23]\n')
    with pytest.raises(ValueError):
        modeles.charger(tmp_path)
