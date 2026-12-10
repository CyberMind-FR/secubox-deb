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


@pytest.mark.parametrize("valeur", ["abc", "999G", "2G", "1025M", "", "0M", "256", "256m", 256, ["256M"], None])
def test_refuse_memoire_invalide(valeur):
    with pytest.raises(ValueError):
        modeles.verifier_modele({**BASE, "memoire_max": valeur})


@pytest.mark.parametrize("valeur", ["256M", "1024M", "1G"])
def test_accepte_memoire_valide(valeur):
    assert modeles.verifier_modele({**BASE, "memoire_max": valeur}).memoire_max == valeur


@pytest.mark.parametrize("valeur", [0, -1, 301, 10**9, True, 1.5, "300"])
def test_refuse_duree_invalide(valeur):
    with pytest.raises(ValueError):
        modeles.verifier_modele({**BASE, "duree": valeur})


@pytest.mark.parametrize("valeur", [1, 300])
def test_accepte_duree_bornes(valeur):
    assert modeles.verifier_modele({**BASE, "duree": valeur}).duree == valeur


@pytest.mark.parametrize("image", [
    "/data/devicelab/images/x/1/rootfs\nlxc.mount.entry = /etc",
    "/data/devicelab/images/x/1/root fs", "/data/devicelab/images/x/1/ro\x00ot",
])
def test_refuse_image_caracteres_dangereux(image):
    with pytest.raises(ValueError):
        modeles.verifier_modele({**BASE, "image": image})


@pytest.mark.parametrize("nom", ["x\nlxc.x = 1", "X", "a b", "-a", "a/b", "", "a" * 64, "a_b"])
def test_refuse_nom_invalide(nom):
    with pytest.raises(ValueError):
        modeles.verifier_modele({**BASE, "nom": nom})


def test_identifiants_par_defaut_valides_ou_refuses():
    base = {"nom": "x", "type": "camera", "socle": "lxc-firmware", "arch": "arm", "services": [23],
            "image": "/data/devicelab/images/x/rootfs"}
    assert modeles.verifier_modele(base).identifiants == []
    assert modeles.verifier_modele(dict(base, identifiants=["root:12345"])).identifiants == ["root:12345"]
    for mauvais in ("root:1", ["pasdedeuxpoints"], [3], ["a:b\nc"]):
        with pytest.raises(ValueError):
            modeles.verifier_modele(dict(base, identifiants=mauvais))
