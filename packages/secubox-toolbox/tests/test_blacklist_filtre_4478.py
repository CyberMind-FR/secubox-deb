# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4478 : garde-fous permanents de secubox-blacklist-sync (privé/réservé, largeur de préfixe, exclusions TOML)."""
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "blacklist_filtre", Path(__file__).resolve().parents[1] / "lib" / "blacklist_filtre.py")
bf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bf)


def _f(lignes, famille="v4", excl=None):
    return bf.filtrer(lignes, famille, bf.exclusions("/inexistant") if excl is None else excl)


def test_prive_et_reserve_ecartes():
    gardees, _ = _f(["192.168.0.0/16", "10.0.0.0/8", "127.0.0.1", "0.0.0.0/8", "224.0.0.0/4",
                     "100.64.0.0/10", "169.254.1.1", "203.0.113.0/24"])
    assert gardees == []
    gardees6, _ = _f(["fd00::/8", "fe80::1", "::1", "ff02::1"], "v6")
    assert gardees6 == []


def test_largeur_de_prefixe():
    gardees, _ = _f(["77.0.0.0/15", "77.2.0.0/16", "77.3.4.5"])
    assert "77.0.0.0/15" not in gardees and "77.2.0.0/16" in gardees and "77.3.4.5" in gardees
    gardees6, _ = _f(["2a00::/31", "2a02::/32"], "v6")
    assert gardees6 == ["2a02::/32"]


def test_exclusions_toml(tmp_path):
    conf = tmp_path / "bl.toml"
    conf.write_text('exclure = ["198.51.100.7/32", "31.0.0.0/24"]\n')
    excl = bf.exclusions(str(conf))
    gardees, _ = _f(["31.0.0.9", "82.67.100.75", "31.1.0.1"], excl=excl)
    assert gardees == ["31.1.0.1"]  # TOML appliqué ET adresse par défaut toujours exclue


def test_conf_absente_garde_les_defauts():
    excl = bf.exclusions("/inexistant")
    assert {str(e) for e in excl} >= {"192.168.1.0/24", "10.10.0.0/24", "192.168.42.0/24", "82.67.100.75/32"}


def test_fusion_ne_depasse_pas_le_prefixe_minimal():
    gardees, _ = _f(["77.2.0.0/16", "77.3.0.0/16"])
    assert gardees == ["77.2.0.0/16", "77.3.0.0/16"]
