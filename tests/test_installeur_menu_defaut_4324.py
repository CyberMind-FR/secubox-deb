# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""Installeur amd64 : « SecuBox Install » est l'entrée GRUB par défaut, « SecuBox Live » la seconde (#4324)."""
import re
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / "image/build-installer-iso.sh").read_text(encoding="utf-8")


def _menu_complet():
    debut = SCRIPT.index("# Full menu with install options")
    return SCRIPT[debut:SCRIPT.index("# Live-only menu", debut)]


def test_install_par_defaut_puis_live():
    menu = _menu_complet()
    assert "set default=0" in menu and "set timeout=10" in menu
    entrees = re.findall(r'menuentry "([^"]+)"', menu)
    assert entrees[0].startswith("SecuBox Install")
    assert entrees[1] == "SecuBox Live"


def test_entree_install_garde_la_cible_sans_intervention():
    menu = _menu_complet()
    premiere = menu[menu.index("menuentry"):menu.index("}", menu.index("menuentry"))]
    assert "systemd.unit=secubox-installer.target" in premiere
    assert "secubox.effacer" not in premiere  # jamais d'effacement d'un disque utilisé par défaut (#3529)
