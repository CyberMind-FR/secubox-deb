# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""#4269 : AIDE retiré du paquet (décision du propriétaire, suite #4223) ; migration sans apt dans le postinst."""
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def lire(rel):
    return (RACINE / rel).read_text(encoding="utf-8")


def test_aide_ni_recommande_ni_dependance():
    control = lire("debian/control")
    assert not re.search(r"^\s*(Recommends|Depends|Suggests):[^\n]*\baide\b", control, re.M)
    assert not re.search(r"^\s+aide(-common)?\s*,?\s*$", control, re.M)


def test_unites_aide_retirees():
    assert not (RACINE / "systemd/secubox-aide-init.service").exists()
    assert not (RACINE / "systemd/dailyaidecheck-secubox.conf").exists()
    assert "aide" not in lire("debian/rules").lower().replace("aider", "")


def test_postinst_arrete_aide_sans_apt():
    p = lire("debian/postinst")
    assert "systemctl disable --now dailyaidecheck.timer" in p
    assert "secubox-aide-init.service" in p and "start --no-block secubox-aide-init" not in p
    code = "\n".join(l for l in p.splitlines() if not l.lstrip().startswith("#"))
    assert not re.search(r"\bapt(-get)?\s", code)
