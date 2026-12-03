# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Box sans écran (ref #4278) : ni le kiosque ni plymouth ne doivent être tirés d'office (gk2, /boot plein le 02/12)."""
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[3]


def champ(control, paquet, nom):
    bloc = control.split(f"Package: {paquet}\n", 1)[1].split("\n\n", 1)[0]
    m = re.search(rf"^{nom}:(.*?)(?=^\S|\Z)", bloc, re.M | re.S)
    return m.group(1) if m else ""


def test_kiosque_plymouth_en_recommends_pas_en_depends():
    c = (RACINE / "packages/secubox-kiosk/debian/control").read_text()
    assert "secubox-plymouth" not in champ(c, "secubox-kiosk", "Depends")
    assert "secubox-plymouth" in champ(c, "secubox-kiosk", "Recommends")


def test_aucun_profil_ne_tire_le_kiosque_ni_plymouth():
    for f in (RACINE / "packages").glob("secubox-*/debian/control"):
        if f.parts[-3] in ("secubox-kiosk", "secubox-plymouth"):
            continue
        t = f.read_text()
        for p in re.findall(r"^Package: (\S+)$", t, re.M):
            for nom in ("Depends", "Pre-Depends", "Recommends"):
                v = champ(t, p, nom)
                assert not re.search(r"secubox-(kiosk|plymouth)\b", v), f"{p} {nom} tire kiosque/plymouth"


def test_images_installent_plymouth_explicitement():
    for s in ("build-rpi-usb.sh", "build-installer-iso.sh"):
        assert "secubox-plymouth" in (RACINE / "image" / s).read_text()
