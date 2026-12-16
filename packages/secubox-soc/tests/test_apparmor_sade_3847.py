# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#3847 — l'exécuteur SADE a un profil AppArmor, livré en complain, attaché à l'unité et installé par le paquet."""
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
PROFIL = (RACINE / "apparmor" / "secubox-soc-sade-auto").read_text()


def test_profil_complain_et_secrets_interdits():
    assert "profile secubox-soc-sade-auto flags=(complain)" in PROFIL
    assert "deny /etc/secubox/secrets/** rwklx," in PROFIL
    regles = [l.strip() for l in PROFIL.splitlines() if l.strip() and not l.strip().startswith("#")]
    assert not any(r.startswith("/etc/secubox/**") for r in regles)
    assert "/usr/bin/sudo Ux," in PROFIL


def test_chemins_de_l_executeur_couverts():
    for chemin in ("/var/lib/secubox/soc/defense.db rwk", "/run/secubox/sade-mode.json r",
                   "/var/lib/secubox/p2p/wg_mesh.json r", "/var/log/secubox/audit.log w"):
        assert chemin in PROFIL, chemin


def test_unite_rules_postinst():
    assert "AppArmorProfile=-secubox-soc-sade-auto" in (RACINE / "debian" / "secubox-soc-sade-auto.service").read_text()
    assert "etc/apparmor.d/secubox-soc-sade-auto" in (RACINE / "debian" / "rules").read_text()
    assert "apparmor_parser -r /etc/apparmor.d/secubox-soc-sade-auto" in (RACINE / "debian" / "postinst").read_text()
