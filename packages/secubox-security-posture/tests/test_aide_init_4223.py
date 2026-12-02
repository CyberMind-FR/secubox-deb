# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""#4223 : dailyaidecheck sauté (pas en échec) tant que la base AIDE manque ; initialisation unique en arrière-plan."""
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def lire(rel):
    return (RACINE / rel).read_text(encoding="utf-8")


def test_verification_quotidienne_sautee_sans_base_et_demande_l_init():
    d = lire("systemd/dailyaidecheck-secubox.conf")
    assert "ConditionPathExists=/var/lib/aide/aide.db" in d and "Wants=secubox-aide-init.service" in d


def test_init_unique_sans_delai_et_basse_priorite():
    u = lire("systemd/secubox-aide-init.service")
    assert "ConditionPathExists=!/var/lib/aide/aide.db" in u
    assert "TimeoutStartSec=infinity" in u and "Nice=19" in u


def test_postinst_ne_bloque_jamais_dpkg():
    p = lire("debian/postinst")
    assert "systemctl start --no-block secubox-aide-init.service" in p
    r = lire("debian/rules")
    assert "dailyaidecheck.service.d/secubox-base.conf" in r and "secubox-aide-init.service" in r
