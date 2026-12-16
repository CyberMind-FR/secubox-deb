# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4775 — score de santé système : une unité absente ou masquée n'est pas une panne.

Constat gk2 16/12 : 78 % avec secubox-hub (servi par l'agrégateur), secubox-mediaflow (absente)
et dnsmasq (masqué) comptés « inactifs »."""
import importlib.util
import sys
from pathlib import Path

import pytest

PAQUETS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PAQUETS.parent / "common"))


def charge_api():
    spec = importlib.util.spec_from_file_location("api_systeme_4775", PAQUETS / "secubox-system" / "api" / "main.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


API = charge_api()


def svc(nom, actif, enabled):
    return {"name": nom, "active": actif, "status": "active" if actif else "inactive", "enabled": enabled == "enabled",
            "unit_state": enabled}


def test_optionnelle_absente_hors_calcul():
    services = [svc("nginx", True, "enabled"), svc("secubox-qos", False, "not-found")]
    assert API._health_score(services) == 100


def test_optionnelle_masquee_compte_en_panne():
    assert API._health_score([svc("nginx", True, "enabled"), svc("secubox-qos", False, "masked")]) == 50


@pytest.mark.parametrize("etat", ["masked", "masked-runtime", "not-found"])
def test_critique_masquee_ou_absente_reste_une_panne(etat):
    services = [svc("nginx", True, "enabled"), svc("nftables", False, etat)]
    assert API._health_score(services) == 50
    assert API._panne(services[1]).startswith("nftables (")


def test_sortis_de_la_liste():
    assert "dnsmasq" not in API.SECUBOX_SERVICES and "secubox-mediaflow" not in API.SECUBOX_SERVICES


def test_vraie_panne_compte():
    services = [svc("nginx", True, "enabled"), svc("nftables", False, "enabled")]
    assert API._health_score(services) == 50


def test_hub_remplace_par_agregateur():
    assert "secubox-hub" not in API.SECUBOX_SERVICES
    assert "secubox-aggregator" in API.SECUBOX_SERVICES
