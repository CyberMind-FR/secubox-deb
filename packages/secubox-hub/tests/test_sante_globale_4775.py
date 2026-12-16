# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4775 — la santé vaut 100 % quand tout va bien.

Constat gk2 16/12 : 346 modules sains, disque 79 %, le dashboard affichait 80 %
(`100 - max(cpu, mém, disque)/2` moyenné avec les modules)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
apercu = importlib.import_module("apercu")


def test_tout_va_bien_vaut_100():
    # Relevé réel de gk2 : CPU 64, mémoire 77, disque 79, tous les modules sains.
    assert apercu.sante_globale(100, 64, 77.3, 79.1) == {"overall": 100, "module_health": 100, "resource_health": 100}


def test_ressource_saturee_penalise():
    s = apercu.sante_globale(100, 10, 20, 100)
    assert s["resource_health"] == 0 and s["overall"] == 0


def test_penalite_progressive_au_dela_du_seuil():
    s = apercu.sante_globale(100, 10, 20, 95)
    assert 0 < s["resource_health"] < 100
    assert s["overall"] == s["resource_health"]


def test_global_suit_le_plus_faible():
    assert apercu.sante_globale(90, 10, 10, 10)["overall"] == 90


def test_mesure_absente_jamais_inventee():
    s = apercu.sante_globale(90, None, None, None)
    assert s["resource_health"] is None and s["overall"] == 90
    assert apercu.sante_globale(100, None, None, 100)["overall"] == 0


def test_pic_cpu_ne_fait_pas_chuter_la_sante():
    # gk2 16/12 juste après le redémarrage de l'agrégateur : CPU 99 % un instant, score tombé à 5 %.
    assert apercu.sante_globale(100, 99.5, 77, 79)["overall"] == 100
