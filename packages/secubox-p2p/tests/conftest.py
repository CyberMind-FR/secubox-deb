# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Ensures `from api import mesh` resolves from the package root during tests.
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))


import pytest  # noqa: E402

# #4562 : routes « directement reliées » factices couvrant tous les réseaux privés (10/8, 172.16/12, 192.168/16), pour
# que les tests de jonction existants ne dépendent pas des routes de la machine de test (comportement LAN d'avant).
_ROUTES_PRIVEES = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                   "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n"
                   "eth0\t000010AC\t00000000\t0001\t0\t0\t0\t0000F0FF\t0\t0\t0\n"
                   "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")


@pytest.fixture(autouse=True)
def _routes_factices(tmp_path_factory, monkeypatch):
    chemin = tmp_path_factory.mktemp("routes") / "routes-privees"      # hors tmp_path : les tests qui le listent
    chemin.write_text(_ROUTES_PRIVEES)
    monkeypatch.setenv("SBX_P2P_ROUTES", str(chemin))
