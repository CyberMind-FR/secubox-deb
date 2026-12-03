# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4290 : _serie rend la même série qu'avant (filtre sur tous les vhosts), en accès direct pour un vhost."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "api"))
from entree_sortie import EntreeSortie  # noqa: E402


def _reference(table, vhost, cle):
    return {k: sum(c.get(cle, 0) for v, c in par.items() if vhost is None or v == vhost) for k, par in table.items()}


def test_serie_identique_a_la_reference():
    table = {h: {f"v{i}.example": {"e": h * i, "b": i, **({"x4": 1} if i % 3 == 0 else {})} for i in range(h % 7)}
             for h in range(100, 400)}
    for vhost in (None, "v0.example", "v2.example", "v5.example", "absent.example"):
        for cle in ("e", "b", "x4", "inconnue"):
            assert EntreeSortie._serie(table, vhost, cle) == _reference(table, vhost, cle)


def _ref_somme(table, vhost, a, b):
    tot = {}
    for k in range(a, b):
        for v, c in table.get(k, {}).items():
            if vhost is None or v == vhost:
                for cle, n in c.items():
                    tot[cle] = tot.get(cle, 0) + n
    return tot


def test_somme_identique_a_la_reference():
    table = {h: {f"v{i}.example": {"e": h * i, "b": i} for i in range(h % 5)} for h in range(10, 60)}
    for vhost in (None, "v1.example", "v4.example", "absent.example"):
        for a, b in ((0, 100), (20, 21), (30, 45)):
            assert EntreeSortie._somme(table, vhost, a, b) == _ref_somme(table, vhost, a, b)
