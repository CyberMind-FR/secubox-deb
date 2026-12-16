# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4783 — gk2 : 322 copies haproxy-routes.json.avant-relais-*. On exécute le Python RÉEL de routes_ecrire :
table inchangée = ni écriture ni copie ; sinon une copie, et 5 au plus."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "sbin" / "secubox-relais-maillage"


def _python_routes_ecrire() -> str:
    texte = SCRIPT.read_text()
    m = re.search(r"routes_ecrire\(\) \{.*?<<'PY'\n(.*?)\nPY\n", texte, re.S)
    assert m, "routes_ecrire introuvable"
    return m.group(1)


def _ecrire(chemin, *args):
    subprocess.run([sys.executable, "-c", _python_routes_ecrire(), str(chemin), *args], check=True)


def _copies(chemin):
    return sorted(chemin.parent.glob(chemin.name + ".avant-relais-*"))


def test_inchangee_ni_ecriture_ni_copie(tmp_path):
    routes = tmp_path / "haproxy-routes.json"
    routes.write_text(json.dumps({"a.gk1": ["10.10.0.8", 80]}))
    mtime = routes.stat().st_mtime_ns
    _ecrire(routes, "a.gk1", "10.10.0.8", "80")
    _ecrire(routes, "absent.gk1")          # retrait d'un nom absent : inchangée aussi
    assert _copies(routes) == []
    assert routes.stat().st_mtime_ns == mtime


def test_changement_copie_et_cinq_au_plus(tmp_path):
    routes = tmp_path / "haproxy-routes.json"
    routes.write_text("{}")
    for i in range(8):
        vieux = tmp_path / f"haproxy-routes.json.avant-relais-{1000 + i}"
        vieux.write_text("{}")
        os.utime(vieux, (1000 + i, 1000 + i))
    _ecrire(routes, "b.gk1", "10.10.0.8", "443")
    assert json.loads(routes.read_text()) == {"b.gk1": ["10.10.0.8", 443]}
    copies = _copies(routes)
    assert len(copies) == 5
    assert not (tmp_path / "haproxy-routes.json.avant-relais-1000").exists()
