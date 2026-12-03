# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4264 : la collecte ne balaie plus toute la base à chaque relevé (index, purge horaire)."""
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_collecte_3605 import T0, _collecte, lieux  # noqa: E402,F401
from secubox_status import historique  # noqa: E402


def _plan(cx, sql, args):
    return " ".join(r[-1] for r in cx.execute("EXPLAIN QUERY PLAN " + sql, args))


def test_purge_et_disponibilite_passent_par_un_index(lieux):  # noqa: F811
    tmp, _ = lieux
    _collecte(lieux)
    cx = historique.ouvrir(tmp / "etat" / "status.db")
    assert "services_collecte" in _plan(cx, "DELETE FROM services WHERE collected_at < ?", ("x",))
    assert "snapshots_collecte" in _plan(cx, "DELETE FROM snapshots WHERE collected_at < ?", ("x",))
    p = _plan(cx, "SELECT SUM(overall = 'operational') FROM snapshots WHERE node_id = ? AND collected_at >= ?", ("g", "x"))
    assert "COVERING INDEX snapshots_etat" in p
    cx.close()


def test_purge_au_plus_une_fois_l_heure(lieux, monkeypatch):  # noqa: F811
    appels = []
    vrai = historique.purger
    monkeypatch.setattr(historique, "purger", lambda *a, **k: (appels.append(1), vrai(*a, **k)))
    _collecte(lieux)
    _collecte(lieux, T0 + timedelta(minutes=1))
    assert len(appels) == 1
    _collecte(lieux, T0 + timedelta(minutes=62))
    assert len(appels) == 2


def test_purge_toujours_correcte(lieux):  # noqa: F811
    tmp, cfg = lieux
    cfg["history"]["retention_days"] = 1
    _collecte(lieux)
    _collecte(lieux, T0 + timedelta(days=2))
    cx = historique.ouvrir(tmp / "etat" / "status.db")
    assert cx.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 1
    assert cx.execute("SELECT COUNT(*) FROM services WHERE collected_at < ?", ((T0 + timedelta(days=1)).isoformat(),)).fetchone()[0] == 0
    cx.close()
