# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4290 : la passe de fond ne relit l'ensemble nft des bans qu'une fois par WAF_BANS_PERIODE ; un geste (cache vidé)
force la relecture."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.test_gestes_ia_3716 import _importer_waf  # noqa: E402

m = _importer_waf()


def test_bans_relus_selon_la_periode(monkeypatch):
    appels = []
    monkeypatch.setattr(m, "_get_bans", lambda: appels.append(1) or [{"ip": "203.0.113.%d" % len(appels)}])
    monkeypatch.setattr(m, "_get_threat_stats", lambda: {})
    monkeypatch.setattr(m, "_decorate_dashboard_stats", lambda d: d)
    monkeypatch.setattr(m, "_read_alerts_raw", lambda: [])
    monkeypatch.setattr(m, "_protected_vhost_count", lambda: 0)
    monkeypatch.setattr(m._tampon, "ecrire", lambda *a, **k: False)
    with m._warm_lock:
        m._warm["bans"], m._warm["bans_lus"] = None, 0.0
    m._refresh_warm_caches()
    m._refresh_warm_caches()
    assert len(appels) == 1                         # second tour : relevé frais réutilisé
    with m._warm_lock:
        m._warm["bans"] = None                      # geste : ban/unban
    m._refresh_warm_caches()
    assert len(appels) == 2
    with m._warm_lock:
        m._warm["bans_lus"] = time.time() - m.WAF_BANS_PERIODE - 1
    m._refresh_warm_caches()
    assert len(appels) == 3
