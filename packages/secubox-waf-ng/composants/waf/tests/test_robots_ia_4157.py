# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4157 — les lignes `ai_crawler` (traçage des IA) et `robots_contournement` (robots.txt lu puis ignoré) écrites par
sbxwaf sont de la vie privée, en observation : elles ne gonflent ni les compteurs de menaces, ni les couches des
dossiers par site, ni le caractère hostile d'une adresse. Adresses de test : documentation (RFC 5737)."""
import json
import sys
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    import geoip2  # noqa: F401
except ImportError:                                     # absent de l'environnement de test : un faux module suffit
    _g = types.ModuleType("geoip2")
    _g.database, _g.errors = types.ModuleType("geoip2.database"), types.ModuleType("geoip2.errors")
    _g.errors.AddressNotFoundError = type("AddressNotFoundError", (Exception,), {})
    sys.modules.update({"geoip2": _g, "geoip2.database": _g.database, "geoip2.errors": _g.errors})
from api import main as W  # noqa: E402
from api import dossiers as D  # noqa: E402
from api import indices_ip as I  # noqa: E402

IA = {"action": "ia", "category": "ai_crawler", "severity": "info", "tool": "claudebot", "client_ip": "203.0.113.5"}
CONTOURNEMENT = {"action": "detect", "category": "robots_contournement", "severity": "low", "client_ip": "203.0.113.6",
                 "traits": ["robots_lu:2026-12-01T10:00:00Z", "regle:Disallow: /"]}


def test_stats_ignorent_ia_et_contournement(tmp_path, monkeypatch):
    jour = time.strftime("%Y-%m-%d")
    lignes = [dict(IA, timestamp=jour + "T10:00:00"), dict(CONTOURNEMENT, timestamp=jour + "T10:00:01"),
              {"action": "banned", "category": "sqli", "severity": "critical", "timestamp": jour + "T10:00:02",
               "client_ip": "203.0.113.1"}]
    journal = tmp_path / "threats.log"
    journal.write_text("".join(json.dumps(x) + "\n" for x in lignes))
    monkeypatch.setattr(W, "THREATS_LOG", str(journal))
    monkeypatch.setattr(W, "STATS_DISK_CACHE", str(tmp_path / "cache.json"))
    s = W._get_threat_stats()
    assert s["total_threats"] == 1 and s["observed_threats"] == 0
    assert set(s["by_category"]) == {"sqli"}


def test_categories_hors_menace_partout():
    for cat in ("ai_crawler", "robots_contournement"):
        assert cat in W.CATEGORIES_HORS_MENACE and cat in D.HORS_MENACE and cat in I.CATEGORIES_NEUTRES
