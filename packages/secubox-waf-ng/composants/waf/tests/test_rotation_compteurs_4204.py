# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4204 : à la rotation du journal (fichier qui rétrécit), TOUS les compteurs repartent de zéro, par_origine compris."""
import json
import time

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_robots_ia_4157 import W  # noqa: E402  (faux geoip2 + import de l'API)


def _ligne(i, jour):
    return {"action": "banned", "category": "sqli", "severity": "critical", "timestamp": f"{jour}T10:00:{i % 60:02d}",
            "client_ip": f"203.0.113.{i % 200 + 1}", "origine": "waf", "type": "http"}


def test_rotation_remet_par_origine_a_zero(tmp_path, monkeypatch):
    jour = time.strftime("%Y-%m-%d")
    journal = tmp_path / "threats.log"
    monkeypatch.setattr(W, "THREATS_LOG", str(journal))
    monkeypatch.setattr(W, "STATS_DISK_CACHE", str(tmp_path / "cache.json"))
    journal.write_text("".join(json.dumps(_ligne(i, jour)) + "\n" for i in range(50)))
    avant = W._get_threat_stats()
    journal.write_text("".join(json.dumps(_ligne(i, jour)) + "\n" for i in range(3)))   # rotation : plus court
    apres = W._get_threat_stats()
    assert avant["total_threats"] == 50 and apres["total_threats"] == 3
    assert sum(apres.get("par_origine", {}).values()) <= 3, apres.get("par_origine")
