# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4292 : un seul systemctl show, sur les seules unités non actives."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import main  # noqa: E402

BRUT = ("secubox-hub.service loaded active running Hub\n"
        "secubox-tache.service loaded inactive dead Tache\n"
        "secubox-panne.service loaded failed failed Panne\n"
        "secubox-x.timer loaded active waiting X\n")


def test_noms_non_actifs():
    assert main.noms_non_actifs(BRUT) == ["tache", "panne"]


def test_un_seul_show(monkeypatch):
    appels = []

    def faux_run(args, **kw):
        appels.append(args)
        out = ""
        if args[:2] == ["systemctl", "show"]:
            out = ("Id=secubox-tache.service\nType=oneshot\nActiveState=inactive\nLoadState=loaded\nResult=success\n\n"
                   "Id=secubox-panne.service\nType=simple\nActiveState=failed\nLoadState=loaded\nResult=exit-code\n")
        return subprocess.CompletedProcess(args, 0, out, "")
    monkeypatch.setattr(main.subprocess, "run", faux_run)
    monkeypatch.setattr(main, "_load_sleepable_modules", lambda: set())
    main._au_repos["ts"] = 0
    main._cache["units_brut"] = BRUT
    main._cache["units_ts"] = __import__("time").time()
    repos, _ = main._unites_au_repos_cache()
    shows = [a for a in appels if a[:2] == ["systemctl", "show"]]
    assert len(shows) == 1
    assert "secubox-hub.service" not in shows[0]
    assert repos == frozenset({"tache"})
