# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4188 : contrôle « dpi » (nDPId, nDPIsrvd, sbxdpi) ; absent = sans objet."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api import checks  # noqa: E402


def test_enregistre():
    assert checks.REGISTRY["dpi"] is checks.check_dpi


def test_absent_sans_objet(monkeypatch):
    monkeypatch.setattr(checks.Path, "exists", lambda self: False)
    assert checks.check_dpi() == (True, {"present": False, "skipped": True})


def test_une_unite_arretee_echoue(monkeypatch):
    monkeypatch.setattr(checks.Path, "exists", lambda self: True)
    monkeypatch.setattr(checks, "_systemd_active", lambda u: u != "secubox-ndpisrvd")
    ok, d = checks.check_dpi()
    assert ok is False and d["unites"]["secubox-ndpisrvd"] is False
