# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4757 — module chargé depuis sbin/, état et audit sous tmp_path."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
SCRIPT = Path(__file__).resolve().parent.parent / "sbin" / "secubox-sites-miroir"


@pytest.fixture
def sm(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_CONF", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_JOURNAL", str(tmp_path / "acces.log"))
    (tmp_path / "audit.log").write_text("")
    loader = importlib.machinery.SourceFileLoader("sites_miroir", str(SCRIPT))
    spec = importlib.util.spec_from_loader("sites_miroir", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    os.makedirs(mod.ETAT_DIR)
    return mod
