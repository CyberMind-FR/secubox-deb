# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4315 : écriture durable des fichiers du premier pas."""
import pytest

from premier_pas import durable


def test_garde_mode_et_contenu(tmp_path):
    p = tmp_path / "secubox.conf"
    p.write_text("ancien\n")
    p.chmod(0o640)
    durable.ecrire(p, "nouveau\n")
    assert p.read_text() == "nouveau\n" and (p.stat().st_mode & 0o777) == 0o640


def test_coupure_avant_renommage_garde_l_ancien(tmp_path, monkeypatch):
    p = tmp_path / "secubox.conf"
    p.write_text("ancien\n")
    monkeypatch.setattr(durable.os, "replace", lambda *_a: (_ for _ in ()).throw(OSError("coupure")))
    with pytest.raises(OSError):
        durable.ecrire(p, "nouveau\n")
    assert p.read_text() == "ancien\n" and not list(tmp_path.glob("*.tmp"))
