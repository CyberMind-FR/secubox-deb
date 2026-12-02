# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4199 : /packages ne compte installés que les paquets dpkg ii/hi ; rc/it… à part ; boutons aurore boréale."""
import sys
from pathlib import Path
from types import SimpleNamespace

PAQUETS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PAQUETS.parent / "common"))
PAGE = (PAQUETS / "secubox-system" / "www" / "system" / "index.html").read_text(encoding="utf-8")


def charge_api():
    import importlib.util
    spec = importlib.util.spec_from_file_location("api_systeme_4199", PAQUETS / "secubox-system" / "api" / "main.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


SORTIE = ("ii \tsecubox-ad-guard\t1.33.11-1~trixie1\n" "it \tsecubox-kiosk\t1.2.4-1~trixie1\n"
          "rc \tsecubox-ancien\t0.1.0-1\n" "un \tsecubox-jamais\t\n" "hi \tsecubox-tenu\t2.0.0-1\n")


def test_etats_dpkg(monkeypatch):
    m = charge_api()
    monkeypatch.setattr(m.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=SORTIE, returncode=0, stderr=""))
    r = m.packages()
    assert [p["name"] for p in r["packages"]] == ["secubox-ad-guard", "secubox-tenu"]
    assert {p["name"]: p["etat"] for p in r["autres"]} == {"secubox-kiosk": "it", "secubox-ancien": "rc"}


def test_page_marque_les_mises_a_jour_et_boutons_aurore():
    assert "MAJ = new Set(r.data.packages" in PAGE and "↑ mise à jour" in PAGE and "hors service" in PAGE
    assert "@keyframes aurore" in PAGE and "prefers-reduced-motion:reduce){.btn" in PAGE
