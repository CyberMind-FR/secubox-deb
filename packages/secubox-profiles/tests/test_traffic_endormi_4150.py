# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4150 — traffic dort par défaut : son API est servie par l'agrégateur, l'unité autonome secubox-traffic n'a pas à rester active."""
import subprocess
import tomllib
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]


def test_politique_traffic_on_demand():
    assert tomllib.loads((PKG / "policy" / "lifecycle-defaults.toml").read_text())["lifecycle"]["traffic"] == "on-demand"


def _migre(d):
    script = (PKG / "debian" / "postinst").read_text()
    debut = script.index("# --- migration traffic on-demand (#4150)")
    bloc = script[debut:script.index("# --- fin migration traffic", debut)]
    subprocess.run(["sh", "-c", f'MODULES_D="{d}"\n{bloc}'], check=True)


def test_postinst_migre_le_manifeste_sans_lifecycle(tmp_path):
    (tmp_path / "traffic.toml").write_text('id = "traffic"\nunits = ["secubox-traffic.service"]\n')
    _migre(tmp_path)
    m = tomllib.loads((tmp_path / "traffic.toml").read_text())
    assert m["lifecycle"] == "on-demand" and m["wake_class"] == "normal"
    _migre(tmp_path)                                                       # idempotent : pas de doublon
    assert (tmp_path / "traffic.toml").read_text().count("lifecycle") == 1


def test_postinst_respecte_un_choix_explicite(tmp_path):
    (tmp_path / "traffic.toml").write_text('id = "traffic"\nlifecycle = "always-on"\nwake_class = "urgent"\n')
    _migre(tmp_path)
    assert tomllib.loads((tmp_path / "traffic.toml").read_text())["lifecycle"] == "always-on"


def test_postinst_sans_manifeste_ne_cree_rien(tmp_path):
    _migre(tmp_path)
    assert not (tmp_path / "traffic.toml").exists()
