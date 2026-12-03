# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4258 — publish dort par défaut : son API est servie par l'agrégateur, l'unité autonome secubox-publish (publish.sock) n'a aucun consommateur."""
import subprocess
import tomllib
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]


def test_politique_publish_on_demand():
    assert tomllib.loads((PKG / "policy" / "lifecycle-defaults.toml").read_text())["lifecycle"]["publish"] == "on-demand"


def _migre(d):
    script = (PKG / "debian" / "postinst").read_text()
    debut = script.index("# --- migration publish on-demand (#4258)")
    bloc = script[debut:script.index("# --- fin migration publish", debut)]
    subprocess.run(["sh", "-c", f'MODULES_D="{d}"\n{bloc}'], check=True)


def test_postinst_migre_le_manifeste_sans_lifecycle(tmp_path):
    (tmp_path / "publish.toml").write_text('id = "publish"\nunits = ["secubox-publish.service"]\n')
    _migre(tmp_path)
    m = tomllib.loads((tmp_path / "publish.toml").read_text())
    assert m["lifecycle"] == "on-demand" and m["wake_class"] == "normal"
    _migre(tmp_path)                                                       # idempotent : pas de doublon
    assert (tmp_path / "publish.toml").read_text().count("lifecycle") == 1


def test_postinst_respecte_un_choix_explicite(tmp_path):
    (tmp_path / "publish.toml").write_text('id = "publish"\nlifecycle = "always-on"\nwake_class = "urgent"\n')
    _migre(tmp_path)
    assert tomllib.loads((tmp_path / "publish.toml").read_text())["lifecycle"] == "always-on"


def test_postinst_sans_manifeste_ne_cree_rien(tmp_path):
    _migre(tmp_path)
    assert not (tmp_path / "publish.toml").exists()


def test_postinst_manifeste_sans_saut_de_ligne_final(tmp_path):
    (tmp_path / "publish.toml").write_text('id = "publish"\npriority  = 50')
    _migre(tmp_path)
    m = tomllib.loads((tmp_path / "publish.toml").read_text())
    assert m["priority"] == 50 and m["lifecycle"] == "on-demand"
