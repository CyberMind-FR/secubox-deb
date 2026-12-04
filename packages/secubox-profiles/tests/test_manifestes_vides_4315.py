# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4315 : coupure au premier démarrage → manifestes de 0 octet."""
import os
import subprocess
from pathlib import Path

import pytest

from api import ecriture
from api.manifest import Manifest, load_all
from api.scan import to_toml, write_drafts

POSTINST = Path(__file__).resolve().parents[1] / "debian" / "postinst"


def _m(mid):
    return Manifest(id=mid, category="mesh", runtime="native", exposure="lan",
                    units=(f"secubox-{mid}.service",))


def test_fichier_vide_regenere(tmp_path):
    (tmp_path / "lyrion.toml").write_bytes(b"")
    ecrits = write_drafts([_m("lyrion")], tmp_path)
    assert ecrits == [tmp_path / "lyrion.toml"]
    assert 'id        = "lyrion"' in (tmp_path / "lyrion.toml").read_text()


def test_fichier_blancs_ou_toml_casse_regenere(tmp_path):
    (tmp_path / "a.toml").write_text("\n  \n")
    (tmp_path / "b.toml").write_bytes(b'id = "b\x00\x00')
    assert len(write_drafts([_m("a"), _m("b")], tmp_path)) == 2
    assert set(load_all(tmp_path)) == {"a", "b"}


def test_manifeste_corrige_a_la_main_reste(tmp_path):
    p = tmp_path / "lyrion.toml"
    p.write_text(to_toml(_m("lyrion")).replace('"lan"', '"public"'))
    assert write_drafts([_m("lyrion")], tmp_path) == []
    assert '"public"' in p.read_text()


def test_load_all_ignore_le_vide_et_le_dit(tmp_path, capsys):
    (tmp_path / "vide.toml").write_bytes(b"")
    (tmp_path / "lyrion.toml").write_text(to_toml(_m("lyrion")))
    assert list(load_all(tmp_path)) == ["lyrion"]
    assert "vide.toml" in capsys.readouterr().err


def test_ecriture_interrompue_laisse_l_ancien_contenu(tmp_path, monkeypatch):
    p = tmp_path / "x.toml"
    p.write_text("ancien\n")

    def coupure(*_a):
        raise OSError("coupure simulée")
    monkeypatch.setattr(ecriture.os, "replace", coupure)
    with pytest.raises(OSError):
        ecriture.ecrire_atomique(p, "nouveau\n")
    assert p.read_text() == "ancien\n"
    assert not list(tmp_path.glob("*.tmp"))  # pas de fichier temporaire orphelin


def test_ecriture_fsync_avant_renommage(tmp_path, monkeypatch):
    ordre = []
    vrai_fsync, vrai_replace = os.fsync, os.replace
    monkeypatch.setattr(ecriture.os, "fsync", lambda fd: (ordre.append("fsync"), vrai_fsync(fd)))
    monkeypatch.setattr(ecriture.os, "replace", lambda a, b: (ordre.append("replace"), vrai_replace(a, b)))
    ecriture.ecrire_atomique(tmp_path / "n.toml", "id = 1\n")
    assert ordre == ["fsync", "replace", "fsync"]  # données, renommage, répertoire
    assert oct((tmp_path / "n.toml").stat().st_mode & 0o777) == "0o644"


def test_postinst_supprime_les_manifestes_vides(tmp_path):
    d = tmp_path / "modules.d"
    d.mkdir()
    (d / "vide.toml").write_bytes(b"")
    (d / "blancs.toml").write_text("\n \n")
    (d / "plein.toml").write_text('id = "plein"\n')
    script = POSTINST.read_text()
    debut = script.index("# --- migration manifestes vides (#4315)")
    bloc = script[debut:script.index("# --- fin migration manifestes vides", debut)]
    r = subprocess.run(["sh", "-ec", f'MODULES_D="{d}"\n{bloc}'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "2 manifeste(s) vide(s)" in r.stdout
    assert sorted(f.name for f in d.iterdir()) == ["plein.toml"]


def test_postinst_ne_regenere_que_les_vides():
    script = POSTINST.read_text()
    assert 'scan --ids "$IDS_4315"' in script
    debut = script.index("# --- migration manifestes vides (#4315)")
    bloc = script[debut:script.index("# --- fin migration manifestes vides", debut)]
    assert 'IDS_4315="${IDS_4315:+$IDS_4315,}$(basename "$f" .toml)"' in bloc


def test_scan_ids_restreint(tmp_path, monkeypatch):
    from api import cli
    monkeypatch.setattr(cli, "_run", lambda argv, **k: (0, "secubox-a.service x\nsecubox-b.service x\n")
                        if argv[0] == "systemctl" else (0, ""))
    monkeypatch.setattr(cli, "_running_as_root", lambda: True)
    monkeypatch.setattr(cli, "_lxc_installe", lambda: False)
    monkeypatch.setattr(cli, "load_routes", lambda: set())
    monkeypatch.setattr(cli, "charger_politique", lambda: {})
    rc = cli.main(["--root", str(tmp_path), "scan", "--ids", "b"])
    assert rc == 0
    assert sorted(f.name for f in (tmp_path / "modules.d").iterdir()) == ["b.toml"]
