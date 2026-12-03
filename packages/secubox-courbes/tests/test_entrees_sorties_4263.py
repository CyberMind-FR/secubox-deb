# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4263 — entrées/sorties dans les Courbes : occupation, débit et IOPS par disque entier, pression PSI, processus bloqués (état D)."""
from pathlib import Path

from secubox_courbes import serie

RACINE = Path(__file__).resolve().parents[1]


def _diskstats(ios_l, sect_l, ios_e, sect_e, ms):
    lignes = [
        f" 179 0 mmcblk0 {ios_l} 0 {sect_l} 0 {ios_e} 0 {sect_e} 0 0 {ms} 0",
        f" 179 1 mmcblk0p1 {ios_l} 0 {sect_l} 0 {ios_e} 0 {sect_e} 0 0 {ms} 0",
        " 179 8 mmcblk0boot0 1 0 1 0 0 0 0 0 0 1 0",
        "   8 0 sda 10 0 80 0 0 0 0 0 0 5 0",
        "   8 1 sda1 10 0 80 0 0 0 0 0 0 5 0",
        "   7 0 loop0 99 0 99 0 0 0 0 0 0 99 0",
        " 259 0 nvme0n1 1 0 8 0 0 0 0 0 0 1 0",
        " 259 1 nvme0n1p1 1 0 8 0 0 0 0 0 0 1 0",
    ]
    return "\n".join(lignes) + "\n"


def _proc(tmp_path, nom, disk, psi_io, bloques):
    p = tmp_path / nom
    (p / "pressure").mkdir(parents=True)
    (p / "stat").write_text("cpu  1 0 1 8 1 0 0 0 0 0\nprocs_running 2\nprocs_blocked %d\n" % bloques)
    (p / "diskstats").write_text(disk)
    (p / "pressure" / "io").write_text(f"some avg10=1.00 avg60=1.00 avg300=1.00 total={psi_io[0]}\nfull avg10=0.50 avg60=0.50 avg300=0.50 total={psi_io[1]}\n")
    (p / "pressure" / "cpu").write_text("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    (p / "pressure" / "memory").write_text("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    return p


def test_disques_entiers_seulement():
    d = serie._disques_entiers(_diskstats(1, 2, 3, 4, 5))
    assert sorted(d) == ["mmcblk0", "nvme0n1", "sda"], "ni partitions, ni boot0, ni loop"
    assert d["mmcblk0"] == [1, 2, 3, 4, 5]


def test_releve_et_derives(tmp_path):
    a = serie.releve(_proc(tmp_path, "a", _diskstats(100, 1000, 200, 4000, 1000), (0, 0), 1), racine=str(tmp_path), maintenant=1000.0)
    b = serie.releve(_proc(tmp_path, "b", _diskstats(160, 2200, 320, 10000, 49000), (6_000_000, 3_000_000), 4), racine=str(tmp_path), maintenant=1060.0)
    assert b["bloques"] == 4 and b["psi_io_some"] == 6_000_000
    d = serie._derives([a, b])[0]
    assert d["occ.mmcblk0"] == 80.0, "48 s occupés sur 60 s"
    assert d["rio.mmcblk0"] == 1.0 and d["wio.mmcblk0"] == 2.0
    assert d["lec.mmcblk0"] == 1200 * 512 / 60 and d["ecr.mmcblk0"] == 6000 * 512 / 60
    assert d["io_some"] == 10.0 and d["io_full"] == 5.0, "6 s bloquées sur 60 s = 10 %"
    assert d["bloques"] == 4


def test_compteur_remis_a_zero_donne_un_trou(tmp_path):
    a = serie.releve(_proc(tmp_path, "a", _diskstats(100, 1000, 200, 4000, 1000), (9, 9), 0), racine=str(tmp_path), maintenant=1000.0)
    b = serie.releve(_proc(tmp_path, "b", _diskstats(1, 1, 1, 1, 1), (1, 1), 0), racine=str(tmp_path), maintenant=1060.0)
    d = serie._derives([a, b])[0]
    assert "occ.mmcblk0" not in d and d["io_some"] is None


def test_vue_expose_les_series_par_disque(tmp_path):
    f = tmp_path / "s.jsonl"
    for i, (ms, t) in enumerate(((0, 1000.0), (30000, 1060.0), (60000, 1120.0))):
        serie.ajoute(serie.releve(_proc(tmp_path, f"p{i}", _diskstats(0, 0, 0, 0, ms), (0, 0), 0), racine=str(tmp_path), maintenant=t), f, maintenant=t)
    v = serie.vue(180, points=3, chemin=f, maintenant=1130.0)
    assert "occ.mmcblk0" in v["series"] and "io_some" in v["series"] and "bloques" in v["series"]
    assert 50.0 in v["series"]["occ.mmcblk0"]


def test_page_affiche_les_courbes_es():
    h = (RACINE / "www/grafana/index.html").read_text(encoding="utf-8")
    for cle in ("'occ.'", "'lec.'", "'rio.'", "io_some", "io_full", "cpu_some", "mem_some", "bloques"):
        assert cle in h, cle
