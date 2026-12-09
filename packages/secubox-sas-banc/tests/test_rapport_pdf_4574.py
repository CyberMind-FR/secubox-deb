# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# Tests 0.10.0 (#4574) : aperçus, alerte, archive complète (jamais de binaire en clair), rapport PDF (aucune IP hors
# puits), intégration au passage (faux banc).
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(Path(__file__).parent))
import fixture_rapport_pdf as fx  # noqa: E402
from sas_banc import alerte, apercu, rapport, zipae  # noqa: E402
from test_passage import banc  # noqa: E402,F401 — fixture du faux banc

DEJAVU = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
IP = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")


def _elf64(interp: bool, chaines: bytes = b"") -> bytes:
    """ELF64 aarch64 petit-boutiste minimal, une entrée de programme (PT_INTERP=3 ou PT_LOAD=1)."""
    tete = bytearray(64)
    tete[:6] = b"\x7fELF\x02\x01"
    tete[18:20] = (183).to_bytes(2, "little")
    tete[32:40] = (64).to_bytes(8, "little")      # e_phoff
    tete[54:56] = (56).to_bytes(2, "little")      # e_phentsize
    tete[56:58] = (1).to_bytes(2, "little")       # e_phnum
    ph = bytearray(56)
    ph[:4] = (3 if interp else 1).to_bytes(4, "little")
    return bytes(tete + ph) + chaines


# ---------------------------------------------------------------- aperçus

def test_apercu_texte_borne_et_masque():
    b = ("\n".join(f"ligne {i} vers 198.51.100.{i} et le puits 10.101.0.1" for i in range(20)) + "x" * 300).encode()
    a = apercu.apercu("/tmp/.bot_debug.log", b)
    assert a["genre"] == "texte" and a["taille"] == len(b) and len(a["lignes"]) == 6
    assert all(len(x) <= 120 for x in a["lignes"])
    assert "198.51.100" not in json.dumps(a) and "10.101.0.1" in a["lignes"][0]


def test_apercu_elf_statique_et_dynamique():
    s = apercu.apercu("/lib/systemd/systemd-journald",
                      _elf64(False, b"\x00/proc/self/exe\x00/etc/machine-id\x00court\x00systemd-journald.log\x00"))
    assert s["genre"] == "elf"
    assert s["lignes"][0].startswith("ELF 64 bits, petit-boutiste, aarch64 (e_machine 183)")
    assert "statiquement" in s["lignes"][1]
    assert "/proc/self/exe" in s["lignes"][2] and "/etc/machine-id" in s["lignes"][2] and "court" not in s["lignes"][2]
    assert "dynamiquement" in apercu.apercu("x", _elf64(True))["lignes"][1]
    assert apercu.apercu("x", b"\x7fELF\x09")["lignes"] == ["ELF tronqué ou en-tête illisible"]


def test_apercu_binaire_hex():
    a = apercu.apercu("c2/001-10.101.0.1_38.bin", bytes(range(200, 232)))
    assert a["genre"] == "binaire" and a["lignes"] == [bytes(range(200, 216)).hex(" "), "aucun texte lisible"]


# ---------------------------------------------------------------- alerte

def test_alerte_niveaux():
    assert alerte.niveau({}) == (None, [])
    niv, raisons = alerte.niveau(fx.rapport())
    assert niv == "rouge" and raisons[0].startswith("persistance : /lib/systemd/systemd-journald")
    assert any("T1036.005" in x for x in raisons) and any("C2 contacté" in x for x in raisons)
    assert any("signature C2 inconnue" in x for x in raisons) and any("score anti-analyse 25" in x for x in raisons)
    amb = {"analyse": {"inconnues": [{"proto": "tcp", "port": 38, "signature": "hex:00"}]}}
    assert alerte.niveau(amb)[0] == "ambre"
    assert alerte.niveau({"anti_analyse": {"score": 0}})[0] is None
    # C2 vu sans aucune exécution : pas rouge
    assert alerte.niveau({"c2": [{"proto": "tcp", "port": 1}], "executions": [], "code_sortie": None})[0] is None


def test_alerte_score_bot_debug():
    t = "[antire] tracer_pid: +0\n[antire] parent_debugger: false\n[antire] network_blackhole: +15\n" \
        "[antire] pid_density: +10\n[antire] FINAL SCORE: 25\n"
    assert alerte.score_antianalyse(t) == (25, [("tracer_pid", 0), ("network_blackhole", 15), ("pid_density", 10)])
    assert alerte.score_antianalyse("rien") == (None, [])


def test_alerte_une_par_empreinte_et_bornee(tmp_path, monkeypatch):
    j = tmp_path / "alertes.jsonl"
    r = fx.rapport()
    a = alerte.noter(j, r, "2026-12-09T05:47:10Z")
    assert a["niveau"] == "rouge" and a["empreinte"] == r["sha256"] and a["passage"] == fx.ID
    assert alerte.noter(j, dict(r, id="20261209060000-00000000"), "t") is None   # même empreinte : jamais répétée
    monkeypatch.setattr(alerte, "LIGNES_MAX", 3)
    for i in range(5):
        alerte.noter(j, dict(r, sha256=f"{i:064x}"), "t")
    lignes = alerte.lire(j, 0)
    assert len(lignes) == 3 and lignes[-1]["empreinte"] == f"{4:064x}"
    assert alerte.noter(j, {"sha256": "a" * 64}, "t") is None   # aucun niveau
    sess = dict(r, rejeu={"session": "s-1"})
    assert alerte.noter(j, sess, "t")["empreinte"] == "session:s-1"


# ---------------------------------------------------------------- archive

def test_archive_complete_sans_binaire_en_clair(tmp_path):
    d = tmp_path / fx.ID
    for sous in ("charges", "relances", "c2", "echantillon", "catalogue"):
        (d / sous).mkdir(parents=True)
    r = fx.rapport()
    r.update(fichiers=[], persistance=[], strace=None, pcap=False, couche_haute_tronquee=False)
    (d / "rapport.json").write_text(json.dumps(r))
    elf = b"\x7fELF\x02\x01" + b"\x00" * 60
    (d / "echantillon" / f"{r['sha256']}.zip").write_bytes(zipae.ecrire([(r["sha256"], elf)]))
    (d / "catalogue" / "pkgd.arm7").write_bytes(elf + b"catalogue")
    (d / "catalogue" / "..x").write_bytes(elf)
    (d / "c2" / "001-10.101.0.1_38.bin").write_bytes(b"\xce\x2e" * 16)
    (d / "c2" / "002-10.101.0.1_38.bin").write_bytes(elf)
    (d / "c2" / "pas-un-c2.txt").write_bytes(b"x")
    (d / "relances" / "1.txt").write_text("24 openat(\"/etc/machine-id\") = 3\n")
    (d / "relances" / "1.sortie").write_text("sortie\n")
    (d / "scenario.json").write_text("{}")
    (d / "sortie.txt").write_text("")
    (d / "rapport.pdf").write_bytes(b"%PDF-1.4 factice")
    rapport.ecrire(d, "gk6")
    z = dict(zipae.lire_tout((d / f"passage-{fx.ID}.zip").read_bytes(), 128))
    for n in ("rapport.json", "rapport.pdf", "scenario.json", "sortie.txt", "relances/1.txt", "relances/1.sortie.zip",
              "c2/001-10.101.0.1_38.bin.zip", f"echantillon/{r['sha256']}.zip", "catalogue/pkgd.arm7.zip",
              "c2/002-10.101.0.1_38.bin.zip"):
        assert n in z, n
    assert "catalogue/..x.zip" not in z and not any("pas-un-c2" in n for n in z)
    assert not [n for n, b in z.items() if b[:4] == b"\x7fELF"]          # jamais un binaire en clair
    assert zipae.lire_tout(z["catalogue/pkgd.arm7.zip"]) == [("pkgd.arm7", elf + b"catalogue")]


# ---------------------------------------------------------------- PDF

@pytest.mark.skipif(not DEJAVU.is_file(), reason="polices DejaVu absentes")
def test_pdf_quatre_pages_sans_ip_hors_puits():
    pytest.importorskip("fpdf")
    from sas_banc import rapport_pdf
    cap = []
    trace = '24 openat(AT_FDCWD,"/etc/machine-id",O_RDONLY) = 3\n24 connect(3,{inet_addr("203.0.113.9")}) = -1\n'
    b = rapport_pdf.generer(fx.rapport(), ["rapport.pdf", "c2/001-10.101.0.1_38.bin"], {"relances/1.txt": trace}, cap)
    assert b[:5] == b"%PDF-" and len(b) > 5000 and b.count(b"/Type /Page\n") + b.count(b"/Type /Page ") >= 4
    texte = "\n".join(cap)
    assert set(IP.findall(texte)) <= {"10.101.0.1"}
    assert "2001:db8" not in texte and "203.0.113" not in texte and "198.51.100" not in texte
    assert "T1036.005" in texte and "network blackhole" in texte and "Score final" in texte
    assert "/lib/systemd/systemd-journald" in texte and "1 / 4" in texte and "4 / 4" in texte


@pytest.mark.skipif(not DEJAVU.is_file(), reason="polices DejaVu absentes")
def test_pdf_rapport_vide_aucune_donnee():
    pytest.importorskip("fpdf")
    from sas_banc import rapport_pdf
    cap = []
    b = rapport_pdf.generer({"id": fx.ID, "arch": "arm"}, [], {}, cap)
    assert b[:5] == b"%PDF-" and "aucune donnée" in "\n".join(cap)


def test_masquer_garde_heures_et_puits():
    from sas_banc.rapport_pdf import masquer
    assert masquer("05:29:37 puits 10.101.0.1 vers 192.0.2.1 et fe80::1 2001:db8:0:1::5") == \
        "05:29:37 puits 10.101.0.1 vers <ip> et <ip> <ip>"


# ---------------------------------------------------------------- passage (faux banc)

def test_passage_ecrit_apercus_pdf_echantillon_chiffre(banc):  # noqa: F811
    from sas_banc import passage
    dossier = passage.passer(banc.echantillon, 90, banc.c)
    r = json.loads((dossier / "rapport.json").read_text())
    sha = hashlib.sha256(banc.echantillon.read_bytes()).hexdigest()
    ech = (dossier / "echantillon" / f"{sha}.zip").read_bytes()
    assert ech[:4] == b"PK\x03\x04" and zipae.lire_tout(ech) == [(sha, banc.echantillon.read_bytes())]
    assert isinstance(r.get("apercus"), list) and any(a["chemin"] == "strace.txt" for a in r["apercus"])
    if DEJAVU.is_file():
        assert "pdf_erreur" not in r and (dossier / "rapport.pdf").read_bytes()[:5] == b"%PDF-"

