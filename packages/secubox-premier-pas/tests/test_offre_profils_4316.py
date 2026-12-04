# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4316 : profils offerts à l'étape « Services » — ordre, « Garder » seulement en réinstallation, défaut selon la box."""
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from premier_pas import offre as OF  # noqa: E402
from premier_pas import profil as P  # noqa: E402

LIVRES = Path(__file__).resolve().parents[2] / "secubox-profiles" / "profiles"


@pytest.fixture
def box(tmp_path, monkeypatch):
    prof = tmp_path / "profils"
    prof.mkdir()
    for nom in ("full", "lite", "minimal", "mobile", "secure-gateway", "distante", "isp", "media-lab", "zeta"):
        (prof / f"{nom}.toml").write_text(f'label = "L-{nom}"\non = ["a"]\n')
    wants = tmp_path / "wants"
    wants.mkdir()
    monkeypatch.setattr(P, "PROFILS_DIR", prof)
    monkeypatch.setenv("SECUBOX_PROFIL_ACTIF", str(tmp_path / "active"))
    monkeypatch.setenv("SECUBOX_UNITES_ACTIVEES", str(wants))
    monkeypatch.setenv("SECUBOX_MEMINFO", str(tmp_path / "meminfo"))
    (tmp_path / "meminfo").write_text("MemTotal:        4000000 kB\n")
    return tmp_path


def neuve():
    return False


def test_ordre_deterministe_generaux_puis_particuliers(box):
    o = OF.offre(en_service=neuve)
    assert [p["id"] for p in o["profils"]] == ["secure-gateway", "minimal", "mobile", "lite", "full",
                                               "distante", "isp", "media-lab", "zeta"]
    assert [p["groupe"] for p in o["profils"]][:5] == ["general"] * 5
    assert {p["groupe"] for p in o["profils"][5:]} == {"particulier"}


def test_box_neuve_sans_garder_lite_propose(box):
    o = OF.offre(en_service=neuve)
    assert P.GARDER not in [p["id"] for p in o["profils"]]
    assert o["propose"] == "lite" and o["deja_configuree"] is False


def test_box_neuve_petite_memoire_minimal(box):
    (box / "meminfo").write_text("MemTotal:         980000 kB\n")
    assert OF.offre(en_service=neuve)["propose"] == "minimal"


def test_reinstallation_profil_actif_garder_en_tete(box):
    (box / "active").write_text("lite\n")
    for u in ("secubox-a.service", "secubox-b.service", "secubox-c.service", "ssh.service", "secubox-t.timer"):
        (box / "wants" / u).symlink_to("/dev/null")
    o = OF.offre(en_service=neuve)
    g = o["profils"][0]
    assert g["id"] == P.GARDER and g["modules"] == 3 and "L-lite" in g["libelle"]
    assert o["propose"] == P.GARDER and o["deja_configuree"] is True


def test_assistant_rejoue_admin_en_service(box):
    o = OF.offre(en_service=lambda: True)
    assert o["profils"][0]["id"] == P.GARDER and o["propose"] == P.GARDER


def test_profil_actif_lien_ou_nom_douteux_ignore(box):
    (box / "active").write_text("../etc/x\n")
    assert OF.profil_actif() is None
    (box / "active").unlink()
    (box / "cible").write_text("lite\n")
    (box / "active").symlink_to(box / "cible")
    assert OF.profil_actif() is None and OF.offre(en_service=neuve)["deja_configuree"] is False


def test_en_service_qui_plante_compte_comme_neuve(box):
    def boum():
        raise RuntimeError("x")
    assert OF.deja_configuree(boum) is False


def test_libelles_livres_en_francais():
    """Les libellés vivent dans secubox-profiles ; identifiants inchangés, plus de franglais."""
    libelles = {p.stem: tomllib.loads(p.read_text())["label"] for p in LIVRES.glob("*.toml")}
    assert set(OF.GENERAUX) | set(OF.PARTICULIERS) == set(libelles)
    assert libelles["full"].startswith("Complet") and libelles["secure-gateway"] == "Passerelle durcie"
    texte = " ".join(libelles.values()).lower()
    for mot in ("daily-driver", "loadout", "baseline", "appliance", "ad-guard", "webfilter", "secure gateway", "isp —"):
        assert mot not in texte, mot
