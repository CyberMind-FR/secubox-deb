# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rapport figé et zip AES « infected » (ref #4637)."""
import json
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parent / "secubox-sas-banc"))

from devicelab import rapport  # noqa: E402


def _lire(d):
    return json.loads((d / "rapport.json").read_text())


def test_rapport_fige_porte_le_format_et_les_niveaux(tmp_path):
    rapport.ecrire(tmp_path, {"id": "x", "modele": "camera-arm-openipc", "persistance": [], "scenario": {"etapes": []}})
    r = _lire(tmp_path)
    assert r["format"] == "secubox-devicelab/rapport/1" and "niveaux" in r and r["octets_sortis"] is None  # jamais 0 déduit
    for cle in ("id", "modele", "version", "arch", "debut", "fin", "duree", "erreur", "clone_detruit", "scenario",
                "fichiers", "persistance", "contacts_groupes", "c2", "c2_groupes", "executions", "extraits", "niveaux",
                "compteurs", "octets_sortis", "textes"):
        assert cle in r, cle
    assert r["compteurs"] == {"L0": 0, "L1": 0, "L2": 0, "L3": 0, "L4": 0}
    assert not list(tmp_path.glob(".rapport*"))  # écriture atomique : aucun reste


def test_niveaux_et_compteurs_calcules_ici(tmp_path):
    rapport.ecrire(tmp_path, {"persistance": [{"chemin": "/etc/init.d/S99", "survit": True, "persistance_prouvee": True}]})
    r = _lire(tmp_path)
    assert r["niveaux"][0]["niveau"] == "L4" and r["compteurs"]["L4"] == 1


def test_octets_sortis_absent_ne_donne_jamais_l0(tmp_path):
    etapes = [{"n": 1, "commande": "id", "jouee": True}]
    rapport.ecrire(tmp_path, {"scenario": {"etapes": etapes}})
    assert all(e["niveau"] != "L0" for e in _lire(tmp_path)["niveaux"])
    rapport.ecrire(tmp_path, {"scenario": {"etapes": etapes}, "octets_sortis": None})
    r = _lire(tmp_path)
    assert r["octets_sortis"] is None and all(e["niveau"] != "L0" for e in r["niveaux"])
    rapport.ecrire(tmp_path, {"scenario": {"etapes": etapes}, "octets_sortis": 0})  # mesuré par l'appelant (lot 2)
    assert any(e["niveau"] == "L0" for e in _lire(tmp_path)["niveaux"])


def test_adresses_en_clair_sur_disque_mode_0640(tmp_path):
    """Décision du propriétaire (fix T10) : le rapport figé garde IP, domaines et URL en clair ; lisible par root et
    secubox-devicelab seulement (0640). Le masquage se fait au service, en lecture anonyme."""
    import os
    ancien = os.umask(0)
    try:
        rapport.ecrire(tmp_path, {"c2_groupes": [{"exemples": ["198.51.100.9"], "signature": "GET http://c2.example.ru/x"}],
                                  "contacts": [{"dest": "2001:db8::1"}], "erreur": "a 8.8.8.8"})
    finally:
        os.umask(ancien)
    p = tmp_path / "rapport.json"
    brut = p.read_text()
    for x in ("198.51.100.9", "2001:db8::1", "8.8.8.8", "http://c2.example.ru/x"):
        assert x in brut
    assert "<ip>" not in brut and p.stat().st_mode & 0o777 == 0o640


def test_textes_chiffres_jamais_en_clair(tmp_path):
    liste = rapport.textes_chiffres(tmp_path, [("rootfs", {"chemin": "/etc/x", "contenu": b"secret"})])
    assert (tmp_path / "textes.zip").exists()
    assert b"secret" not in (tmp_path / "textes.zip").read_bytes()
    assert liste[0]["chemin"] == "/etc/x" and liste[0]["taille"] == 6 and len(liste[0]["sha256"]) == 64
    assert not any(p.read_bytes().find(b"secret") >= 0 for p in tmp_path.rglob("*") if p.is_file())


def test_textes_listes_dans_le_rapport(tmp_path):
    liste = rapport.textes_chiffres(tmp_path, [("rootfs", {"chemin": "/etc/x", "contenu": b"abc"})])
    rapport.ecrire(tmp_path, {"textes": liste})
    assert _lire(tmp_path)["textes"] == liste


def test_zip_ouvrable_avec_infected(tmp_path):
    from sas_banc import zipae
    rapport.textes_chiffres(tmp_path, [("rootfs", {"chemin": "/etc/x", "contenu": b"abc"})])
    assert zipae.MOT_DE_PASSE == b"infected"
    assert zipae.lire_tout((tmp_path / "textes.zip").read_bytes())[0][1] == b"abc"
