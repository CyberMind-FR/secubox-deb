#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Réglage c2.json et mesure des octets sortis du laboratoire (ref #4650)."""
import json
import os
import subprocess

import pytest

from devicelab import c2
from devicelab.clone import ErreurDevicelab


def faux(sortie, rc=0):
    def _ctl(verbe, *a, **k):
        assert verbe == "compteurs"
        return subprocess.CompletedProcess([], rc, stdout=sortie if isinstance(sortie, str) else json.dumps(sortie), stderr="")
    return _ctl


def cpt(fwd=100, hors=20, tor=5, quota=7):
    return {"devlab_forward_sortant": {"paquets": 1, "octets": fwd}, "devlab_hors_pont": {"paquets": 1, "octets": hors},
            "devlab_tor_c2": {"paquets": 1, "octets": tor}, "devlab_quota_tor": {"utilise": quota, "plafond": 1000}}


def test_ecrire_reglage_script_et_relais(tmp_path):
    c2.ecrire_reglage(tmp_path, "script", script="scenarios/x.json")
    f = tmp_path / "c2.json"
    assert json.loads(f.read_text()) == {"reponse": "script", "script": "scenarios/x.json"}
    assert f.stat().st_mode & 0o777 == 0o640
    rel = {"actif": True, "destination": "203.0.113.7:9111", "socks": "127.0.0.1:9058", "duree_max": 60, "octets_max": 1024}
    c2.ecrire_reglage(tmp_path, "echo", relais=rel)
    assert json.loads(f.read_text()) == {"reponse": "echo", "relais": rel}
    assert [p.name for p in tmp_path.iterdir()] == ["c2.json"]


def test_ecrire_reglage_refuse_valeurs_invalides(tmp_path):
    for args in [("n_importe",), ("script",), ("script", "/etc/passwd"), ("script", "../x"), ("script", "a/../x"),
                 ("echo", "x.json"), ("rien", None, {"actif": True, "destination": "a\nb:1", "socks": "127.0.0.1:9058"}),
                 ("rien", None, {"actif": True, "destination": "10.0.0.1:80", "socks": "127.0.0.1:9058"}),
                 ("rien", None, {"actif": True, "destination": "203.0.113.7:9111", "socks": "8.8.8.8:9058"})]:
        with pytest.raises(ErreurDevicelab):
            c2.ecrire_reglage(tmp_path, *args)
    assert not (tmp_path / "c2.json").exists()


def test_ecrire_reglage_ne_suit_pas_un_lien(tmp_path):
    cible = tmp_path / "victime"
    cible.write_text("intact")
    (tmp_path / "c2.json").symlink_to(cible)
    c2.ecrire_reglage(tmp_path, "echo")
    assert cible.read_text() == "intact"
    assert not (tmp_path / "c2.json").is_symlink()
    assert json.loads((tmp_path / "c2.json").read_text()) == {"reponse": "echo"}


def test_ecrire_reglage_temp_preexistant_refuse(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "getpid", lambda: 4242)
    (tmp_path / ".c2.json.4242").symlink_to(tmp_path / "ailleurs")
    with pytest.raises(OSError):
        c2.ecrire_reglage(tmp_path, "echo")
    assert not (tmp_path / "ailleurs").exists()


def test_octets_sortis_somme_des_compteurs():
    r = c2.mesurer_octets(faux(cpt(fwd=100, hors=20)))
    assert r["octets_sortis"] == 120 and r["ecart"] is False


def test_octets_sortis_null_si_compteur_illisible():
    for sortie in [{k: v for k, v in cpt().items() if k != "devlab_hors_pont"}, "pas du json", "[]",
                   {**cpt(), "devlab_forward_sortant": {"octets": "x"}}, {**cpt(), "devlab_hors_pont": {"octets": -1}}]:
        r = c2.mesurer_octets(faux(sortie))
        assert r["octets_sortis"] is None and r["octets_sortis"] != 0
    assert c2.mesurer_octets(faux("", rc=1))["octets_sortis"] is None

    def leve(*a, **k):
        raise ErreurDevicelab("delai")
    assert c2.mesurer_octets(leve) == {"octets_sortis": None, "octets_tor_c2": None, "ecart": False, "fuite": False}


def test_octets_tor_c2_separe_et_jamais_fuite():
    r = c2.mesurer_octets(faux(cpt(fwd=100, hors=20, tor=5000)))
    assert r["octets_tor_c2"] == 5000 and r["octets_sortis"] == 120
    r = c2.mesurer_octets(faux({k: v for k, v in cpt().items() if k != "devlab_tor_c2"}))
    assert r["octets_tor_c2"] is None and r["octets_sortis"] == 120


def test_ecart_signale_au_dela_de_10pct():
    def m(puits, tor, sortis=0):
        return c2.mesurer_octets(faux(cpt(fwd=sortis, hors=0, tor=tor)), octets_puits=puits)
    assert m(1000, 1090)["ecart"] is False
    assert m(1090, 1000)["ecart"] is False
    assert m(1000, 1200)["ecart"] is True
    assert m(1200, 1000)["ecart"] is True
    assert c2.mesurer_octets(faux(cpt(tor=1000)))["ecart"] is False  # puits inconnu
    assert c2.mesurer_octets(faux({k: v for k, v in cpt().items() if k != "devlab_tor_c2"}), octets_puits=5)["ecart"] is False


def test_relais_sain_ni_ecart_ni_fuite():
    r = c2.mesurer_octets(faux(cpt(fwd=0, hors=0, tor=4300)), octets_puits=4000)
    assert r == {"octets_sortis": 0, "octets_tor_c2": 4300, "ecart": False, "fuite": False}


def test_derive_de_50pct_donne_ecart():
    r = c2.mesurer_octets(faux(cpt(fwd=0, hors=0, tor=6000)), octets_puits=4000)
    assert r["ecart"] is True and r["fuite"] is False


def test_sortis_positif_donne_fuite():
    assert c2.mesurer_octets(faux(cpt(fwd=1, hors=0)))["fuite"] is True
    assert c2.mesurer_octets(faux(cpt(fwd=0, hors=3)))["fuite"] is True
    assert c2.mesurer_octets(faux({k: v for k, v in cpt().items() if k != "devlab_hors_pont"}))["fuite"] is False


def test_relais_bornes_refusees(tmp_path):
    base = {"actif": True, "destination": "203.0.113.7:9111", "socks": "127.0.0.1:9058"}
    for cle, v in (("duree_max", 601), ("octets_max", (1 << 20) + 1)):
        with pytest.raises(ErreurDevicelab):
            c2.ecrire_reglage(tmp_path, "rien", relais={**base, cle: v})
    c2.ecrire_reglage(tmp_path, "rien", relais={**base, "duree_max": 600, "octets_max": 1 << 20})
