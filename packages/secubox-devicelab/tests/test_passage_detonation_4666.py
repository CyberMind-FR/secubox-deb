# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 Partie C : détonation d'une charge collectée dans un clone, BOUCLE LOCALE (puits « rien », aucun relais).
La charge est posée hors-ligne dans le catalogue du clone par le ctl root ; le chargeur synthétisé la joue."""
import json
from pathlib import Path

import pytest

from devicelab import passage

PKG = Path(__file__).resolve().parents[1]
MODELE = "camera-arm-openipc"
IDENT = "20261213140000-0123abcd"
SHA = "a" * 64
COMPTEURS_OK = json.dumps({"devlab_forward_sortant": {"octets": 0}, "devlab_hors_pont": {"octets": 0},
                           "devlab_tor_c2": {"octets": 0}})


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    marqueur = tmp_path / "banc"
    marqueur.write_text("1\n")
    monkeypatch.setattr(passage, "MARQUEUR_BANC", marqueur)
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 0.1)
    monkeypatch.setattr(passage, "OBSERVATION_APRES_REJEU", 0.1)
    monkeypatch.setenv("FAUX_COMPTEURS", COMPTEURS_OK)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", lambda *a, **k: {"etapes": [], "tenue": 0})

    class E:
        c = chemins
        poses: list = []

        @staticmethod
        def poser(ident, sha, nom):
            E.poses.append((ident, sha, nom))
            return True

        @staticmethod
        def noms():
            return [v[0] for v in faux_ctl.verbes]

        @staticmethod
        def rapport():
            return json.loads((chemins.passages / IDENT / "rapport.json").read_text())

        @staticmethod
        def passer(poser=None, **kw):
            return passage.passer_detonation(MODELE, SHA, IDENT, chemins=chemins,
                                             poser=poser or E.poser, **kw)
    return E


def test_detonation_pose_la_charge_et_mode_rapport(env):
    env.passer()
    r = env.rapport()
    assert r["mode"] == "detonation"
    # la charge collectée a été posée hors-ligne par le ctl root (callback), et figure au catalogue du rapport
    assert env.poses == [(IDENT, SHA, passage._nom_detonation(SHA))]
    assert r["catalogue"] == [{"nom": passage._nom_detonation(SHA), "sha256": SHA}]


def test_detonation_boucle_locale_aucun_relais(env):
    reglages = []
    vrai = passage.c2.ecrire_reglage
    import devicelab.passage as P
    P.c2.ecrire_reglage = lambda run, rep, **k: reglages.append((rep, k)) or vrai(run, rep, **k)
    try:
        env.passer()
    finally:
        P.c2.ecrire_reglage = vrai
    # simulateur « rien » (C2 + DHT locaux), JAMAIS armé en relais ni en canal C2
    assert ("rien", {}) in reglages
    assert "c2-armer" not in env.noms()


def test_detonation_sha_invalide_refuse(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer_detonation(MODELE, "pas-un-sha", IDENT, chemins=env.c, poser=env.poser)
    assert e.value.raison == "charge_invalide"


def test_detonation_hors_banc_refuse_tot(env, monkeypatch, tmp_path):
    # gk2 ne détone JAMAIS : sans marqueur de banc, refus avant tout clone/chargeur.
    monkeypatch.setattr(passage, "MARQUEUR_BANC", tmp_path / "pas-de-banc")
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer_detonation(MODELE, SHA, IDENT, chemins=env.c, poser=env.poser)
    assert e.value.raison == "hors_banc"


def test_detonation_charge_non_posee_catalogue_vide(env):
    env.passer(poser=lambda *a: False)  # le ctl root a refusé (gk6 absent, charge introuvable…)
    assert env.rapport()["catalogue"] == []


def test_session_detonation_decor_et_chargeur(tmp_path):
    from devicelab import modeles
    m = modeles.charger(PKG / "modeles.d")[MODELE]
    s = tmp_path / "d.jsonl"
    passage.ecrire_session_detonation(s, m, "sbxd-xyz")
    lignes = [json.loads(x) for x in s.read_text().splitlines()]
    assert lignes[0]["type"] == "debut" and passage.ARCH_DECOR[lignes[0]["decor"]] == m.arch
    assert lignes[1]["type"] == "commande" and "sbxd-xyz" in lignes[1]["commande"] and "wget" in lignes[1]["commande"]
