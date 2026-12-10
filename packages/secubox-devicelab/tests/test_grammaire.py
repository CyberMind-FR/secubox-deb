# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Tâche 8 (#4650) : catalogue de grammaire C2, ajout seul."""
import json
import os
import stat

import pytest

from devicelab import grammaire as g

PREUVE = {"passage": "p-20261210-1",
          "ordre_attaque": {"segment": 3, "ts": "2026-12-10T10:00:01Z", "comportement": "attaque",
                            "preuves": [{"dest": "198.51.100.9", "port": 80}]}}


def _entree(cmd="attack", **kw):
    e = {"commande": cmd, "effet": "attaque", "reponse_attendue": None, "source": "statique",
         "etat": "hypothese", "preuves": []}
    e.update(kw)
    return e


@pytest.fixture
def cat(tmp_path):
    return tmp_path / "grammaires" / "mirai" / ("ab" * 8 + ".jsonl")


def _lignes(cat):
    return cat.read_text().splitlines()


def test_ajouter_est_append_only(cat):
    g.ajouter(cat, _entree("attack"))
    avant = cat.read_bytes()
    g.ajouter(cat, _entree("scan", effet="balayage"))
    apres = cat.read_bytes()
    assert apres.startswith(avant)
    ls = _lignes(cat)
    assert json.loads(ls[0]) == {"format": g.FORMAT, "famille": "mirai", "empreinte": "ab" * 8}
    assert len(ls) == 3
    assert stat.S_IMODE(cat.stat().st_mode) == 0o640
    assert stat.S_IMODE(cat.parent.stat().st_mode) == 0o750
    assert json.loads(ls[1])["id"] == "attack"


def test_hypothese_devient_observee_seulement_avec_preuve(cat):
    g.ajouter(cat, _entree("attack"))
    for mauvaise in (None, {}, "oui", {"passage": "p"}, {"passage": "", "ordre_attaque": PREUVE["ordre_attaque"]},
                     {"passage": "p", "ordre_attaque": {"segment": 1}},
                     {"passage": "p", "ordre_attaque": dict(PREUVE["ordre_attaque"], comportement="rien")}):
        with pytest.raises(g.GrammaireRefuse):
            g.confirmer(cat, "attack", mauvaise)
    assert g.etat_courant(cat)["attack"]["etat"] == "hypothese"
    avant = cat.read_bytes()
    g.confirmer(cat, "attack", PREUVE)
    assert cat.read_bytes().startswith(avant)  # rien réécrit
    cur = g.etat_courant(cat)["attack"]
    assert cur["etat"] == "observee" and cur["preuves"] == PREUVE
    with pytest.raises(g.GrammaireRefuse):
        g.confirmer(cat, "inconnue", PREUVE)
    with pytest.raises(g.GrammaireRefuse):  # observee d'emblée sans preuve
        g.ajouter(cat, _entree("x", etat="observee"))


def test_observation_contraire_ajoute_une_entree(cat):
    g.ajouter(cat, _entree("attack"))
    g.confirmer(cat, "attack", PREUVE)
    avant = _lignes(cat)
    g.ajouter(cat, _entree("attack", effet="balayage", source="dynamique", etat="observee", preuves=PREUVE))
    apres = _lignes(cat)
    assert apres[:len(avant)] == avant and len(apres) == len(avant) + 1
    assert g.etat_courant(cat)["attack"]["effet"] == "balayage"


def test_deriver_statique_marque_hypothese():
    ex = [{"chemin": "/tmp/bot", "genre": "texte", "sha256": "ab" * 32,
           "lignes": ["strings: ATTACK flood", "wget http://x/y", "rien du tout"]},
          {"chemin": "/tmp/v", "genre": "vide", "lignes": ["vide"]}]
    out = g.deriver_statique(ex)
    assert out and all(e["source"] == "statique" and e["etat"] == "hypothese" for e in out)
    assert {"attack", "flood", "wget"} <= {e["commande"] for e in out}
    for e in out:
        g.valider_entree(e)
    assert g.deriver_statique(ex) == out  # déterministe


def test_deriver_statique_borne_et_pur():
    ex = [{"chemin": "/b", "genre": "texte", "lignes": [f"x{i} scan " + "attack " * 3 for i in range(5000)]}]
    assert len(g.deriver_statique(ex)) <= g.ENTREES_MAX
    assert g.deriver_statique([]) == [] and g.deriver_statique(None) == []
    assert g.deriver_statique([{"lignes": "pas une liste"}, "x", {"lignes": [None, 3]}]) == []


def test_id_valide_et_derive():
    assert g.id_commande("attack") == "attack"
    i = g.id_commande("ATTACK é ../x\n")
    assert g._ID.fullmatch(i) and i == g.id_commande("ATTACK é ../x\n")
    assert g.id_commande("A") != g.id_commande("a!")
    assert g._ID.fullmatch(g.id_commande("é" * 200))


def test_refuse_entree_invalide(cat):
    for e in (_entree(""), _entree("a" * 257), _entree("é" * 129), _entree(effet="x"), _entree(source="x"),
              _entree(etat="x"), _entree(id="Bad-ID"), _entree(id="a" * 33), _entree(id="a\n"),
              _entree(reponse_attendue="r" * 257), _entree(preuves=[{"x": "y" * 70000}]), "texte"):
        with pytest.raises(g.GrammaireRefuse):
            g.ajouter(cat, e)
    assert not cat.exists()


def test_refuse_lien_symbolique(cat, tmp_path):
    cat.parent.mkdir(parents=True)
    cible = tmp_path / "cible"
    cible.write_text("")
    cat.symlink_to(cible)
    with pytest.raises(g.GrammaireRefuse):
        g.ajouter(cat, _entree())
    assert cible.read_text() == ""
    with pytest.raises(g.GrammaireRefuse):
        g.charger(cat)


def test_refuse_noms_de_catalogue(tmp_path):
    for p in (tmp_path / "..x" / "e.jsonl", tmp_path / "f" / "e e.jsonl", tmp_path / "f" / "e.json"):
        with pytest.raises(g.GrammaireRefuse):
            g.ajouter(p, _entree())


def test_plafond_de_fichier(cat, monkeypatch):
    monkeypatch.setattr(g, "FICHIER_MAX", 600)
    g.ajouter(cat, _entree("a"))
    with pytest.raises(g.GrammaireRefuse):
        for i in range(50):
            g.ajouter(cat, _entree(f"c{i}"))
    assert cat.stat().st_size <= 600


def test_charger_refuse_catalogue_corrompu(cat):
    g.ajouter(cat, _entree())
    with open(cat, "a") as f:
        f.write("pas du json\n")
    with pytest.raises(g.GrammaireRefuse):
        g.charger(cat)
