# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Graphe campagnes ↔ acteurs ↔ cibles (#4066)."""
import json

from emissions.graphe import construire

SUJETS = [{"cle": "campagne:famille:collecte", "genre": "campagne", "id": "famille:collecte", "nom": "Collecte",
           "bans_90j": 18692, "vagues": 2},
          {"cle": "acteur:ACT-0014", "genre": "acteur", "id": "ACT-0014", "nom": "acteur ACT-0014", "bans_90j": 40},
          {"cle": "acteur:ACT-0634", "genre": "acteur", "id": "ACT-0634", "nom": "acteur ACT-0634", "bans_90j": 1}]
DOSSIERS = {
    "campagne/famille:collecte": {"dossier": {
        "profil": {"vhosts": [["gitea.gk2.secubox.in", 72], ["git.gk2.secubox.in", 13], ["secubox.in", 0],
                              ["203.0.113.9", 4]]},
        "population": {"nom_cible": "gitea.gk2.secubox.in"},
        "liens": [{"avec": "acteur:ACT-0014", "nom": "acteur ACT-0014",
                   "motifs": {"operateurs": ["Datacamp Limited"], "blocs24_communs": 84, "adresses_communes": 95,
                              "fuite": ["198.51.100.7"]}},
                  {"avec": "acteur:ACT-9999", "nom": "inconnu", "motifs": {"rythme": 0.9, "cibles": ["x"]}}]}},
    "acteur/ACT-0014": {"dossier": {"liens": [{"avec": "campagne:famille:collecte", "motifs": {"rythme": 0.8,
                                                                                               "cibles": ["a"]}}]}},
}


def test_noeuds_et_aretes():
    g = construire(SUJETS, DOSSIERS)
    ids = {n["id"]: n for n in g["noeuds"]}
    assert {"campagne/famille:collecte", "acteur/ACT-0014", "acteur/ACT-0634"} <= set(ids)
    assert ids["cible/gitea.gk2.secubox.in"]["type"] == "cible"
    assert "cible/secubox.in" not in ids                           # part nulle : pas une cible
    liens = [a for a in g["aretes"] if a["type"] == "lien"]
    assert len(liens) == 1                                          # paire dédoublonnée, sujet inconnu écarté
    assert liens[0]["de"] == "acteur/ACT-0014" and liens[0]["a"] == "campagne/famille:collecte"
    assert g["noeuds"][0]["id"] == "campagne/famille:collecte"      # trié par bans


def test_aucune_adresse_ip():
    texte = json.dumps(construire(SUJETS, DOSSIERS))
    assert "203.0.113.9" not in texte and "198.51.100.7" not in texte


def test_dossiers_vides():
    g = construire(SUJETS, {})
    assert len(g["noeuds"]) == 3 and g["aretes"] == []
