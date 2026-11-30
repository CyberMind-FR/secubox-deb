# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Trame factuelle du dialogue (#4074)."""
import asyncio

from emissions import dialogue, trame

D = {"sujet": {"genre": "campagne", "id": "famille:collecte"},
     "periode": {"debut": "2026-09-01", "fin": "2026-11-29", "jours": 90},
     "chiffres": {"bans_90j": 22230, "adresses_90j": 20795, "blocs24_90j": 2170, "jours_actifs": 13},
     "phases": [{"phase": "repérage", "debut": "2026-10-12", "fin": "2026-11-29", "bans": 11,
                 "categories": ["waf_fingerprint"]},
                {"phase": "collecte", "debut": "2026-11-24", "fin": "2026-11-29", "bans": 22177,
                 "categories": ["aspirateur_ua"]}],
     "categories": [{"nom": "aspirateur_ua", "bans": 22151}],
     "operateurs": [{"nom": "Datacamp Limited", "part": 25}],
     "population": {"nom_cible": "gitea.gk2.secubox.in"},
     "lecture": [{"code": "lecture_seule", "texte": "Lecture seule : 100 % de GET."}]}


def test_trame_exacte_et_verifiee():
    reps = trame.construire(D)
    texte = trame.rendu(reps)
    assert "22 230 bannissements" in texte and "20 795 adresses" in texte and "Datacamp Limited" in texte
    assert {r["voix"] for r in reps} == {1, 2}
    v = dialogue.verifier_repliques(reps, D)
    assert not [r for r in v if r["statut"] == "retiree"]


def test_reformulation_gardee_ou_rejetee():
    o = "Il a prononcé 22 230 bannissements, chez Datacamp Limited."
    assert trame.reformulation_valide(o, "Le pare-feu a prononcé 22 230 bannissements, chez Datacamp Limited.")
    assert not trame.reformulation_valide(o, "Il a prononcé 27 000 bannissements, chez Datacamp Limited.")
    assert not trame.reformulation_valide(o, "Une attaque réussie : 22 230 bannissements, chez Datacamp Limited.")
    assert not trame.reformulation_valide(o, "Il a prononcé 22 230 bannissements chez OVH.")


def test_reformuler_repli_sur_origine():
    reps = [{"rang": 0, "voix": 1, "texte": "Il a prononcé 22 230 bannissements."}]

    async def faux(_):
        return "Plus de 27 000 bannissements !"

    out = asyncio.run(trame.reformuler(reps, faux))
    assert out[0]["texte"] == reps[0]["texte"] and out[0]["reformulee"] is False


def test_reformulation_qui_ajoute_un_fait_rejetee():
    o = "Aujourd'hui, nous regardons cette campagne : une activité tournée vers gitea.gk2.secubox.in."
    assert not trame.reformulation_valide(o, "C'est la même campagne que celle de l'année dernière qui s'occupe "
                                             "d'activités dans le domaine du gitea.gk2.secubox.in.")
    assert trame.reformulation_valide(o, "Aujourd'hui, on s'intéresse à cette campagne, tournée vers "
                                         "gitea.gk2.secubox.in.")
