# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4651 : « Requêtes reçues » sur 24 h par vhost — fenêtrage du compteur cumulé by_vhost de sbxwaf
(écarts entre relevés, redémarrage, tranche non couverte, relevé illisible : jamais un nombre inventé)."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

API = Path(__file__).resolve().parents[1] / "composants" / "waf" / "api"
sys.path.insert(0, str(API))

import debit  # noqa: E402

FIN = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc).timestamp()


def test_fenetre_par_vhost_ecarts_et_redemarrage(tmp_path):
    j = tmp_path / "debit-sites.jsonl"
    v = tmp_path / "visits.json"
    # Relevés de FIN-30 h à FIN, un par heure : a.site +10/h, b.site +5/h ; sbxwaf redémarre à FIN-2 h (a reparti bas).
    t0 = FIN - 30 * 3600
    a = b = 0
    for h in range(31):
        t = t0 + h * 3600
        a = 3 if t == FIN - 2 * 3600 else a + 10
        b += 5
        v.write_text(json.dumps({"total": a + b, "by_vhost": {"a.site": a, "b.site": b}}))
        assert debit.echantillonner_sites(v, j, maintenant=t)
    out = debit.fenetre_sites(FIN, 86400, j)
    # 24 écarts dans la tranche (FIN-24 h, FIN] : a = 23×10 + 3 (écart de redémarrage valant la nouvelle valeur), b = 24×5
    assert out["a.site"] == 23 * 10 + 3
    assert out["b.site"] == 24 * 5


def test_tranche_non_couverte_est_vide(tmp_path):
    j = tmp_path / "debit-sites.jsonl"
    v = tmp_path / "visits.json"
    # Seulement 3 relevés sur les 2 dernières heures : le premier est APRÈS FIN-24 h → tranche non couverte.
    for h in range(3):
        t = FIN - 2 * 3600 + h * 3600
        v.write_text(json.dumps({"total": 100, "by_vhost": {"a.site": 100 + h}}))
        assert debit.echantillonner_sites(v, j, maintenant=t)
    assert debit.fenetre_sites(FIN, 86400, j) == {}


def test_un_seul_releve_ne_donne_rien(tmp_path):
    j = tmp_path / "debit-sites.jsonl"
    v = tmp_path / "visits.json"
    v.write_text(json.dumps({"total": 10, "by_vhost": {"a.site": 10}}))
    assert debit.echantillonner_sites(v, j, maintenant=FIN)
    assert debit.fenetre_sites(FIN, 86400, j) == {}


def test_purge_au_dela_de_la_garde(tmp_path):
    j = tmp_path / "debit-sites.jsonl"
    v = tmp_path / "visits.json"
    v.write_text(json.dumps({"total": 1, "by_vhost": {"a.site": 1}}))
    assert debit.echantillonner_sites(v, j, maintenant=FIN - debit.GARDE_SITES_S - 3600)   # trop vieux
    v.write_text(json.dumps({"total": 2, "by_vhost": {"a.site": 2}}))
    assert debit.echantillonner_sites(v, j, maintenant=FIN)
    lignes = [json.loads(x) for x in j.read_text().splitlines()]
    assert [x["ts"] for x in lignes] == [int(FIN)]            # le vieux relevé a été purgé


def test_releve_illisible_sans_ecriture(tmp_path):
    j = tmp_path / "debit-sites.jsonl"
    v = tmp_path / "visits.json"
    v.write_text("pas du json")
    assert debit.echantillonner_sites(v, j) is False
    assert not j.exists()
    v.write_text(json.dumps({"total": 5}))                   # by_vhost absent
    assert debit.echantillonner_sites(v, j) is False
    assert not j.exists()


def test_journal_absent_fenetre_vide():
    assert debit.fenetre_sites(FIN, 86400, Path("/n/existe/pas-4651.jsonl")) == {}
