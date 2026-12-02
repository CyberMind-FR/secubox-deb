# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4179 : courbe du WAF en tranches de 24 h glissantes, débit analysé en ombre (jamais inventé)."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

API = Path(__file__).resolve().parents[1] / "composants" / "waf" / "api"
sys.path.insert(0, str(API))

import debit  # noqa: E402
import historique  # noqa: E402

FIN = datetime(2026, 12, 2, 4, 30, tzinfo=timezone.utc).timestamp()


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_tranches_glissantes_et_non_calendaires(tmp_path):
    lignes = [{"timestamp": _iso(FIN - 3600), "severity": "high"},           # tranche courante
              {"timestamp": _iso(FIN - 5 * 3600), "severity": "medium"},     # hier soir, même tranche de 24 h
              {"timestamp": _iso(FIN - 30 * 3600), "severity": "critical"},  # tranche précédente
              {"timestamp": _iso(FIN + 60)}]                                 # futur : ignoré
    f = tmp_path / "waf-threats.log"
    f.write_text("".join(json.dumps(x) + "\n" for x in lignes) + "pas du json\n")
    h = historique.agreger_historique([f], fin=FIN)
    fe = h["fenetres"]
    assert len(fe) == historique.NB_FENETRES and fe[-1]["fin"] == FIN
    assert fe[-1]["total"] == 2 and fe[-1]["severites"] == {"high": 1, "medium": 1}
    assert fe[-2]["total"] == 1 and fe[-2]["fin"] - fe[-2]["debut"] == 86400
    assert "jours" in h   # l'ancien format reste servi


def test_debit_ecarts_redemarrage_et_couverture(tmp_path):
    j = tmp_path / "debit.jsonl"
    v = tmp_path / "visits.json"
    # Relevés de FIN-30 h à FIN : +100 par heure, sbxwaf redémarré à FIN-2 h (compteur reparti de 0).
    t0 = FIN - 30 * 3600
    n = 0
    for h in range(31):
        t = t0 + h * 3600
        n = 50 if t == FIN - 2 * 3600 else n + 100
        v.write_text(json.dumps({"total": n}))
        assert debit.echantillonner(v, j, maintenant=t)
    out = debit.fenetres(FIN, 3, 86400, j)
    assert out[0] is None                     # tranche que les relevés ne couvrent pas
    assert out[1] is None                     # couverte en partie seulement (FIN-48 h..FIN-24 h)
    assert out[2] == 23 * 100 + 50 - 0        # 24 écarts, dont 1 de redémarrage valant 50 (au lieu de 100)


def test_releve_illisible_sans_ecriture(tmp_path):
    j = tmp_path / "debit.jsonl"
    assert debit.echantillonner(tmp_path / "absent.json", j) is False and not j.exists()


def test_purge_au_dela_de_15_jours(tmp_path):
    j = tmp_path / "debit.jsonl"
    v = tmp_path / "visits.json"
    v.write_text('{"total": 1}')
    debit.echantillonner(v, j, maintenant=FIN - 20 * 86400)
    debit.echantillonner(v, j, maintenant=FIN)
    assert len(j.read_text().splitlines()) == 1


def test_page_ombre_et_libelle():
    vue = (Path(__file__).resolve().parents[1] / "composants" / "waf" / "www" / "waf" / "vue.html").read_text()
    assert "par 24 h glissantes" in vue and "Requêtes analysées (ombre)" in vue and "history.fenetres" in vue
