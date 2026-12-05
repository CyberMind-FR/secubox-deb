# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4355 : archive journalière longue durée des événements WAF (agrégat, amorçage, rien d'inventé, page)."""
import json
import sys
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from api import archive_jours as aj  # noqa: E402
from api.historique import agreger_historique  # noqa: E402

VUE = Path(__file__).resolve().parent.parent / "www" / "waf" / "vue.html"


def _ts(jour, h=0, m=0):
    d = date.fromisoformat(jour)
    return datetime(d.year, d.month, d.day, h, m).timestamp()


def _historique(tmp_path, evenements, genere_le):
    log = tmp_path / "waf-threats.log"
    log.write_text("".join(json.dumps(e) + "\n" for e in evenements))
    h = dict(agreger_historique([log], fin=genere_le))
    h.update(genere_le=int(genere_le), complet=True)
    return h


def _ev(jour, h, cat="scanners", sev="medium"):
    return {"timestamp": f"{jour}T{h:02d}:00:00", "client_ip": "203.0.113.9", "category": cat, "severity": sev}


def _debit(tmp_path, debut, fin, pas=300, par_pas=10):
    j = tmp_path / "debit.jsonl"
    t, n, lignes = debut, 0, []
    while t <= fin:
        lignes.append(json.dumps({"ts": int(t), "total": n}))
        t += pas
        n += par_pas
    j.write_text("\n".join(lignes) + "\n")
    return j


def test_amorcage_jours_clos_seulement_et_plus_ancien_partiel(tmp_path):
    evs = [_ev("2026-11-28", 22), _ev("2026-11-29", 3, sev="high"), _ev("2026-11-29", 4, cat="lfi", sev="critical"),
           _ev("2026-11-30", 10)]
    maintenant = _ts("2026-11-30", 12)
    h = _historique(tmp_path, evs, maintenant)
    dossier = tmp_path / "arch"
    ecrits = aj.archiver(h, tmp_path / "absent.jsonl", dossier, maintenant=maintenant)
    assert ecrits == ["2026-11-28", "2026-11-29"]          # le 30, pas clos, attend
    lus = aj.lire(dossier)
    assert lus["2026-11-28"]["partiel"] is True             # début possiblement parti à la rotation
    assert lus["2026-11-29"]["partiel"] is False
    assert lus["2026-11-29"]["total"] == 2
    assert lus["2026-11-29"]["severites"] == {"high": 1, "critical": 1}
    assert lus["2026-11-29"]["categories"] == {"lfi": 1, "scanners": 1}
    assert (dossier / "2026-11.jsonl").exists()
    # Aucun relevé de débit : None, jamais 0 inventé.
    assert lus["2026-11-29"]["debit"] is None and lus["2026-11-29"]["debit_couverture"] == 0.0


def test_jour_ecrit_une_seule_fois_et_agregat_trop_ancien_attend(tmp_path):
    evs = [_ev("2026-11-29", 3), _ev("2026-11-30", 3)]
    dossier = tmp_path / "arch"
    # Agrégat calculé à 00:05 le 1er : le 30 n'est pas encore sûr (marge de 15 min) → seul le 29.
    h = _historique(tmp_path, evs, _ts("2026-12-01", 0, 5))
    assert aj.archiver(h, tmp_path / "x", dossier, maintenant=_ts("2026-12-01", 0, 5)) == ["2026-11-29"]
    h2 = _historique(tmp_path, evs + [_ev("2026-11-29", 5)], _ts("2026-12-01", 1))
    assert aj.archiver(h2, tmp_path / "x", dossier, maintenant=_ts("2026-12-01", 1)) == ["2026-11-30"]
    assert aj.lire(dossier)["2026-11-29"]["total"] == 1     # jamais réécrit
    assert aj.archiver(h2, tmp_path / "x", dossier, maintenant=_ts("2026-12-01", 2)) == []


def test_agregat_incomplet_ou_absent_n_ecrit_rien(tmp_path):
    assert aj.archiver(None, tmp_path / "x", tmp_path / "a") == []
    h = _historique(tmp_path, [_ev("2026-11-29", 3)], _ts("2026-12-01", 2))
    h["complet"] = False
    assert aj.archiver(h, tmp_path / "x", tmp_path / "a", maintenant=_ts("2026-12-01", 2)) == []
    assert not (tmp_path / "a").exists()


def test_debit_du_jour_et_couverture(tmp_path):
    j = _debit(tmp_path, _ts("2026-11-29"), _ts("2026-11-30"))
    rel = aj.lire_releves(j)
    d, c = aj.debit_du_jour(rel, _ts("2026-11-29"), _ts("2026-11-30"))
    assert d == 288 * 10 and c == 1.0
    # Trou de 2 h : non compté, couverture réduite.
    rel2 = [r for r in rel if not (_ts("2026-11-29", 10) < r[0] < _ts("2026-11-29", 12))]
    d2, c2 = aj.debit_du_jour(rel2, _ts("2026-11-29"), _ts("2026-11-30"))
    assert c2 < 0.92 and d2 < d
    # Redémarrage de sbxwaf (compteur qui recule) : l'écart vaut la nouvelle valeur.
    assert aj.debit_du_jour([(0, 100), (300, 5)], 0, 86400)[0] == 5


def test_serie_continue_trous_a_none(tmp_path):
    dossier = tmp_path / "arch"
    dossier.mkdir()
    (dossier / "2026-11.jsonl").write_text(
        json.dumps({"jour": "2026-11-27", "total": 4, "debit": 10, "debit_couverture": 1.0}) + "\n"
        + json.dumps({"jour": "2026-11-29", "total": 7, "debit": None, "debit_couverture": 0}) + "\nillisible\n")
    s = aj.serie(dossier, 365, aujourdhui=date(2026, 12, 1))
    assert [x["jour"] for x in s["jours"]] == ["2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30"]
    assert s["jours"][1]["total"] is None and s["jours"][1]["absent"] is True
    assert s["jours"][3]["total"] is None                    # jour pas archivé : jamais 0
    assert s["premier"] == "2026-11-27" and s["taille_octets"] > 0
    assert aj.serie(tmp_path / "vide", 365)["jours"] == []


def test_repertoire_variable_et_repli(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_WAF_HISTORIQUE_DIR", str(tmp_path / "ssd" / "historique"))
    monkeypatch.setenv("SECUBOX_WAF_HISTORIQUE_REPLI", str(tmp_path / "repli"))
    assert aj.repertoire() == tmp_path / "repli"            # /data absent
    (tmp_path / "ssd").mkdir()
    assert aj.repertoire() == tmp_path / "ssd" / "historique"


def test_route_et_tache_de_fond_declarees():
    src = (Path(__file__).resolve().parent.parent / "api" / "main.py").read_text()
    assert '@app.get("/history/archive", dependencies=[Depends(require_lecture)])' in src
    assert "await asyncio.to_thread(_archiver_jours)" in src
    unite = (Path(__file__).resolve().parent.parent / "debian" / "secubox-waf.service").read_text()
    assert "Environment=SECUBOX_WAF_HISTORIQUE_DIR=/data/secubox/waf/historique" in unite
    assert "ReadWritePaths=-/data/secubox/waf/historique" in unite


def test_page_second_graphique_present():
    h = VUE.read_text()
    assert 'id="courbeLongue"' in h and 'id="legLongue"' in h
    assert h.index('id="courbe"') < h.index('id="courbeLongue"')   # en dessous du premier
    assert "history/archive?jours=365" in h
    assert "nonMesureLong" in h and "COUV_MIN" in h


def test_valeurs_illisibles_ecartees_sans_echec(tmp_path):
    h = {"complet": True, "genere_le": int(_ts("2026-12-01", 2)), "jours": {
        "2026-11-28": {"total": "x"},
        "2026-11-29": {"total": 3, "severites": {"high": "beaucoup", "medium": 3}, "categories": {"a": 2, "b": None}}}}
    assert aj.archiver(h, tmp_path / "x", tmp_path / "a", maintenant=_ts("2026-12-01", 2)) == ["2026-11-29"]
    f = aj.lire(tmp_path / "a")["2026-11-29"]
    assert f["severites"] == {"medium": 3} and f["categories"] == {"a": 2} and f["total"] == 3
