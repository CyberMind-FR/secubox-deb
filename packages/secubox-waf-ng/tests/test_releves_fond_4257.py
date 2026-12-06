# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4257 — relevés lourds du WAF en tâche de fond, double tampon : les routes lisent le dernier relevé, jamais un calcul."""
import asyncio
import json
import os
import sys
import time
import types
from pathlib import Path

import pytest

WAF = Path(__file__).resolve().parents[1] / "composants" / "waf"
sys.path.insert(0, str(WAF))
if "geoip2" not in sys.modules:                        # base GeoIP absente du banc : seules les routes lues ici comptent
    _g = types.ModuleType("geoip2")
    for _n in ("database", "errors"):
        _m = types.ModuleType("geoip2." + _n)
        setattr(_g, _n, _m)
        sys.modules["geoip2." + _n] = _m
    _g.errors.AddressNotFoundError = Exception
    sys.modules["geoip2"] = _g

from api import dossiers as D, main as M, tampon  # noqa: E402

T = 1_764_000_000.0


def _interdit(*a, **k):
    raise AssertionError("calcul dans la requête")


# ── helper double tampon ───────────────────────────────────────────────────────────────────────────────────────────

def test_partiel_ne_remplace_pas_un_complet_recent(tmp_path):
    c = str(tmp_path / "r.json")
    assert tampon.ecrire(c, {"genere_le": T, "complet": True, "v": 1}, 600)
    assert not tampon.ecrire(c, {"genere_le": T + 60, "complet": False, "v": 2}, 600)
    assert tampon.lire(c)["v"] == 1
    assert tampon.ecrire(c, {"genere_le": T + 601, "complet": False, "v": 3}, 600)   # au-delà de la garde : dit tel quel
    assert tampon.ecrire(c, {"genere_le": T + 602, "complet": True, "v": 4}, 600)


def test_echange_atomique_sans_temporaire(tmp_path, monkeypatch):
    c = str(tmp_path / "r.json")
    tampon.ecrire(c, {"genere_le": T, "complet": True, "v": 1}, 600)
    monkeypatch.setattr(tampon.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("plein")))
    assert not tampon.ecrire(c, {"genere_le": T + 1, "complet": True, "v": 2}, 600)
    assert tampon.lire(c)["v"] == 1 and os.listdir(tmp_path) == ["r.json"]
    assert oct(os.stat(c).st_mode & 0o777) == "0o640"


# ── /history ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def chemins(tmp_path, monkeypatch):
    journal = tmp_path / "waf-threats.log"
    monkeypatch.setattr(M, "THREATS_LOG", str(journal))
    monkeypatch.setattr(M, "HISTORY_CACHE", str(tmp_path / "waf-history.json"))
    monkeypatch.setattr(M, "BANS_HISTORIQUE_CACHE", str(tmp_path / "bans-historique.json"))
    monkeypatch.setattr(M, "STATS_CACHE", str(tmp_path / "stats-chaudes.json"))
    with M._warm_lock:
        sauve = dict(M._warm)
        M._warm.update(stats=None, alerts_raw=None, bans=None)
    yield journal
    with M._warm_lock:
        M._warm.clear()
        M._warm.update(sauve)


def _lignes(journal, n, ip="45.33.32.156", recul_h=1):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - recul_h * 3600)) + "Z"
    with open(journal, "a") as f:
        for _ in range(n):
            f.write(json.dumps({"timestamp": ts, "client_ip": ip, "category": "scan", "severity": "high", "path": "/x"}) + "\n")


def test_history_pas_encore_calcule_puis_lu_sans_balayage(chemins, monkeypatch):
    monkeypatch.setattr(M, "_agreger_historique", lambda chemins, **k: _interdit() if chemins else {"jours": {}, "top_ips": [], "total": 0})
    d = M._history_lu()
    assert d["disponible"] is False and d["motif"] == "pas encore calculé" and d["total"] == 0
    monkeypatch.undo()


def test_history_producteur_puis_route_sans_calcul(chemins, monkeypatch):
    _lignes(chemins, 3)
    assert M._rafraichir_historique()
    monkeypatch.setattr(M, "_agreger_historique", lambda chemins, **k: _interdit() if chemins else {})
    monkeypatch.setattr(M, "_rafraichir_historique", _interdit)
    d = _corps(asyncio.run(M.waf_history()))
    assert d["disponible"] is True and d["total"] == 3 and d["age_s"] is not None and d["age_s"] >= 0


def test_history_passe_degradee_garde_le_complet(chemins, monkeypatch):
    _lignes(chemins, 3)
    assert M._rafraichir_historique()
    os.chmod(chemins, 0)                                                   # journal illisible : passe dégradée
    try:
        if os.access(chemins, os.R_OK):
            pytest.skip("exécuté en root : le journal reste lisible")
        assert not M._rafraichir_historique()
        assert M._history_lu()["total"] == 3
    finally:
        os.chmod(chemins, 0o644)


def test_history_du_seulement_a_la_periode(chemins):
    assert M._historique_du()
    _lignes(chemins, 1)
    M._rafraichir_historique()
    assert not M._historique_du()


def _corps(r):
    """#4427 : les routes lourdes rendent une Response sérialisée hors de la boucle ; on relit son corps JSON."""
    return json.loads(r.body)


def _corps_h(coro):
    return _corps(asyncio.run(coro))


# ── /bans/history ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_bans_history_fenetres_precalculees_et_route_lue(chemins, monkeypatch):
    d = _corps_h(M.get_bans_history(hours=24, limit=100))
    assert d["disponible"] is False and d["tracked"] == []
    _lignes(chemins, 5, ip="45.33.32.156", recul_h=1)
    _lignes(chemins, 2, ip="1.1.1.1", recul_h=30)
    assert M._rafraichir_bans_historique()
    with M._warm_lock:
        M._warm["bans"] = [{"ip": "45.33.32.156"}]
    monkeypatch.setattr(M, "_aggregate_threats_fenetres", _interdit)
    monkeypatch.setattr(M, "_read_log_tail", _interdit)
    d = _corps_h(M.get_bans_history(hours=24, limit=100))
    assert d["window_hours"] == 24 and [r["ip"] for r in d["tracked"]] == ["45.33.32.156"] and d["tracked"][0]["currently_banned"]
    d = _corps_h(M.get_bans_history(hours=48, limit=1))                  # plus petite fenêtre qui couvre : 72 h
    assert d["window_hours"] == 72 and d["total_ips"] == 1 and d["tracked"][0]["count"] == 5
    assert _corps_h(M.get_bans_history(hours=72, limit=10))["total_ips"] == 2


# ── /stats, /alerts à froid ────────────────────────────────────────────────────────────────────────────────────────

def test_stats_a_froid_rend_le_dernier_releve_sans_calcul(chemins, monkeypatch):
    monkeypatch.setattr(M, "_get_threat_stats", _interdit)
    d = asyncio.run(M.get_stats())
    assert d["disponible"] is False and d["source"] == "pas-encore-calcule"
    tampon.ecrire(M.STATS_CACHE, {"genere_le": int(time.time()) - 40, "complet": True, "stats": {"total_threats": 7}}, 3600)
    d = asyncio.run(M.get_stats())
    assert d["total_threats"] == 7 and d["source"] == "dernier-releve" and d["age_s"] >= 40


def test_alertes_a_froid_sans_lecture_du_journal(chemins, monkeypatch):
    monkeypatch.setattr(M, "_read_alerts_raw", _interdit)
    d = asyncio.run(M.get_alerts(limit=50, aggregate=False))
    assert d["alerts"] == [] and d["disponible"] is False


# ── dossiers par site ──────────────────────────────────────────────────────────────────────────────────────────────

def _vues(t, complet):
    commun = {"genere_le": int(t), "complet": complet}
    return {"commun": commun, "dossiers": {}, "calmes": [], "servis": True, "couv": {}, "degrade": not complet,
            "liste": {**commun, "sites": []}}


def test_dossiers_vues_double_tampon_en_memoire():
    complet, partiel = _vues(T, True), _vues(T + 60, False)
    assert D._garder(partiel, complet) is complet
    assert D._garder(_vues(T + D.DOUBLE_TAMPON_S + 1, False), complet)["commun"]["complet"] is False
    assert D._garder(_vues(T + 60, True), complet)["commun"]["genere_le"] == int(T + 60)


def test_dossiers_vues_lues_en_fichier_sans_reconstruction(tmp_path, monkeypatch):
    monkeypatch.setitem(D.CHEMINS, "vues", tmp_path / "dossiers-vues.json")
    D.vider()
    try:
        assert D._vues() is None
        v = _vues(T, True)
        assert tampon.ecrire(str(D.CHEMINS["vues"]), {"genere_le": int(T), "complet": True, "vues": v}, 900, D._valide_vues)
        monkeypatch.setattr(D, "construire", _interdit)
        assert D._vues()["commun"]["genere_le"] == int(T)
        assert D._liste(False)["disponible"] is True
    finally:
        D.vider()
