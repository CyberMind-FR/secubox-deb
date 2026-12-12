# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API de lecture du sas telnet (#4398) : gardes, aucune adresse dans /status, aucune route d'action, lecture sûre."""
from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

from api import main
from secubox_core.auth import require_jwt, require_lecture


@pytest.fixture()
def env(tmp_path, monkeypatch):
    hote = tmp_path / "hote"
    sess = tmp_path / "sessions"
    hote.mkdir()
    sess.mkdir()
    (tmp_path / "etat.json").write_text(json.dumps({"mode": "observation", "redirection_demandee": False,
                                                     "redirection_active": False, "sonde_ok": True, "sorties_bloquees": 12}))
    rapport = {"sessions": [{"id": "20261206T100000Z-000000000001", "debut": "2999-01-01T00:00:00Z", "src": "203.0.113.5",
                             "accepte": True, "commandes": ["enable", "<script>alert(1)</script>"],
                             "famille": ["ressemble à Mirai (motif x)"]}],
               "campagnes": [{"id": "abc"}],
               "signatures": [{"empreinte": "0123456789abcdef", "famille": "inconnue", "justification": [], "marqueurs": ["FDPTOP"],
                               "sessions": 2, "sources": ["203.0.113.5", "198.51.100.7"], "reseaux_24": 2}],
               "indicateurs": [{"genre": "url", "valeur": "http://192.0.2.1/x"}]}
    (hote / "analyse.json").write_text(json.dumps(rapport))
    (hote / "resume.json").write_text(json.dumps({"sessions_24h": 1, "connexions_acceptees_24h": 1, "campagnes": 1,
                                                  "familles_24h": {"Mirai": 1}}))
    (tmp_path / "preuve.json").write_text(json.dumps({"t": "x", "essais": 15, "fuites": 0, "prouve": True}))
    monkeypatch.setattr(main, "PREUVE", tmp_path / "preuve.json")
    (sess / "20261206T100000Z-000000000001.jsonl").write_text('{"type":"debut","src":"203.0.113.5"}\nxx\n')
    os.symlink("/etc/passwd", sess / "20261206T100000Z-000000000002.jsonl")
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat.json")
    monkeypatch.setattr(main, "HOTE", hote)
    monkeypatch.setattr(main, "SESSIONS", sess)
    ech = tmp_path / "ech"
    ech.mkdir()
    monkeypatch.setattr(main, "ECHANTILLONS", ech)
    main.app.dependency_overrides.clear()
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


def test_gardes(env, monkeypatch):
    # Hors mode tableau de bord (qui ouvre la seule lecture SANS adresse, /status, au LAN : voulu).
    import secubox_core.auth as auth
    monkeypatch.setattr(auth, "mode_tableau_de_bord_actif", lambda: False)
    for route in ("/status", "/arriere-plans", "/sessions", "/campagnes", "/indicateurs", "/signatures", "/echantillons", "/echantillons/" + "a" * 64 + ".zip",
                  "/sessions/20261206T100000Z-000000000001"):
        assert env.get(route).status_code in (401, 403), route
    assert env.get("/health").status_code == 200


def test_seuls_gestes_redirection_et_collecte():
    # #4399 : gestes énumérés (décision du 06/12) ; #4525 ajoute le geste par module du catalogue (/module/{nom}).
    posts = sorted(r.path for r in main.app.routes if "POST" in getattr(r, "methods", set()))
    # #4681 ajoute /protection (actif | observation).
    assert posts == ["/banzai", "/collecte", "/module/{nom}", "/protection", "/redirection"]


def test_status_sans_adresse(env):
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "t"}
    r = env.get("/status").json()
    assert r["sessions_24h"] == 1 and r["sorties_reelles"] == 0 and r["familles_24h"] == {"Mirai": 1}
    assert "203.0.113.5" not in json.dumps(r)
    assert r["redirection_active"] is False and r["collecte"]["active"] is False
    ap = env.get("/arriere-plans").json()["arriere_plans"]
    assert [a["id"] for a in ap if a["verrouille"]] == ["reel", "hybride"]


def test_sessions_jwt(env):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    assert env.get("/sessions").json()["sessions"][0]["commandes"] == 2
    r = env.get("/sessions/20261206T100000Z-000000000001").json()
    assert len(r["evenements"]) == 1
    assert env.get("/sessions/20261206T100000Z-000000000002").status_code == 404  # lien symbolique refusé
    assert env.get("/sessions/..%2F..%2Fetc%2Fpasswd").status_code in (400, 404)


def test_echantillons_4428(env, tmp_path):
    """Collecteur (#4428) : fiches et zip sous require_jwt, empreinte validée, lien symbolique refusé."""
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "admin"}
    ech = main.ECHANTILLONS
    sha = "b" * 64
    (ech / "index.json").write_text(json.dumps({"url_sha": {"http://192.0.2.1/x": sha},
                                                "echantillons": {sha: {"sha256": sha, "derniere": "2026-12-06T00:00:00Z"}}}))
    (ech / f"{sha}.zip").write_bytes(b"PK\x03\x04zip")
    os.symlink("/etc/passwd", ech / ("c" * 64 + ".zip"))
    (ech / "collecte.json").write_text(json.dumps({"demandee": True, "active": True, "sondes": [{"bloquee": True}] * 7}))
    assert env.get("/status").json()["collecte"] == {"demandee": True, "active": True, "raison": None, "maj": None,
                                                     "sondes": 7, "sondes_bloquees": 7}
    assert env.get("/echantillons").json()["echantillons"][0]["sha256"] == sha
    r = env.get(f"/echantillons/{sha}.zip")
    assert r.status_code == 200 and r.content == b"PK\x03\x04zip"
    assert r.headers["content-type"] == "application/zip" and "attachment" in r.headers["content-disposition"]
    assert env.get("/echantillons/" + "c" * 64 + ".zip").status_code == 404
    assert env.get("/echantillons/..%2fetc.zip").status_code in (400, 404)
    assert env.get("/echantillons/" + "B" * 64 + ".zip").status_code == 400


def _preuve(tmp_path, ok=True, age=0):
    import time
    t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age))
    (tmp_path / "preuve.json").write_text(json.dumps({"t": t, "essais": 15, "fuites": 0 if ok else 1, "prouve": ok}))


@pytest.fixture()
def gestes(env, tmp_path, monkeypatch):
    g = tmp_path / "gestes"
    g.mkdir()
    monkeypatch.setattr(main, "GESTES", g)
    monkeypatch.setattr(main, "RESULTATS", g)
    return g


def test_gestes_gardes_4399(env, gestes, monkeypatch):
    import secubox_core.auth as auth
    monkeypatch.setattr(auth, "mode_tableau_de_bord_actif", lambda: False)
    for route in ("/redirection", "/collecte"):
        assert env.post(route, json={"actif": False}, headers={"X-SBX-Geste": "1"}).status_code in (401, 403)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    assert env.post("/redirection", json={"actif": False}).status_code == 403          # sans en-tête de geste
    assert env.post("/redirection", json={"actif": "oui"}, headers={"X-SBX-Geste": "1"}).status_code == 422


def test_activation_refusee_sans_preuve_4399(env, gestes, tmp_path):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    for ok, age in ((False, 0), (True, 3 * 3600)):
        _preuve(tmp_path, ok, age)
        for route in ("/redirection", "/collecte", "/banzai"):
            r = env.post(route, json={"actif": True}, headers={"X-SBX-Geste": "1"})
            assert r.status_code == 409 and "isolement" in r.json()["detail"]
    assert not (gestes / "demande.json").exists()


def test_geste_depose_puis_resultat_4399(env, gestes, tmp_path, monkeypatch):
    """La demande est déposée (acteur assaini) ; root répond ; l'API rend le résultat. Couper : sans preuve."""
    import threading
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "ad<min>; rm"}
    (tmp_path / "preuve.json").unlink()
    vu = {}

    def root():
        import time
        for _ in range(50):
            d = gestes / "demande.json"
            if d.exists():
                vu.update(json.loads(d.read_text()))
                (gestes / f"resultat-{vu['id']}.json").write_text(json.dumps({"ok": True, "motif": ""}))
                return
            time.sleep(0.05)
    th = threading.Thread(target=root)
    th.start()
    r = env.post("/redirection", json={"actif": False}, headers={"X-SBX-Geste": "1"})
    th.join()
    assert r.status_code == 200 and r.json()["applique"] is True
    assert vu["cle"] == "redirection" and vu["valeur"] == "off" and vu["acteur"] == "adminrm"


def test_ctl_audite_et_exige_la_preuve_4399():
    from pathlib import Path
    ctl = (Path(__file__).resolve().parents[1] / "sbin/secubox-sas-telnetctl").read_text()
    assert 'if ! _preuve_ok; then _audit "$cle" refuse' in ctl
    assert '_audit "geste_webui_$gcle"' in ctl


def test_dernier_echec_4428(env):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    h = main.ECHANTILLONS / "historique.jsonl"
    h.write_text('{"t":"a","url":"http://x/1","resultat":"collectee"}\n{"t":"b","url":"http://x/2","resultat":"echec : route"}\n')
    assert env.get("/echantillons").json()["dernier_echec"]["resultat"] == "echec : route"
    h.write_text(h.read_text() + '{"t":"c","url":"http://x/3","resultat":"collectee"}\n')
    assert env.get("/echantillons").json()["dernier_echec"] is None


def test_origine_et_essai_4428(env):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    ech = main.ECHANTILLONS
    a, b = "a" * 64, "b" * 64
    (ech / "index.json").write_text(json.dumps({"echantillons": {a: {"sha256": a, "derniere": "2"}, b: {"sha256": b, "derniere": "1"}}}))
    (ech / "historique.jsonl").write_text(
        json.dumps({"sha256": a, "url": "http://deb/README", "session": "essai-administrateur", "resultat": "collectee"}) + "\n" +
        json.dumps({"sha256": b, "url": "http://1.2.3.4/bins.sh", "session": "20261206T100000Z-000000000001", "resultat": "collectee"}) + "\n")
    r = env.get("/echantillons").json()
    f = {e["sha256"]: e for e in r["echantillons"]}
    assert f[a]["test"] is True and f[b]["test"] is False and r["reels"] == 1
    assert f[b]["origines"] == [{"url": "http://1.2.3.4/bins.sh", "session": "20261206T100000Z-000000000001", "decor": None, "arch_demandee": None}]


def test_signatures_jwt_sans_liste_d_adresses(env, monkeypatch):
    """#4457 : la table rend le NOMBRE de sources, jamais leur liste ; AS nul sans base locale (jamais estimé)."""
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    monkeypatch.setattr(main, "_lecteur_asn", lambda: None)
    r = env.get("/signatures").json()
    s = r["signatures"][0]
    assert r["observation"] is True and s["sources"] == 2 and s["as"] is None and s["reseaux_24"] == 2
    assert "203.0.113.5" not in json.dumps(r)


def test_decors_et_arch_demandee(env):
    """#4459 : suffixe connu → architecture demandée ; sinon le décor servi ; répartition par décor."""
    assert main._arch_demandee("http://192.0.2.1/bins/x.mips", "arm7") == "mips"
    assert main._arch_demandee("http://192.0.2.1:43689/i", "mipsel") == "mipsel"
    assert main._arch_demandee("http://192.0.2.1/i", None) is None
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    r = env.get("/decors").json()["decors"]
    assert r and all(set(x) == {"decor", "sessions", "acceptees", "echantillons"} for x in r)


def test_geo_par_session_4473():
    from api import main as m

    class L:
        def __init__(self, d):
            self.d = d

        def get(self, a):
            return self.d.get(a)
    asn = L({"8.8.8.8": {"autonomous_system_number": 15169, "autonomous_system_organization": "GOOGLE"}})
    pays = L({"8.8.8.8": {"country": {"iso_code": "us"}}})
    assert m._geo(asn, pays, "8.8.8.8") == {"asn": 15169, "as_nom": "GOOGLE", "pays": "US"}
    assert m._geo(None, None, "8.8.8.8") == {"asn": None, "as_nom": None, "pays": None}
    assert m._geo(asn, L({"1.1.1.1": {"country": {"iso_code": "<b>"}}}), "1.1.1.1")["pays"] is None
