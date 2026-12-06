# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4105 : Deception Center — lecture en JWT, gestes par wafctl (simulé) et audités, faux positifs notés."""
import json
import time
from types import SimpleNamespace

import pytest

from .test_gestes_ia_3716 import _importer_waf


@pytest.fixture
def c(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    waf = _importer_waf()
    from api import deception as d
    from secubox_core.auth import require_jwt
    now = int(time.time())
    (tmp_path / "props.json").write_text(json.dumps({"genere_le": now, "mode": "propose", "propositions": [
        {"ip": "8.8.8.8", "actor": "ACT-0634", "risque": 82, "confiance": 70, "hostiles": 40, "expire": now + 600,
         "raison": "persistant"}]}))
    (tmp_path / "decors.json").write_text(json.dumps({"hotes": {"cloud.exemple": "nextcloud", "x.exemple": "inconnu"}}))
    (tmp_path / "leurres-ip.json").write_text(json.dumps({"format": 1, "entrees": {
        "1.1.1.1": {"fin": now + 3600, "motif": "ai-ban"}, "198.51.100.10": {"fin": now - 10, "motif": "échu"}}}))
    (tmp_path / "mesures.json").write_text(json.dumps({"mesures": [{"niveau": "TARPIT", "ips": ["a", "b"]},
                                                                    {"niveau": "DELAY", "ips": ["c"]}]}))
    lignes = [{"timestamp": "2026-11-30T09:00:00Z", "client_ip": "1.1.1.1", "host": "cloud.exemple", "path": "/login",
               "category": "leurre_redirige", "leurre": "decor:nextcloud:connexion"},
              {"timestamp": "2026-11-30T09:01:00Z", "client_ip": "1.1.1.1", "host": "x.exemple", "path": "/.env",
               "category": "leurre_redirige", "leurre": "secret", "marque_revenue": ["x"]},
              {"timestamp": "2026-11-30T09:02:00Z", "client_ip": "203.0.113.1", "host": "a", "path": "/", "category": "scanners"}]
    (tmp_path / "threats.log").write_text("".join(json.dumps(x) + "\n" for x in lignes))
    for nom, f in (("PROPOSITIONS", "props.json"), ("DECORS", "decors.json"), ("DETOURNES", "leurres-ip.json"),
                   ("MESURES", "mesures.json"), ("JOURNAL", "threats.log"), ("FAUX_POSITIFS", "fp.jsonl")):
        monkeypatch.setattr(d, nom, tmp_path / f)
    appels = []

    def faux_run(argv, **kw):
        appels.append(argv)
        refus = argv[3] == "leurre" and argv[4] == "9.9.9.9"
        return SimpleNamespace(returncode=1 if refus else 0, stdout="" if refus else "ok", stderr="refus:protegee" if refus else "")
    monkeypatch.setattr(d.subprocess, "run", faux_run)
    monkeypatch.setattr(waf, "AUDIT_LOG", tmp_path / "audit.log")
    client = TestClient(waf.app)
    client.waf, client.appels, client.tmp = waf, appels, tmp_path
    waf.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        yield client
    finally:
        waf.app.dependency_overrides.clear()


def test_refuse_sans_jwt(c):
    c.waf.app.dependency_overrides.clear()
    assert c.get("/deception").status_code in (401, 403)
    for g in ("detourner", "lever", "faux-positif"):
        assert c.post("/deception/" + g, json={"ip": "8.8.8.8"}).status_code in (401, 403)


def test_vue_rassemble_les_sources(c):
    v = c.get("/deception").json()
    assert v["mode"] == "propose" and [p["acteur"] for p in v["propositions"]] == ["ACT-0634"]
    assert {x["hote"]: x["connu"] for x in v["decors"]} == {"cloud.exemple": True, "x.exemple": False}
    assert [x["ip"] for x in v["detournes"]] == ["1.1.1.1"]                       # l'entrée échue n'est plus là
    assert v["crans"] == {"TARPIT": 2, "DELAY": 1}
    assert v["pages"] == {"decor:nextcloud:connexion": 1, "secret": 1}                  # seul leurre_redirige est compté
    assert v["evenements"][0]["chemin"] == "/.env" and v["evenements"][0]["marque_revenue"] is True
    assert all(s is None for s in v["sources"].values())


def test_sources_absentes_dites_jamais_inventees(c, monkeypatch):
    from api import deception as d
    monkeypatch.setattr(d, "PROPOSITIONS", c.tmp / "absent.json")
    v = c.get("/deception").json()
    assert v["sources"]["propositions"] == "absent" and v["propositions"] == []


def test_detourner_par_wafctl_et_audite(c):
    r = c.post("/deception/detourner", json={"ip": "8.8.8.8", "duree_s": 7200})
    assert r.status_code == 200 and c.appels[-1] == ["sudo", "-n", "/usr/sbin/wafctl", "leurre", "8.8.8.8", "7200s"]
    assert "deception-detourner" in (c.tmp / "audit.log").read_text()
    r = c.post("/deception/detourner", json={"ip": "9.9.9.9"})
    assert r.status_code == 409 and "refus:protegee" in r.text
    assert "deception-detourner-refuse" in (c.tmp / "audit.log").read_text()


@pytest.mark.parametrize("ip", ["192.168.1.5", "10.10.0.2", "fe80::1", "127.0.0.1", "pas-une-ip"])
def test_jamais_une_adresse_non_publique(c, ip):
    assert c.post("/deception/detourner", json={"ip": ip}).status_code == 422
    assert c.appels == []


@pytest.mark.parametrize("duree", [60, 8 * 86400])
def test_duree_bornee(c, duree):
    assert c.post("/deception/detourner", json={"ip": "8.8.8.8", "duree_s": duree}).status_code == 422


def test_lever_et_faux_positif(c):
    assert c.post("/deception/lever", json={"ip": "1.1.1.1"}).status_code == 200
    assert c.appels[-1][3:] == ["leurre-lever", "1.1.1.1"]
    assert c.post("/deception/faux-positif", json={"ip": "8.8.8.8"}).status_code == 200
    v = c.get("/deception").json()
    assert v["faux_positifs"] == {"total": 1, "adresses": ["8.8.8.8"]}
    assert "deception-faux-positif" in (c.tmp / "audit.log").read_text()


def test_page_et_onglet():
    """La page n'insère aucun texte du journal en HTML, ne charge rien d'extérieur et est atteinte par un onglet."""
    from pathlib import Path
    www = Path(__file__).resolve().parents[1] / "www" / "waf"
    page = (www / "deception.html").read_text(encoding="utf-8")
    assert "innerHTML" not in page and "insertAdjacentHTML" not in page and "document.write" not in page
    # Seuls scripts autorisés, même origine : le dernier relevé et l'i18n partagée (#4387).
    import re
    assert set(re.findall(r'<script src="([^"]+)"', page)) <= {"/shared/dernier-releve.js", "/shared/i18n.js"}
    assert "https://" not in page
    assert "/api/v1/waf/deception" in page and "onglet:'deception'" in page
    index = (www / "index.html").read_text(encoding="utf-8")
    assert 'data-tab="deception"' in index and "deception: 'deception'" in index


def test_detournement_porte_ses_pages_servies(c):
    det = {x["ip"]: x for x in c.get("/deception").json()["detournes"]}["1.1.1.1"]
    assert det["servies"] == 2 and det["hotes"] == ["cloud.exemple", "x.exemple"] and det["derniere"].startswith("2026-11-30")


def test_auto_detourne_les_propositions_avec_garde_fous(c, monkeypatch):
    from api import deception as d
    cfg = c.tmp / "deception.toml"
    monkeypatch.setattr(d, "CONFIG", cfg)
    monkeypatch.setattr(d, "ETAT_AUTO", c.tmp / "auto.json")
    now = int(time.time())
    (c.tmp / "props.json").write_text(json.dumps({"mode": "propose", "propositions": [
        {"ip": "8.8.8.8", "actor": "A", "risque": 80}, {"ip": "8.8.4.4", "actor": "B", "risque": 20},
        {"ip": "1.1.1.1", "actor": "C", "risque": 90},                 # déjà détournée
        {"ip": "9.9.9.9", "actor": "D", "risque": 90},                 # wafctl refuse (plage protégée)
        {"ip": "192.168.1.5", "actor": "E", "risque": 99}]}))          # privée
    assert d.appliquer_auto(now)["poses"] == 0 and c.appels == []    # sans fichier : mode propose, rien d'automatique
    cfg.write_text('mode = "auto"\nduree_s = 7200\nmax_heure = 50\nrisque_min = 50\n')
    r = d.appliquer_auto(now)
    assert r == {"mode": "auto", "poses": 1, "refus": 1, "plafond_atteint": False}
    assert [a[3:] for a in c.appels] == [["leurre", "8.8.8.8", "7200s"], ["leurre", "9.9.9.9", "7200s"]]
    audit = (c.tmp / "audit.log").read_text()
    assert "deception-auto-detourner" in audit and "deception-auto-refuse" in audit and "auto-actord" in audit
    assert d.appliquer_auto(now + 60)["poses"] == 0 and len(c.appels) == 2      # une fois chacune, refus non retenté
    assert c.get("/deception").json()["mode"] == "auto"


def test_auto_plafond_horaire_et_faux_positif(c, monkeypatch):
    from api import deception as d
    cfg = c.tmp / "deception.toml"
    cfg.write_text('mode = "auto"\nmax_heure = 2\n')
    monkeypatch.setattr(d, "CONFIG", cfg)
    monkeypatch.setattr(d, "ETAT_AUTO", c.tmp / "auto.json")
    (c.tmp / "fp.jsonl").write_text(json.dumps({"ip": "8.8.8.8"}) + "\n")
    ips = ["8.8.8.8", "8.8.4.4", "4.4.4.4", "4.2.2.2"]
    (c.tmp / "props.json").write_text(json.dumps({"propositions": [{"ip": i, "risque": 90} for i in ips]}))
    r = d.appliquer_auto(time.time())
    assert r["poses"] == 2 and r["plafond_atteint"] is True
    assert [a[4] for a in c.appels] == ["8.8.4.4", "4.4.4.4"]         # le faux positif est sauté, le plafond arrête


def test_vue_mode_auto_et_detournements_marques(c, monkeypatch):
    from api import deception as d
    cfg, etat = c.tmp / "deception.toml", c.tmp / "auto.json"
    cfg.write_text('mode = "auto"\nmax_heure = 50\n')
    etat.write_text(json.dumps({"recents": [time.time() - 60, time.time() - 7200], "deja": ["1.1.1.1", "9.9.9.9"], "dernier": 1}))
    monkeypatch.setattr(d, "CONFIG", cfg)
    monkeypatch.setattr(d, "ETAT_AUTO", etat)
    v = c.get("/deception").json()
    assert v["auto_etat"] == {"heure": 1, "dernier": 1, "traitees": 2}
    assert {x["ip"]: x["auto"] for x in v["detournes"]} == {"1.1.1.1": True}
