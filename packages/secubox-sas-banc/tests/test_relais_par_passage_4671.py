# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4671 : relais Tor PAR PASSAGE, vers les C2 déjà identifiés pour l'échantillon. Aucun relais réel : dossiers
temporaires seulement."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import passage as ps  # noqa: E402
from sas_banc import reglage as rg  # noqa: E402
from sas_banc.clone import Chemins, lire_c2  # noqa: E402
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_relais_4671", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)
BASE = (PKG / "conf/sas-banc.toml").read_text(encoding="utf-8")
SHA = "a" * 64
COURANT = "20261211120000-0000ffff"


def _passage(racine: Path, ident: str, sha: str, exemples: list[str], port: int = 6667, flux: int = 5):
    d = racine / "var/lib/secubox-sas-banc/passages" / ident
    d.mkdir(parents=True)
    (d / "rapport.json").write_text(json.dumps({"id": ident, "sha256": sha, "c2_groupes": [
        {"proto": "tcp", "port": port, "flux": flux, "exemples": exemples}]}))


def _toml(tmp_path: Path, corps: str) -> Path:
    p = tmp_path / "c.toml"
    p.write_text(corps)
    return p


# ------------------------------------------------------------------ réglage
def test_mode_passage_sans_destination(tmp_path):
    r = lire_c2(_toml(tmp_path, '[c2.relais_tor]\nactif = true\nmode = "passage"\n'))
    assert r["relais"]["mode"] == "passage" and r["relais"]["destination"] == ""
    e = rg.lire(tmp_path / "c.toml")
    assert e["mode"] == "passage" and e["valide"] and e["destination"] is None


def test_retrocompat_sans_mode_reste_fixe(tmp_path):
    r = lire_c2(_toml(tmp_path, '[c2.relais_tor]\nactif = true\ndestination = "8.8.4.4:6667"\n'))
    assert r["relais"]["mode"] == "fixe" and r["relais"]["destination"] == "8.8.4.4:6667"
    assert rg.lire(tmp_path / "c.toml")["mode"] == "fixe"
    # fixe sans destination : invalide (inchangé) ; mode inconnu : invalide
    assert lire_c2(_toml(tmp_path, '[c2.relais_tor]\nactif = true\n'))["relais_refus"] == "reglage_invalide"
    assert "relais" not in lire_c2(_toml(tmp_path, '[c2.relais_tor]\nactif = true\nmode = "ouvert"\n'))


# ------------------------------------------------------------------ C2 de l'échantillon
def test_c2_de_l_echantillon_zero_un_plusieurs_et_borne(tmp_path):
    passages = tmp_path / "var/lib/secubox-sas-banc/passages"
    passages.mkdir(parents=True)
    assert rg.c2_de_l_echantillon(passages, SHA) == []                       # 0 passage antérieur
    _passage(tmp_path, "20261210000000-00000001", SHA, ["8.8.4.4"])
    _passage(tmp_path, "20261210000000-00000002", "b" * 64, ["9.9.9.9"])    # autre échantillon : ignoré
    assert rg.c2_de_l_echantillon(passages, SHA) == ["8.8.4.4:6667"]
    _passage(tmp_path, "20261210000000-00000003", SHA,
             ["1.1.1.1", "1.0.0.1:23", "10.0.0.1", "127.0.0.1", "203.0.113.9", "8.8.4.4", "1.1.1.2", "1.1.1.3"])
    l = rg.c2_de_l_echantillon(passages, SHA)
    # privées/locales/réservées écartées, borne N = 4, sans doublon, plus récent d'abord
    assert len(l) == rg.RELAIS_PASSAGE_MAX == 4 and len(set(l)) == 4
    assert all(rg.valider_destination(d) == d for d in l)
    assert not any(d.startswith(("10.", "127.", "203.0.113.")) for d in l)
    assert rg.c2_de_l_echantillon(passages, SHA, n=99) == l                  # borne dure
    assert rg.c2_de_l_echantillon(passages, "../x") == []


def test_c2_de_l_echantillon_exclut_le_passage_courant(tmp_path):
    passages = tmp_path / "var/lib/secubox-sas-banc/passages"
    _passage(tmp_path, COURANT, SHA, ["8.8.4.4"])
    assert rg.c2_de_l_echantillon(passages, SHA, exclure=COURANT) == []


# ------------------------------------------------------------------ orchestrateur (avant le clone)
@pytest.fixture
def audits(monkeypatch):
    vus = []
    monkeypatch.setattr(ps, "audit", lambda ev, ident, raison: vus.append((ev, ident, raison)))
    return vus


def _reglage_passage():
    return {"reponse": "rien", "relais": {"actif": True, "mode": "passage", "destination": "", "socks": "127.0.0.1:9058",
                                          "duree_max": 120, "octets_max": 1}}


def test_orchestrateur_aucun_c2_pas_de_relais(tmp_path, audits):
    c = Chemins(tmp_path)
    c.passages.mkdir(parents=True)
    r, rap = _reglage_passage(), {"sha256": SHA}
    ps._relais_par_passage(c, COURANT, rap, r)
    assert "relais" not in r and r["relais_refus"] == "aucun_c2" and rap["relais_passage"] == [] and audits == []


def test_orchestrateur_un_et_plusieurs_c2_audit_masque(tmp_path, audits):
    c = Chemins(tmp_path)
    _passage(tmp_path, "20261210000000-00000001", SHA, ["8.8.4.4", "1.1.1.1:23", "192.168.1.1"])
    r, rap = _reglage_passage(), {"sha256": SHA}
    ps._relais_par_passage(c, COURANT, rap, r)
    assert r["relais"]["destinations"] == ["8.8.4.4:6667", "1.1.1.1:23"]
    assert rap["relais_passage"] == ["8.x.x.x:6667", "1.x.x.x:23"]
    assert audits == [("banc_relais_passage", COURANT, "8.x.x.x:6667,1.x.x.x:23")]
    assert "8.8.4.4" not in json.dumps(audits)


def test_orchestrateur_mode_fixe_inchange(tmp_path, audits):
    c = Chemins(tmp_path)
    _passage(tmp_path, "20261210000000-00000001", SHA, ["8.8.4.4"])
    r = {"reponse": "rien", "relais": {"actif": True, "mode": "fixe", "destination": "9.9.9.9:23"}}
    ps._relais_par_passage(c, COURANT, {"sha256": SHA}, r)
    assert r["relais"] == {"actif": True, "mode": "fixe", "destination": "9.9.9.9:23"} and audits == []


def test_ctl_audit_relais_passage_motif_strict(tmp_path):
    ctl = PKG / "sbin/secubox-sas-bancctl"
    if os.geteuid() == 0:
        pytest.skip("mode essai refusé sous root")
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(tmp_path))
    ok = subprocess.run([str(ctl), "audit", "banc_relais_passage", COURANT, "8.x.x.x:6667,1.x.x.x:23"],
                        capture_output=True, text=True, env=env)
    assert ok.returncode == 0, ok.stderr
    for raison in ("8.8.4.4:6667", "8.x.x.x:6667,1.x.x.x:1,2.x.x.x:2,3.x.x.x:3,4.x.x.x:4", "a b"):
        p = subprocess.run([str(ctl), "audit", "banc_relais_passage", COURANT, raison], capture_output=True, env=env)
        assert p.returncode != 0, raison
    assert subprocess.run([str(ctl), "audit", "banc_relais_passage", "-", "8.x.x.x:1"], capture_output=True,
                          env=env).returncode != 0
    lignes = (tmp_path / "var/log/secubox/audit.log").read_text().splitlines()
    assert len(lignes) == 1 and json.loads(lignes[0])["raison"] == "8.x.x.x:6667,1.x.x.x:23"


# ------------------------------------------------------------------ ctl root (double tampon)
@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "racine"
    (r / "etc/secubox").mkdir(parents=True)
    (r / "etc/tor/torrc.d").mkdir(parents=True)
    (r / "usr/share/secubox-sas-banc").mkdir(parents=True)
    (r / "usr/share/secubox-sas-banc/tor-sas-banc.conf").write_text("SocksPort 127.0.0.1:9058\n")
    (r / "run/secubox-sas-banc").mkdir(parents=True)
    (r / "etc/secubox/sas-banc.toml").write_text(BASE)
    return r


def _appliquer(r, **d):
    (r / "run/secubox-sas-banc/demande-relais").write_text(json.dumps(d))
    return rg.appliquer(rg.Chemins(r), recharger=lambda: True)


def test_appliquer_mode_passage_sans_destination(racine):
    res = _appliquer(racine, acteur="admin", actif=True, mode="passage")
    assert res["ok"] and res["mode"] == "passage" and res["destination"] is None
    e = rg.lire(racine / "etc/secubox/sas-banc.toml")
    assert e["actif"] and e["mode"] == "passage" and e["valide"]
    journal = json.loads((racine / "var/log/secubox/audit.log").read_text().splitlines()[-1])
    assert journal["mode"] == "passage" and journal["raison"] == "active"
    # retour en fixe avec destination
    res = _appliquer(racine, acteur="admin", actif=True, mode="fixe", destination="8.8.4.4:6667")
    assert res["ok"] and rg.lire(racine / "etc/secubox/sas-banc.toml")["mode"] == "fixe"


def test_appliquer_retrocompat_destination_seule_reste_fixe(racine):
    res = _appliquer(racine, acteur="admin", actif=True, destination="8.8.4.4:6667")
    assert res["ok"] and res["mode"] == "fixe"
    assert _appliquer(racine, acteur="admin", actif=True, mode="ouvert")["raison"] == "mode_invalide"
    assert _appliquer(racine, acteur="admin", actif=True, mode="fixe",
                      destination="10.0.0.1:23")["raison"] == "destination_invalide"


# ------------------------------------------------------------------ API
@pytest.fixture
def api(tmp_path, monkeypatch):
    run, reg = tmp_path / "run", tmp_path / "reglage"
    run.mkdir()
    reg.mkdir()
    conf = tmp_path / "sas-banc.toml"
    conf.write_text(BASE)
    (tmp_path / "tcp").write_text("  sl\n")
    monkeypatch.setattr(main, "PASSAGES", tmp_path / "passages")
    monkeypatch.setattr(main, "RUN", run)
    monkeypatch.setattr(main, "CONF", conf)
    monkeypatch.setattr(main, "RESULTAT_RELAIS", reg / "resultat.json")
    monkeypatch.setattr(main, "PROC_TCP", tmp_path / "tcp")
    monkeypatch.setattr(main, "TORRC_D", tmp_path / "torrc.d")
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


G = {"X-SBX-Geste": "1"}


def test_api_mode_passage(api):
    c, tmp = api
    assert c.get("/relais").json()["mode"] == "fixe"
    assert c.post("/relais", json={"actif": True, "mode": "passage"}).status_code == 400          # geste requis
    assert c.post("/relais", json={"actif": True, "mode": "passage"}, headers=G).json() == {"etat": "demande"}
    d = json.loads((tmp / "run/demande-relais").read_text())
    assert d == {"acteur": "admin", "actif": True, "destination": None, "mode": "passage"}
    assert c.post("/relais", json={"actif": True, "mode": "passage", "destination": "8.8.4.4:1"},
                  headers=G).status_code == 400
    assert c.post("/relais", json={"actif": True, "mode": "ouvert"}, headers=G).status_code == 422
    (tmp / "sas-banc.toml").write_text('[c2.relais_tor]\nactif = true\nmode = "passage"\n')
    j = c.get("/relais").json()
    assert j["mode"] == "passage" and j["actif"] and j["destination_masquee"] is None
    assert c.post("/relais", json={"actif": True}, headers=G).status_code == 200                # mode réglé gardé


def test_api_fixe_sans_destination_refuse(api):
    c, _ = api
    assert c.post("/relais", json={"actif": True, "mode": "fixe"}, headers=G).status_code == 400
