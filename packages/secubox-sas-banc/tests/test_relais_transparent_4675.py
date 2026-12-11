# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4675 : relais Tor TRANSPARENT — relaie la connexion que le robot établit RÉELLEMENT, dès le 1er passage, sans C2
connu d'avance. Aucun relais réel : réglage, orchestrateur (audit du C2 relayé, masqué), ctl, API. La décision de
relayer (et le choix de la destination) est prise par le PUITS au runtime (voir internal/puits, go test)."""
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

_spec = importlib.util.spec_from_file_location("sas_banc_api_relais_4675", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)
BASE = (PKG / "conf/sas-banc.toml").read_text(encoding="utf-8")
COURANT = "20261211120000-0000ffff"


def _toml(tmp_path: Path, corps: str) -> Path:
    p = tmp_path / "c.toml"
    p.write_text(corps)
    return p


# ------------------------------------------------------------------ réglage
def test_mode_transparent_sans_destination(tmp_path):
    r = lire_c2(_toml(tmp_path, '[c2.relais_tor]\nactif = true\nmode = "transparent"\n'))
    assert r["relais"]["mode"] == "transparent" and r["relais"]["destination"] == ""
    assert r["relais"]["socks"] == "127.0.0.1:9058"
    e = rg.lire(tmp_path / "c.toml")
    assert e["mode"] == "transparent" and e["valide"] and e["destination"] is None


def test_transparent_dans_modes_relais():
    assert "transparent" in rg.MODES_RELAIS


# ------------------------------------------------------------------ orchestrateur (après le passage)
@pytest.fixture
def audits(monkeypatch):
    vus = []
    monkeypatch.setattr(ps, "audit", lambda ev, ident, raison: vus.append((ev, ident, raison)))
    return vus


def test_relais_par_passage_ignore_le_transparent(tmp_path, audits):
    """Le mode transparent n'a aucune liste figée avant le clone : _relais_par_passage ne le touche pas."""
    c = Chemins(tmp_path)
    c.passages.mkdir(parents=True)
    r = {"reponse": "rien", "relais": {"actif": True, "mode": "transparent", "destination": "", "socks": "127.0.0.1:9058"}}
    ps._relais_par_passage(c, COURANT, {"sha256": "a" * 64}, r)
    assert r["relais"]["mode"] == "transparent" and "destinations" not in r["relais"] and audits == []


def test_audit_relais_transparent_seulement_les_flux_etablis(audits):
    """Une ligne d'audit par C2 réellement relayé (verdict relaye, raison c2_tor_transparent…), destination MASQUÉE.
    Aucun audit pour un balayage (verdict puits) ni un refus de Tor (raison c2_refus…)."""
    flux = [
        {"proto": "tcp", "dest": "203.0.113.9", "port": 6667, "verdict": "relaye", "raison": "c2_tor_transparent_3s"},
        {"proto": "tcp", "dest": "198.51.100.2", "port": 23, "verdict": "puits", "raison": "c2_transparent_balayage_20s"},
        {"proto": "tcp", "dest": "203.0.113.9", "port": 6667, "verdict": "relaye", "raison": "c2_tor_transparent_1s"},
        {"proto": "tcp", "dest": "8.8.4.4", "port": 80, "verdict": "puits", "raison": "c2_refus_tor_indisponible_0s"},
    ]
    masque = ps._audit_relais_transparent(COURANT, flux)
    assert masque == ["203.x.x.x:6667"]  # une seule destination, sans doublon, masquée
    assert audits == [("banc_relais_transparent", COURANT, "203.x.x.x:6667")]
    assert "203.0.113.9" not in json.dumps(audits)  # jamais l'adresse en clair


def test_ctl_audit_relais_transparent_motif_strict(tmp_path):
    ctl = PKG / "sbin/secubox-sas-bancctl"
    if os.geteuid() == 0:
        pytest.skip("mode essai refusé sous root")
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(tmp_path))
    ok = subprocess.run([str(ctl), "audit", "banc_relais_transparent", COURANT, "203.x.x.x:6667"],
                        capture_output=True, text=True, env=env)
    assert ok.returncode == 0, ok.stderr
    for raison in ("203.0.113.9:6667", "203.x.x.x:6667,1.x.x.x:23", "a b"):  # clair, 2 entrées, texte : refusés
        p = subprocess.run([str(ctl), "audit", "banc_relais_transparent", COURANT, raison], capture_output=True, env=env)
        assert p.returncode != 0, raison
    lignes = (tmp_path / "var/log/secubox/audit.log").read_text().splitlines()
    assert len(lignes) == 1 and json.loads(lignes[0])["raison"] == "203.x.x.x:6667"


def test_sudoers_autorise_l_audit_transparent():
    """Sans l'entrée sudoers, l'audit root du relais transparent (appelé via `sudo -n …`) serait refusé."""
    s = (PKG / "debian/secubox-sas-banc.sudoers").read_text()
    assert "secubox-sas-bancctl audit banc_relais_transparent *" in s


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


def test_appliquer_mode_transparent_sans_destination(racine):
    res = _appliquer(racine, acteur="admin", actif=True, mode="transparent")
    assert res["ok"] and res["mode"] == "transparent" and res["destination"] is None
    e = rg.lire(racine / "etc/secubox/sas-banc.toml")
    assert e["actif"] and e["mode"] == "transparent" and e["valide"]
    journal = json.loads((racine / "var/log/secubox/audit.log").read_text().splitlines()[-1])
    assert journal["mode"] == "transparent" and journal["raison"] == "active"
    # désactivation : retour en observation (rien ne sort)
    assert _appliquer(racine, acteur="admin", actif=False)["ok"]
    assert rg.lire(racine / "etc/secubox/sas-banc.toml")["actif"] is False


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


def test_api_mode_transparent(api):
    c, tmp = api
    # dépôt sans destination
    assert c.post("/relais", json={"actif": True, "mode": "transparent"}, headers=G).json() == {"etat": "demande"}
    d = json.loads((tmp / "run/demande-relais").read_text())
    assert d == {"acteur": "admin", "actif": True, "destination": None, "mode": "transparent"}
    # transparent + destination : refusé (la cible est choisie par l'échantillon)
    assert c.post("/relais", json={"actif": True, "mode": "transparent", "destination": "8.8.4.4:1"},
                  headers=G).status_code == 400
    # GET expose le mode
    (tmp / "sas-banc.toml").write_text('[c2.relais_tor]\nactif = true\nmode = "transparent"\n')
    j = c.get("/relais").json()
    assert j["mode"] == "transparent" and j["actif"] and j["destination_masquee"] is None
    # toggle actif sans re-préciser le mode : gardé
    assert c.post("/relais", json={"actif": True}, headers=G).status_code == 200
