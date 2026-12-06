# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4489 : remontée des captures d'un site (gk1) vers la box d'analyse (gk2) par le maillage.

De bout en bout sans réseau : l'API du « site » (TestClient) sert ses routes /remontee/ gardées par le compte de service
sas-lecture ; le tireur de la « box d'analyse » signe chaque GET (chemin exact, audience = nom du site), range sous
sites/<site>/, et l'API d'analyse fusionne en marquant le site.
"""
from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

import secubox_core.auth as auth
import secubox_core.compte_service as cs
from api import main, remontee
from secubox_core.auth import require_jwt

RACINE = Path(__file__).resolve().parents[1]
SID = "20261206T100000Z-0000000000a1"
SHA = "b" * 64


@pytest.fixture()
def site(tmp_path, monkeypatch):
    """CE site = gk1 : une session, une charge (zip opaque), une clé sas-lecture reconnue."""
    hote, sess, ech = tmp_path / "hote", tmp_path / "sessions", tmp_path / "ech"
    for d in (hote, sess, ech):
        d.mkdir()
    (hote / "analyse.json").write_text(json.dumps({"sessions": [
        {"id": SID, "debut": "2026-12-06T10:00:00Z", "fin": "2026-12-06T10:01:00Z", "src": "203.0.113.9",
         "commandes": ["enable"], "ioc": [{"valeur": "http://198.51.100.3/x.sh"}]}],
        "signatures": [], "campagnes": []}))
    (sess / f"{SID}.jsonl").write_text('{"type":"debut","src":"203.0.113.9"}\n{"type":"commande","texte":"enable"}\n')
    (ech / "index.json").write_text(json.dumps({"url_sha": {"http://198.51.100.3/x.sh": SHA}, "echantillons": {
        SHA: {"sha256": SHA, "derniere": "2026-12-06T10:01:00Z", "urls": ["http://198.51.100.3/x.sh"]}}}))
    (ech / f"{SHA}.zip").write_bytes(b"PK\x03\x04chiffre")
    monkeypatch.setattr(main, "HOTE", hote)
    monkeypatch.setattr(main, "SESSIONS", sess)
    monkeypatch.setattr(main, "ECHANTILLONS", ech)
    monkeypatch.setattr(main, "SITES", tmp_path / "sites-vide")
    monkeypatch.setattr(remontee, "CONF", tmp_path / "absente.toml")
    cle = Ed25519PrivateKey.generate()
    monkeypatch.setattr(cs, "cles_publiques", lambda compte: {cs._empreinte_cle(cle.public_key()): cle.public_key()} if compte == "sas-lecture" else {})
    monkeypatch.setattr(auth, "nom_box_locale", lambda: "gk1")
    monkeypatch.setattr(cs, "_DEMARRAGE", 0.0)  # jeton frappé dans la même seconde que l import
    monkeypatch.setattr(remontee.socket, "gethostname", lambda: "gk1.lan")
    main.app.dependency_overrides.clear()
    pem = cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return TestClient(main.app), pem


class _Rep(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _ouvreur(client):
    """Fait passer la requête du tireur par l'API du site, comme nginx (préfixe /api/v1/sas-telnet retiré)."""
    def ouvrir(req, timeout=None):
        m = re.fullmatch(r"http://10\.10\.0\.8:8799/api/v1/sas-telnet(/remontee/.+)", req.full_url)
        assert m, req.full_url
        r = client.get(m.group(1), headers=dict(req.header_items()))
        if r.status_code != 200:
            import urllib.error
            raise urllib.error.HTTPError(req.full_url, r.status_code, "refus", {}, None)
        return _Rep(r.content)
    return ouvrir


def test_routes_remontee_gardees_par_le_compte_seul(site):
    client, _ = site
    for chemin in ("/remontee/sessions", f"/remontee/session/{SID}", "/remontee/echantillons", f"/remontee/echantillon/{SHA}"):
        assert client.get(chemin).status_code == 401, chemin
        # Une session d'administrateur (HS256) n'y vaut rien : compte de service seulement.
        main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
        assert client.get(chemin, headers={"Authorization": "Bearer x.y.z"}).status_code == 401
        main.app.dependency_overrides.clear()
    assert "sas-lecture" in cs.COMPTES_SERVICE and cs.COMPTES_LIES_REQUETE["sas-lecture"] == frozenset({"GET"})


def test_jeton_lie_au_chemin_et_a_l_audience(site):
    client, pem = site
    h = remontee._entetes(pem, "gk1", "/remontee/sessions")
    assert client.get("/remontee/echantillons", headers=h).status_code == 401  # autre chemin
    autre = remontee._entetes(pem, "gk2", "/remontee/sessions")
    assert client.get("/remontee/sessions", headers=autre).status_code == 403   # autre box
    assert client.get("/remontee/sessions", headers=h).status_code == 200
    assert client.get("/remontee/sessions", headers=h).status_code == 401       # rejeu


def test_bout_en_bout_site_vers_analyse(site, tmp_path, monkeypatch):
    client, pem = site
    sites = tmp_path / "sites"
    sites.mkdir()
    b = remontee.passer_site({"nom": "gk1", "adresse": "10.10.0.8"}, pem, racine=sites, ouvrir=_ouvreur(client))
    assert b["ok"] and b["nouvelles_sessions"] == 1 and b["nouveaux_echantillons"] == 1, b
    assert (sites / "gk1" / "sessions" / f"{SID}.jsonl").read_text().count("\n") == 2
    assert (sites / "gk1" / "echantillons" / f"{SHA}.zip").read_bytes() == b"PK\x03\x04chiffre"
    # Second passage : rien de retiré deux fois.
    b2 = remontee.passer_site({"nom": "gk1", "adresse": "10.10.0.8"}, pem, racine=sites, ouvrir=_ouvreur(client))
    assert b2["ok"] and b2["nouvelles_sessions"] == 0 and b2["nouveaux_echantillons"] == 0

    # Box d'analyse (gk2) : ses captures locales vides, celles de gk1 fusionnées et marquées.
    vide = tmp_path / "gk2"
    for d in ("hote", "sessions", "ech"):
        (vide / d).mkdir(parents=True)
    monkeypatch.setattr(main, "HOTE", vide / "hote")
    monkeypatch.setattr(main, "SESSIONS", vide / "sessions")
    monkeypatch.setattr(main, "ECHANTILLONS", vide / "ech")
    monkeypatch.setattr(main, "SITES", sites)
    monkeypatch.setattr(remontee.socket, "gethostname", lambda: "gk2")
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[main.require_lecture] = lambda: {"sub": "admin"}
    try:
        ss = client.get("/sessions").json()["sessions"]
        assert [(s["id"], s["site"], s["echantillons"]) for s in ss] == [(SID, "gk1", [SHA])]
        d = client.get(f"/sessions/{SID}").json()
        assert d["site"] == "gk1" and len(d["evenements"]) == 2 and d["resume"]["src"] == "203.0.113.9"
        e = client.get("/echantillons").json()["echantillons"]
        assert [(x["sha256"], x["site"]) for x in e] == [(SHA, "gk1")]
        assert client.get(f"/echantillons/{SHA}.zip").content == b"PK\x03\x04chiffre"
        st = client.get("/status").json()["remontee"]
        assert st["site"] == "gk2" and st["sites"][0]["site"] == "gk1" and st["sites"][0]["ok"] is True
    finally:
        main.app.dependency_overrides.clear()


def test_refus_du_site_rien_d_efface(site, tmp_path):
    _, pem = site
    sites = tmp_path / "sites"
    (sites / "gk1" / "sessions").mkdir(parents=True)
    (sites / "gk1" / "sessions.json").write_text('{"sessions": []}')

    def ko(req, timeout=None):
        raise OSError("injoignable")
    b = remontee.passer_site({"nom": "gk1", "adresse": "10.10.0.8"}, pem, racine=sites, ouvrir=ko)
    assert not b["ok"] and "injoignable" in b["erreur"]
    assert (sites / "gk1" / "sessions.json").read_text() == '{"sessions": []}'


def test_conf_validee(tmp_path):
    c = tmp_path / "r.toml"
    c.write_text('site = "gk1"\n[[sites]]\nnom = "gk1"\nadresse = "10.10.0.8"\n[[sites]]\nnom = "x"\nadresse = "8.8.8.8"\n'
                 '[[sites]]\nnom = "../a"\nadresse = "10.10.0.9"\n')
    conf = remontee.lire_conf(c)
    assert conf == {"site": "gk1", "sites": [{"nom": "gk1", "adresse": "10.10.0.8"}]}
    assert remontee.lire_conf(tmp_path / "absente.toml") == {"site": "", "sites": []}


def test_paquet_ecouteur_maille_et_unite():
    ng = (RACINE / "nginx" / "sas-telnet-maillage.conf").read_text()
    assert "limit_except GET" in ng and "/remontee/" in ng and "proxy_pass http://unix:/run/secubox/sas-telnet.sock" in ng
    u = (RACINE / "systemd" / "secubox-sas-remontee.service").read_text()
    assert "LoadCredential=cle:" in u and "IPAddressAllow=10.10.0.0/24" in u and "IPAddressDeny=any" in u
    assert "User=secubox-sas-telnet" in u


def test_ecouteur_maille_sans_doublon_du_snippet():
    """#4489 : secubox-proxy.conf pose déjà ces directives ; les redire fait échouer nginx -t (gk2, 06/12)."""
    ng = (RACINE / "nginx" / "sas-telnet-maillage.conf").read_text()
    lignes = [x.strip() for x in ng.splitlines() if x.strip() and not x.strip().startswith("#")]
    for d in ("proxy_buffering", "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout", "proxy_http_version",
              "proxy_cache "):
        assert not [x for x in lignes if x.startswith(d)], d


def test_profil_hote_lit_la_route_par_defaut():
    """#4489 : sans cette règle, sbx-sas-hote --valeurs-lxc échoue (« open /proc/net/route: permission denied », gk1)."""
    assert "@{PROC}/@{pid}/net/route r," in (RACINE / "apparmor" / "secubox-sas-telnet").read_text()
