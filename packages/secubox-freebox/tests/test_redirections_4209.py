# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""Redirections générales (#4209) : création idempotente, refus 80/443, port pris, IP publique ; retrait des seules règles « SecuBox : »."""
import json

import pytest
from fastapi.testclient import TestClient

from api import client as c
from api import main
from tests.test_maillage_distant_3742 import REELLES, _ecritures, _regle
from tests.test_pare_feu_ecriture import _pret, ok

DEST = "192.168.1.9"
VOULU = {"enabled": True, "comment": "SecuBox : web", "lan_port": 80, "wan_port_start": 8080, "wan_port_end": 8080,
         "lan_ip": DEST, "ip_proto": "tcp", "src_ip": "0.0.0.0"}
NOTRE = {**_regle(8, 8080, 8080, 80, proto="tcp", lan_ip=DEST, comment="SecuBox : web")}


def test_creation_ecrit_une_fois_relit_et_journalise(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), ok({"id": 8}), ok(REELLES + [NOTRE])])
    r = svc.poser_redirection("tcp", 8080, DEST, 80, "web")
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "POST" and w[0][1].endswith("fw/redir/") and json.loads(w[0][3]) == VOULU
    assert r["change"] is True and journal[0]["action"] == "redirection_posee" and journal[0]["geste"] == "creee"
    assert "avant" in journal[0] and "apres" in journal[0] and journal[0]["voulu"] == VOULU


def test_meme_regle_deja_la_rien_n_est_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE])])
    r = svc.poser_redirection("tcp", 8080, DEST, 80, "autre commentaire")
    assert not _ecritures(f) and r["change"] is False and journal == []


@pytest.mark.parametrize("port", [80, 443])
def test_ports_de_la_dmz_refuses(tmp_path, port):
    svc, f, journal = _pret(tmp_path, [])
    with pytest.raises(ValueError, match="DMZ"):
        svc.poser_redirection("tcp", port, DEST, 80)
    assert not _ecritures(f)


@pytest.mark.parametrize("occupante", [_regle(9, 8080, 8080, 80, proto="tcp", lan_ip="192.168.1.50"),
                                       _regle(9, 8000, 9000, 8000, proto="tcp_udp", lan_ip="192.168.1.50")])
def test_port_pris_refuse_sans_ecrire(tmp_path, occupante):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [occupante])])
    with pytest.raises(c.ErreurFreebox, match="192.168.1.50"):
        svc.poser_redirection("tcp", 8080, DEST, 80)
    assert not _ecritures(f) and journal[0]["geste"] == "port_pris"


def test_meme_port_autre_protocole_accepte(tmp_path):
    udp = _regle(9, 8080, 8080, 80, proto="udp", lan_ip="192.168.1.50")
    svc, f, _ = _pret(tmp_path, [ok([udp]), ok({"id": 8}), ok([udp, NOTRE])])
    assert svc.poser_redirection("tcp", 8080, DEST, 80, "web")["change"] is True


@pytest.mark.parametrize("ip", ["8.8.8.8", "100.64.0.1", "192.168.1", "fe80::1", ""])
def test_ip_non_privee_refusee(tmp_path, ip):
    svc, f, _ = _pret(tmp_path, [])
    with pytest.raises(ValueError):
        svc.poser_redirection("tcp", 8080, ip, 80)
    assert not _ecritures(f)


def test_entrees_invalides(tmp_path):
    svc, f, _ = _pret(tmp_path, [])
    for args in (("icmp", 8080, DEST, 80), ("tcp", 0, DEST, 80), ("tcp", 8080, DEST, 70000)):
        with pytest.raises(ValueError):
            svc.poser_redirection(*args)


def test_sans_droit_settings_rien_n_est_ecrit(tmp_path):
    svc, f, _ = _pret(tmp_path, [], droits={"settings": False})
    with pytest.raises(c.DroitManquant):
        svc.poser_redirection("tcp", 8443, DEST, 443)
    with pytest.raises(c.DroitManquant):
        svc.retirer_redirection(8)
    assert not _ecritures(f)


@pytest.mark.parametrize("comment", ["à la main", "SecuBox maillage distant (wg-mesh)", ""])
def test_retrait_refuse_pour_une_regle_non_secubox(tmp_path, comment):
    autre = _regle(5, 2222, 2222, 22, proto="tcp", lan_ip=DEST, comment=comment)
    svc, f, journal = _pret(tmp_path, [ok([autre])])
    with pytest.raises(ValueError, match="pas été posée par SecuBox"):
        svc.retirer_redirection(5)
    assert not _ecritures(f) and journal[0]["geste"] == "refus_non_secubox"


def test_retrait_ok(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), ok(None), ok(REELLES)])
    r = svc.retirer_redirection(8)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "DELETE" and w[0][1].endswith("fw/redir/8")
    assert r["change"] is True and journal[0]["action"] == "redirection_retiree" and journal[0]["geste"] == "retiree"


def test_retrait_introuvable(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok(REELLES)])
    with pytest.raises(ValueError, match="introuvable"):
        svc.retirer_redirection(99)


CORPS = {"proto": "tcp", "port_externe": 8443, "ip_lan": DEST, "port_local": 443, "commentaire": "web tls", "confirme": True}


def test_routes_gardees_par_require_jwt():
    t = TestClient(main.app)
    assert t.post("/redirections", json=CORPS).status_code in (401, 403)
    assert t.delete("/redirections/8").status_code in (401, 403)


def test_corps_strict_et_confirmation(monkeypatch):
    from secubox_core import auth
    t = TestClient(main.app)
    vu = []
    monkeypatch.setattr(main._service, "poser_redirection", lambda *a: vu.append(a) or {"change": True})
    monkeypatch.setattr(main._service, "retirer_redirection", lambda i: vu.append(i) or {"change": True})
    main.app.dependency_overrides[auth.require_jwt] = lambda: {"sub": "admin"}
    try:
        assert t.post("/redirections", json={**CORPS, "intrus": 1}).status_code == 422
        assert t.post("/redirections", json={**CORPS, "port_externe": "8443"}).status_code == 422
        assert t.post("/redirections", json={k: v for k, v in CORPS.items() if k != "confirme"}).status_code == 422
        assert t.post("/redirections", json={**CORPS, "confirme": False}).status_code == 400
        assert t.post("/redirections", json={**CORPS, "proto": "tcp_udp"}).status_code == 422
        assert t.delete("/redirections/abc").status_code == 422
        assert vu == []
        assert t.post("/redirections", json=CORPS).status_code == 200
        assert t.delete("/redirections/8").status_code == 200
        assert vu == [("tcp", 8443, DEST, 443, "web tls"), 8]
    finally:
        main.app.dependency_overrides.clear()
