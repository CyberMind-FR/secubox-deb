# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Hôtes amont du maillage exclus de l'administration (#4244, constat #4239).

Un pair (gk7) relaie en masquerade par wg-mesh : la requête arrive d'une source privée (10.10.0.2) avec pour Host
l'IP publique du client. Un hôte déclaré en route sbxwaf (haproxy-routes.json, amonts-tls.json) ne doit jamais
tomber dans `webui_direct` ni dans la redirection https de l'accès LAN par IP.
"""
import json

from .test_relais_noeud_4213 import TOML_REF, _generer


def _avec_routes(tmp_path, monkeypatch, routes=None, amonts=None):
    waf = tmp_path / "waf"
    waf.mkdir(parents=True, exist_ok=True)
    if routes is not None:
        (waf / "haproxy-routes.json").write_text(json.dumps(routes))
    if amonts is not None:
        (waf / "amonts-tls.json").write_text(json.dumps(amonts))
    monkeypatch.setenv("SECUBOX_WAF_ROUTES", str(waf / "haproxy-routes.json"))
    p, cfg = _generer(tmp_path / "g", TOML_REF)
    assert p.returncode == 0, p.stderr
    lst = tmp_path / "g" / "cfg" / "hotes-amont.lst"
    return cfg, lst


def test_hote_ip_declare_exclu_de_l_admin(tmp_path, monkeypatch):
    cfg, lst = _avec_routes(tmp_path, monkeypatch,
                            routes={"82.65.224.119": ["10.10.0.2", 16443], "hall.gk2.secubox.in": ["127.0.0.1", 9080]},
                            amonts={"82.65.224.119": {"verifier": False}})
    assert lst.read_text().splitlines() == ["82.65.224.119", "hall.gk2.secubox.in"]
    assert f"acl hote_amont req.hdr(host),field(1,:),lower -m str -f {lst}" in cfg
    assert "use_backend webui_direct if src_privee hote_ip !hote_amont or src_privee hote_local !hote_amont" in cfg
    assert ("redirect scheme https code 301 if src_privee hote_ip !hote_amont !is_acme_challenge "
            "or src_privee hote_local !hote_amont !is_acme_challenge") in cfg
    # Toutes les règles vers l'admin par IP portent l'exclusion.
    for ligne in cfg.splitlines():
        if "webui_direct if src_privee" in ligne:
            assert ligne.count("!hote_amont") == 2, ligne
    # L'ACL est définie avant son usage dans chaque frontal (sinon haproxy -c refuse).
    for bloc in cfg.split("\nfrontend ")[1:]:
        if "!hote_amont" in bloc:
            assert bloc.index("acl hote_amont") < bloc.index("!hote_amont")


def test_amont_tls_seul_suffit_et_hotes_invalides_ecartes(tmp_path, monkeypatch):
    cfg, lst = _avec_routes(tmp_path, monkeypatch, routes={"bad host;x": ["1.2.3.4", 80]},
                            amonts={"203.0.113.7": {"verifier": True}, "Dmz.Gk7.Secubox.In:8443": {}})
    assert lst.read_text().splitlines() == ["203.0.113.7", "dmz.gk7.secubox.in"]
    assert "!hote_amont" in cfg


def test_sans_route_comportement_inchange(tmp_path, monkeypatch):
    cfg, lst = _avec_routes(tmp_path, monkeypatch)
    assert lst.exists() and lst.read_text() == ""
    assert "hote_amont" not in cfg
    assert "use_backend webui_direct if src_privee hote_ip or src_privee hote_local" in cfg
    assert ("redirect scheme https code 301 if src_privee hote_ip !is_acme_challenge "
            "or src_privee hote_local !is_acme_challenge") in cfg


def test_json_illisible_ignore_sans_echec(tmp_path, monkeypatch):
    waf = tmp_path / "waf"
    waf.mkdir()
    (waf / "amonts-tls.json").write_text("{pas du json")
    cfg, lst = _avec_routes(tmp_path, monkeypatch, routes={"198.51.100.4": ["10.10.0.2", 80]})
    assert lst.read_text().splitlines() == ["198.51.100.4"]
