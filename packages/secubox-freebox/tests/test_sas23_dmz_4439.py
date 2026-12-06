# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4439 : redirection TCP 23 du sas telnet (suit la demande du sas, idempotente, jamais d'écrasement d'une règle manuelle),
état et réglage de la DMZ (vers la box seulement, double confirmation, audit). API Freebox simulée."""
import importlib.machinery
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import client as c
from api import main
from api import sas as SAS
from tests.test_maillage_distant_3742 import DMZ_BOX, DMZ_OFF, IP, REELLES, _ecritures, _regle
from tests.test_pare_feu_ecriture import _pret, ok

RACINE = Path(__file__).resolve().parents[1]
VOULU = {"enabled": True, "comment": "SecuBox : sas telnet (port 23)", "lan_port": 23, "wan_port_start": 23, "wan_port_end": 23,
         "lan_ip": IP, "ip_proto": "tcp", "src_ip": "0.0.0.0"}
NOTRE = _regle(9, 23, 23, 23, proto="tcp", comment=VOULU["comment"])
ON = {"installe": True, "lisible": True, "voulu": True, "mode": "observation"}
OFF = {"installe": True, "lisible": True, "voulu": False, "mode": "arret"}
ILLISIBLE = {"installe": True, "lisible": False, "voulu": None, "mode": None}
DMZ_TIERCE = ok({"enabled": True, "ip": "192.168.1.50"})


# ── lecture de la demande du sas ────────────────────────────────────────────
def _conf(tmp_path, texte):
    p = tmp_path / "sas-telnet.toml"
    p.write_text(texte)
    b = tmp_path / "sbx-sas-hote"
    b.write_text("")
    return str(p), str(b)


@pytest.mark.parametrize("texte,voulu", [('mode = "observation"\nredirection_wan = true\n', True),
                                         ('mode = "actif"\nredirection_wan = true\n', True),
                                         ('mode = "arret"\nredirection_wan = true\n', False),
                                         ('mode = "observation"\nredirection_wan = false\n', False),
                                         ('mode = "observation"\nredirection_wan = "true"\n', False)])
def test_demande_du_sas(tmp_path, texte, voulu):
    conf, binaire = _conf(tmp_path, texte)
    assert SAS.etat(conf, binaire)["voulu"] is voulu


def test_sas_non_installe_et_conf_illisible(tmp_path):
    conf, binaire = _conf(tmp_path, "mode = = cassé")
    assert SAS.etat(conf, str(tmp_path / "absent")) == {"installe": False, "lisible": True, "voulu": False, "mode": None, "ports": []}
    assert SAS.etat(conf, binaire)["voulu"] is None
    assert SAS.etat(str(tmp_path / "absente.toml"), binaire)["lisible"] is False


# ── redirection TCP 23 ──────────────────────────────────────────────────────
def test_absente_creee_une_fois_relue_journalisee(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}), ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_sas23(IP, ON)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "POST" and w[0][1].endswith("fw/redir/") and json.loads(w[0][3]) == VOULU
    assert r["change"] is True and r["geste"] == "creee" and r["etat"] == "conforme"
    assert journal[0]["action"] == "sas23_redirection" and journal[0]["geste"] == "creee" and journal[0]["voulu"] == VOULU


def test_deja_conforme_rien_n_est_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_sas23(IP, ON)
    assert r["change"] is False and r["etat"] == "conforme" and not _ecritures(f) and journal == []


def test_couvert_par_la_dmz_rien_n_est_ecrit_et_c_est_dit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_BOX])
    r = svc.appliquer_sas23(IP, ON)
    assert r["change"] is False and r["etat"] == "couvert_par_dmz" and "DMZ" in r["message"] and "amont" in r["message"]
    assert not _ecritures(f)


@pytest.mark.parametrize("manuelle", [_regle(3, 23, 23, 23, proto="tcp", lan_ip="192.168.1.50", comment="caméra"),
                                      _regle(3, 20, 30, 20, proto="tcp_udp", lan_ip="192.168.1.50")])
def test_regle_manuelle_en_conflit_jamais_ecrasee(tmp_path, manuelle):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [manuelle]), DMZ_BOX])
    r = svc.appliquer_sas23(IP, ON)
    assert r["etat"] == "conflit" and r["conflits"] == [23] and "Conflit" in r["message"]
    assert not _ecritures(f) and journal[0]["geste"] == "conflit"


def test_regle_manuelle_identique_laissee(tmp_path):
    manuelle = _regle(3, 23, 23, 23, proto="tcp", comment="telnet à la main")
    svc, f, _ = _pret(tmp_path, [ok([manuelle]), DMZ_OFF])
    assert svc.appliquer_sas23(IP, ON)["etat"] == "conforme_manuelle" and not _ecritures(f)


def test_udp_23_n_est_pas_un_conflit(tmp_path):
    udp = _regle(3, 23, 23, 23, proto="udp", lan_ip="192.168.1.50")
    svc, f, _ = _pret(tmp_path, [ok([udp]), DMZ_OFF, ok({"id": 9}), ok([udp, NOTRE]), DMZ_OFF])
    assert svc.appliquer_sas23(IP, ON)["geste"] == "creee"


def test_notre_regle_deviee_est_corrigee(tmp_path):
    vieille = _regle(9, 23, 23, 23, proto="tcp", lan_ip="192.168.1.99", comment=VOULU["comment"])
    svc, f, _ = _pret(tmp_path, [ok([vieille]), DMZ_OFF, ok({}), ok([NOTRE]), DMZ_OFF])
    r = svc.appliquer_sas23(IP, ON)
    w = _ecritures(f)
    assert r["geste"] == "corrigee" and len(w) == 1 and w[0][0] == "PUT" and w[0][1].endswith("fw/redir/9")


def test_sas_coupe_notre_regle_retiree_jamais_celle_des_autres(tmp_path):
    manuelle = _regle(3, 23, 23, 23, proto="tcp", lan_ip="192.168.1.50")
    svc, f, journal = _pret(tmp_path, [ok([manuelle, NOTRE]), DMZ_OFF, ok({}), ok([manuelle]), DMZ_OFF])
    r = svc.appliquer_sas23(IP, OFF)
    w = _ecritures(f)
    assert r["geste"] == "retiree" and len(w) == 1 and w[0][0] == "DELETE" and w[0][1].endswith("fw/redir/9")
    assert journal[0]["geste"] == "retiree"


def test_sas_coupe_sans_notre_regle_rien(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok(REELLES), DMZ_OFF])
    assert svc.appliquer_sas23(IP, OFF)["change"] is False and not _ecritures(f)


def test_demande_illisible_rien_n_est_ecrit(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok([NOTRE]), DMZ_OFF])
    assert svc.appliquer_sas23(IP, ILLISIBLE)["etat"] == "inconnu" and not _ecritures(f)


def test_sans_droit_settings_rien(tmp_path):
    svc, f, _ = _pret(tmp_path, [], droits={"settings": False})
    with pytest.raises(c.DroitManquant):
        svc.appliquer_sas23(IP, ON)
    assert not _ecritures(f)


@pytest.mark.parametrize("ip", ["", "82.67.100.75", "pas-une-ip"])
def test_ip_box_validee(tmp_path, ip):
    svc, f, _ = _pret(tmp_path, [])
    with pytest.raises(ValueError):
        svc.appliquer_sas23(ip, ON)


def test_autoconfig_porte_l_element_sas_seulement_si_installe(tmp_path):
    base = [ok({"ipv6_firewall": True}), ok({"dns": [IP]}), DMZ_BOX, ok([]), ok([])]
    svc, _, _ = _pret(tmp_path, base + [ok(REELLES), DMZ_BOX])
    svc.client.ouvrir_session()
    items = {i["id"]: i for i in svc.autoconfig(IP, None, ON)["items"]}
    assert items["sas_telnet"]["etat"] == "conforme" and "DMZ" in items["sas_telnet"]["note"]
    svc2, _, _ = _pret(tmp_path, base)
    svc2.client.ouvrir_session()
    assert "sas_telnet" not in {i["id"] for i in svc2.autoconfig(IP, None, {"installe": False, "voulu": False})["items"]}


# ── DMZ ─────────────────────────────────────────────────────────────────────
def test_etat_dmz_vers_la_box(tmp_path):
    svc, _, _ = _pret(tmp_path, [DMZ_BOX])
    svc.client.ouvrir_session()
    e = svc.etat_dmz(IP)
    assert e["vers_box"] is True and e["tierce"] is False and "23" in e["message"]


def test_dmz_activee_vers_la_box_relue_journalisee(tmp_path):
    svc, f, journal = _pret(tmp_path, [DMZ_OFF, ok({}), DMZ_BOX, DMZ_BOX])
    r = svc.regler_dmz(IP, True)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "PUT" and json.loads(w[0][3]) == {"enabled": True, "ip": IP}
    assert r["change"] is True and journal[0]["action"] == "dmz" and journal[0]["geste"] == "activee"


def test_dmz_desactivee(tmp_path):
    svc, f, journal = _pret(tmp_path, [DMZ_BOX, ok({}), DMZ_OFF, DMZ_OFF])
    assert svc.regler_dmz(IP, False)["change"] is True
    assert json.loads(_ecritures(f)[0][3]) == {"enabled": False} and journal[0]["geste"] == "desactivee"


@pytest.mark.parametrize("actif", [True, False])
def test_dmz_d_un_autre_appareil_jamais_touchee(tmp_path, actif):
    svc, f, journal = _pret(tmp_path, [DMZ_TIERCE])
    with pytest.raises(ValueError, match="autre appareil"):
        svc.regler_dmz(IP, actif)
    assert not _ecritures(f) and journal[0]["geste"] == "refus_tierce"


def test_dmz_deja_dans_l_etat_voulu(tmp_path):
    svc, f, journal = _pret(tmp_path, [DMZ_BOX, DMZ_BOX])
    assert svc.regler_dmz(IP, True)["change"] is False and not _ecritures(f) and journal == []


# ── API : gardes et double confirmation ───────────────────────────────────────
@pytest.fixture
def api(monkeypatch):
    appels = []
    monkeypatch.setattr(main, "_ip_box", lambda: IP)
    monkeypatch.setattr(main._service, "regler_dmz", lambda ip, actif: appels.append(("dmz", ip, actif)) or {"change": True})
    monkeypatch.setattr(main._service, "appliquer_sas23", lambda ip, sas: appels.append(("sas", ip)) or {"change": False})
    monkeypatch.setattr(main.SAS, "etat", lambda: ON)
    main.app.dependency_overrides[main.require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), appels
    main.app.dependency_overrides.clear()


@pytest.mark.parametrize("corps", [{"actif": True, "confirme": True}, {"actif": True, "confirme": True, "confirme_dmz": False},
                                   {"actif": True, "confirme": False, "confirme_dmz": True}])
def test_post_dmz_exige_deux_confirmations(api, corps):
    cl, appels = api
    assert cl.post("/dmz", json=corps).status_code in (400, 422) and appels == []


def test_post_dmz_double_confirmation(api):
    cl, appels = api
    assert cl.post("/dmz", json={"actif": False, "confirme": True, "confirme_dmz": True}).status_code == 200
    assert appels == [("dmz", IP, False)]


def test_post_dmz_champ_inconnu_refuse(api):
    cl, appels = api
    r = cl.post("/dmz", json={"actif": True, "confirme": True, "confirme_dmz": True, "ip": "192.168.1.50"})
    assert r.status_code == 422 and appels == []


def test_post_sas_exige_confirmation(api):
    cl, appels = api
    assert cl.post("/sas-telnet", json={"confirme": False}).status_code == 400 and appels == []
    assert cl.post("/sas-telnet", json={"confirme": True}).status_code == 200 and appels == [("sas", IP)]


def test_ecritures_gardees_par_require_jwt():
    gardes = {}
    for r in main.app.routes:
        if not hasattr(r, "dependant"):
            continue
        for m in r.methods:
            gardes[(m, getattr(r, "path", ""))] = [d.call for d in r.dependant.dependencies]
    assert main.require_jwt in gardes[("POST", "/dmz")] and main.require_jwt in gardes[("POST", "/sas-telnet")]
    assert main.require_lecture in gardes[("GET", "/dmz")] and main.require_lecture in gardes[("GET", "/sas-telnet")]


# ── minuteur, AppArmor, unité ────────────────────────────────────────────────
def _ctl():
    return importlib.machinery.SourceFileLoader("freeboxctl_4439", str(RACINE / "sbin" / "freeboxctl")).load_module()


def test_minuteur_ne_demande_rien_sans_sas_jamais_installe(tmp_path, monkeypatch):
    ctl = _ctl()
    monkeypatch.setattr(ctl.SAS, "CONF", str(tmp_path / "absente.toml"))

    def fab():
        raise AssertionError("la Freebox ne doit pas être interrogée")
    assert ctl.sas23("sas23-synchroniser", fabriquer=fab, etat_sas=lambda: {"installe": False, "voulu": False}) == {"etat": "non_installe"}


def test_profil_et_unite():
    prof = (RACINE / "apparmor" / "usr.sbin.freeboxctl").read_text()
    assert "/etc/secubox/sas-telnet.toml r," in prof and "deny /etc/secubox/secrets/** rw," in prof
    assert "ExecStart=/usr/sbin/freeboxctl sas23-synchroniser" in (RACINE / "systemd" / "secubox-freebox-maillage.service").read_text()


def test_autoconfig_conflit_jamais_affiche_conforme(tmp_path):
    manuelle = _regle(3, 23, 23, 23, proto="tcp", lan_ip="192.168.1.50")
    svc, _, _ = _pret(tmp_path, [ok({"ipv6_firewall": True}), ok({"dns": [IP]}), DMZ_BOX, ok([]), ok([]), ok([manuelle]), DMZ_BOX])
    svc.client.ouvrir_session()
    item = {i["id"]: i for i in svc.autoconfig(IP, None, ON)["items"]}["sas_telnet"]
    assert item["etat"] == "conflit" and "Conflit" in item["note"]


def test_unites_isolent_les_dossiers_du_sas():
    for u in ("secubox-freebox.service", "secubox-freebox-maillage.service", "secubox-freebox-dns-relais.service"):
        assert "InaccessiblePaths=-/run/secubox-sas-telnet -/var/lib/secubox-sas-telnet -/data/secubox/sas" in (RACINE / "systemd" / u).read_text()


# ── banzaï (#4447) : 23, 2323, 23231 depuis le TOML du sas ───────────────────────
BANZAI = {"installe": True, "lisible": True, "voulu": True, "mode": "banzai", "ports": [23, 2323, 23231]}


def _notre(id_, port):
    return _regle(id_, port, port, port, proto="tcp", comment="SecuBox : sas telnet (port %d)" % port)


@pytest.mark.parametrize("texte,ports", [('mode = "banzai"\nredirection_wan = true\n', [23, 2323, 23231]),
                                         ('mode = "banzai"\nredirection_wan = true\nports_banzai = [23, 2323]\n', [23, 2323]),
                                         ('mode = "banzai"\nredirection_wan = true\nports_banzai = [22, 80, 2323]\n', [2323]),
                                         ('mode = "banzai"\nredirection_wan = true\nports_banzai = [22]\n', [23]),
                                         ('mode = "observation"\nredirection_wan = true\nports_banzai = [2323]\n', [23]),
                                         ('mode = "banzai"\nredirection_wan = false\n', [])])
def test_ports_lus_dans_le_toml(tmp_path, texte, ports):
    conf, binaire = _conf(tmp_path, texte)
    assert SAS.etat(conf, binaire)["ports"] == ports


def test_banzai_pose_les_trois_ports_meme_port_vers_la_box(tmp_path):
    apres = REELLES + [_notre(9, 23), _notre(10, 2323), _notre(11, 23231)]
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}), ok({"id": 10}), ok({"id": 11}), ok(apres), DMZ_OFF])
    r = svc.appliquer_sas23(IP, BANZAI)
    corps = [json.loads(w[3]) for w in _ecritures(f)]
    assert [(x["wan_port_start"], x["lan_port"], x["lan_ip"], x["ip_proto"]) for x in corps] == [(p, p, IP, "tcp") for p in (23, 2323, 23231)]
    assert r["change"] is True and r["etat"] == "conforme" and [j["port"] for j in journal] == [23, 2323, 23231]


def test_banzai_idempotent(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok([_notre(9, 23), _notre(10, 2323), _notre(11, 23231)]), DMZ_OFF])
    assert svc.appliquer_sas23(IP, BANZAI)["change"] is False and not _ecritures(f)


def test_banzai_conflit_sur_un_port_les_autres_poses(tmp_path):
    manuelle = _regle(3, 2323, 2323, 22, proto="tcp", lan_ip="192.168.1.50", comment="NAS")
    apres = [manuelle, _notre(9, 23), _notre(11, 23231)]
    svc, f, journal = _pret(tmp_path, [ok([manuelle]), DMZ_OFF, ok({"id": 9}), ok({"id": 11}), ok(apres), DMZ_OFF])
    r = svc.appliquer_sas23(IP, BANZAI)
    w = _ecritures(f)
    assert [json.loads(x[3])["wan_port_start"] for x in w] == [23, 23231] and all(x[0] == "POST" for x in w)
    assert r["conflits"] == [2323] and r["etat"] == "conflit" and journal[0]["geste"] == "conflit"


def test_fin_du_banzai_retire_les_ports_en_trop_seulement(tmp_path):
    avant = [_notre(9, 23), _notre(10, 2323), _notre(11, 23231)]
    svc, f, _ = _pret(tmp_path, [ok(avant), DMZ_OFF, ok({}), ok({}), ok([_notre(9, 23)]), DMZ_OFF])
    r = svc.appliquer_sas23(IP, ON)
    assert [(x[0], x[1].rsplit("/", 1)[-1]) for x in _ecritures(f)] == [("DELETE", "10"), ("DELETE", "11")] and r["etat"] == "conforme"


def test_port_hors_bornes_jamais_pose(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok([]), DMZ_OFF, ok({"id": 9}), ok([_notre(9, 23)]), DMZ_OFF])
    svc.appliquer_sas23(IP, {**BANZAI, "ports": [22, 23]})
    assert [json.loads(x[3])["wan_port_start"] for x in _ecritures(f)] == [23]
