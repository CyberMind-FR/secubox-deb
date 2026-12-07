# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4566 : redirection UDP du port d'écoute de wg-mesh posée sur la Freebox pilotée (demande lue dans p2p.toml, port borné,
règle étrangère respectée, DMZ vers la box = rien à faire, retrait de la seule règle SecuBox). API Freebox simulée."""
import importlib.machinery
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import automesh as AM
from api import client as c
from api import main
from tests.test_maillage_distant_3742 import DMZ_BOX, DMZ_OFF, IP, REELLES, _ecritures, _regle
from tests.test_pare_feu_ecriture import _pret, ok

RACINE = Path(__file__).resolve().parents[1]
COMMENT = "SecuBox : maillage auto (wg-mesh)"
VOULU = {"enabled": True, "comment": COMMENT, "lan_port": 51822, "wan_port_start": 51822, "wan_port_end": 51822,
         "lan_ip": IP, "ip_proto": "udp", "src_ip": "0.0.0.0"}
NOTRE = _regle(9, 51822, 51822, 51822, comment=COMMENT)
ON = {"voulu": True, "port": 51822, "raison": "wg-mesh écoute le port 51822"}
OFF = {"voulu": False, "port": None, "raison": "réglage désactivé"}
INCONNU = {"voulu": None, "port": None, "raison": "illisible"}

DEV = "Inter-|   Receive\n face |bytes\n    lo: 1 2\n wg-mesh: 5 6\n  eth2: 1 2\n"
UDP = "  sl  local_address rem_address   st tx_queue\n 1493: 00000000:CA6E 00000000:0000 07 00000000:00000000 00:00000000 00000000\n"
UDP_AUTRE = "  sl  local_address rem_address   st\n 1: 00000000:0035 00000000:0000 07 00000000:00000000\n"


def _noyau(dev=DEV, udp=UDP, udp6=""):
    return lambda chemin: {"/proc/net/dev": dev, "/proc/net/udp": udp, "/proc/net/udp6": udp6}.get(chemin, "")


def _toml(tmp_path, texte):
    p = tmp_path / "p2p.toml"
    p.write_text(texte)
    return str(p)


# ── lecture de la demande ───────────────────────────────────────────────────
def test_demande_defaut_vraie_port_reel(tmp_path):
    d = AM.etat(_toml(tmp_path, '[wireguard]\nlisten_port = 51822\n'), _noyau())
    assert d["voulu"] is True and d["port"] == 51822 and d["ecoute"] is True


def test_cle_absente_vaut_vrai_et_port_defaut(tmp_path):
    assert AM.etat(str(tmp_path / "absent.toml"), _noyau())["voulu"] is True


def test_reglage_faux_retire(tmp_path):
    d = AM.etat(_toml(tmp_path, '[automesh]\nfreebox_redirection = false\n[wireguard]\nlisten_port = 51822\n'), _noyau())
    assert d["voulu"] is False


@pytest.mark.parametrize("valeur", ['"oui"', "1", "[true]"])
def test_reglage_invalide_ne_decide_rien(tmp_path, valeur):
    assert AM.etat(_toml(tmp_path, "[automesh]\nfreebox_redirection = %s\n" % valeur), _noyau())["voulu"] is None


def test_wg_mesh_absente_retire(tmp_path):
    assert AM.etat(_toml(tmp_path, ""), _noyau(dev="    lo: 1 2\n  eth2: 1 2\n"))["voulu"] is False


@pytest.mark.parametrize("port", [0, 22, 1023, 65536, -1, 51822.5, '"51822"', "true"])
def test_port_hors_bornes_jamais_pose(tmp_path, port):
    d = AM.etat(_toml(tmp_path, "[wireguard]\nlisten_port = %s\n" % port), _noyau())
    assert d["voulu"] is None and d["port"] is None


def test_port_non_ecoute_ne_decide_rien(tmp_path):
    d = AM.etat(_toml(tmp_path, "[wireguard]\nlisten_port = 51822\n"), _noyau(udp=UDP_AUTRE))
    assert d["voulu"] is None and d["ecoute"] is False


def test_port_ecoute_ipv6_seul_accepte(tmp_path):
    assert AM.etat(_toml(tmp_path, ""), _noyau(udp=UDP_AUTRE, udp6=UDP))["voulu"] is True


def test_toml_illisible_ou_trop_grand_ne_decide_rien(tmp_path):
    assert AM.etat(_toml(tmp_path, "= = cassé"), _noyau())["voulu"] is None
    assert AM.etat(_toml(tmp_path, "# " + "x" * (AM.TAILLE_MAX + 10)), _noyau())["voulu"] is None


def test_lien_symbolique_refuse(tmp_path):
    vrai = tmp_path / "vrai.toml"
    vrai.write_text("")
    lien = tmp_path / "p2p.toml"
    os.symlink(vrai, lien)
    assert AM.etat(str(lien), _noyau())["voulu"] is None


# ── redirection UDP ─────────────────────────────────────────────────────────
def test_absente_creee_une_fois_relue_journalisee(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}), ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, ON)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "POST" and w[0][1].endswith("fw/redir/") and json.loads(w[0][3]) == VOULU
    assert r["change"] is True and r["geste"] == "creee" and r["etat"] == "conforme"
    assert journal[0]["action"] == "maillage_auto_redirection" and journal[0]["geste"] == "creee" and journal[0]["voulu"] == VOULU
    assert "token" not in json.dumps(journal).lower()


def test_deja_conforme_rien_n_est_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, ON)
    assert r["change"] is False and r["etat"] == "conforme" and not _ecritures(f) and journal == []


def test_dmz_vers_la_box_rien_a_faire_rien_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_BOX])
    r = svc.appliquer_maillage_auto(IP, ON)
    assert r["change"] is False and r["etat"] == "dmz_rien_a_faire" and "dmz : rien à faire" in r["message"]
    assert not _ecritures(f) and journal == []


def test_dmz_vers_la_box_retire_notre_regle_seulement(tmp_path):
    manuelle = _regle(3, 5060, 5060, 5060, lan_ip="192.168.1.50")
    svc, f, journal = _pret(tmp_path, [ok([manuelle, NOTRE]), DMZ_BOX, ok({}), ok([manuelle]), DMZ_BOX])
    r = svc.appliquer_maillage_auto(IP, ON)
    w = _ecritures(f)
    assert r["geste"] == "retiree" and r["etat"] == "dmz_rien_a_faire"
    assert len(w) == 1 and w[0][0] == "DELETE" and w[0][1].endswith("fw/redir/9") and journal[0]["dmz_vers_box"] is True


def test_dmz_vers_un_autre_appareil_ne_dispense_pas(tmp_path):
    tierce = ok({"enabled": True, "ip": "192.168.1.50"})
    svc, f, _ = _pret(tmp_path, [ok(REELLES), tierce, ok({"id": 9}), ok(REELLES + [NOTRE]), tierce])
    assert svc.appliquer_maillage_auto(IP, ON)["geste"] == "creee"


@pytest.mark.parametrize("manuelle", [_regle(3, 51822, 51822, 51822, lan_ip="192.168.1.50", comment="NAS"),
                                      _regle(3, 51000, 52000, 51000, lan_ip="192.168.1.50"),
                                      _regle(3, 51822, 51822, 51822, proto="tcp_udp", lan_ip="192.168.1.50")])
def test_regle_etrangere_jamais_ecrasee_et_rapportee(tmp_path, manuelle):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [manuelle]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, ON)
    assert r["etat"] == "conflit" and r["change"] is False and "Conflit" in r["message"]
    assert not _ecritures(f) and journal[0]["geste"] == "conflit" and journal[0]["autres"][0]["id"] == 3


def test_regle_etrangere_identique_vers_la_box_laissee(tmp_path):
    manuelle = _regle(3, 51822, 51822, 51822, comment="à la main")
    svc, f, _ = _pret(tmp_path, [ok([manuelle]), DMZ_OFF])
    assert svc.appliquer_maillage_auto(IP, ON)["etat"] == "conforme_manuelle" and not _ecritures(f)


def test_tcp_sur_le_meme_port_n_est_pas_un_conflit(tmp_path):
    tcp = _regle(3, 51822, 51822, 51822, proto="tcp", lan_ip="192.168.1.50")
    svc, f, _ = _pret(tmp_path, [ok([tcp]), DMZ_OFF, ok({"id": 9}), ok([tcp, NOTRE]), DMZ_OFF])
    assert svc.appliquer_maillage_auto(IP, ON)["geste"] == "creee"


def test_notre_regle_deviee_est_corrigee(tmp_path):
    vieille = _regle(9, 51822, 51822, 51822, lan_ip="192.168.1.99", comment=COMMENT)
    svc, f, _ = _pret(tmp_path, [ok([vieille]), DMZ_OFF, ok({}), ok([NOTRE]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, ON)
    w = _ecritures(f)
    assert r["geste"] == "corrigee" and len(w) == 1 and w[0][0] == "PUT" and w[0][1].endswith("fw/redir/9")


def test_port_change_ancienne_regle_corrigee_vers_le_nouveau_port(tmp_path):
    ancienne = _regle(9, 51830, 51830, 51830, comment=COMMENT)
    svc, f, _ = _pret(tmp_path, [ok([ancienne]), DMZ_OFF, ok({}), ok([NOTRE]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, ON)
    assert r["geste"] == "corrigee" and json.loads(_ecritures(f)[0][3])["wan_port_start"] == 51822


def test_reglage_coupe_notre_regle_retiree_jamais_celle_des_autres(tmp_path):
    manuelle = _regle(3, 51822, 51822, 51822, lan_ip="192.168.1.50")
    svc, f, journal = _pret(tmp_path, [ok([manuelle, NOTRE]), DMZ_OFF, ok({}), ok([manuelle]), DMZ_OFF])
    r = svc.appliquer_maillage_auto(IP, OFF)
    w = _ecritures(f)
    assert r["geste"] == "retiree" and len(w) == 1 and w[0][0] == "DELETE" and w[0][1].endswith("fw/redir/9")
    assert journal[0]["geste"] == "retiree"


def test_reglage_coupe_sans_notre_regle_rien(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok(REELLES), DMZ_OFF])
    assert svc.appliquer_maillage_auto(IP, OFF)["change"] is False and not _ecritures(f)


def test_demande_indeterminee_rien_n_est_ecrit_meme_avec_notre_regle(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok([NOTRE]), DMZ_OFF])
    assert svc.appliquer_maillage_auto(IP, INCONNU)["etat"] == "inconnu" and not _ecritures(f)


@pytest.mark.parametrize("port", [22, 80, 1023, 65536, True, "51822"])
def test_service_refuse_un_port_hors_bornes(tmp_path, port):
    svc, f, _ = _pret(tmp_path, [ok(REELLES), DMZ_OFF])
    assert svc.appliquer_maillage_auto(IP, {"voulu": True, "port": port, "raison": "x"})["etat"] == "inconnu"
    assert not _ecritures(f)


def test_ecriture_non_prise_en_compte_leve(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}), ok(REELLES), DMZ_OFF])
    with pytest.raises(c.ErreurFreebox):
        svc.appliquer_maillage_auto(IP, ON)


def test_sans_droit_settings_rien(tmp_path):
    svc, f, _ = _pret(tmp_path, [], droits={"settings": False})
    with pytest.raises(c.DroitManquant):
        svc.appliquer_maillage_auto(IP, ON)
    assert not _ecritures(f)


@pytest.mark.parametrize("ip", ["", "82.67.100.75", "pas-une-ip"])
def test_ip_box_validee(tmp_path, ip):
    svc, f, _ = _pret(tmp_path, [])
    with pytest.raises(ValueError):
        svc.appliquer_maillage_auto(ip, ON)
    assert not _ecritures(f)


# ── API, minuteur, profil ───────────────────────────────────────────────────
@pytest.fixture
def api(monkeypatch):
    appels = []
    monkeypatch.setattr(main, "_ip_box", lambda: IP)
    monkeypatch.setattr(main._service, "appliquer_maillage_auto", lambda ip, d: appels.append(("auto", ip)) or {"change": False})
    monkeypatch.setattr(main.AM, "etat", lambda: ON)
    main.app.dependency_overrides[main.require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), appels
    main.app.dependency_overrides.clear()


def test_post_exige_confirmation(api):
    cl, appels = api
    assert cl.post("/maillage-auto", json={"confirme": False}).status_code == 400 and appels == []
    assert cl.post("/maillage-auto", json={"confirme": True}).status_code == 200 and appels == [("auto", IP)]


def test_gardes_des_routes():
    gardes = {}
    for r in main.app.routes:
        if hasattr(r, "dependant"):
            for m in r.methods:
                gardes[(m, getattr(r, "path", ""))] = [d.call for d in r.dependant.dependencies]
    assert main.require_jwt in gardes[("POST", "/maillage-auto")] and main.require_lecture in gardes[("GET", "/maillage-auto")]


def _ctl():
    return importlib.machinery.SourceFileLoader("freeboxctl_4566", str(RACINE / "sbin" / "freeboxctl")).load_module()


def test_minuteur_sans_autorisation_freebox_n_ecrit_rien():
    ctl = _ctl()

    class Mag:
        def lire(self):
            return {}

    class Svc:
        magasin = Mag()

        def appliquer_maillage_auto(self, *a):
            raise AssertionError("aucune écriture sans autorisation")
    assert ctl.maillage_auto("maillage-auto-synchroniser", fabriquer=lambda: Svc(), demande=lambda: ON) == {"etat": "freebox_non_autorisee"}


def test_profil_et_unite():
    prof = (RACINE / "apparmor" / "usr.sbin.freeboxctl").read_text()
    assert "net/udp r," in prof and "net/dev r," in prof and "deny /etc/secubox/secrets/** rw," in prof
    assert "ExecStart=/usr/sbin/freeboxctl maillage-auto-synchroniser" in (RACINE / "systemd" / "secubox-freebox-maillage.service").read_text()
