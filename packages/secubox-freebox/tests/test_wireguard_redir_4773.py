# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4773 : redirections UDP des tunnels WireGuard créés depuis la webui. Demande bornée, idempotent, jamais d'écrasement
d'une règle manuelle, rien sous DMZ vers la box, retrait à la suppression. API Freebox simulée."""
import json

from api import wgports as WGP
from tests.test_maillage_distant_3742 import DMZ_BOX, DMZ_OFF, IP, REELLES, _ecritures, _regle
from tests.test_pare_feu_ecriture import _pret, ok


def voulu(p):
    return {"enabled": True, "comment": "SecuBox : wireguard (udp %d)" % p, "lan_port": p, "wan_port_start": p,
            "wan_port_end": p, "lan_ip": IP, "ip_proto": "udp", "src_ip": "0.0.0.0"}


NOTRE = _regle(9, 51840, 51840, 51840, proto="udp", comment="SecuBox : wireguard (udp 51840)")
ON = {"lisible": True, "voulu": True, "ports": [51840]}
OFF = {"lisible": True, "voulu": False, "ports": []}


def test_demande_bornee(tmp_path):
    f = tmp_path / "p.json"
    f.write_text(json.dumps({"ports": [51820, 51840, 22, 443, 51900, True, "51831"]}))
    assert WGP.etat(str(f)) == {"lisible": True, "voulu": True, "ports": [51820, 51840]}
    assert WGP.etat(str(tmp_path / "absent.json")) == {"lisible": True, "voulu": False, "ports": []}
    f.write_text("{cassé")
    assert WGP.etat(str(f))["voulu"] is None


def test_absente_creee_puis_relue(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}), ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_wg(IP, ON)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "POST" and json.loads(w[0][3]) == voulu(51840)
    assert r["change"] is True and r["etat"] == "conforme" and journal[0]["action"] == "wireguard_redirection"


def test_conforme_rien_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_wg(IP, ON)
    assert r["change"] is False and r["etat"] == "conforme" and not _ecritures(f)


def test_tunnel_supprime_regle_retiree(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), DMZ_OFF, ok({}), ok(REELLES), DMZ_OFF])
    r = svc.appliquer_wg(IP, OFF)
    w = _ecritures(f)
    assert len(w) == 1 and w[0][0] == "DELETE" and w[0][1].endswith("fw/redir/9") and r["geste"] == "retiree:51840"


def test_regle_manuelle_en_conflit_jamais_ecrasee(tmp_path):
    tierce = _regle(4, 51840, 51840, 51840, proto="udp", comment="manuelle", lan_ip="192.168.1.77")
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [tierce]), DMZ_OFF])
    r = svc.appliquer_wg(IP, ON)
    assert r["change"] is False and r["etat"] == "conflit" and not _ecritures(f)


def test_dmz_vers_la_box_rien_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_BOX])
    r = svc.appliquer_wg(IP, ON)
    assert r["change"] is False and r["etat"] == "couvert_par_dmz" and not _ecritures(f)


def test_demande_illisible_rien_ecrit(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [NOTRE]), DMZ_OFF])
    r = svc.appliquer_wg(IP, {"lisible": False, "voulu": None, "ports": []})
    assert r["change"] is False and r["etat"] == "inconnu" and not _ecritures(f)


def test_regle_maillage_auto_sur_le_port_ni_ecrasee_ni_doublee(tmp_path):
    # Revue #4774 : une règle « maillage auto » périmée sur le même port n'est ni écrasée ni doublée.
    # Elle vise déjà la box : laissée telle quelle (aucune écriture, aucun doublon).
    maillage = _regle(5, 51840, 51840, 51840, proto="udp", comment="SecuBox : maillage auto (wg-mesh)")
    svc, f, journal = _pret(tmp_path, [ok(REELLES + [maillage]), DMZ_OFF])
    r = svc.appliquer_wg(IP, ON)
    assert r["change"] is False and r["etat"] == "conforme_manuelle" and not _ecritures(f)


def test_ecriture_partielle_journalisee_avant_l_erreur(tmp_path):
    # Revue #4774 : le 1er port est posé, le 2e échoue ; le geste fait est journalisé, l'erreur remonte.
    import pytest
    from api import client as C
    deux = {"lisible": True, "voulu": True, "ports": [51840, 51841]}
    svc, f, journal = _pret(tmp_path, [ok(REELLES), DMZ_OFF, ok({"id": 9}),
                                       (500, {"success": False, "error_code": "internal_error", "msg": "panne"})])
    with pytest.raises(C.ErreurFreebox):
        svc.appliquer_wg(IP, deux)
    assert len(_ecritures(f)) >= 1
    assert journal and journal[0]["geste"] == "creee" and journal[0]["port"] == 51840 and journal[0]["partiel"] is True
