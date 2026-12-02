# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4230 : une box annoncée comme DNS rend la main à la Freebox pendant son arrêt et ne la reprend qu'une fois sa
résolution LAN prouvée. Appels Freebox simulés (FauxSvc)."""
import json

from api import dnscontrole as DC
from api import relais as RL
from tests.test_dns_controle_3769 import FauxSvc, R

IP4, IP6 = "192.168.1.200", "2a01::200"
OFF = dict(R, actif=False)


def _svc(dns4, custom, dns6):
    svc = FauxSvc(dns4, custom, dns6)
    svc.audit = []
    svc.journal = svc.audit.append
    return svc


def _rendre(svc, reglage=R, origine=None):
    marques = []
    out = RL.rendre(svc, IP4, IP6, reglage, origine={} if origine is None else origine, ecrire_marque=marques.append)
    return out, marques


def test_box_non_annoncee_rien_n_est_fait():                  # gk7 le 02/12 : dns []
    svc = _svc([], False, [])
    out, marques = _rendre(svc)
    assert out == [] and marques == [] and svc.ecritures == [] and svc.audit == []


def test_controle_desactive_rien_n_est_fait():
    svc = _svc([IP4], True, [IP6])
    out, marques = _rendre(svc, OFF)
    assert out == [] and marques == [] and svc.ecritures == []


def test_annoncee_sans_origine_freebox_rendue_a_elle_meme():
    svc = _svc([IP4], True, [IP6])
    out, marques = _rendre(svc)
    assert svc.dns4 == [] and svc.custom is False
    assert [f["famille"] for f in out] == ["ipv4", "ipv6"] and marques[0]["familles"] == out
    assert svc.audit[-1]["action"] == "dns_rendu_arret"


def test_annoncee_origine_memorisee_rendue():
    svc = _svc([IP4], True, [IP6])
    _rendre(svc, origine={"ipv4": ["1.1.1.1"], "ipv6": {"use_custom_dns": True, "dns": ["2606:4700::1111"]}})
    assert svc.dns4 == ["1.1.1.1"] and svc.custom is True and svc.dns6 == ["2606:4700::1111"]


def test_seule_la_famille_annoncee_est_rendue():
    svc = _svc([IP4], False, [])
    out, _ = _rendre(svc)
    assert [f["famille"] for f in out] == ["ipv4"] and svc.ecritures == [("dns", [])]


def test_poser_memorise_l_origine_une_seule_fois(tmp_path):
    svc = _svc(["8.8.8.8"], False, [])
    assert DC.poser(svc, "ipv4", IP4, lambda ip: True) is None
    svc.dns4 = ["9.9.9.9"]
    DC.poser(svc, "ipv4", IP4, lambda ip: True)
    with open(DC.CHEMIN_ORIGINE) as f:
        assert json.load(f) == {"ipv4": ["8.8.8.8"]}


def _reprendre(svc, marque, reglage=R, sonde=lambda ip: True):
    effaces, pauses = [], []
    out = RL.reprendre(svc, marque, reglage, sonde=sonde, essais=3, pause=7, dormir=pauses.append,
                       effacer=lambda: effaces.append(1))
    return out, effaces, pauses


MARQUE = {"familles": [{"famille": "ipv4", "ip": IP4, "rendu": []}]}


def test_sans_marque_rien_n_est_fait():
    svc = _svc([], False, [])
    out, effaces, _ = _reprendre(svc, None)
    assert out == {"reposees": [], "laissees": []} and svc.ecritures == [] and effaces == []


def test_marque_et_sonde_ok_dns_repose():
    svc = _svc([], False, [])
    out, effaces, pauses = _reprendre(svc, MARQUE)
    assert out["reposees"] == ["ipv4"] and svc.dns4 == [IP4] and effaces == [1] and pauses == []
    assert svc.audit[-1]["action"] == "dns_reprise_demarrage"


def test_resolveur_lent_attendu_puis_repose():
    svc = _svc([], False, [])
    reponses = iter([False, True, True, True])
    out, _, pauses = _reprendre(svc, MARQUE, sonde=lambda ip: next(reponses))
    assert out["reposees"] == ["ipv4"] and pauses == [7]


def test_sonde_ko_freebox_laissee_et_auditee():
    svc = _svc([], False, [])
    out, effaces, pauses = _reprendre(svc, MARQUE, sonde=lambda ip: False)
    assert svc.ecritures == [] and out["laissees"][0]["famille"] == "ipv4" and effaces == [1] and len(pauses) == 2
    assert {"action": "dns_refus_lan_muet", "ip": IP4} in svc.audit and svc.audit[-1]["laissees"]


def test_marque_mais_controle_desactive_rien_n_est_repose():
    svc = _svc([], False, [])
    out, effaces, _ = _reprendre(svc, MARQUE, OFF)
    assert svc.ecritures == [] and effaces == [1] and svc.audit[-1]["action"] == "dns_reprise_abandon"
