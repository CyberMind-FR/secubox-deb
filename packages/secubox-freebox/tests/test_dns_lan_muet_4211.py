# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4211 (incident du 02/12) : Unbound n'écoutait que sur 127.0.0.1, la Freebox a annoncé l'adresse LAN de la box comme
seul DNS. Aucun chemin n'écrit le DNS de la box si elle ne le sert pas sur le LAN ; sonde KO après écriture = retour arrière."""
import json

import pytest

from api import client as c
from api import dnscontrole as DC
from api.dnscontrole import repond as REPOND_REEL
from tests.test_autoconfig import IP, _lectures
from tests.test_dns_controle_3769 import FauxSvc, R, _ctl
from tests.test_pare_feu_ecriture import _pret, ok

UNBOUND_LOCAL_SEUL = {"127.0.0.1"}            # l'état de gk7 le 02/12


def sonde_incident(ip):
    return ip in UNBOUND_LOCAL_SEUL


def test_la_sonde_reelle_refuse_la_boucle_locale_et_l_illisible():
    assert REPOND_REEL("127.0.0.1", 0.2) is False and REPOND_REEL("::1", 0.2) is False
    assert REPOND_REEL("0.0.0.0", 0.2) is False and REPOND_REEL("pas-une-ip", 0.2) is False


@pytest.mark.parametrize("kw", [{}, {"corriger_force": True}])           # minuteur en mode corriger, puis « Appliquer maintenant »
def test_controle_et_appliquer_maintenant_n_ecrivent_rien(kw):
    svc = FauxSvc(["192.168.1.254"], False, [])
    journal = []
    svc.journal = journal.append
    e = _ctl(svc, dict(R, mode="alerter") if kw else R, sonde=sonde_incident, **kw)
    assert svc.ecritures == [] and not e["corrections"] and not e["conforme"]
    assert any("ne sert pas le DNS sur le réseau local (Unbound n'écoute pas sur 192.168.1.200)" in r for r in e["refus"])
    assert {"action": "dns_refus_lan_muet", "ip": "192.168.1.200"} in journal


def test_ecriture_puis_sonde_ko_retour_arriere():
    svc = FauxSvc(["192.168.1.254"], True, ["2a01::200"])
    journal, appels = [], []
    svc.journal = journal.append

    def sonde(ip):                             # répond avant l'écriture, plus après
        appels.append(ip)
        return len(appels) == 1
    e = _ctl(svc, sonde=sonde)
    assert svc.ecritures == [("dns", ["192.168.1.200"]), ("dns", ["192.168.1.254"])] and svc.dns4 == ["192.168.1.254"]
    assert not e["corrections"] and "DNS d'avant remis" in e["refus"][0]
    assert any(j["action"] == "dns_retour_arriere" and j["fait"] for j in journal)


def test_cas_nominal_inchange():
    svc = FauxSvc([], False, [])
    e = _ctl(svc)
    assert e["corrections"] == ["ipv4", "ipv6"] and e["conforme"]


def test_autoconfig_dns_refuse_sans_rien_ecrire(tmp_path):
    svc, f, journal = _pret(tmp_path, [ok({"dns": ["192.168.1.254", "", "", "", "", ""]})])
    svc.sonde_dns = sonde_incident
    with pytest.raises(ValueError, match="Unbound n'écoute pas sur " + IP):
        svc.appliquer_autoconfig(["dns"], IP)
    assert not [a for a in f.appels if a[0] == "PUT" or (a[0] == "POST" and "login" not in a[1])] and journal[0]["action"] == "dns_refus_lan_muet"


def test_autoconfig_dns_sonde_ko_apres_ecriture_retour_arriere(tmp_path):
    avant = ok({"dns": ["192.168.1.254", "", "", "", "", ""]})
    apres = ok({"dns": [IP, "", "", "", "", ""]})
    svc, f, journal = _pret(tmp_path, [avant, ok({}), apres, apres, ok({}), avant])
    reponses = iter([True, False])
    svc.sonde_dns = lambda ip: next(reponses)
    with pytest.raises(c.ErreurFreebox, match="DNS d'avant remis"):
        svc.appliquer_autoconfig(["dns"], IP)
    puts = [a for a in f.appels if a[0] == "PUT"]
    assert len(puts) == 2 and json.loads(puts[1][3])["dns"][0] == "192.168.1.254"
    assert any(j["action"] == "dns_retour_arriere" for j in journal)


def test_autoconfig_lecture_dns_non_applicable_et_dmz_tierce_laissee(tmp_path):
    svc, f, _ = _pret(tmp_path, _lectures(dns=("192.168.1.254", "", "", "", "", ""), dmz=(True, "192.168.1.24")))
    svc.sonde_dns = sonde_incident
    r = svc.autoconfig(IP)
    par = {i["id"]: i for i in r["items"]}
    assert par["dmz"]["etat"] == "laissee" and par["dmz"]["conforme"]
    assert par["dns"]["etat"] == "non_applicable" and "ne sert pas le DNS sur le LAN" in par["dns"]["note"]
    assert r["ecarts"] == 0


def test_dmz_desactivee_reste_proposee(tmp_path):
    svc, f, _ = _pret(tmp_path, _lectures(dmz=(False, "")))
    par = {i["id"]: i for i in svc.autoconfig(IP)["items"]}
    assert par["dmz"]["etat"] == "ecart" and not par["dmz"]["conforme"]


def test_appliquer_dmz_tierce_refuse(tmp_path):
    svc, f, _ = _pret(tmp_path, [ok({"enabled": True, "ip": "192.168.1.24"})])
    with pytest.raises(ValueError, match="laissée telle quelle"):
        svc.appliquer_autoconfig(["dmz"], IP, confirme_dmz=True)
    assert not [a for a in f.appels if a[0] == "PUT"]


def test_garde_unique_utilisee_par_service():
    from api import service
    assert service.DC is DC
