# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4604 — mesures locales sur un faux /sys et /proc."""
from api import mesures
from conftest import ecrire


def test_interface_et_pont(faux):
    i = mesures.interface("wan")
    assert i["presente"] and i["porteuse"] is True and i["vitesse_mbps"] == 1000 and i["maitre"] == "br-lan"
    assert i["compteurs"]["rx_bytes"] == 1000
    br = mesures.interface("br-lan")
    assert br["ports"] == ["veth-a", "wan"] and br["vitesse_mbps"] is None
    assert mesures.interface("absente") == {"nom": "absente", "presente": False}
    ifs = {n: mesures.interface(n) for n in mesures.INTERFACES}
    assert mesures.mode_pont(ifs) == "coupure"


def test_echantillonneur_debits_et_historique_borne(faux):
    t = [100.0]
    e = mesures.Echantillonneur(historique=5, horloge=lambda: t[0])
    e.tic()
    assert e.debits["wan"]["rx_bps"] is None          # premier pas : aucun débit inventé
    d = faux["sys"] / "class" / "net" / "wan" / "statistics"
    for k in range(1, 9):
        t[0] += 2
        ecrire(d / "rx_bytes", str(1000 + 500 * k))
        ecrire(d / "rx_dropped", str(k))
        e.tic()
    assert e.debits["wan"]["rx_bps"] == 2000.0         # 500 o / 2 s × 8
    assert e.debits["wan"]["pertes_ps"] == 0.5
    assert len(e.series["wan"]) == 5                    # borne
    # compteur remis à zéro : pas de débit négatif
    t[0] += 2
    ecrire(d / "rx_bytes", "10")
    e.tic()
    assert e.debits["wan"]["rx_bps"] is None
    inst = e.instantane()
    assert inst["wan"]["historique"] and inst["br-tap"]["presente"]


def test_fdb_et_voisins(faux):
    f = mesures.fdb("br-tap")
    assert [(x["mac"], x["port"], x["locale"]) for x in f] == [
        ("00:00:5e:00:53:01", "lan0", False), ("02:00:5e:00:53:02", "lan0", False),
        ("00:00:5e:00:53:fe", "veth-b", False), ("00:00:5e:00:53:aa", "lan0", True)]
    assert f[0]["age_s"] == 1.5
    assert mesures.mac_aleatoire("02:00:5e:00:53:02") and not mesures.mac_aleatoire("00:00:5e:00:53:01")
    assert mesures.voisins_ipv4() == {"00:00:5e:00:53:01": ["192.168.1.20"]}
    assert mesures.fdb("inexistant") == []


def test_fabricants_fichier_local(faux):
    ecrire(mesures.OUI, "00-00-5E   (hex)\t\tICANN, IANA Department\n00005E     (base 16)\t\tICANN\n")
    f = mesures.Fabricants()
    n = f.nommer(["00:00:5e:00:53:01", "02:00:5e:00:53:02"])
    assert n == {"00:00:5e:00:53:01": "ICANN, IANA Department", "02:00:5e:00:53:02": None}


def test_adresses_systeme(faux):
    a = mesures.adresses()
    assert a["ipv4"] == {"br-lan": ["192.168.1.45/24"]}
    assert a["passerelle"] == {"interface": "br-lan", "adresse": "192.168.1.254"}
    assert a["ipv6"] == {"br-lan": ["2001:db8::45/64"]}             # lien local écarté
    s = mesures.systeme()
    assert s["duree_s"] == 3600 and s["charge"] == [0.42, 0.38, 0.35] and s["processeurs"] == 2
    assert s["memoire"]["totale"] == 1_024_000_000 and s["memoire"]["disponible"] == 614_400_000


def test_maillage_frais_perime_absent(faux):
    m = mesures.maillage(maintenant=10_010)
    assert m["mesure"] and m["vivants"] == 1 and len(m["pairs"]) == 2
    assert m["pairs"][0]["age_s"] == 60 and m["pairs"][0]["cle"].endswith("…") and len(m["pairs"][0]["cle"]) == 9
    p = mesures.maillage(maintenant=10_000 + 500)
    assert p["mesure"] is False and p["perime_depuis_s"] == 500
    (faux["run"] / "p2p" / "wg-mesh-handshakes.json").write_text("[1,2]")
    assert mesures.maillage(maintenant=10_010)["mesure"] is False
