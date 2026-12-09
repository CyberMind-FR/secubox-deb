# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4604 — distributeur nDPIsrvd : trames, écart des paquets, agrégation bornée."""
import io
import json

import pytest

from api import flux


def trame(ev) -> bytes:
    corps = (json.dumps(ev) + "\n").encode()
    return f"{len(corps):05d}".encode() + corps


def ev_flux(fid, nom, src="192.168.1.20", dst="198.51.100.7", proto="TLS.NetFlix", cat="Video", o=(100, 900)):
    return {"flow_event_name": nom, "flow_id": fid, "src_ip": src, "dst_ip": dst,
            "flow_src_tot_l4_payload_len": o[0], "flow_dst_tot_l4_payload_len": o[1],
            "ndpi": {"proto": proto, "category": cat, "hostname": "x.example"}}


def test_trames_paquets_ecartes_sans_contenu_garde():
    a = flux.Agregat()
    secret = "U0VDUkVUX1BBWUxPQUQ="
    flot = io.BytesIO(trame(ev_flux(1, "new")) + trame({"packet_event_name": "packet-flow", "flow_id": 1, "pkt": secret})
                      + trame({"daemon_event_name": "status"}) + trame(ev_flux(1, "detected")))
    flux.lire_trames(flot, a)
    assert a.evenements == 2 and a.ecartes == 2
    assert secret not in json.dumps(a.apercu()) and "x.example" not in json.dumps(a.apercu())
    ap = a.apercu()
    assert ap["actifs"] == 1 and ap["applications"][0]["nom"] == "TLS.NetFlix" and ap["applications"][0]["octets"] == 1000
    assert ap["locaux"][0]["ip"] == "192.168.1.20"


def test_trame_desynchronisee():
    with pytest.raises(ValueError):
        flux.lire_trames(io.BytesIO(b"abcde{}"), flux.Agregat())
    with pytest.raises(ValueError):
        flux.lire_trames(io.BytesIO(b"99999{}"), flux.Agregat())


def test_fin_de_flux_cumul_et_serie():
    a = flux.Agregat()
    a.ingerer(ev_flux(7, "new", o=(0, 0)))
    a.tic()
    a.ingerer(ev_flux(7, "update", o=(500, 1500)))
    a.tic()
    a.ingerer(ev_flux(7, "end", o=(500, 2500)))
    a.tic()
    ap = a.apercu()
    assert ap["actifs"] == 0
    app = ap["applications"][0]
    assert app["octets"] == 3000 and app["flux_clos"] == 1 and app["serie"] == [0, 2000, 1000]
    assert ap["categories"][0] == {"nom": "Video", "octets": 3000, "actifs": 0}
    # fin d'un flux inconnu : ignorée
    a.ingerer(ev_flux(99, "idle"))
    assert a.apercu()["actifs"] == 0


def test_bornes_flux_applications_locaux():
    a = flux.Agregat(flux_max=10, apps_max=5, locaux_max=4)
    for i in range(200):
        a.ingerer(ev_flux(i, "new", src=f"10.0.{i // 250}.{i % 250 + 1}", proto=f"App{i}", o=(i, 0)))
    assert len(a.flux) == 10 and a.clos_d_office == 190
    assert len(a.apps) <= 5 and flux.AUTRES in a.apps
    assert len(a.locaux) <= 4 and flux.AUTRES in a.locaux
    total = sum(v["octets"] for v in a.apps.values()) + sum(f["octets"] for f in a.flux.values())
    assert total == sum(range(200))                    # rien perdu au repli
    for _ in range(3):
        a.tic()
    assert len(a.series) <= 5


def test_ip_locale():
    assert flux.ip_locale("192.168.1.2") and flux.ip_locale("fe80::1") and flux.ip_locale("fd00::1")
    assert not flux.ip_locale("8.8.8.8") and not flux.ip_locale("pas-une-ip")
    a = flux.Agregat()
    a.ingerer(ev_flux(1, "new", src="203.0.113.9", dst="192.168.1.20"))
    assert a.apercu()["locaux"][0]["ip"] == "192.168.1.20"
