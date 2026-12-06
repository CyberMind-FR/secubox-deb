# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4463 : chaîne de preuve (h1 → h2 → h3) et états des campagnes."""
import hashlib
import json
from datetime import datetime, timedelta, timezone

from sas_analyse import campagnes

SHA = "d" * 64
EV = "EVID-20261206-0123456789ab"
MAINTENANT = datetime(2026, 12, 6, tzinfo=timezone.utc)


def hote(derniere="2026-12-06T08:00:00Z", h1="1" * 64):
    return {"sessions": [{"id": "s1", "src": "9.9.9.9", "campagne": "c1", "evid": EV, "evid_empreinte": h1},
                         {"id": "s2", "src": "9.9.9.8", "campagne": "c1", "evid": "EVID-TEST-20261206-0123456789ab", "test": True}],
            "campagnes": [{"id": "c1", "sessions": 275, "sources": 1, "premiere": "2026-12-06T05:00:00Z", "derniere": derniere}]}


def hist(precedent="1" * 64):
    d = {"t": "2026-12-06T08:49:20Z", "session": "s1", "sha256": SHA, "evid": EV, "precedent": precedent}
    b = json.dumps(d).encode()
    return [(b, d)]


def test_chaine_complete_et_h3():
    p = campagnes.preuves(hist(), hote())[SHA][0]
    assert p["chaine"] == "complete" and p["precedent"] == hashlib.sha256(hist()[0][0]).hexdigest()
    m = {k: p[k] for k in ("evid", "precedent", "sha256", "t")}
    assert p["h3"] == hashlib.sha256(campagnes.canonique(m)).hexdigest()


def test_chaine_incomplete_jamais_reparee():
    assert campagnes.preuves(hist(precedent="2" * 64), hote())[SHA][0]["chaine"] == "incomplete"
    assert campagnes.preuves(hist(), {"sessions": []})[SHA][0]["chaine"] == "incomplete"


def test_etats():
    res = {SHA: {"local": {}, "famille": {"nom": "Mozi", "statut": "a_confirmer", "indices_techniques": [1, 2, 3]}}}
    c = campagnes.campagnes(hote(), hist(), res, [], MAINTENANT)[0]
    assert c["etat"] == "analysee" and c["famille"] == "Mozi" and c["evids"] == [EV] and c["sha256"] == [SHA]
    assert campagnes.campagnes(hote(), hist(), res, [{"sha256": SHA}], MAINTENANT)[0]["etat"] == "protegee"
    res[SHA]["famille"]["statut"] = "confirmee"
    assert campagnes.campagnes(hote(), hist(), res, [], MAINTENANT)[0]["etat"] == "confirmee"
    assert campagnes.campagnes(hote(), hist(), {}, [], MAINTENANT)[0]["etat"] == "observee"
    vieux = (MAINTENANT - timedelta(days=40)).isoformat()
    assert campagnes.campagnes(hote(vieux), hist(), res, [], MAINTENANT)[0]["etat"] == "dormante"
    tres = (MAINTENANT - timedelta(days=95)).isoformat()
    assert campagnes.campagnes(hote(tres), hist(), res, [], MAINTENANT)[0]["etat"] == "archivee"


def test_evid_test_hors_campagnes():
    d = {"session": "s2", "sha256": SHA, "evid": "EVID-TEST-20261206-0123456789ab"}
    assert campagnes.preuves([(json.dumps(d).encode(), d)], hote()) == {}
