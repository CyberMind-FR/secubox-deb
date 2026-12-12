# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4683 : les sondes des hôtes ne partent jamais en rafale (2 au plus), délai de connexion long."""
import asyncio

from api import hotes


def test_deux_sondes_au_plus(monkeypatch):
    noms = [f"s{i}.gk1.secubox.in" for i in range(6)]
    monkeypatch.setattr(hotes, "candidats", lambda textes, domaine: noms)
    monkeypatch.setattr(hotes, "lire_sites", lambda: [])
    monkeypatch.setattr(hotes, "noms_routes", lambda: None)
    monkeypatch.setattr(hotes, "a_la_demande", lambda: set())
    vu = {"en_cours": 0, "max": 0}

    async def joignable(nom):
        vu["en_cours"] += 1
        vu["max"] = max(vu["max"], vu["en_cours"])
        await asyncio.sleep(0.01)
        vu["en_cours"] -= 1
        return True
    monkeypatch.setattr(hotes, "_joignable", joignable)
    assert asyncio.run(hotes.recalculer("gk1.secubox.in")) == noms
    assert vu["max"] == hotes.SONDES_SIMULTANEES == 2


def test_delais():
    assert hotes.DELAI_CONNEXION_S >= 15 and hotes.DELAI_S >= hotes.DELAI_CONNEXION_S
    assert hotes.DELAI_S * 3 < hotes.PERIODE_S
