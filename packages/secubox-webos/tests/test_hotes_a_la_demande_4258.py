# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4258 : la sonde des hôtes ne touche jamais un vhost à la demande (elle le réveillait et le tenait éveillé)."""
import asyncio
import json

from api import hotes


def test_vhost_a_la_demande_jamais_sonde_mais_local(monkeypatch, tmp_path):
    routes = tmp_path / "routes.json"
    routes.write_text(json.dumps({"gitea.gk2.secubox.in": ["192.168.1.200", 9080],
                                  "radio.gk2.secubox.in": ["192.168.1.200", 9081]}))
    demande = tmp_path / "on-demand.json"
    demande.write_text(json.dumps(["gitea.gk2.secubox.in"]))
    monkeypatch.setattr(hotes, "ROUTES_WAF", routes)
    monkeypatch.setattr(hotes, "A_LA_DEMANDE", demande)
    monkeypatch.setattr(hotes, "lire_sites",
                        lambda: ["server_name gitea.gk2.secubox.in radio.gk2.secubox.in;"])
    sondes = []

    async def joignable(nom):
        sondes.append(nom)
        return True
    monkeypatch.setattr(hotes, "_joignable", joignable)
    assert asyncio.run(hotes.recalculer("gk2.secubox.in")) == ["gitea.gk2.secubox.in", "radio.gk2.secubox.in"]
    assert sondes == ["radio.gk2.secubox.in"]


def test_liste_a_la_demande_illisible_rien_d_exempte(tmp_path):
    assert hotes.a_la_demande(tmp_path / "absent.json") == set()
    (tmp_path / "x.json").write_text("{}")
    assert hotes.a_la_demande(tmp_path / "x.json") == set()
