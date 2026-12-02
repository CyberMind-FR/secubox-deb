# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#3516 : un module coupé par le profil actif (ou épinglé off) n'est pas « en panne ».

La fiche /module/{id} porte alors la raison `hors_profil` (ou `epingle_off`) et
`hors_profil: true` ; un module qui tourne malgré tout reste éveillé ; sans profil
actif lisible, aucune exclusion n'est inventée."""
from __future__ import annotations

import pytest

from test_etat_module_3812 import _client, _tous_actifs, root  # noqa: F401


def _arrete(etats, *units):
    for u in units:
        etats[u] = {"active": "inactive", "sub": "dead", "ufs": "disabled"}
    return etats


def _profil(root, on, actif="leger"):
    (root / "profiles" / f"{actif}.toml").write_text(
        f'name = "{actif}"\nlabel = "Léger"\non = {on!r}\n'.replace("'", '"'))
    (root / "profiles" / "active").write_text(actif + "\n")


def test_coupe_par_le_profil(root, monkeypatch):  # noqa: F811
    _profil(root, ["vault"])
    c = _client(monkeypatch, _arrete(_tous_actifs(), "secubox-fixe.service"))
    f = c.get("/api/v1/profiles/module/fixe").json()
    assert f["raison"] == {"code": "hors_profil"} and f["hors_profil"] is True


def test_epingle_off(root, monkeypatch):  # noqa: F811
    _profil(root, ["fixe"])
    (root / "profiles" / "pins.toml").write_text('fixe = "off"\n')
    c = _client(monkeypatch, _arrete(_tous_actifs(), "secubox-fixe.service"))
    assert c.get("/api/v1/profiles/module/fixe").json()["raison"] == {"code": "epingle_off"}


def test_inclus_reste_arrete(root, monkeypatch):  # noqa: F811
    _profil(root, ["fixe"])
    c = _client(monkeypatch, _arrete(_tous_actifs(), "secubox-fixe.service"))
    f = c.get("/api/v1/profiles/module/fixe").json()
    assert f["raison"]["code"] != "hors_profil" and f["hors_profil"] is False


def test_tourne_malgre_le_profil(root, monkeypatch):  # noqa: F811
    _profil(root, ["vault"])
    c = _client(monkeypatch, _tous_actifs())
    f = c.get("/api/v1/profiles/module/fixe").json()
    assert f["etat"] == "eveille" and f["hors_profil"] is False


@pytest.mark.parametrize("actif", [None, "../x"])
def test_sans_profil_actif_rien_d_invente(root, monkeypatch, actif):  # noqa: F811
    if actif:
        (root / "profiles" / "active").write_text(actif)
    c = _client(monkeypatch, _arrete(_tous_actifs(), "secubox-fixe.service"))
    assert c.get("/api/v1/profiles/module/fixe").json()["hors_profil"] is False
