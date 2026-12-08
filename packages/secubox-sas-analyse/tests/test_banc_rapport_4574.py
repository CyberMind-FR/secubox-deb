# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""HoneyEvent `banc_rapport` (#4574) : l'exemple commun est accepté, chaque règle est refusée. Le test jumeau Go
(secubox-sas-telnet/honeyevent/banc_rapport_test.go) lit les MÊMES fichiers : schema/banc_rapport.*.json."""
import copy
import json
from pathlib import Path

import pytest

from sas_analyse import honeyevent as h

SCHEMA = Path(__file__).resolve().parent.parent / "schema"
EXEMPLE = json.loads((SCHEMA / "banc_rapport.exemple.json").read_text())
INVALIDES = json.loads((SCHEMA / "banc_rapport.invalides.json").read_text())


def test_banc_rapport_valide():
    assert h.valider(EXEMPLE) == []
    assert "banc_rapport" in h.TYPES


def test_banc_rapport_scelle_valide():
    ev = h.sceller([copy.deepcopy(EXEMPLE)])[0]
    assert h.valider(ev) == []


def appliquer(regle: dict) -> dict:
    ev = copy.deepcopy(EXEMPLE)
    cible = ev["donnees"]
    *tete, derniere = regle["chemin"]
    for c in tete:
        cible = cible[c]
    if regle.get("supprimer"):
        del cible[derniere]
    else:
        cible[derniere] = regle["valeur"]
    return ev


@pytest.mark.parametrize("regle", INVALIDES, ids=[r["regle"] for r in INVALIDES])
def test_banc_rapport_refuse(regle):
    assert h.valider(appliquer(regle)) != []


def test_banc_rapport_bornes_acceptees():
    ev = copy.deepcopy(EXEMPLE)
    d = ev["donnees"]
    d["duree_s"], d["appels"] = 120, 0
    d["fichiers"] = [dict(d["fichiers"][0], chemin="/" + "a" * 511)]
    d["flux"] = [dict(d["flux"][0], dest="d" * 512, port=65535)]
    d["charges"] = [dict(d["charges"][0], url_assainie="é" * 256)]
    assert h.valider(ev) == []
    d["duree_s"] = 0
    d["fichiers"] = d["flux"] = d["charges"] = []
    assert h.valider(ev) == []  # passage sans réseau ni fichier : rapport valide


def test_banc_rapport_listes_trop_longues():
    """Les listes de 257 éléments sont bâties ici, pas dans le JSON commun (fichier allégé)."""
    for k in ("fichiers", "flux", "charges"):
        ev = copy.deepcopy(EXEMPLE)
        ev["donnees"][k] = ev["donnees"][k][:1] * 257
        assert h.valider(ev) != []


def test_banc_rapport_nombre_d_elements():
    """256 éléments par liste, 257 refusé. Testé sur le validateur de champ : l'événement entier reste borné à
    TAILLE_MAX (16 Kio), plus étroit que 3 × 256 éléments."""
    f, fl, ch = (EXEMPLE["donnees"][k][0] for k in ("fichiers", "flux", "charges"))
    for k, x in (("fichiers", f), ("flux", fl), ("charges", ch)):
        assert h._valider_banc(k, [x] * 256) == []
        assert h._valider_banc(k, [x] * 257) != []


def test_schema_banc_rapport_vocabulaires():
    s = json.loads((SCHEMA / "honeyevent-1.schema.json").read_text())
    d = {r["if"]["properties"]["type"]["const"]: r["then"] for r in s["allOf"]}["banc_rapport"]
    p = d["properties"]["donnees"]["properties"]
    assert tuple(p["arch"]["enum"]) == h.BANC_ARCHS and tuple(p["issue"]["enum"]) == h.BANC_ISSUES
    assert tuple(p["flux"]["items"]["properties"]["proto"]["enum"]) == h.BANC_PROTOS
    assert tuple(p["flux"]["items"]["properties"]["verdict"]["enum"]) == h.BANC_VERDICTS
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(EXEMPLE, s)
