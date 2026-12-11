# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Vue « Vivarium en direct » (0.22.0, #4667) : routes de lecture /propositions et /pensionnaire (vide, contenu, lien
symbolique refusé, borne, gardes), panneaux de la page, aucun geste d'armement depuis la page, catalogues complets."""
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.auth import require_lecture  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_vivarium_4667", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

PAGE = (PKG / "www/sas-banc/index.html").read_text(encoding="utf-8")
I18N = PKG / "www/sas-banc/i18n"
ID1, ID2 = "20261211080000-0123abcd", "20261211090000-89abcdef"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "PROPOSITIONS", tmp_path / "propositions.jsonl")
    monkeypatch.setattr(main, "PENSIONNAIRE", tmp_path / "pensionnaire.json")
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_chemins_configurables_par_environnement():
    src = (PKG / "api" / "main.py").read_text(encoding="utf-8")
    assert 'os.environ.get("SBX_SAS_BANC_PROPOSITIONS", "/run/secubox-sas-banc/propositions.jsonl")' in src
    assert 'os.environ.get("SBX_SAS_BANC_PENSIONNAIRE", "/run/secubox-sas-banc/pensionnaire.json")' in src


def test_routes_gardees_en_lecture():
    gardes = {r.path: [d.call for d in r.dependant.dependencies] for r in main.app.routes if hasattr(r, "dependant")}
    assert require_lecture in gardes["/propositions"]
    lectures = [r for r in main.app.routes if getattr(r, "path", "") == "/pensionnaire" and r.methods == {"GET"}]
    assert len(lectures) == 1 and require_lecture in [d.call for d in lectures[0].dependant.dependencies]
    meth = {r.path: r.methods for r in main.app.routes if hasattr(r, "methods")}
    assert meth["/propositions"] == {"GET"}


def test_absents_vides(api):
    c, _ = api
    assert c.get("/propositions").json() == {"propositions": []}
    assert c.get("/pensionnaire").json()["pensionnaire"] is None


def test_contenu_plus_recent_d_abord_masque(api):
    c, tmp = api
    lignes = [{"t": "2026-12-11T08:00:00Z", "passage": ID1, "empreinte": "a" * 64, "arch": "arm",
               "c2": ["tcp/5555", "176.65.148.10:5555"], "arme": False, "inconnu": "x"},
              {"t": "2026-12-11T09:00:00Z", "passage": ID2, "empreinte": "b" * 64, "arch": "mips", "c2": ["tcp/23"],
               "arme": True},
              {"passage": "../../etc/passwd"}]
    (tmp / "propositions.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lignes) + "pas du json\n")
    (tmp / "pensionnaire.json").write_text(json.dumps({"passage": ID2, "depuis": "2026-12-11T09:05:00Z"}))
    p = c.get("/propositions").json()["propositions"]
    assert [x["passage"] for x in p] == [ID2, ID1]
    assert p[0]["arme"] is True and p[1]["arme"] is False and "inconnu" not in p[1] and "empreinte" not in p[1]
    assert "176.65.148.10" not in json.dumps(p) and "<ip>:5555" in p[1]["c2"]
    assert c.get("/pensionnaire").json()["pensionnaire"] == {"passage": ID2, "depuis": "2026-12-11T09:05:00Z"}


def test_borne_cinquante(api):
    c, tmp = api
    (tmp / "propositions.jsonl").write_text("".join(
        json.dumps({"t": "t", "passage": f"202612110800{i:02d}-0123abcd", "c2": [], "arme": False}) + "\n"
        for i in range(80)))
    p = c.get("/propositions").json()["propositions"]
    assert len(p) == main.PROPOSITIONS_MAX == 50 and p[0]["passage"] == "20261211080079-0123abcd"


def test_lien_symbolique_refuse(api):
    c, tmp = api
    vrai = tmp / "ailleurs.json"
    vrai.write_text(json.dumps({"passage": ID1, "depuis": "x"}))
    os.symlink(vrai, tmp / "pensionnaire.json")
    autre = tmp / "ailleurs.jsonl"
    autre.write_text(json.dumps({"t": "t", "passage": ID1, "c2": [], "arme": False}) + "\n")
    os.symlink(autre, tmp / "propositions.jsonl")
    assert c.get("/pensionnaire").json()["pensionnaire"] is None
    assert c.get("/propositions").json() == {"propositions": []}


def test_pensionnaire_invalide_ou_trop_gros(api):
    c, tmp = api
    (tmp / "pensionnaire.json").write_text(json.dumps({"passage": "pas-un-id"}))
    assert c.get("/pensionnaire").json()["pensionnaire"] is None
    (tmp / "pensionnaire.json").write_text(json.dumps({"passage": ID1, "x": "y" * (70 * 1024)}))
    assert c.get("/pensionnaire").json()["pensionnaire"] is None


def test_apparmor_lit_propositions_et_pensionnaire():
    aa = (PKG / "apparmor/secubox-sas-banc-api").read_text(encoding="utf-8")
    assert "/run/secubox-sas-banc/propositions.jsonl r," in aa and "/run/secubox-sas-banc/pensionnaire.json r," in aa
    assert "/run/secubox-sas-banc/propositions.jsonl w" not in aa and "pensionnaire.json w" not in aa


# ------------------------------------------------------------------ page
def test_page_panneaux_vivarium():
    for ident in ('id="niveaux"', 'id="pChaine"', 'id="chaine"', 'id="pMatrice"', 'id="matrice"', 'id="pAlertes"',
                  'id="alertesD"', 'id="pFamille"', 'id="famille"', 'id="pDialogue"', 'id="pVictime"', 'id="victime"',
                  'id="pVivarium"', 'id="pension"', 'id="propositions"', 'id="liste"', 'id="relais"', 'id="cAlerte"',
                  'id="cLxc"', 'id="cSortis"', 'id="cTor"', 'id="dPdf"', 'id="dZip"', 'id="dPcap"', 'id="bPasser"'):
        assert ident in PAGE, ident
    for route in ("lire('propositions')", "lire('pensionnaire')", "lire('alertes')", "'passages/en-cours'",
                  "/direct?strace="):
        assert route in PAGE, route
    # six phases de la chaîne, phase non prouvée grisée, animation coupée si mouvement réduit
    for ph in ("acces", "decouverte", "telechargement", "execution", "persistance", "commande"):
        assert f"k:'{ph}'" in PAGE, ph
    assert 'T("banc.ph.non_prouvee"' in PAGE and "prefers-reduced-motion:reduce" in PAGE and ".phase.vif" in PAGE
    assert "'🛑'" in PAGE and "c.mode!=='relais_tor'" in PAGE


def test_page_seul_geste_d_armement_par_post_pensionnaire():
    # Décision du propriétaire (11/12, #4674) : armer depuis la page, par le seul POST /pensionnaire (X-SBX-Geste),
    # après confirmation ; plus aucune commande root affichée ni copiée.
    assert "poster(API+'pensionnaire',g)" in PAGE
    assert "x['X-SBX-Geste']='1'" in PAGE  # poster() pose l'en-tête de geste
    assert len(re.findall(r"poster\(API\+'pensionnaire'", PAGE)) == 1
    assert not re.search(r"(fetch|lire|poster)\([^)]*permanence", PAGE)
    assert not re.search(r"(fetch|lire|poster)\([^)]*armer", PAGE)
    assert "secubox-sas-bancctl" not in PAGE and "navigator.clipboard" not in PAGE
    assert 'id="confPension"' in PAGE and "pensionConfirmer(action,id)" in PAGE
    assert "if(!g||DEMO)return;" in PAGE and 'T("banc.demo.geste"' in PAGE  # démonstration : aucun geste
    assert PAGE.count("method:'POST'") == 2  # passer + poster (relais, rejeu, pensionnaire)
    assert "innerHTML" not in PAGE


def test_page_masque_les_adresses():
    assert "function masque(s)" in PAGE and "'$1.x.x.x'" in PAGE
    assert not re.search(r"\b(?!10\.101\.0\.1\b)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", PAGE.replace("203.x.x.x", ""))


@pytest.mark.parametrize("langue", ("en-US", "de-DE", "es-ES", "it-IT"))
def test_catalogues_nouvelles_cles(langue):
    d = json.loads((I18N / f"{langue}.json").read_text(encoding="utf-8"))
    for k in ("banc.ch.titre", "banc.mx.titre", "banc.al.titre", "banc.fa.titre", "banc.vi.titre", "banc.vv.titre",
              "banc.vv.note", "banc.n.critique", "banc.ph.commande", "banc.dlg.capte", "banc.c.lxc"):
        assert d.get(k), (langue, k)
    assert "banc.sous_titre" not in d  # clé morte retirée
    assert "{id}" in d["banc.vv.pensionnaire"] and "{n}" in d["banc.ch.info"]
