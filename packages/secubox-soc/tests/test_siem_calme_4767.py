# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4767 : source calme (producteur actif) et non applicable (producteur non installé) ; arrêté = angle mort."""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import siem as S  # noqa: E402

NOW = 1_800_000_000.0


@pytest.fixture
def racine(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RACINE", tmp_path)
    return tmp_path


def _poser(r, chemin, texte="", age=0):
    f = r / chemin.lstrip("/")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(texte)
    os.utime(f, (NOW - age, NOW - age))


def _active(r, unite):
    d = r / "run/systemd/units"
    d.mkdir(parents=True, exist_ok=True)
    (d / ("invocation:" + unite)).symlink_to("abc")


def _installee(r, unite):
    d = r / "usr/lib/systemd/system"
    d.mkdir(parents=True, exist_ok=True)
    (d / unite).write_text("[Service]\n")


def _etat(sources, ident):
    return next(s for s in sources if s["id"] == ident)["etat"]


def test_journal_vide_producteur_actif_est_calme(racine):
    _poser(racine, "/var/log/secubox/waf/waf-threats.log", "")
    _active(racine, "secubox-waf-ng.service")
    src = S.etat_sources(NOW)
    assert _etat(src, "waf") == "calme"


def test_journal_vide_producteur_arrete_reste_vide(racine):
    _poser(racine, "/var/log/secubox/waf/waf-threats.log", "")
    _installee(racine, "secubox-waf-ng.service")
    assert _etat(S.etat_sources(NOW), "waf") == "vide"


def test_muette_producteur_actif_est_calme(racine):
    _poser(racine, "/var/lib/secubox/waf/mesures.jsonl", "{}\n", age=4 * 86400)
    _active(racine, "secubox-waf-ng.service")
    assert _etat(S.etat_sources(NOW), "mesures") == "calme"


def test_absente_non_installee_est_non_applicable_et_hors_calcul(racine):
    src = S.etat_sources(NOW)
    assert _etat(src, "garde") == "non_applicable"
    couv = {c["niveau"]: c for c in S.couverture(src, [])}
    n5 = [s for s in src if s["couche"] == "N5" and s["etat"] != "non_applicable"]
    assert couv["N5"]["sources"] == len(n5)


def test_absente_installee_arretee_reste_absente(racine):
    _installee(racine, "secubox-dns-guard.service")
    assert _etat(S.etat_sources(NOW), "dns") == "absente"


def test_calme_compte_comme_vivante(racine):
    _poser(racine, "/var/log/secubox/waf/waf-threats.log", "")
    _active(racine, "secubox-waf-ng.service")
    src = S.etat_sources(NOW)
    n3 = next(c for c in S.couverture(src, []) if c["niveau"] == "N3")
    assert n3["vivantes"] == 1


def test_muette_depuis_plus_de_7_jours_reste_muette(racine):
    _poser(racine, "/var/lib/secubox/waf/mesures.jsonl", "{}\n", age=8 * 86400)
    _active(racine, "secubox-waf-ng.service")
    assert _etat(S.etat_sources(NOW), "mesures") == "muette"


def test_producteur_en_echec_ne_rend_pas_calme(racine):
    _poser(racine, "/var/log/secubox/waf/waf-threats.log", "")
    _installee(racine, "secubox-waf-ng.service")   # installé, pas actif (échec)
    assert _etat(S.etat_sources(NOW), "waf") == "vide"
