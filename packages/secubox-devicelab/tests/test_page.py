# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Page DeviceLab /devicelab/ (#4637, lot 1) : relecture seule (aucun direct), données du rapport posées en textContent,
détail en clair réservé à l'administrateur, catalogues complets (fr-FR source ; en-US, en-GB, de-DE, es-ES, it-IT)."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
DEPOT = PKG.parents[1]
PAGE = PKG / "www/devicelab/index.html"
I18N = PKG / "www/devicelab/i18n"
LANGUES = ("en-US", "en-GB", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")


def _page():
    return PAGE.read_text(encoding="utf-8")


def _cat(langue):
    return json.loads((I18N / f"{langue}.json").read_text(encoding="utf-8"))


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def test_page_lit_lapi_devicelab():
    h = _page()
    assert "/api/v1/devicelab/" in h
    for r in ("'modeles'", "'passages'", "'passages/'+encodeURIComponent(id)", "'/complet'", "'passer'", ".zip'"):
        assert r in h, r


def test_page_sans_direct_sse():
    h = _page()
    for interdit in ("EventSource", "/direct", "WebSocket", "text/event-stream"):
        assert interdit not in h, interdit


def test_niveaux_emojis_presents():
    h = _page()
    assert all(e in h for e in ("🟥", "🟧", "🟨", "🟦", "🟩"))
    for lvl in ("L4", "L3", "L2", "L1", "L0"):
        assert f"{lvl}:" in h


def test_aucune_injection_html_ni_dialogue_natif():
    p = _page()
    for interdit in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "createContextualFragment",
                     "eval(", "new Function", "confirm(", "alert(", "prompt(", "lorem", "min-height:100vh"):
        assert interdit not in p, interdit
    assert not re.search(r"<script\s+src=\"(?!/shared/i18n\.js)", p)  # aucune bibliothèque externe
    assert "http://" not in p.replace("http://www.w3.org/2000/svg", "")


def test_profil_aurora_et_i18n_partage():
    p = _page()
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in p and "--fond:#060d1b" in p
    assert "sbxVue" in p and "onglet:'devicelab'" in p
    assert '<script src="/shared/i18n.js"></script>' in p and 'charger("devicelab")' in p
    assert "/shared/sidebar.js" in p and "localStorage.getItem('sbx_token')" in p


def test_detail_en_clair_reserve_a_ladmin_et_geste_unique():
    p = _page()
    assert p.count("method:'POST'") == 1 and "'X-SBX-Geste']='1'" in p
    assert "Authorization='Bearer '" in p
    # /complet n'est demandé qu'avec un jeton ; le clair ne vient que de ce rapport, jamais de la lecture anonyme.
    assert "if(!jeton())return null;" in p and "adm=!!ETAT.complet" in p
    assert "r.status===409" in p
    assert "prefers-reduced-motion" in p


def test_mesure_absente_est_un_tiret():
    p = _page()
    assert "typeof v==='number'&&isFinite(v)?v.toLocaleString(LG()):'—'" in p
    assert "if(typeof v!=='number')return '—'" in p


@pytest.mark.parametrize("langue", ("fr-FR",) + LANGUES)
def test_catalogue_complet(langue):
    cles = _completude().cles_page(_page())
    assert len(cles) > 100
    d = _cat(langue)
    assert set(d) == set(cles), set(cles) ^ set(d)
    for k, v in d.items():
        assert isinstance(v, str) and v.strip(), k
        if cles[k]:
            assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), k


def test_i18n_complet():
    fr = _cat("fr-FR")
    for langue in LANGUES:
        assert set(_cat(langue)) == set(fr), langue


def test_fr_est_la_source_de_la_page():
    p = _page()
    for k, fr in _completude().cles_page(p).items():
        if fr:
            assert _cat("fr-FR")[k] == fr.replace('\\"', '"'), k


def test_identifiants_techniques_non_traduits():
    for langue in ("fr-FR",) + LANGUES:
        d = _cat(langue)
        assert "infected" in d["dl.d.zip"] and ".zip" in d["dl.d.zip"]
        assert "sha256" in d["dl.emp"] and "sha256" in d["dl.col.sha"]
        assert "cron" in d["dl.pers.cron"]
        assert "L4" in d["dl.note.niveaux"] and "L0" in d["dl.note.niveaux"]


def test_aucune_pollution_de_prototype_par_les_cles_du_rapport():
    """T12 : une phase ou une erreur « __proto__ » venue d'un rapport ne touche jamais Object.prototype."""
    t = PAGE.read_text(encoding="utf-8")
    assert "par=Object.create(null)" in t and "par={}" not in t
    assert "hasOwnProperty.call(o,k)" in t
    for brut in ("PR[e.phase]", "m[c]", "TYPES[m.type]"):
        assert brut not in t, brut
