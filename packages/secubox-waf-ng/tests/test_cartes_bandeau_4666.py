# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#4666 : Leurres et page hôte du WAF en cartes-bandeau <details class="bv"> repliées par défaut, clés traduites."""
import json
import re
from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "composants/waf/www/waf"
LEURRES = (WWW / "leurres.html").read_text(encoding="utf-8")
INDEX = (WWW / "index.html").read_text(encoding="utf-8")


def test_leurres_une_carte_par_leurre_et_par_attaquant():
    assert "function leurresCartes()" in LEURRES and "function carte(a)" in LEURRES
    assert LEURRES.count("cree('details','bv'") == 2
    # Repliées par défaut : l'ouverture ne vient que de l'état gardé par l'usager.
    assert "det.open=!!ETAT.ouvL[l[0]]" in LEURRES and "det.open=!!ETAT.ouverts[a.ip]" in LEURRES
    # Adresse masquée au résumé, complète seulement dans le corps déplié (comme l'ancien détail).
    resume = LEURRES[LEURRES.index("function carte(a)"):LEURRES.index("function liste()")]
    assert "masque(a.ip)" in resume and "a.ip==='local'?'LAN':a.ip" not in resume
    assert "innerHTML" not in LEURRES


def test_index_evenements_en_cartes_panneaux_replies():
    assert 'class="cartes" id="eventsTable"' in INDEX and "<table><thead>" not in INDEX
    assert '<details class="pan bv" id="panCats">' in INDEX and '<details class="pan bv" id="panDets">' in INDEX
    assert "id=\"panCats\" open" not in INDEX and "id=\"panDets\" open" not in INDEX
    # Le geste reste sur le bandeau sans replier la carte ; mêmes appels d'API.
    assert "g.addEventListener('click', x => x.preventDefault())" in INDEX
    assert "lire('/alerts?limit=20&aggregate=true')" in INDEX


def test_cles_dans_les_catalogues():
    cles = set(re.findall(r'(?:data-i18n="|T\(")((?:leurres|index)\.(?:cartes?|ev\.carte|cats\.resume|dets\.resume)[^"]*)"', LEURRES + INDEX))
    assert len(cles) >= 20
    for f in WWW.glob("i18n/*.json"):
        cat = json.loads(f.read_text(encoding="utf-8"))
        assert not cles - cat.keys(), (f.name, cles - cat.keys())
