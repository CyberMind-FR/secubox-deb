# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Page /dmz/ refaite au profil Aurora (#4597, 0.4.3) : coque commune (menu latéral, cadre, tuiles, panneaux),
mini-séries réelles, cartes de redirection, gestes et routes inchangés. Contrôles statiques, sans navigateur."""
import re

from test_page_4482 import PAGE

SRC = PAGE.read_text(encoding="utf-8")


def test_coque_aurora():
    assert "<head>" in SRC and "</head>" in SRC
    assert '<nav class="sidebar" id="sidebar"></nav>' in SRC and '<main class="principal">' in SRC
    assert "/shared/sidebar.js" in SRC and "/shared/sidebar-light.css" in SRC
    assert 'class="cadre"' in SRC and 'class="app"' in SRC and 'class="tete"' in SRC and 'class="tuiles"' in SRC
    assert "container-name:a" in SRC and "@container a" in SRC
    assert "--fond:#060d1b" in SRC and "IBM Plex Sans" in SRC
    assert "onglet:'dmz'" in SRC and "min-height:100vh" not in SRC and "scrollHeight" not in SRC
    assert "prefers-reduced-motion" in SRC and "hybrid-skin" not in SRC


def test_densite_series_reelles():
    # Mini-séries tirées des seules séries de l'API (series() de api/main.py) et des heures du journal des menaces.
    for serie in ("S.connexions_dnat", "S.coupes", "S.bans", "(m.waf||{}).heures", "(m.authwatch||{}).heures"):
        assert serie in SRC, serie
    assert "function tendance(" in SRC and "function pic(" in SRC and "function empile(" in SRC
    # Case absente : rien (jamais 0 inventé).
    assert "if(!n)return null" in SRC


def test_cartes_redirection_et_gestes_inchanges():
    assert 'id="tRedir"' in SRC and "'redir '" in SRC and "aria-selected" in SRC
    for k in ('"dmz.type.nom"', '"dmz.redir.derniere"', "'puce '+x"):
        assert k in SRC, k
    for geste in ("geste:'editer'", "geste:'portee'", "geste:'mode'", "'reexaminer'", "'revenir'",
                  "geste:r.actif?'couper':'activer'", "geste:'ajouter'"):
        assert geste in SRC, geste
    assert "API+'releve'" in SRC and "bRestreint" in SRC
    assert not re.search(r"<table", SRC)
