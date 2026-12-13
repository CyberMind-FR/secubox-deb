# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Page DeviceLab /devicelab/ (#4637, lot 1) : relecture seule (aucun direct), données du rapport posées en textContent,
détail en clair réservé à l'administrateur, catalogues complets (fr-FR source ; en-US, en-GB, de-DE, es-ES, it-IT)."""
import importlib.util
import json
import re
import shutil
import subprocess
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
    # Un SEUL site d'écriture (geste) : POST par défaut, DELETE pour le retrait d'un scénario.
    assert p.count("method:") == 1 and "method:methode||'POST'" in p and p.count("'X-SBX-Geste']='1'") == 1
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


# --- Lot 2 (#4650, tâche 12) : bouton « Relais C2 » et vue « rejeu vivant » ---

def _bloc_etats():
    p = _page()
    return p[p.index("// <c2-etats>"):p.index("// </c2-etats>")]


@pytest.mark.skipif(shutil.which("node") is None, reason="node absent")
def test_bouton_quatre_etats_transitions():
    """éteint → armé → en cours → terminé : chaque état a sa couleur ET son texte, et n'offre que ses gestes."""
    js = ("var T=function(k,fr){return fr;};" + _bloc_etats() +
          "var o={};C2_ORDRE.concat(['inconnu','constructor']).forEach(function(e){o[e]=c2Bouton(e,'emule');});"
          "o.cours_rejeu=c2Bouton('en_cours','rejeu');o.proto=c2Bouton('__proto__');process.stdout.write(JSON.stringify(o));")
    o = json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
    attendu = {"eteint": ("p-gris", "éteint"), "arme": ("p-orange", "armé"), "en_cours": ("p-rouge", "en cours"),
               "termine": ("p-bleu", "terminé")}
    for e, (cls, mot) in attendu.items():
        assert o[e]["etat"] == e and o[e]["cls"] == cls and o[e]["txt"].endswith(mot), e
    assert [k for k in attendu if o[k]["armer"]] == ["eteint", "termine"]
    assert [k for k in attendu if o[k]["couper"]] == ["arme", "en_cours"]
    assert [k for k in attendu if o[k]["vivant"]] == ["en_cours", "termine"]  # vue vivante : en cours et terminé seulement
    assert [k for k in attendu if o[k]["emuler"]] == ["en_cours"] and o["cours_rejeu"]["emuler"] is False
    assert o["inconnu"]["etat"] == "eteint" and o["proto"]["etat"] == "eteint" and o["constructor"]["etat"] == "eteint"  # jamais un état inventé


def test_relais_c2_motif_du_banc_et_gestes():
    p = _page()
    assert 'id="bRelaisC2"' in p and 'aria-controls="relaisC2"' in p and 'id="relaisC2" hidden' in p
    assert "C2_ORDRE=['eteint','arme','en_cours','termine']" in p
    for route in ("'c2/capture'", "'c2/rejeu'", "'c2/couper'", "'c2/emuler'", "'c2/scenarios/'", "lire('c2')",
                  "lire('c2/vivant')", "lire('c2/scenarios')", "'DELETE'"):
        assert route in p, route
    # confirmation dans la page avant chaque geste, jamais de dialogue natif ; sondage court, pas de flux continu
    assert "c2Confirmer(" in p and "el('c2Oui')" in p and "setInterval(" in p and "3000" in p
    assert "lignes_ignorees" in p  # catalogue endommagé visible de l'administrateur
    assert "confirmation:true" in p


def test_vivant_reserve_a_ladmin():
    p = _page()
    assert "if(!jeton()||el('relaisC2').hidden){C2.vivant=null;return null;}" in p
    assert "el('c2Vivant').hidden=!(adm&&b.vivant&&C2.vivant)" in p


# --- Carte des émulations (device map, #4666) ---

def test_carte_emulations_idiome_bv_repliee():
    """Section « Émulations d'appareils » : une carte details.bv par modèle, repliée par défaut (open posé seulement
    par le geste tout déplier), avec les champs du corps et le résumé du modèle."""
    p = _page()
    assert 'id="emulations"' in p and 'data-i18n="dl.emu.titre"' in p
    assert 'id="bEmuDeplier"' in p and 'id="bEmuReplier"' in p
    assert "h('details','bv')" in p and "x.open=ouvrir" in p
    assert 'class="cartes"' in p  # idiome repliable (aucun attribut open dans le gabarit : fermé au départ)
    for cle in ("dl.emu.versions_n", "dl.emu.versions", "dl.emu.memoire", "dl.emu.duree", "dl.emu.priorite"):
        assert cle in p, cle


def test_carte_emulations_lie_au_vivarium_sans_adresse():
    """Badge « lié au pensionnaire Vivarium » : lu via l'agrégateur (/api/v1/sas-banc/pensionnaire/vivant), gardé sur
    le pensionnaire ARMÉ, aucune adresse de l'attaquant n'est lue (seul le nom du modèle)."""
    p = _page()
    assert "/api/v1/sas-banc/pensionnaire/vivant" in p
    assert "v.source==='pensionnaire'" in p and "typeof v.modele==='string'" in p
    assert "ETAT.vivarium===m.nom" in p and "dl.emu.lie" in p
    # la carte reste rendue sans le badge : vivarium() est appelé à part et emulations() ne dépend pas de lui
    assert "ETAT.vivarium=bon(v)?bancModele(v):null" in p
