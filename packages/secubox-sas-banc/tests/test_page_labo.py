# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Page « Labo d'analyses » /sas-banc/ (#4574, 0.7.0) : profil Aurora, routes citées, aucune injection HTML, catalogues
complets (en-US, de-DE, es-ES, it-IT ; en-GB surcharge de en-US), paquet qui installe page, catalogues et menu."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
DEPOT = PKG.parents[1]
PAGE = PKG / "www/sas-banc/index.html"
I18N = PKG / "www/sas-banc/i18n"
COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")


def _page():
    return PAGE.read_text(encoding="utf-8")


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def test_profil_aurora_et_garde_fous():
    p = _page()
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in p and "--fond:#060d1b" in p
    assert "sbxVue" in p and "onglet:'sas-banc'" in p and "Q.has('demo')" in p
    assert '<script src="/shared/i18n.js"></script>' in p and 'charger("sas-banc")' in p
    assert "/shared/sidebar.js" in p
    assert not re.search(r"<script\s+src=\"(?!/shared/i18n\.js)", p)  # aucune bibliothèque externe
    for interdit in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "confirm(", "alert(", "prompt(",
                     "lorem", "min-height:100vh", "scrollHeight+"):
        assert interdit not in p, interdit


def test_routes_citees_et_seul_geste():
    p = _page()
    for r in ("'passages'", "'passages/en-cours'", "/analyse'", "/direct?strace=", ".zip'", "/flux.pcap'", "'passer'"):
        assert r in p, r
    assert p.count("method:'POST'") == 2 and "'X-SBX-Geste'" in p  # passer + poster (relais, rejeu)
    assert "Authorization='Bearer '" in p


@pytest.mark.parametrize("langue", COMPLETES)
def test_catalogue_complet(langue):
    cles = _completude().cles_page(_page())
    assert len(cles) > 90
    d = json.loads((I18N / f"{langue}.json").read_text(encoding="utf-8"))
    en = json.loads((I18N / "en-US.json").read_text(encoding="utf-8"))
    assert set(d) == set(cles) == set(en), set(cles) ^ set(d)
    for k, v in d.items():
        assert isinstance(v, str) and v.strip(), k
        if cles[k]:
            assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), k
    assert set(json.loads((I18N / "en-GB.json").read_text(encoding="utf-8"))) <= set(en)


def test_identifiants_techniques_non_traduits():
    for langue in COMPLETES:
        d = json.loads((I18N / f"{langue}.json").read_text(encoding="utf-8"))
        assert "contacts_total" in d["banc.t.bots.def"] and "c2_total" in d["banc.t.flux.def"]
        assert "10.101.0.1" in d["banc.l.detail"] and d["banc.d.pcap"] == "flux.pcap"


def test_paquet_installe_page_catalogues_menu():
    regles = (PKG / "debian/rules").read_text()
    assert "www/sas-banc/index.html $(R)/usr/share/secubox/www/sas-banc/index.html" in regles
    assert "www/sas-banc/i18n/*.json" in regles and "menu.d/475-sas-banc.json" in regles
    m = json.loads((PKG / "menu.d/475-sas-banc.json").read_text())
    assert m["id"] == "sas-banc" and m["path"] == "/sas-banc/" and m["category"] == "wall"
    esp = json.loads((DEPOT / "packages/secubox-hub/espaces.json").read_text())
    assert esp["modules"]["sas-banc"]["espace"] == "surveillance"
    # API seule dans la route nginx (le vhost sert déjà /usr/share/secubox/www) ; aucun contournement du WAF.
    ng = (PKG / "nginx/sas-banc.conf").read_text()
    assert "location /api/v1/sas-banc/" in ng and "alias" not in ng and "waf_bypass" not in ng


def test_apparmor_lit_les_fichiers_servis():
    aa = (PKG / "apparmor/secubox-sas-banc-api").read_text()
    for f in ("depart.json", "strace.txt", "sortie.txt", "c2_groupes.json", "scenario.json", "flux.pcap"):
        assert f"/var/lib/secubox-sas-banc/passages/*/{f} r," in aa, f
    assert "/run/secubox-sas-banc/passage r," in aa and "deny /var/lib/secubox-sas-banc/** x," in aa


def test_tendance_vs_hier_a_la_meme_heure():
    """La journée en cours est partielle : la flèche compare à hier jusqu'à la même heure (plus « 3 ▼133 » à 9 h) ;
    le total d'hier reste en sous-ligne, la comparaison est nommée dans l'infobulle, rien si hier à cette heure = 0."""
    p = _page()
    assert "hierMeme=L.filter(function(p){return du(p,h0,Date.now()-86400000);})" in p
    assert "tendance(mA[i],mM[i])" in p and "tendance(v[0],v[1])" not in p
    assert '{n:nb(mH[i]),p:nb(pic)}' in p                                   # sous-ligne : hier entier
    assert 'T("banc.t.tendance","Tendance : vs hier à la même heure ({n}).",{n:nb(mM[i])})' in p
    assert "function tendance(a,b){if(b==null||b===0)return '';" in p
    for loc in COMPLETES:
        cat = json.loads((I18N / f"{loc}.json").read_text(encoding="utf-8"))
        assert VAR.findall(cat["banc.t.tendance"]) == ["n"], loc
