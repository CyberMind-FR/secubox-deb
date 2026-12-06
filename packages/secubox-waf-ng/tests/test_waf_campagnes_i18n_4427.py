# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4427 — onglet Campagnes du WAF :
- les grosses réponses (GET /bans, /populations, /history, /bans/history) sont sérialisées hors de la boucle d'événements ;
- la lecture des profils porte `params` (la page la recompose dans sa langue), `texte` français gardé ;
- tout texte des scripts de cartes (cartes-campagnes, profil-populations, rapport-menaces) passe par une clé présente
  dans les catalogues en-US, de-DE, es-ES, it-IT du WAF (et du SOC pour les cartes, copie identique) ;
- le volet « Premières tentatives » précède le détail des réseaux ; tuiles « … » tant que rien n'est lu."""
import asyncio
import json
import re
import sys
import types
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
WAF = RACINE / "composants" / "waf"
WWW = WAF / "www" / "waf"
SOC = RACINE.parent / "secubox-soc" / "www" / "soc"
LANGUES = ("en-US", "de-DE", "es-ES", "it-IT")

sys.path.insert(0, str(WAF))
if "geoip2" not in sys.modules:                        # base GeoIP absente du banc (même repli que test_releves_fond_4257)
    _g = types.ModuleType("geoip2")
    for _n in ("database", "errors"):
        _m = types.ModuleType("geoip2." + _n)
        setattr(_g, _n, _m)
        sys.modules["geoip2." + _n] = _m
    _g.errors.AddressNotFoundError = Exception
    sys.modules["geoip2"] = _g
from api import profil  # noqa: E402


def _cles(js: str) -> dict:
    return dict(re.findall(r'T\("([a-z0-9_.]+)", "((?:[^"\\]|\\.)*)"', js))


def test_lecture_porte_params_et_texte():
    pop = {"adresses": 6939, "blocs24": 4209, "classes": {"hebergeur": 90}, "serie": [5000, 4000, 300],
           "retours": {"relachees": 1899, "retours": 640, "delai_median_s": 398547}}
    pr = {"requetes": 100380, "ua_distincts": 501, "ua_plafond": True, "ua_premier_part": 51, "ua_premier_cible": ["x", 2],
          "methodes": [["GET", 98]], "pages": [], "vhosts": [["alerte.gk2.secubox.in", 40]]}
    lec = {x["code"]: x for x in profil.lecture(pop, pr)}
    assert lec["empreinte_majoritaire"]["params"] == {"part": 51, "ua": 501, "plus": True}
    assert lec["dispersion"]["params"] == {"adresses": 6939, "blocs": 4209}
    assert lec["retours_frequents"]["params"]["delai_s"] == 398547
    assert lec["infrastructure_louee"]["params"] == {"part": 90}
    assert all(isinstance(x["texte"], str) and x["texte"] for x in lec.values())     # compatibilité : phrase française gardée


def test_chaque_code_de_lecture_a_un_modele_cote_page():
    src = (WAF / "api" / "profil.py").read_text(encoding="utf-8")
    codes = set(re.findall(r'dire\("([a-z_]+)"', src))
    js = (WWW / "profil-populations.js").read_text(encoding="utf-8")
    bloc = re.search(r"var LECTURES = \{(.*?)\};", js, re.S).group(1)
    assert codes == set(re.findall(r"(\w+): \"", bloc))


def test_cles_des_scripts_dans_les_catalogues():
    cles = {}
    for f in ("cartes-campagnes.js", "profil-populations.js", "rapport-menaces.js"):
        cles.update(_cles((WWW / f).read_text(encoding="utf-8")))
    js = (WWW / "profil-populations.js").read_text(encoding="utf-8")
    for nom, pre in (("LECTURES", "profil.lecture."), ("COUCHES", "profil.couche.")):
        bloc = re.search(r"var " + nom + r" = \{(.*?)\};", js, re.S).group(1)
        cles.update({pre + k: v for k, v in re.findall(r'(\w+): "((?:[^"\\]|\\.)*)"', bloc)})
    rep = (WWW / "reperes.js").read_text(encoding="utf-8")
    for g, nom in (("classe", "CLASSES"), ("famille", "FAMILLES"), ("etat", "ETATS")):
        bloc = re.search(nom + r" = \{(.*?)\};", rep, re.S).group(1)
        cles.update({f"reperes.{g}.{k}": v for k, v in re.findall(r'(\w+): \["[^"]*", "([^"]*)"\]', bloc)})
    assert len(cles) > 120
    for lg in LANGUES:
        cat = json.loads((WWW / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        manque = sorted(k for k in cles if k not in cat)
        assert not manque, (lg, manque[:10])
        for k, fr in cles.items():          # mêmes variables que le français
            if fr:
                assert set(re.findall(r"\{\w+\}", fr)) == set(re.findall(r"\{\w+\}", cat[k])), (lg, k)


def test_cartes_copie_identique_et_catalogue_soc():
    a = (WWW / "cartes-campagnes.js").read_text(encoding="utf-8")
    assert a == (SOC / "cartes-campagnes.js").read_text(encoding="utf-8")
    cles = [k for k in _cles(a) if not k.startswith("campagnes.prem.")] + ["reperes.famille.balayage_web", "reperes.classe.hebergeur",
                                                                            "reperes.etat.bannie", "cartes.manque.journal"]
    for lg in LANGUES:
        cat = json.loads((SOC / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
        assert not [k for k in cles if k not in cat], lg
    # plus aucune phrase française figée hors clé dans les cartes (hors démonstration et constantes repliées)
    corps = a.split("function exemple(")[0]
    for x in ("\" adresses · \"", "n'essaient qu'une fois · \" +", "\"Détail : \" +", "\"Cible : \" +"):
        assert x not in corps


def test_premieres_avant_reseaux_et_ouvert_si_lignes():
    a = (WWW / "cartes-campagnes.js").read_text(encoding="utf-8")
    assert a.index("var pr = premieres(doc, R, p);") < a.index("a.appendChild(reseaux(doc, R, top))")
    assert 'd.open = etat === "ok" && l.length > 0;' in a
    assert ".popprem summary" in (WWW / "campagnes.html").read_text(encoding="utf-8")


def test_tuiles_en_attente_puis_mesure():
    s = (WWW / "index.html").read_text(encoding="utf-8")
    for i in ("tMenaces", "tBans", "tRegles", "tCats", "tJour", "tSites"):
        assert f'id="{i}" aria-busy="true">…<' in s
    assert "removeAttribute('aria-busy')" in s


def test_bans_serialise_hors_boucle(monkeypatch):
    import api.main as M
    bans = [{"ip": "203.0.113.%d" % (i % 250), "pays": "é"} for i in range(3000)]
    with M._warm_lock:
        M._warm["bans"] = bans
    vus = []
    orig = M._json_octets
    monkeypatch.setattr(M, "_json_octets", lambda o: vus.append(1) or orig(o))
    r = asyncio.run(M.get_bans())
    assert vus == [1] and r.media_type == "application/json"
    d = json.loads(r.body)
    assert d["total"] == 3000 and d["bans"][0] == bans[0] and "application" in d
