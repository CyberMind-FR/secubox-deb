# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""Cardlet « Éphéméride » du Hall : entrée déclarée, route unique et honnête, page sûre (pas d'injection), trois niveaux."""
import re
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
VHOST = (PKG / "nginx" / "hall.vhost.conf").read_text(encoding="utf-8")
HALL = (PKG / "www" / "hall" / "index.html").read_text(encoding="utf-8")
CARTE = (PKG / "www" / "hall" / "cardlets" / "ephemeride.html").read_text(encoding="utf-8")


def test_le_hall_declare_la_carte_ephemeride():
    m = re.search(r'\{id:"ephemeride"[^\n]*\}', HALL)
    assert m, "entrée FEATURED absente"
    ligne = m.group(0)
    assert 'carte:"/cardlets/ephemeride.html"' in ligne and "auth:true" in ligne and "admin:false" in ligne


def test_une_seule_route_vers_la_socket_du_module():
    blocs = re.findall(r"location\s+[^\n{]*?/api/v1/ephemeride[^\n{]*\{", VHOST)
    assert blocs == ["location ^~ /api/v1/ephemeride/ {"]
    i = VHOST.index("location ^~ /api/v1/ephemeride/ {")
    corps = VHOST[i:VHOST.index("}", i)]
    assert "proxy_pass http://unix:/run/secubox/ephemeride.sock:/;" in corps
    assert "X-SecuBox-LAN" in corps and "$lan_client" in corps


def test_la_page_n_injecte_jamais_de_html():
    assert "innerHTML" not in CARTE and "insertAdjacentHTML" not in CARTE and "document.write" not in CARTE
    assert "eval(" not in CARTE and "new Function" not in CARTE


def test_la_page_ne_parle_qu_a_son_origine():
    assert "http://" not in CARTE.replace("http://www.w3.org", "") and "https://" not in CARTE
    assert "API = '/api/v1/ephemeride/'" in CARTE


def test_un_composant_trois_niveaux():
    for n in ("compact", "standard", "etendu"):
        assert f'"{n}"' in CARTE or f"'{n}'" in CARTE
    assert CARTE.count("data-niveau") >= 3 and "n-etendu" in CARTE and "n-standard" in CARTE


def test_accessibilite_de_base():
    assert 'role="region"' in CARTE and 'aria-label="Éphéméride"' in CARTE
    assert 'role="img"' in CARTE and 'aria-label="Lune"' in CARTE and "aria-expanded" in CARTE
    assert "min-height:44px" in CARTE                                # zones tactiles
    assert "prefers-reduced-motion" in CARTE and "focus-visible" in CARTE


def test_l_horloge_utilise_le_fuseau_du_serveur_pas_celui_du_navigateur():
    assert "timeZone: D.fuseau.nom" in CARTE and "serveur_epoch_ms" in CARTE


def test_la_carte_dit_quand_elle_est_absente_ou_hors_ligne():
    assert "non installée" in CARTE and "Hors ligne" in CARTE and "Météo indisponible" in CARTE
    assert "dernière mise à jour" in CARTE


def test_la_carte_tient_dans_la_hauteur_du_hall_soleil_et_lune_cote_a_cote():
    """Densité (#2050) : la carte du Hall fait 430 px ; au-delà de 360 px de large, soleil et Lune partagent une ligne."""
    assert "@container (min-width:360px)" in CARTE and "container-type:inline-size" in CARTE
    assert 'class="duo"' in CARTE and "grid-template-columns:1fr 1fr" in CARTE
    m = re.search(r'\{id:"ephemeride"[^\n]*h:(\d+)', HALL)
    assert m and int(m.group(1)) <= 430


# ── refonte « panneaux de nuit » (#4356, maquette du propriétaire du 05/12) ───────────────────────────────────────────
def test_maquette_4356_panneaux_et_decor_inline_sans_ressource():
    for i in ('id="jour"', 'id="heure"', 'id="arc-fait"', 'id="lune-clair"', 'id="saint-nom"', 'id="saison"', 'id="meteo"', 'id="air"',
              'id="air-jauge"', 'id="meteo-ic"', 'id="etat-donnees"', 'id="actualiser"', 'id="obs"'):
        assert i in CARTE, i
    assert CARTE.count('class="decor" aria-hidden="true"') >= 4                     # décor muet pour les lecteurs d'écran
    assert "<img" not in CARTE and "url(" not in CARTE.replace("url(#", "")        # aucune image raster, aucun fichier externe
    assert "Non configurée" in CARTE and "Données météo : dernière mise à jour" in CARTE


import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

import pytest  # noqa: E402

playwright = pytest.importorskip("playwright.sync_api")
NOW = int(time.time())
HALLD = PKG / "www" / "hall"


def _iso(s):
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(s))


def donnees(**mod):
    j0 = NOW - NOW % 86400
    d = {"serveur_epoch_ms": NOW * 1000,
         "calendrier": {"jour_semaine": "samedi", "jour": "5", "mois": "décembre", "annee": "2026", "semaine_iso": 49, "jour_annee": 339,
                        "saison": "automne", "saison_debut": "2026-09-22", "jours_avant_saison_suivante": 16},
         "lieu": {"nom": "Paris", "approximatif": True, "latitude": 48.85, "longitude": 2.35}, "fuseau": {"nom": "Europe/Paris", "decalage": "UTC+1"},
         "soleil": {"etat": "jour", "lever": _iso(j0 + 7 * 3600 + 27 * 60), "coucher": _iso(j0 + 15 * 3600 + 54 * 60), "duree_s": 8 * 3600 + 27 * 60, "progression": 0.7},
         "lune": {"nom": "dernier croissant", "illumination": 11, "croissante": False, "age_jours": 25.6, "lever": _iso(j0 + 3 * 3600 + 53 * 60),
                  "coucher": _iso(j0 + 13 * 3600 + 30 * 60), "prochaine_phase": {"nom": "Nouvelle lune", "quand": _iso(j0 + 4 * 86400)}},
         "saints": [{"nom": "Gérald", "description": "Évêque de Braga, † 1109"}],
         "meteo": {"temperature_c": 5.2, "condition": "Couvert", "icone": "nuage", "code": 3, "vent_kmh": 7}, "meteo_etat": {"etat": "frais", "maj": NOW - 3600},
         "air": {"niveau": "Moyen", "indice": 47, "polluant_principal": "PM2.5"}, "air_etat": {"etat": "frais"}, "observations": [],
         "reglages": {"observations": True, "format_24h": True}}
    d.update(mod)
    return d


@pytest.fixture(scope="module")
def nav():
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def ouvre(nav, corps, query="?niveau=etendu", taille=(560, 1300)):
    ctx = nav.new_context(viewport={"width": taille[0], "height": taille[1]})
    p = ctx.new_page()
    err = []
    p.on("pageerror", lambda e: err.append(str(e)))
    p.route("https://**", lambda r: r.abort())

    def sert(r, *_):
        chemin = r.request.url.split("http://sbx.test/", 1)[1].split("?")[0]
        if chemin == "api/v1/ephemeride/":
            r.fulfill(status=200, content_type="application/json", body=json.dumps(corps))
        elif chemin.endswith(".js"):
            r.fulfill(status=200, content_type="application/javascript", body="")
        elif (HALLD / chemin).is_file():
            r.fulfill(status=200, content_type="text/html", body=(HALLD / chemin).read_bytes())
        else:
            r.fulfill(status=404, body="")
    p.route("http://sbx.test/**", sert)
    p.goto("http://sbx.test/cardlets/ephemeride.html" + query)
    p.wait_for_function("document.getElementById('jour').textContent.includes('2026')")
    return ctx, p, err


def _capture(p, nom, tmp_path):
    dossier = os.environ.get("EPH_CAPTURES") or str(tmp_path)
    os.makedirs(dossier, exist_ok=True)
    chemin = os.path.join(dossier, nom)
    p.screenshot(path=chemin, full_page=True)
    return chemin


def test_maquette_rendu_complet_pleine_page(nav, tmp_path):
    ctx, p, err = ouvre(nav, donnees())
    assert p.inner_text("#jour") == "Samedi 5 décembre 2026"
    assert p.inner_text("#sous") == "Semaine 49 · Jour 339 · Automne" and p.inner_text("#lieu") == "Paris (approx.)"
    assert p.get_attribute("#eph", "data-saison") == "automne"
    assert p.inner_text("#saint-nom") == "Gérald" and "Braga" in p.inner_text("#saint-desc")
    assert p.inner_text("#meteo") == "5 °C" and p.get_attribute("#meteo-ic", "data-ic") == "nuage" and "Couvert" in p.inner_text("#meteo-s")
    assert p.inner_text("#air") == "Moyen" and "AQI 47" in p.inner_text("#air-s")
    assert p.is_visible("#air-jauge") and p.get_attribute(".puce.air", "data-niv") == "2"
    assert p.evaluate("document.getElementById('air-curseur').style.left") == "39.2%"
    assert "Données météo : dernière mise à jour" in p.inner_text("#etat-donnees")
    assert "Durée du jour : 8 h 27" in p.inner_text("#duree")
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    _capture(p, "ephemeride-4356-pleine-page.png", tmp_path)
    assert err == []
    ctx.close()


def test_maquette_taille_cardlet_du_hall(nav, tmp_path):
    ctx, p, err = ouvre(nav, donnees(), query="", taille=(400, 430))
    assert p.get_attribute("#eph", "data-niveau") == "standard"
    assert p.is_visible("#saison") and p.is_visible("#meteo") and p.is_visible("#air") and not p.is_visible("#obs")
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    _capture(p, "ephemeride-4356-cardlet-hall.png", tmp_path)
    assert err == []
    ctx.close()


@pytest.mark.parametrize("nom,ill,croissante", [("nouvelle lune", 0, True), ("premier quartier", 50, True), ("pleine lune", 100, True),
                                                ("dernier croissant", 11, False), ("premier croissant", 20, True)])
def test_phases_de_lune_dessinees(nav, nom, ill, croissante):
    lune = dict(donnees()["lune"], nom=nom, illumination=ill, croissante=croissante)
    ctx, p, err = ouvre(nav, donnees(lune=lune))
    d = p.get_attribute("#lune-clair", "d")
    if ill == 0:
        assert d == ""
    else:
        assert d.startswith("M50 6 A44 44 0 0 " + ("1" if croissante else "0"))
    assert f"{ill} % éclairée" == p.inner_text("#lune-ill") and err == []
    ctx.close()


def test_meteo_et_air_absents_jamais_inventes(nav):
    ctx, p, err = ouvre(nav, donnees(meteo=None, meteo_etat={"etat": "desactive", "maj": None}, air=None, air_etat={"etat": "indisponible", "maj": None}))
    assert p.inner_text("#meteo") == "Non configurée" and p.get_attribute("#meteo-ic", "data-ic") == ""
    assert p.inner_text("#air") == "Indisponible" and not p.is_visible("#air-jauge")
    assert "°C" not in p.inner_text(".puces") and "AQI" not in p.inner_text(".puces")
    assert "Météo non configurée" in p.inner_text("#etat-donnees") and "dernière mise à jour" not in p.inner_text("#etat-donnees")
    assert err == []
    ctx.close()


def test_bouton_actualiser_relit_l_api(nav):
    ctx, p, err = ouvre(nav, donnees())
    n = []
    p.on("request", lambda r: n.append(r.url) if "/api/v1/ephemeride/" in r.url else None)
    p.click("#actualiser")
    p.wait_for_timeout(300)
    assert n and err == []
    ctx.close()
