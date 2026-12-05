# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4361 (bêta 3, épopée #4332) — lot D3 : pages de secubox-hub (accueil admin, espaces, santé, SOC, appareils).

Chaque module traduit a ses 5 catalogues, complets et cohérents, et les installe.

Pages hors dossier propre (servies à la racine de admin.<box>) :
- `www/index.html` (accueil) : `charger("")` donnerait une URL cassée et un catalogue `www/i18n/` serait lu par le script de
  complétude avec TOUTES les pages de `www/`. Son catalogue vit donc dans `www/accueil/i18n/` (servi en /accueil/i18n/, sans
  page dans ce dossier), module `accueil` ; le script de complétude n'y voit aucune page : c'est CE test qui lit index.html.
- `www/soc.html` (variante historique de /soc/, pas une copie octet par octet) partage le catalogue de `www/soc/i18n/`
  (`charger("soc")`, servi par `location /soc/`) ; ses clés propres (bloc des paquets) sont contrôlées ici.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
WWW = DEPOT / "packages" / "secubox-hub" / "www"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")

# ── Partie pages (#4361) ──────────────────────────────────────────────────────────────────────────────────────────────
# module d'URL -> (dossier du catalogue relatif à www/, pages relatives à www/)
LOT = {
    "accueil": ("accueil", ["index.html"]),
    "espace": ("espace", ["espace/index.html"]),
    "apercu": ("apercu", ["apercu/index.html"]),
    "health": ("health", ["health/index.html"]),
    "appareil": ("appareil", ["appareil/index.html", "appareil/appareil.js"]),
    "soc": ("soc", ["soc/index.html", "soc.html"]),
}
_ESPACES = ["espace.apercu", "espace.protection", "espace.surveillance", "espace.services", "espace.identite", "espace.systeme", "espace.autre"]
# clés construites sur un identifiant dont la liste est connue (dans la page ou dans espaces.json) : invisibles au script de complétude
CONSTRUITES = {
    "espace": ["etat.ok", "etat.att", "etat.hors", "etat.veille", "etat.inconnu"] + _ESPACES,
    "apercu": ["etat.ok", "etat.degrade", "etat.critique", "etat.inconnu"] + _ESPACES,
    "health": ["etat.ok", "etat.veille", "etat.att", "etat.hors", "etat.inconnu"],
    "appareil": ["type.router", "type.computer", "type.phone", "type.tablet", "type.printer", "type.smart_home", "type.smart_speaker", "type.tv",
                 "type.media_player", "type.camera", "type.game_console", "type.nas", "type.iot", "type.unknown"],
    "soc": ["cont.ameriques", "cont.europe", "cont.asie", "cont.oceanie", "cont.afrique", "cont.inconnu"],
}
# pages exclues : aucune ne charge de script de /shared/ (autonomes, servies hors du contexte d'une page d'administration)
EXCLUES = [
    "portal/login.html",            # simple relais vers /login.html (secubox-portal), aucun texte durable, aucun /shared/
    "shared/error.html",            # error_page nginx : page autonome (anglais), servie pour n'importe quelle URL en échec
    "shared/unknown-module.html",   # @fallback nginx : idem
    "shared/wrong-domain.html",     # vhost par défaut (mauvais domaine) : idem, et www/shared/i18n/ est le catalogue de la barre latérale
]

# ── Partie composants partagés (www/shared/*.js) : à compléter par le second agent du lot D3 ─────────────────────────────


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(module, langue):
    return json.loads((WWW / LOT[module][0] / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def _pages(module):
    return "".join((WWW / p).read_text(encoding="utf-8") for p in LOT[module][1])


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    tout = _pages(module)
    cles = C.cles_page(tout)
    assert len(cles) >= 10, "page à peine marquée"
    assert "/shared/i18n.js" in tout and re.search(r"""charger\(\s*["']%s["']""" % re.escape(module), tout)
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), langue
        assert set(CONSTRUITES.get(module, ())) <= set(d), langue
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("page", ["index.html", "soc.html"])
def test_pages_racine_chacune_chargee_et_complete(page):
    """Les deux pages hors dossier propre : chacune charge son module et toutes ses clés sont au catalogue."""
    module = "accueil" if page == "index.html" else "soc"
    texte = (WWW / page).read_text(encoding="utf-8")
    assert "/shared/i18n.js" in texte and f'charger("{module}")' in texte
    assert set(C.cles_page(texte)) <= set(_cat(module, "en-US"))


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    """Les clés construites listées existent bien dans la page (sinon la liste ment) ; les espaces viennent d'espaces.json (test suivant)."""
    tout = _pages(module)
    assert ("espace." in tout) == (module in ("espace", "apercu"))
    for k in [c for c in CONSTRUITES[module] if c not in _ESPACES]:
        assert k in tout or k.rsplit(".", 1)[-1] in tout, k


def test_espaces_construits_couvrent_espaces_json():
    ids = {e["id"] for e in json.loads((DEPOT / "packages/secubox-hub/espaces.json").read_text(encoding="utf-8"))["espaces"]} | {"autre"}
    assert {"espace." + i for i in ids} <= set(_ESPACES)


def test_catalogues_installes():
    rules = (DEPOT / "packages/secubox-hub/debian/rules").read_text(encoding="utf-8")
    assert re.search(r"cp -r www/\. ", rules)                 # tout www/ est copié, i18n/ compris


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    texte = (WWW / page).read_text(encoding="utf-8")
    assert "/shared/i18n.js" not in texte and "/shared/sidebar.js" not in texte


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for p in LOT[module][1]:
        for ligne in (WWW / p).read_text(encoding="utf-8").splitlines():
            if re.search(r"toLocale\w*\(\s*['\"]fr-FR|Intl\.\w+\(\s*['\"]fr-FR", ligne):
                pytest.fail(f"{p}: {ligne.strip()[:120]}")
