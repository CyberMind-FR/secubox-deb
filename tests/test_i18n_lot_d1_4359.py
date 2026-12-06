# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4359 (bêta 3, épopée #4332) — lot D1 : la page du Hall (module "hall") a ses 5 catalogues, complets et cohérents,
installés et servis par le vhost du Hall."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
PAQUET = DEPOT / "packages" / "secubox-webos"
HALL = PAQUET / "www" / "hall"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
BALISE = re.compile(r"</?\w+")
HTML_RE = re.compile(r'data-i18n-html="([A-Za-z0-9_.\-]+)"')
# Fichiers du Hall dont les clés vont au catalogue "hall" (relatif à www/hall). Les scripts du Hall (hall-v2.js, lexie.js,
# composants.js, aide.js, slicebar.js, sonde.js, domaine.js, relais.html) sont ajoutés ici quand ils sont traduits.
PAGES = [
    "index.html", "hall-v2.js", "composants.js", "lexie.js", "aide.js", "slicebar.js",
]
# Clés construites sur un identifiant connu de la page (invisibles au script de complétude) : libellés des cartes
# (FEATURED), groupes (CATS) et états de santé (STATE_FR), traduits par hallTraduitDonnees().
CONSTRUITES = [
    "carte.securite", "carte.acteurs", "carte.radar", "carte.mon-coffre", "carte.contenu", "carte.forums",
    "carte.activite", "carte.photoprism", "carte.boutique", "carte.visio", "carte.ytflux", "carte.voix",
    "carte.ephemeride", "carte.metablogizer", "carte.billets", "carte.depot", "carte.comptes", "carte.messagerie",
    "carte.dpi",
    "cat.wall", "cat.mind", "cat.mesh", "cat.auth", "cat.root", "cat.boot",
    "etat.online", "etat.degraded", "etat.offline", "etat.unknown",
]
# Pages du dossier qui ne chargent pas i18n.js : référence de rendu statique (maquette sans JS, jamais servie aux usagers).
EXCLUES = [
    "render-ref.html",
    # relais.html : page de sécurité dont test_relais_meme_liste_close fige la liste exacte des scripts (lot ultérieur).
    "relais.html",
]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _tout():
    return "".join((HALL / p).read_text(encoding="utf-8") for p in PAGES)


def _cat(langue):
    return json.loads((HALL / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def test_page_charge_le_catalogue_hall_avant_les_scripts():
    page = (HALL / "index.html").read_text(encoding="utf-8")
    i18n = page.index('<script src="/shared/i18n.js"></script>')
    assert re.search(r"""window\.sbxHallI18n\s*=\s*window\.sbxI18n\s*\?\s*window\.sbxI18n\.charger\(\s*"hall"\s*\)""", page)
    for script in ("/hall-v2.js", "/sbx-dice.js", "/domaine.js", "/lexie.js"):
        assert i18n < page.index('src="%s"' % script), script


def test_catalogues_complets_et_coherents():
    tout = _tout()
    cles = C.cles_page(tout)
    for k in HTML_RE.findall(tout):
        cles.setdefault(k, None)
    assert len(cles) >= 200, "page à peine marquée"
    en = _cat("en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d)))
        assert set(CONSTRUITES) <= set(d), langue
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            assert set(BALISE.findall(v)) == set(BALISE.findall(en[k])), (langue, k)   # data-i18n-html : mêmes balises
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat("en-GB")
    assert gb and set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


def test_prefixes_reserves_aux_scripts_du_hall_non_utilises_par_la_page():
    """Les clés des scripts du Hall (autre lot) vivent sous leurs préfixes : la page n'y empiète pas."""
    cles = C.cles_page((HALL / "index.html").read_text(encoding="utf-8"))
    pris = ("v2.", "lexie.", "composants.", "aide.", "slicebar.", "sonde.", "domaine.", "relais.")
    assert not [k for k in cles if k.startswith(pris)]


def test_cles_construites_utilisees_par_la_page():
    page = (HALL / "index.html").read_text(encoding="utf-8")
    for prefixe in ('T("carte."+f.id', 'T("cat."+c.id', 'T("etat."+k'):
        assert prefixe in page, prefixe
    for k in CONSTRUITES:
        ident = k.split(".", 1)[1]
        assert re.search(r'id:"%s"' % re.escape(ident), page) or re.search(r"\b%s:" % re.escape(ident), page), k


def test_catalogues_installes():
    rules = (PAQUET / "debian" / "rules").read_text(encoding="utf-8")
    assert re.search(r"install -m 0644 www/hall/i18n/\*\.json \S+/usr/share/secubox/www/hall/i18n/", rules)


def test_location_nginx_du_vhost_hall():
    conf = (PAQUET / "nginx" / "hall.vhost.conf").read_text(encoding="utf-8")
    m = re.search(r'location ~ "\^/hall/\(\(cardlets/\)\?i18n/\[a-z\]\{2\}-\[A-Z\]\{2\}\\\.json\)\$" \{(.*?)\n    \}', conf, re.S)
    assert m, "location /hall/i18n/ absente"
    bloc = m.group(1)
    assert "limit_except GET HEAD { deny all; }" in bloc
    assert "alias /usr/share/secubox/www/hall/$1;" in bloc
    assert "default_type application/json;" in bloc and "nosniff" in bloc and "no-cache" in bloc
    assert "proxy_pass" not in bloc
    assert conf.index(m.group(0)) < conf.index("    location / {"), "doit précéder le repli SPA"


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in (HALL / page).read_text(encoding="utf-8")


def test_pas_de_locale_fr_en_dur():
    for p in PAGES:
        for ligne in (HALL / p).read_text(encoding="utf-8").splitlines():
            if re.search(r"toLocale\w*\(\s*['\"]fr-FR|Intl\.\w+\(\s*['\"]fr-FR", ligne):
                pytest.fail(f"{p}: {ligne.strip()[:120]}")


def test_regex_nginx_avec_accolades_entre_guillemets():
    """Sans guillemets, nginx lit `{` d'un quantificateur `{2}` comme l'ouverture du bloc : `nginx -t` échoue
    (constaté sur gk2 le 05/12 avec webos 1.21.14, #4359)."""
    for conf in (PAQUET / "nginx").glob("*.conf"):
        for ligne in conf.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*location\s+~\*?\s+(\S.*?)\s*\{\s*$", ligne)
            if m and re.search(r"\{\d", m.group(1)):
                assert m.group(1).startswith('"'), f"{conf.name}: {ligne.strip()}"
