# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4387 (bêta 3, épopée #4332) — lot E7 : pages restantes du WAF (catalogue unique "waf")."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
WAF = DEPOT / "packages" / "secubox-waf-ng"
DOSSIER = WAF / "composants" / "waf" / "www" / "waf"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
PAGES = ["attaquants.html", "campagnes.html", "deception.html", "filtres-ia.html", "historique.html", "leurres.html",
         "modes.html", "sites.html"]
CONSTRUITES = [
    "attaquants.u.sonde.s",
    "attaquants.u.sonde.p",
    "attaquants.u.adresse.s",
    "attaquants.u.adresse.p",
    "attaquants.u.restante.s",
    "attaquants.u.restante.p",
    "campagnes.u.adresse.s",
    "campagnes.u.adresse.p",
    "campagnes.u.sonde.s",
    "campagnes.u.sonde.p",
    "campagnes.u.restante.s",
    "campagnes.u.restante.p",
    "campagnes.u.recoupee.s",
    "campagnes.u.recoupee.p",
    "campagnes.u.evenement.s",
    "campagnes.u.evenement.p",
    "campagnes.u.alerte.s",
    "campagnes.u.alerte.p",
    "campagnes.u.tentative.s",
    "campagnes.u.tentative.p",
    "filtres-ia.grav.critique",
    "filtres-ia.grav.haute",
    "filtres-ia.grav.moyenne",
    "filtres-ia.vue.touches",
    "filtres-ia.vue.tous",
    "filtres-ia.vue.critiques",
    "filtres-ia.vue.bannis",
    "filtres-ia.vue.fp",
    "filtres-ia.vue.kev",
    "historique.grav.info",
    "historique.grav.low",
    "historique.grav.medium",
    "historique.grav.high",
    "historique.grav.critical",
    "leurres.capte.telnet",
    "leurres.capte.rdp",
    "leurres.capte.vnc",
    "leurres.capte.redis",
    "leurres.capte.postgres",
    "leurres.capte.elasticsearch",
    "leurres.capte.mongodb",
    "leurres.capte.mysql",
    "leurres.capte.mssql",
    "leurres.pl.essai.1",
    "leurres.pl.essai.n",
    "leurres.pl.visite.1",
    "leurres.pl.visite.n",
    "leurres.pl.adresse.1",
    "leurres.pl.adresse.n",
    "leurres.pl.restante.1",
    "leurres.pl.restante.n",
    "leurres.pl.attaquant.1",
    "leurres.pl.attaquant.n",
    "leurres.pl.inactif.1",
    "leurres.pl.inactif.n",
    "leurres.pl.bloc.1",
    "leurres.pl.bloc.n",
    "leurres.pl.compte.1",
    "leurres.pl.compte.n",
    "leurres.profil.force-brute",
    "leurres.profil.sondeur",
    "leurres.profil.balayeur",
    "modes.famille.web",
    "modes.famille.robots",
    "modes.famille.php",
    "modes.famille.messagerie",
    "modes.type.appli",
    "modes.type.fichier",
    "modes.type.entete",
]
# Ancienne console hors waf/ : non installée par debian/rules, non servie (#4372).
EXCLUES = [WAF / "composants" / "waf" / "www" / "index.html"]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _pages():
    return "".join((DOSSIER / p).read_text(encoding="utf-8") for p in PAGES)


def _cat(langue):
    return json.loads((DOSSIER / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def test_catalogues_complets_et_coherents():
    tout = _pages()
    cles = C.cles_page(tout)
    assert len(cles) >= 500
    en = _cat("en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(CONSTRUITES) <= set(d), (langue, sorted(set(CONSTRUITES) - set(d)))
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat("en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("page", PAGES)
def test_chaque_page_charge_i18n_et_le_module_waf(page):
    s = (DOSSIER / page).read_text(encoding="utf-8")
    assert '<script src="/shared/i18n.js"></script>' in s
    assert re.search(r"""charger\(\s*["']waf["']""", s)
    assert re.search(r"T\(\s*\"" + re.escape(page[:-5]) + r"\.", s)


def test_cles_construites_utilisees_par_la_page():
    tout = _pages()
    for k in CONSTRUITES:
        assert k.rsplit(".", 1)[-1] in tout, k


def test_catalogues_installes():
    rules = (WAF / "debian" / "rules").read_text(encoding="utf-8")
    assert "cp -r composants/waf/www/waf/. debian/secubox-waf-ng/usr/share/secubox/www/waf/" in rules


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES, ids=lambda p: p.name)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in page.read_text(encoding="utf-8")


def test_pas_de_locale_fr_en_dur():
    for ligne in _pages().splitlines():
        assert not re.search(r"""(toLocale\w*|Format)\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
