# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4344 (bêta 3, épopée #4332) — lot C2 : chaque webui traduite a ses 5 catalogues, complets et cohérents, et les installe."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# module d'URL -> dossier des pages (relatif à packages/)
LOT = {
    "system": "secubox-system/www/system",
    "admin": "secubox-system/composants/admin/www/admin",
    "ksm": "secubox-system/composants/ksm/www/ksm",
    "metrics": "secubox-metrics/www/metrics",
    "reporter": "secubox-metrics/composants/reporter/www/reporter",
    "annuaire": "secubox-annuaire/www/annuaire",
    "centers": "secubox-annuaire/www/centers",
    "fleet": "secubox-annuaire/www/fleet",
    "pilotage/console": "secubox-pilotage/www/pilotage/console",
    "bbs": "secubox-bbs/www/bbs",
    "datascope": "secubox-datascope/www/datascope",
}
# clés construites sur un identifiant dont la liste est connue dans la page (invisibles au script de complétude)
CONSTRUITES = {
    "pilotage/console": ["action.reboot","action.maj-paquets","action.installer","action.service-demarrer","action.service-arreter","action.service-redemarrer","action.renommer","action.renouveler","action.interface-distante","action.interface-locale","param.unite","param.paquet","param.nom","mesure.memoire_dispo_mo","mesure.cpu_pct","mesure.swap_utilise_pct","mesure.services_en_echec","regle.nouveau_service_en_echec","regle.memoire_dispo_baisse_mo","alors.arreter","alors.passer","titre.releve","titre.condition","titre.comparer","titre.attendre","coupure.reboot","coupure.interface-distante","coupure.interface-locale","coupure.renommer","etat.ok","etat.terminee","etat.en_cours","etat.en_attente","etat.passee","etat.ecart","etat.echec","etat.non_lancee","etat.sautee","etat.interrompue","etat.arretee","etat.accepte","etat.consentement","etat.refuse","etat.sans_reponse","groupe.releve.titre","groupe.releve.sous","groupe.maj.titre","groupe.maj.sous","groupe.service.titre","groupe.service.sous","groupe.installer.titre","groupe.installer.sous","groupe.interface.titre","groupe.interface.sous","groupe.support.titre","groupe.support.sous","groupe.secrets.titre","groupe.secrets.sous","groupe.reboot.titre","groupe.reboot.sous","ordre.monter","ordre.descendre","ordre.supprimer"],
}
# pages exclues : jamais de i18n.js (publiques sans /shared/, maquettes non installées)
EXCLUES = [
    "secubox-pilotage/www-vhost/pilotage-connexion/index.html",   # vhost public de confirmation
    "secubox-bbs/www/mockup.html",                                # maquette (documentation)
    "secubox-bbs/www/mockup-reference.html",
    "secubox-bbs/www/mockup-devices.html",
    "secubox-system/www/luci-static/resources/system-hub/dev-status-standalone.html",  # porté de LuCI
]


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(dossier, langue):
    return json.loads((dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    dossier = DEPOT / "packages" / LOT[module]
    tout = "".join(p.read_text(encoding="utf-8") for p in dossier.glob("*.html"))
    cles = C.cles_page(tout)
    assert len(cles) >= 10, "page à peine marquée"
    assert "/shared/i18n.js" in tout and re.search(r"""charger\(\s*["']%s["']""" % re.escape(module), tout)
    en = _cat(dossier, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(dossier, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), langue
        assert set(CONSTRUITES.get(module, ())) <= set(d), langue   # nouveau au lot C
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(dossier, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    """Les clés construites listées existent bien dans la page (sinon la liste ment)."""
    dossier = DEPOT / "packages" / LOT[module]
    tout = "".join(p.read_text(encoding="utf-8") for p in dossier.glob("*.html"))
    for k in CONSTRUITES[module]:
        assert k in tout or k.rsplit(".", 1)[-1] in tout, k


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_installes(module):
    paquet = DEPOT / "packages" / LOT[module].split("/")[0]
    rel = LOT[module].split("/", 1)[1]                      # www/x ou composants/c/www/x
    rules = (paquet / "debian" / "rules").read_text(encoding="utf-8")
    rules += "".join(f.read_text(encoding="utf-8") for f in (paquet / "debian").glob("*install"))
    base = rel.rsplit("/", 1)[0]                            # www ou composants/c/www
    assert ("i18n" in rules or re.search(r"cp -r\s+(\$\(CURDIR\)/)?%s/" % re.escape(base), rules)
            or re.search(r"^%s\s" % re.escape(base), rules, re.M))


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


def test_completude_voit_les_composants():
    dossiers = {str(d) for d in (DEPOT / "packages").glob("*/composants/*/www/**/i18n")}
    assert dossiers, "aucun composant traduit"


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in (DEPOT / "packages" / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    dossier = DEPOT / "packages" / LOT[module]
    for p in dossier.glob("*.html"):
        for ligne in p.read_text(encoding="utf-8").splitlines():
            if re.search(r"toLocale\w*\(\s*['\"]fr-FR|Intl\.\w+\(\s*['\"]fr-FR", ligne):
                pytest.fail(f"{p.name}: {ligne.strip()[:120]}")
