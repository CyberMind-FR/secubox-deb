# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4343 (bêta 3, épopée #4332) — lot C1 : chaque webui traduite a ses 5 catalogues, complets et cohérents, et les installe."""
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
    "streamlit": "secubox-streamlit/www/streamlit",
    "streamforge": "secubox-streamlit/composants/streamforge/www/streamforge",
    "security-posture": "secubox-security-posture/www/security-posture",
    "cve-triage": "secubox-security-posture/composants/cve-triage/www/cve-triage",
    "antirootkit": "secubox-security-posture/composants/antirootkit/www/antirootkit",
    "appstore": "secubox-appstore/www/appstore",
    "metacatalog": "secubox-appstore/composants/metacatalog/www/metacatalog",
    "actor": "secubox-waf-ng/www/actor",
    "podcaster": "secubox-podcaster/www/podcaster",
    "dpi": "secubox-dpi/www/dpi",
    "ndpid": "secubox-dpi/composants/ndpid/www/ndpid",
    "mediaflow": "secubox-dpi/composants/mediaflow/www/mediaflow",
}
# clés construites sur un identifiant dont la liste est connue dans la page (invisibles au script de complétude)
CONSTRUITES = {
    "cve-triage": ["filtre.ph", "filtre.aria"],
}
# pages exclues : jamais de i18n.js (publiques sans /shared/, maquettes non installées)
EXCLUES = [
    "secubox-appstore/www/appstore/boutique.html",            # vitrine du vhost public boutique.*
    "secubox-podcaster/www/podcaster/portal/index.html",      # portail public podcaster.<domaine>
    "secubox-podcaster/www/podcaster/portal/micro.html",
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
    # traduites depuis le lot F3 (#4377) par leur COPIE locale de i18n.js (tests/test_i18n_lot_f3_4377.py), jamais par /shared/
    assert 'src="/shared/i18n.js"' not in (DEPOT / "packages" / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    dossier = DEPOT / "packages" / LOT[module]
    for p in dossier.glob("*.html"):
        for ligne in p.read_text(encoding="utf-8").splitlines():
            if re.search(r"toLocale\w*\(\s*['\"]fr-FR|Intl\.\w+\(\s*['\"]fr-FR", ligne):
                pytest.fail(f"{p.name}: {ligne.strip()[:120]}")
