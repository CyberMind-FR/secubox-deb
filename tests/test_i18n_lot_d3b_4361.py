# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4361 (bêta 3, épopée #4332) — lot D3 : composants partagés de /shared/ traduits par le catalogue commun « shared »."""
import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
SHARED = DEPOT / "packages" / "secubox-hub" / "www" / "shared"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
TRADUITS = ("etat-module.js", "health-banner.js")
# clés construites sur un identifiant connu (préfixe + clé de MOTS/POLITIQUES/UNITES d'etat-module.js)
CONSTRUITES = {
    "etat-module.js": [
        "etat.mot.eveille", "etat.mot.endormi", "etat.mot.arrete", "etat.mot.echec", "etat.mot.dependance",
        "etat.mot.inconnu", "etat.mot.permanent", "etat.mot.manuel", "etat.mot.chargement", "etat.mot.hors_profil",
        "etat.politique.always-on", "etat.politique.eager", "etat.politique.on-demand", "etat.politique.manual",
        "etat.unite.actif", "etat.unite.demarrage", "etat.unite.arret", "etat.unite.inactif", "etat.unite.echec",
        "etat.unite.absente", "etat.unite.inconnu",
    ],
}
PREFIXES = {"etat-module.js": "etat.", "health-banner.js": "bandeau."}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(langue):
    return json.loads((SHARED / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def _src(nom):
    return (SHARED / nom).read_text(encoding="utf-8")


def test_script_de_completude_lit_les_composants():
    assert set(TRADUITS) | {"sidebar.js"} <= set(C.PAGES_LIMITEES["shared"])
    assert not [e for e in C.verifier(DEPOT, None) if "/shared/" in e]


@pytest.mark.parametrize("nom", TRADUITS)
def test_catalogues_complets_et_coherents(nom):
    cles = C.cles_page(_src(nom))
    assert len(cles) >= 5 and all(k.startswith(PREFIXES[nom]) for k in cles), "clés hors préfixe du composant"
    en = _cat("en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), langue
        assert set(CONSTRUITES.get(nom, ())) <= set(d), langue
        for k in list(cles) + CONSTRUITES.get(nom, []):
            assert isinstance(d[k], str) and d[k].strip(), (langue, k)
            assert set(VAR.findall(d[k])) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(d[k])) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat("en-GB")
    assert set(gb) <= set(en)


@pytest.mark.parametrize("nom", sorted(CONSTRUITES))
def test_cles_construites_presentes_dans_le_composant(nom):
    src = _src(nom)
    for k in CONSTRUITES[nom]:
        prefixe, ident = k.rsplit(".", 1)
        assert "'%s.' + " % prefixe in src, k
        assert re.search(r"['\s]%s'?\s*:" % re.escape(ident), src), k


@pytest.mark.parametrize("nom", TRADUITS)
def test_composant_lit_le_catalogue_shared(nom):
    src = _src(nom)
    assert "catalogue('shared')" in src
    assert "toLocaleTimeString('fr-FR')" not in src and "toLocaleString('fr-FR')" not in src
    assert not re.search(r"toLocale\w*\(\s*['\"]fr-FR", src)
    r = subprocess.run(["node", "--check", str(SHARED / nom)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_etat_module_reste_francais_sans_i18n():
    """Sans i18n.js (node, sans fenêtre), la logique pure rend le français d'origine."""
    js = ("const L=require(%s);" % json.dumps(str(SHARED / "etat-module.js"))
          + "process.stdout.write(JSON.stringify([L.motEtat('echec'),L.politique('manual'),L.messageHttp(500,'x'),"
            "L.raisonHorsLigne({raison:{code:'dependance_endormie',dependance:'dns'},id:'m'},null).texte,"
            "L.messageRapport('wake',{status:'refused'},'m').texte]))")
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == ["En échec", "manuel (opérateur seulement)", "Erreur HTTP 500 : x.",
                                     "dépendance dns endormie", "Réveil refusé (raison non donnée)."]
