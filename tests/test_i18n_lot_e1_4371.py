# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4371 (bêta 3, épopée #4332) — lot E1 : l'éphéméride du Hall (catalogue partagé "hall/cardlets", clés "ephemeride.")
et le relais de session (catalogue de la coque "hall", clés "relais."). La complétude des catalogues est vérifiée par les
tests des lots D1 et D2, qui couvrent désormais ces deux pages ; ce test fige ce que le lot E1 ajoute."""
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
HALL = DEPOT / "packages" / "secubox-webos" / "www" / "hall"
EPH = (HALL / "cardlets" / "ephemeride.html").read_text(encoding="utf-8")
RELAIS = (HALL / "relais.html").read_text(encoding="utf-8")
LANGUES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")


def _cat(dossier, langue):
    return json.loads((dossier / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def test_ephemeride_charge_i18n_et_le_catalogue_partage_avant_le_premier_rendu():
    assert '<script src="/shared/i18n.js"></script>' in EPH
    assert 'charger("hall/cardlets")).catch(function(){}).then(demarrer);' in EPH
    assert not re.search(r"""(?:toLocale\w*|DateTimeFormat)\(\s*['"]fr-FR['"]""", EPH)
    # les écritures restent identiques (aucune valeur traduite n'est envoyée à l'API)
    assert "envoie(edition ? 'PUT' : 'POST', API + 'observations' + (edition ? '/' + edition.id : ''), {texte: t})" in EPH


@pytest.mark.parametrize("langue", LANGUES)
def test_ephemeride_cles_dans_chaque_langue(langue):
    d = _cat(HALL / "cardlets", langue)
    cles = [k for k in d if k.startswith("ephemeride.")]
    assert len(cles) >= 90
    assert d["ephemeride.soleil.duree"].count("{d}") == 1 and d["ephemeride.pied.maj"].count("{h}") == 1


def test_relais_traduit_sans_lire_le_profil_ni_toucher_la_liste_close():
    assert '<script src="/shared/i18n.js"></script>' in RELAIS
    # pas de lecture du profil (/api/v1/auth/langue) : la langue gardée par le navigateur, le seul appel reste le jeton
    assert 'window.sbxI18n.charger("hall", window.sbxI18n.detecter())' in RELAIS
    assert "/api/v1/auth/langue" not in RELAIS and RELAIS.count("fetch(") == 1
    assert "var RETOURS = SBX_DOMAINE.retours;" in RELAIS and "RETOURS.indexOf(origine) < 0" in RELAIS
    assert "location.replace(retour.split('#')[0] + '#sbx=' + encodeURIComponent(j))" in RELAIS


@pytest.mark.parametrize("langue", LANGUES)
def test_relais_cles_dans_le_catalogue_du_hall(langue):
    d, en = _cat(HALL, langue), _cat(HALL, "en-US")
    for k in re.findall(r'T\("(relais\.[\w.]+)"', RELAIS) + re.findall(r'data-i18n="(relais\.[\w.]+)"', RELAIS):
        assert d.get(k, "").strip(), (langue, k)
        assert set(VAR.findall(d[k])) == set(VAR.findall(en[k]))
