# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4415 (bêta 3, lot F9b) : connexion du pilotage (vhost de box légère) et panneau Audio Mood.

- pilotage-connexion : ce vhost n'a pas /shared/ et sa CSP n'admet que les scripts de /pilotage-connexion/ ; une COPIE d'i18n.js
  y est servie (identique octet par octet à celle du hub), langue.js charge le catalogue sans appeler le profil.
- sbxos-audio-mood/admin : route de l'administration, CSP script-src 'self' : /shared/i18n.js (même origine), catalogue installé.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
PILOTE = DEPOT / "packages/secubox-pilotage/www-vhost/pilotage-connexion"
MOOD = DEPOT / "packages/sbxos-audio-mood/admin"
LANGUES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
# clés passées par dire() (connexion.js), invisibles au script de complétude
CONSTRUITES = {PILOTE: ["connexion.code_absent", "connexion.code_refuse"], MOOD: []}


def _c():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts/i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _c()


@pytest.mark.parametrize("dossier", [PILOTE, MOOD], ids=["pilotage", "mood"])
def test_catalogues_complets(dossier):
    pages = "".join(p.read_text(encoding="utf-8") for p in dossier.glob("*") if p.suffix in (".html", ".js") and p.name != "i18n.js")
    cles = C.cles_page(pages)
    assert len(cles) >= 20
    en = json.loads((dossier / "i18n/en-US.json").read_text(encoding="utf-8"))
    for l in LANGUES:
        d = json.loads((dossier / f"i18n/{l}.json").read_text(encoding="utf-8"))
        assert set(d) == set(en) and set(cles) | set(CONSTRUITES[dossier]) <= set(d), l
        for k, v in d.items():
            assert v.strip() and set(VAR.findall(v)) == set(VAR.findall(en[k])), (l, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (l, k)
    gb = json.loads((dossier / "i18n/en-GB.json").read_text(encoding="utf-8"))
    assert set(gb) <= set(en)
    for k in CONSTRUITES[dossier]:
        assert k in pages


def test_copie_i18n_identique_et_scripts_sous_le_chemin_admis():
    assert (PILOTE / "i18n.js").read_bytes() == (DEPOT / "packages/secubox-hub/www/shared/i18n.js").read_bytes()
    for page in ("index.html", "modules.html", "reserve.html"):
        t = (PILOTE / page).read_text(encoding="utf-8")
        srcs = re.findall(r"<script\b([^>]*)>", t)
        assert all(re.search(r'src="(/pilotage-connexion/)?[a-z0-9]+\.js"', a) for a in srcs), page   # aucun script en ligne
        assert '<script src="/pilotage-connexion/i18n.js" defer></script>' in t, page
        assert "/shared/" not in t, page


def test_langue_sans_appel_au_profil():
    t = (PILOTE / "langue.js").read_text(encoding="utf-8")
    assert 'charger("pilotage-connexion", I.detecter())' in t   # langue explicite : i18n.js n'appelle pas /api/v1/auth/langue
    assert "fetch" not in t and "innerHTML" not in t


def test_csp_pilotage_inchangee():
    s = importlib.util.spec_from_file_location("vhosts", DEPOT / "packages/secubox-pilotage/pilotage/vhosts.py")
    src = s.loader.get_data(s.origin).decode()
    assert "script-src {srcs}; style-src {srcs}" in src   # CSP des pages : chemins seuls, inchangée par ce lot


def test_mood_admin_charge_shared_i18n():
    t = (MOOD / "index.html").read_text(encoding="utf-8")
    assert re.findall(r"<script[^>]*>", t) == ['<script src="/shared/i18n.js">', '<script src="admin.js">']
    js = (MOOD / "admin.js").read_text(encoding="utf-8")
    assert "charger('sbxos-audio-mood')" in js and "'fr-FR'" in js.split("LOCALE = ")[1].split("\n")[0]
    assert "toLocaleString('fr-FR'" not in js and "toLocaleDateString('fr-FR')" not in js
    regles = (DEPOT / "packages/sbxos-audio-mood/debian/rules").read_text(encoding="utf-8")
    assert "sbxos-audio-mood-admin/i18n" in regles
