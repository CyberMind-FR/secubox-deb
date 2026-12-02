# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#3516 : la coquille commune dit « Non inclus dans le profil » au lieu d'une panne."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[1] / "www" / "shared"
NODE = shutil.which("node")


@pytest.mark.skipif(not NODE, reason="node absent")
def test_logique_hors_profil():
    script = r"""
const L = require(process.argv[1]);
const ok = (c, m) => { if (!c) { console.error('ÉCHEC ' + m); process.exit(1); } };
const f = {id: 'netmodes', etat: 'arrete', hors_profil: true, raison: {code: 'hors_profil'}};
ok(L.etatPastille(f) === 'hors_profil', 'pastille');
ok(L.motEtat('hors_profil') === 'Non inclus dans le profil', 'mot');
ok(L.raisonHorsLigne(f).texte === 'non inclus dans le profil actif' && L.raisonHorsLigne(f).reveiller === null, 'raison');
ok(L.raisonHorsLigne({id: 'x', raison: {code: 'epingle_off'}}).texte.indexOf('épinglé') === 0, 'épingle');
ok(L.etatPastille({etat: 'arrete', hors_profil: false}) === 'arrete', 'inclus');
"""
    r = subprocess.run([NODE, "-e", script, str(SHARED / "etat-module.js")],
                       capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0, r.stderr


def test_bandeau_sans_html_et_lien_profils():
    js = (SHARED / "etat-module.js").read_text(encoding="utf-8")
    corps = js[js.index("function rendreBandeau"):]
    corps = corps[:corps.index("\n    }\n") ]
    assert "innerHTML" not in corps and "a.href = '/profiles/'" in corps
    assert ".sbx-hors-profil" in (SHARED / "etat-module.css").read_text(encoding="utf-8")
