# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4388 — carte de population : repli « Premières tentatives » (ordre du relevé, hors rétention en message seul,
données hostiles inertes). Capture locale si SBX_CAPTURES est posé."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_waf_campagnes_populations_3919 import JS, _ouvre, nav  # noqa: E402,F401

G = 1764000000


def _pop(ident, etat, premieres, **kw):
    p = {"id": ident, "famille": "balayage_web", "cibles": ["alerte.gk2.secubox.in"], "adresses": 12, "reseaux": 3, "une": 50, "le3": 90,
         "classes": {"hebergeur": 100}, "pays_top": [["US", 100]], "reseaux_top": [{"asn": 64500, "org": "Nuage", "classe": "hebergeur", "adresses": 12}],
         "serie": [0, 0, 0, 0, 0, 2, 10], "bans": 0, "rotation": False, "etat": "observee", "premieres_etat": etat, "premieres": premieres}
    p.update(kw)
    return p


LIGNES = [{"t": G - 3600 + i, "asn": 64500, "org": "<img src=x onerror=window.xss=1>", "pays": "US", "cible": "alerte.gk2.secubox.in",
           "methode": "GET", "chemin": f"/wp-login.php?…{i}", "categorie": "scanners", "gravite": "high", "action": "detect"} for i in range(10)]
RELEVE = {"disponible": True, "complet": True, "genere_le": G, "age_s": 60, "populations": [
    _pop("profileur:aa", "ok", LIGNES, serie=[0, 0, 0, 0, 0, 2, 20]),
    _pop("famille:balayage_web", "hors_retention", [], serie=[0, 0, 0, 0, 0, 2, 15])]}


def test_repli_premieres_tentatives(nav):
    p = _ouvre(nav, {"/api/v1/waf/populations": RELEVE}, largeur=1280)
    cartes = p.locator("#populations article")
    assert cartes.count() == 2 and not p.erreurs
    s0 = cartes.nth(0).locator("details.popprem summary")
    assert s0.inner_text() == "🕒 Premières tentatives (10)"   # #4427 : repère 🕒
    cartes.nth(0).locator("details.popprem").evaluate("d => d.open = true")
    lignes = cartes.nth(0).locator("details.popprem tbody tr")
    assert lignes.count() == 10
    assert [lignes.nth(i).locator("td").nth(3).inner_text() for i in range(10)] == [f"GET /wp-login.php?…{i}" for i in range(10)]
    assert "alerte.gk2" in lignes.nth(0).inner_text() and "<img src=x" in lignes.nth(0).inner_text()
    assert p.evaluate("window.xss") is None and p.locator("#populations img").count() == 0
    # ordre (#4427) : « Premières tentatives » d'abord, ouvert quand il a des lignes, puis « Détail : … premiers réseaux »
    assert cartes.nth(0).locator("details").nth(0).get_attribute("class") == "popprem"
    h = cartes.nth(1).locator("details.popprem")
    h.evaluate("d => d.open = true")
    assert "hors de la rétention" in h.inner_text() and h.locator("tr").count() == 0
    if os.environ.get("SBX_CAPTURES"):
        cartes.nth(0).screenshot(path=os.path.join(os.environ["SBX_CAPTURES"], "premieres-tentatives-4388.png"))
        cartes.nth(1).screenshot(path=os.path.join(os.environ["SBX_CAPTURES"], "hors-retention-4388.png"))
    p.context.close()


def test_releve_ancien_sans_repli(nav):
    ancien = {**RELEVE, "populations": [{k: v for k, v in RELEVE["populations"][0].items() if not k.startswith("premieres")}]}
    p = _ouvre(nav, {"/api/v1/waf/populations": ancien})
    assert p.locator("#populations article").count() == 1 and p.locator("details.popprem").count() == 0 and not p.erreurs
    p.context.close()


def test_copie_soc_identique():
    soc = Path(__file__).resolve().parents[2] / "secubox-soc" / "www" / "soc" / "cartes-campagnes.js"
    assert soc.read_bytes() == JS.read_bytes()
