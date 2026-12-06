# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4376 (bêta 3, épopée #4332) — lot F2 : pages SANS script, traduites côté serveur.

Pages : quarantaine de Garde (isole.html), accueil du nom de nœud et sa 404 (secubox-core), pages d'attente et de
panne du waker (secubox-profiles). Aucune ne charge /shared/i18n.js : variantes pré-générées `page.<langue>.html`
(scripts/i18n-variantes.py, scripts/pages-erreur.py), choisies sur Accept-Language. On vérifie que la traduction
n'a rien ajouté ni affaibli : mêmes balises script, même CSP, même style (donc même hachage), mêmes identifiants.
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
LANGUES = ("en-US", "en-GB", "de-DE", "es-ES", "it-IT")
PAGES = [
    "packages/secubox-garde/www/garde/isole.html",
    "packages/secubox-core/www/noeud/index.html",
    "packages/secubox-core/www/noeud/404.html",
    "packages/secubox-profiles/templates/waking.html",
    "packages/secubox-profiles/templates/down.html",
]


def _variante(page, lg):
    p = DEPOT / page
    return p.with_name(f"{p.stem}.{lg}{p.suffix}")


def _blocs(texte, balise):
    return re.findall(rf"<{balise}\b[^>]*>(.*?)</{balise}>", texte, flags=re.S)


@pytest.mark.parametrize("page", PAGES)
@pytest.mark.parametrize("lg", LANGUES)
def test_variante_sans_rien_ajouter_ni_affaiblir(page, lg):
    src = (DEPOT / page).read_text(encoding="utf-8")
    v = _variante(page, lg).read_text(encoding="utf-8")
    assert v != src and f'<html lang="{lg[:2]}"' in v
    assert v.count("<script") == src.count("<script"), "balise script ajoutée"
    assert _blocs(v, "style") == _blocs(src, "style"), "style modifié : le hachage CSP ne vaudrait plus"
    for motif in (r'<meta http-equiv="Content-Security-Policy"[^>]*>', r'\bid="[^"]+"', r'\bhref="[^"]*"', r'\bsrc="[^"]*"',
                  r"__[A-Z]+__", r"class=\"[^\"]*\""):
        assert re.findall(motif, v) == re.findall(motif, src), (motif, "identifiant traduit")
    corps = re.sub(r"<[^>]+>", " ", re.sub(r"<(style|script)\b.*?</\1>", " ", v, flags=re.S))
    assert len(corps.split()) >= 3


def test_isole_hachage_de_style_valable_dans_chaque_langue():
    for lg in LANGUES:
        v = _variante(PAGES[0], lg).read_text(encoding="utf-8")
        style = _blocs(v, "style")[0]
        h = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        assert f"style-src 'sha256-{h}'" in v and "script-src" not in v


def test_tables_et_variantes_a_jour():
    r = subprocess.run([sys.executable, str(DEPOT / "scripts/i18n-variantes.py"), "--verifier"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run([sys.executable, str(DEPOT / "scripts/pages-erreur.py"), "--verifier"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run([sys.executable, str(DEPOT / "scripts/i18n-completude.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_404_du_noeud_traduite_dans_chaque_langue():
    attendu = {"en-US": "This page does not exist", "en-GB": "This page does not exist", "de-DE": "Diese Seite existiert nicht",
               "es-ES": "Esta página no existe", "it-IT": "Questa pagina non esiste"}
    for lg, phrase in attendu.items():
        v = _variante(PAGES[2], lg).read_text(encoding="utf-8")
        assert phrase in v and "Désolé" not in v and "<script" not in v


def _noeud():
    chemin = str(DEPOT / "packages/secubox-core/sbin/secubox-noeud")
    loader = importlib.machinery.SourceFileLoader("secubox_noeud_f2", chemin)
    spec = importlib.util.spec_from_loader("secubox_noeud_f2", loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    return m


def test_vhost_du_noeud_negocie_sans_toucher_la_csp():
    m = _noeud()
    c = m.rendre("gk2.secubox.in", None, False)
    assert "map $http_accept_language $sbx_noeud_langue {" in c
    for ligne in re.findall(r"^\s*(\"?~[^\n]*)$", c, flags=re.M):
        assert ligne.startswith('"~'), f"regex de map hors guillemets (incident #4367) : {ligne}"
    assert "rewrite ^ /index$sbx_noeud_langue.html break;" in c and "/noeud/404$sbx_noeud_langue.html;" in c
    assert c.count("script-src 'self' 'unsafe-inline'") == 2 and c.count('add_header Vary "Accept-Language" always;') == 2


def test_waker_negociation_et_textes_de_panne():
    sys.path.insert(0, str(DEPOT / "packages/secubox-profiles"))
    try:
        from api import langue
    finally:
        sys.path.pop(0)
    n = langue.negocier
    assert n("de-DE,de;q=0.9,en;q=0.8") == "de-DE" and n("en-GB") == "en-GB" and n("en") == "en-US"
    assert n("pt-BR,fr;q=0.5") == "fr-FR" and n("") == "fr-FR" and n(None) == "fr-FR" and n("*") == "fr-FR"
    assert n("fr;q=0.4,it;q=0.9") == "it-IT" and n("es;q=0") == "fr-FR"
    for lg in LANGUES:
        for etat in ("lent", "demarre", "battement", "arrete", "inconnu"):
            t = langue.textes_panne(etat, lg, 4050)
            assert t and all(x.strip() for x in t)
        assert "4050" in langue.textes_panne("battement", lg, 4050)[1]
        assert "{mid}" in langue.EPINGLE[lg][1]
    assert langue.textes_panne("lent", "fr-FR", 0) is None
