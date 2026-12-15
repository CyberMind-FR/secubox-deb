# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4377 (bêta 3, épopée #4332) — lot F3 : pages PUBLIQUES servies sans /shared/.

- secubox-live (live.<domaine>, CSP stricte `script-src 'self'`) : /i18n.js et /i18n/<langue>.json en emplacements nginx
  dédiés (exact pour le script, regex entre guillemets limitée aux cinq langues pour les catalogues) ; CSP inchangée.
- boutique.html (boutique.<domaine> et /appstore/) : emplacements EXACTS (la surface regex reste les deux routes d'API).
- ytsas/public.html (servie par le LXC à la racine de ytsas.<domaine>) : copie livrée avec la page dans le LXC.
- podcaster/portal (index + micro, podcaster.<domaine> et /podcaster/portal/) : copie à côté des pages.

Chaque copie de i18n.js est IDENTIQUE à la source (packages/secubox-hub/www/shared/i18n.js). Sur un vhost public, la page
passe la langue détectée (sbx_lang puis navigateur) : aucun appel à /api/v1/auth/langue, qui n'y existe pas.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
P = DEPOT / "packages"
SOURCE = P / "secubox-hub" / "www" / "shared" / "i18n.js"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")

# dossier servi -> (pages traduites, préfixe des clés propres au lot, clés construites sur un identifiant de liste close)
LOT = {
    "secubox-live/www/live": (["index.html", "live.js"], "", [
        *[f"porte.{c}.{x}" for c in ("host_anomaly", "aspirateur_ua", "robots", "recon_crawler", "leurre", "leurre_redirige",
                                      "scanners", "waf_fingerprint") for x in ("nom", "aide")],
        *[f"ci.{c}" for c in ("success", "failure", "cancelled", "in_progress", "queued", "pending")],
        "bande.visites", "bande.attaques", "bande.bans"]),
    "secubox-appstore/www/appstore": (["boutique.html"], "bq.", [
        *[f"bq.cat.{c}" for c in ("reseau", "medias", "cloud", "protection", "communication", "outils", "intelligence",
                                   "publication", "objets", "systeme", "suivi", "tableaux", "maillage", "analyse", "divers",
                                   "affichage")],
        *[f"bq.err.{c}" for c in (404, 409, 428, 507)]]),
    "secubox-ytsas/www/ytsas": (["public.html"], "pub.", []),
    "secubox-podcaster/www/podcaster/portal": (["index.html", "micro.html"], "", []),
}


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _cat(d, langue):
    return json.loads((P / d / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


def _pages(d):
    return "".join((P / d / p).read_text(encoding="utf-8") for p in LOT[d][0])


@pytest.mark.parametrize("d", sorted(LOT))
def test_copie_locale_identique_a_la_source(d):
    assert (P / d / "i18n.js").read_bytes() == SOURCE.read_bytes()


@pytest.mark.parametrize("d", sorted(LOT))
def test_catalogues_complets_et_coherents(d):
    tout = _pages(d)
    cles = {k: v for k, v in C.cles_page(tout).items() if k.startswith(LOT[d][1])}
    assert len(cles) >= 25, "page à peine marquée"
    en = _cat(d, "en-US")
    for langue in LANGUES_COMPLETES:
        cat = _cat(d, langue)
        assert set(cat) == set(en), langue
        assert set(cles) <= set(cat), (langue, set(cles) - set(cat))
        assert set(LOT[d][2]) <= set(cat), langue
        for k, v in cat.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(d, "en-GB")
    assert gb and set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


CONSTRUCTIONS = {"secubox-live/www/live": ["'porte.' + cat + '.nom'", "'ci.' + ci", "'bande.' + b[0]"],
                 "secubox-appstore/www/appstore": ["'bq.cat.'+", "'bq.err.'+r.statut"]}


@pytest.mark.parametrize("d", sorted(CONSTRUCTIONS))
def test_cles_construites_par_la_page(d):
    """Les listes de clés construites ci-dessus correspondent à une construction réelle dans la page."""
    tout = _pages(d)
    for c in CONSTRUCTIONS[d]:
        assert c in tout, c
    if d.endswith("live"):
        for k in LOT[d][2]:
            assert k.split(".")[1] in tout, k


@pytest.mark.parametrize("d", sorted(LOT))
def test_vhost_public_sans_appel_au_profil(d):
    """Sur la racine d'un vhost public, la langue détectée est passée : charger(module, detecter()) n'interroge pas le profil."""
    tout = _pages(d)
    assert re.search(r"charger\((?:'\.'|MOD),\s*(?:window\.sbxI18n|I)\.detecter\(\)\)", tout)
    assert "auth/langue" not in tout   # aucune lecture directe du profil par la page


def test_live_vhost_emplacements_exacts_et_csp_intacte():
    conf = (P / "secubox-live" / "nginx" / "live.vhost.conf.in").read_text(encoding="utf-8")
    csp = re.search(r'Content-Security-Policy "([^"]*)"', conf).group(1)
    assert csp.startswith("default-src 'none'; script-src 'self';") and "unsafe" not in csp
    assert "location = /i18n.js      { limit_except GET HEAD { deny all; } try_files /i18n.js =404; }" in conf
    assert 'location ~ "^/i18n/(en-US|en-GB|de-DE|es-ES|it-IT)\\.json$" { limit_except GET HEAD { deny all; } try_files /i18n/$1.json =404; }' in conf
    assert "location /i18n" not in conf
    html = (P / "secubox-live" / "www" / "live" / "index.html").read_text(encoding="utf-8")
    assert html.index('src="/i18n.js?v=') < html.index('src="/live.js?v=')
    rules = (P / "secubox-live" / "debian" / "rules").read_text(encoding="utf-8")
    assert "www/live/i18n/*.json" in rules


def test_boutique_vhost_emplacements_exacts():
    # #4765 : boutique.<domaine> n'est plus qu'une redirection vers l'admin ; la page traduite y est servie par /appstore/.
    conf = (P / "secubox-appstore" / "nginx" / "boutique.vhost.conf").read_text(encoding="utf-8")
    assert "/i18n" not in conf and "location ~" not in conf
    assert "return 301 https://admin.$sbx_boutique_dom/appstore/boutique.html;" in conf


def test_ytsas_copie_livree_dans_le_lxc():
    sh = (P / "secubox-ytsas" / "lxc" / "install-lxc.sh").read_text(encoding="utf-8")
    assert "tar -C /usr/share/secubox/www/ytsas -cf - . | la tar -C /opt/secubox-ytsas/www -xf -" in sh
