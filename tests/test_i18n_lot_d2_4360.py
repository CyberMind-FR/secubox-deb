# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4360 (bêta 3, épopée #4332) — lot D2 : cardlets du Hall (catalogue partagé "hall/cardlets") et Actor Intelligence."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
WEBOS = DEPOT / "packages" / "secubox-webos"
LANGUES_COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
VAR = re.compile(r"\{(\w+)\}")
CARDLETS = ["peertube", "ytflux", "quick", "actor", "dpi", "voicestudio-admin", "coffre", "surf", "surfviewer", "cumul",
            "radar", "metablog", "lyrion", "zigbee", "freeboxtv", "quifrappe", "ipv6guard", "activite", "voicestudio",
            "comptes", "ephemeride"]  # ephemeride : lot E1 (#4371), après sa refonte (#4356)
# module d'URL -> (dossier, pages)
LOT = {
    "hall/cardlets": ("www/hall/cardlets", [f"{c}.html" for c in CARDLETS]),
    "actor-intelligence": ("www/actor-intelligence", ["index.html"]),
}
_cran = ["OBSERVE", "DELAY", "CHALLENGE", "TARPIT", "DENY", "QUARANTINE"]
CONSTRUITES = {
    "actor-intelligence": [f"etape.{e}" for e in
                           ("OBSERVE", "BASELINE", "DETECT", "CORRELATE", "SCORE", "DECIDE", "CONTAIN", "PROVE")],
    "hall/cardlets": (
        [f"actor.cran.{c}" for c in _cran] + [f"actor.cran.{c}.d" for c in _cran]
        + [f"actor.fait.{x}" for x in ("premiere", "derniere", "ips", "pays", "cibles", "sanctions", "mode", "sanctions_posees")]
        + [f"actor.onglet.{x}" for x in ("vue", "tech", "rep")]
        + [f"actor.palier.{i}" for i in range(5)] + [f"actor.slice.{i}" for i in range(5)]
        + [f"actor.vec.{x}" for x in ("knowledge", "continuity", "intent", "automation", "severity", "persistence", "confidence")]
        + [f"peertube.vue.{x}" for x in ("recentes", "populaires", "categories", "chaines", "playlists")]
        + ["quick.torrent.c.total", "quick.torrent.c.downloading", "quick.torrent.c.to_peertube",
           "quick.ytsas.c.total", "quick.ytsas.c.jobs", "quick.ytsas.c.to_peertube",
           "quick.nextcloud.c.user_count", "quick.nextcloud.c.disk_used",
           "quick.photoprism.c.library_stats.total_photos", "quick.photoprism.c.library_stats.total_videos",
           "quick.photoprism.c.library_stats.total_albums", "quick.photoprism.c.library_stats.storage_used",
           "quick.mail.c.user_count", "quick.mail.c.storage", "quick.depot.c.sites_count", "quick.depot.c.apps_count"]
        + [f"quick.{m}.acces" for m in ("nextcloud", "photoprism", "mail")]
        + [f"quick.{m}.{x}" for m in ("torrent", "ytsas") for x in ("invite", "bouton")]
        + [f"quick.etat.{x}" for x in ("en_marche", "endormi", "non_installe", "demarre", "comptage", "srv_web", "srv",
                                       "web_arrete", "web", "srv_arrete", "arrete")]
        + [f"voicestudio-admin.action.{x}" for x in ("start", "stop", "restart", "installer")]
        + [f"ytflux.type.{x}" for x in ("envie", "propositions", "abonnements", "historique", "chaines", "playlists", "favoris")]
        + [f"ytflux.filtre.{x}" for x in ("tout", "video", "chaine", "playlist")]
        + [f"ytflux.compte.{t}.{n}" for t in ("video", "chaine", "playlist") for n in ("1", "n")]
        + [f"activite.phrase.{x}" for x in ("user_joined", "community_joined", "permission_granted", "bbs_post",
                                            "file_shared", "radio_live")]
        + [f"comptes.svc.{x}" for x in ("email", "nextcloud", "peertube", "bbs", "gitea", "photoprism")] + ["comptes.aide.gitea"]
        + [f"cumul.groupe.{x}" for x in ("securite", "contenu", "cloud", "forums")]
        + [f"cumul.couche.{x}" for x in ("pare_feu", "qui_frappe", "analyse", "renseignement", "depot", "photos", "billets")]
        + [f"ipv6guard.etape.{x}" for x in ("services", "bloquees", "exceptions")]
        + [f"ipv6guard.{g}.{x}" for g in ("pastille", "verdict")
           for x in ("protege", "sans_ipv6", "a_verifier", "ouvert_partiellement", "expose")]
        + [f"metablog.tri.{x}" for x in ("recents", "illustres", "az", "sans_apercu")]
        + [f"surfviewer.{x}" for x in ("fav", "diff", "hist", "global")]
        # valeurs françaises de l'API secubox-ephemeride (astro.py, fournisseurs.py), clé construite sur leur forme simplifiée
        + [f"ephemeride.v.{x}" for x in ("printemps", "ete", "automne", "hiver",
                                         "nouvelle_lune", "premier_croissant", "premier_quartier", "gibbeuse_croissante",
                                         "pleine_lune", "gibbeuse_decroissante", "dernier_quartier", "dernier_croissant",
                                         "ciel_degage", "peu_nuageux", "couvert", "brouillard", "bruine", "pluie", "neige",
                                         "averses", "averses_de_neige", "orage", "conditions_variables",
                                         "bon", "correct", "moyen", "mediocre", "mauvais", "tres_mauvais")]
    ),
}
# ephemeride.html : traduite au lot E1 (#4371) ; plus aucune carte exclue.
EXCLUES = []


def _completude():
    s = importlib.util.spec_from_file_location("completude", DEPOT / "scripts" / "i18n-completude.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


C = _completude()


def _pages(module):
    dossier, pages = LOT[module]
    return "".join((WEBOS / dossier / p).read_text(encoding="utf-8") for p in pages)


def _cat(module, langue):
    return json.loads((WEBOS / LOT[module][0] / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", sorted(LOT))
def test_catalogues_complets_et_coherents(module):
    tout = _pages(module)
    cles = C.cles_page(tout)
    assert len(cles) >= 10
    en = _cat(module, "en-US")
    for langue in LANGUES_COMPLETES:
        d = _cat(module, langue)
        assert set(d) == set(en), langue
        assert set(cles) <= set(d), (langue, sorted(set(cles) - set(d))[:10])
        assert set(CONSTRUITES[module]) <= set(d), (langue, sorted(set(CONSTRUITES[module]) - set(d)))
        for k, v in d.items():
            assert isinstance(v, str) and v.strip(), (langue, k)
            assert set(VAR.findall(v)) == set(VAR.findall(en[k])), (langue, k)
            if cles.get(k):
                assert set(VAR.findall(v)) == set(VAR.findall(cles[k])), (langue, k)
    gb = _cat(module, "en-GB")
    assert set(gb) <= set(en)
    assert all(set(VAR.findall(v)) == set(VAR.findall(en[k])) for k, v in gb.items())


@pytest.mark.parametrize("cardlet", CARDLETS)
def test_chaque_cardlet_charge_i18n_et_le_catalogue_partage(cardlet):
    s = (WEBOS / "www/hall/cardlets" / f"{cardlet}.html").read_text(encoding="utf-8")
    assert "/shared/i18n.js" in s
    assert re.search(r"""charger\(\s*["']hall/cardlets["']""", s)


def test_actor_intelligence_charge_son_module():
    s = (WEBOS / "www/actor-intelligence/index.html").read_text(encoding="utf-8")
    assert "/shared/i18n.js" in s and re.search(r"""charger\(\s*["']actor-intelligence["']""", s)


@pytest.mark.parametrize("module", sorted(CONSTRUITES))
def test_cles_construites_utilisees_par_la_page(module):
    tout = _pages(module)
    for k in CONSTRUITES[module]:
        assert k in tout or k.rsplit(".", 1)[-1] in tout, k


def test_catalogues_installes():
    rules = (WEBOS / "debian" / "rules").read_text(encoding="utf-8")
    assert "www/hall/cardlets/i18n/*.json" in rules
    assert "www/actor-intelligence/i18n/*.json" in rules


def test_completude_toutes_langues():
    assert C.verifier(DEPOT, None) == []


@pytest.mark.parametrize("page", EXCLUES)
def test_pages_exclues_restent_autonomes(page):
    assert "/shared/i18n.js" not in (WEBOS / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", sorted(LOT))
def test_pas_de_locale_fr_en_dur(module):
    for ligne in _pages(module).splitlines():
        assert not re.search(r"""toLocale\w*\(\s*['"]fr-FR['"]""", ligne), ligne.strip()[:120]
