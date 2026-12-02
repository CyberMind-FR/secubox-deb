# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Dictionnaire des mesures de la Vigie SOC (#4204) : une grandeur = un id, un libellé, une définition, une source.

Réponse figée et petite, lecture seule. Les pages lisent ici le libellé et la définition de leurs tuiles au lieu de les
écrire en dur ; une source « à créer » du relevé pointe vers la route qui la sert aujourd'hui (champ cité tel quel)."""
from fastapi import APIRouter, Depends

from secubox_core.auth import require_lecture

router = APIRouter(tags=["mesures"])


def _m(id, libelle, definition, route, champ, fenetre, unite, deduplication, fraicheur_s, pages):
    return {"id": id, "libelle": libelle, "definition": definition, "source": {"route": route, "champ": champ},
            "fenetre": fenetre, "unite": unite, "deduplication": deduplication, "fraicheur_s": fraicheur_s, "pages": pages}


MESURES = [
    _m("waf_menaces_vues", "Menaces vues", "Retenues + observées : deux ensembles distincts du journal WAF (une ligne "
       "observée n'est jamais retenue), additionnés.", "/api/v1/waf/stats", "total_threats + observed_threats",
       "depuis la rotation nocturne du journal", "requête", "par ligne", 30, ["soc/vue-ensemble"]),
    _m("waf_menaces_retenues_24h", "Menaces retenues (24 h)", "Lignes du journal WAF hors observation (detect), hors "
       "états, hors vie privée.", "/api/v1/waf/stats", "menaces_24h, hourly_blocks", "24 h glissantes, par heure",
       "requête", "par ligne", 30, ["soc/index", "soc/guardian", "soc/vue-ensemble", "waf", "salle"]),
    _m("waf_menaces_jour", "Menaces retenues depuis minuit", "Lignes du journal WAF hors observation, hors états, hors "
       "vie privée, depuis minuit.", "/api/v1/waf/stats", "threats_today", "jour local", "requête", "par ligne", 30,
       ["salle", "waf"]),
    _m("waf_observations_24h", "Observées sans blocage (24 h)", "Lignes du journal WAF en observation (action detect) : "
       "vues, laissées passer.", "/api/v1/soc/situations", "chiffres.passees_24h", "24 h glissantes", "requête",
       "par ligne", 30, ["soc/index", "soc/guardian", "soc/situations"]),
    _m("waf_actions_bloquantes_24h", "Requêtes bloquées (24 h)", "Lignes dont l'action arrête, refuse ou détourne la "
       "requête (bannie, leurre…).", "/api/v1/soc/situations", "chiffres.ecartees_24h", "24 h glissantes", "requête",
       "par ligne", 30, ["waf", "soc/situations"]),
    _m("waf_robots_24h", "Robots connus (24 h)", "Lignes du journal WAF de catégorie robots.", "/api/v1/waf/stats",
       "by_category (catégories de robots)", "24 h", "requête", "par ligne", 30, ["waf", "actor"]),
    _m("bans_actifs", "Adresses bannies (maintenant)", "Éléments des ensembles nft waf_ban et waf_ban6.",
       "/api/v1/waf/bans", "total", "instantané", "adresse", "par adresse", 30,
       ["soc/index", "soc/vue-ensemble", "soc/defense", "salle", "metrics"]),
    _m("bans_poses_24h", "Bannissements posés (24 h)", "Lignes du registre des bannissements (bans.jsonl).",
       "/api/v1/waf/bans/history", "total_ips, tracked", "24 h", "adresse", "par adresse", 30,
       ["soc/defense", "salle"]),
    _m("actord_evenements_24h", "Événements reçus par Actor (24 h)", "Événements ingérés par actord, tous capteurs.",
       "/api/v1/actor/stats", "events_24h", "24 h glissantes", "événement", "dédup d'ingestion", 60, ["actor", "rapport"]),
    _m("actord_non_bloques_24h", "Événements non bloqués (24 h)", "Événements reçus moins événements bloqués.",
       "/api/v1/actor/stats", "attempts_24h", "24 h glissantes", "événement", "dédup d'ingestion", 60, ["actor"]),
    _m("actord_bloques_24h", "Événements bloqués vus par Actor (24 h)", "Événements suivis d'une action block ou "
       "quarantine.", "/api/v1/actor/stats", "blocked_24h", "24 h glissantes", "événement", "dédup d'ingestion", 60,
       ["actor"]),
    _m("acteurs_suivis", "Acteurs suivis (15 j)", "Acteurs du graphe d'actord.", "/api/v1/actor/stats", "actors",
       "rétention 15 j", "acteur", "corrélation", 60, ["actor", "soc/defense"]),
    _m("acteurs_multi_sources", "Acteurs multi-adresses", "Acteurs vus depuis au moins deux adresses ou deux pays.",
       "/api/v1/actor/stats", "campaigns", "rétention 15 j", "acteur", "aucune", 60, ["actor"]),
    _m("campagnes_outil", "Campagnes (même outil)", "Groupes du corrélateur WAF, par empreinte d'outil.",
       "/api/v1/waf/campaigns", "total", "instantané du corrélateur", "campagne", "par empreinte", 300,
       ["salle", "waf"]),
    _m("populations_7j", "Populations d'attaquants (7 j)", "Populations du WAF.", "/api/v1/waf/populations",
       "populations, age_s", "7 j", "population", "aucune", 300, ["salle", "soc/situations"]),
    _m("situations_en_cours", "Situations en cours", "Situations construites par la Vigie SOC (campagnes, sites, SADE, "
       "santé). « ≥ » : une source est muette ou la liste est plafonnée.", "/api/v1/soc/situations",
       "chiffres.en_cours, chiffres.a_decider", "instantané", "situation", "aucune", 30,
       ["soc/situations", "soc/vue-ensemble"]),
    _m("siem_sources_vivantes", "Sources SIEM vivantes", "Sources écrites dans leur rythme propre (1 h à 30 j selon la "
       "source).", "/api/v1/soc/siem", "sources[].etat", "instantané", "source", "aucune", 30,
       ["soc/siem", "soc/vue-ensemble"]),
    _m("siem_evenements_2h", "Événements normalisés (2 h)", "Événements normalisés par le SIEM, toutes sources.",
       "/api/v1/soc/siem", "evenements, volumes", "2 h", "événement", "aucune", 30, ["soc/siem"]),
    _m("siem_incidents_2h", "Incidents corrélés (2 h)", "Adresses dont les événements sont corrélés en incident.",
       "/api/v1/soc/siem", "incidents", "2 h", "adresse", "par adresse", 30, ["soc/siem"]),
    _m("dpi_flux_depuis_demarrage", "Connexions depuis le démarrage du DPI", "Flux vus par le DPI.",
       "/api/v1/dpi/stats", "total_flows", "depuis le démarrage du DPI", "flux", "par flux", 60, ["soc/guardian"]),
]

REPONSE = {"version": 1, "mesures": MESURES}


@router.get("/mesures", dependencies=[Depends(require_lecture)])
def mesures() -> dict:
    """Dictionnaire figé des mesures de la Vigie SOC (lecture seule)."""
    return REPONSE
