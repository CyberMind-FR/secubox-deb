# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Vue d'ensemble de l'administration (#2212) : agrège des caches déjà en mémoire.

Fonction pure : aucune E/S, aucun sous-processus (jamais `check_updates` ni `systemctl`),
donc sans risque pour la boucle partagée de l'agrégateur. Une donnée absente reste `None`,
elle n'est jamais inventée ni remplacée par un zéro rassurant.
"""
from typing import Optional

SEUIL_CRITIQUE = 95.0   # % disque / mémoire / CPU au-delà duquel la box est dite critique
MAX_ALERTES = 5
_GRAVITE = {"inconnu": 0, "ok": 1, "degrade": 2, "critique": 3}


def _arrondi(v) -> Optional[float]:
    return round(float(v), 1) if isinstance(v, (int, float)) else None


def _arrete(i: dict, sante: dict) -> bool:
    """Meme regle que la page Espaces : la sonde de sante fait foi (monte, en veille = en service) ; `active` n'est que le repli."""
    s = sante.get(i.get("id"))
    if isinstance(s, dict) and s.get("status"):
        return s["status"] == "error"
    return not i.get("active")


def _espace(e: dict, sante: dict) -> dict:
    items = [i for i in e.get("items") or [] if i.get("installed", True)]
    arretes = [i.get("id") for i in items if _arrete(i, sante)]
    return {"id": e.get("id"), "nom": e.get("nom"), "icone": e.get("icone"), "total": len(items),
            "actifs": len(items) - len(arretes), "arretes": arretes,
            "etat": "degrade" if arretes else "ok"}


SEUIL_RESSOURCE = 85.0  # #4775 : en dessous, une ressource ne coûte rien à la santé ; 0 % de santé à 100 % d'usage


def _sante_ressource(v) -> Optional[float]:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return None   # mesure absente : jamais remplacée par un 100 % rassurant
    if v <= SEUIL_RESSOURCE:
        return 100.0
    return max(0.0, 100.0 * (100.0 - float(v)) / (100.0 - SEUIL_RESSOURCE))


def sante_globale(module_health: float, cpu, mem, disk) -> dict:
    """Santé globale du dashboard (#4775) : 100 % quand tout va bien.

    Une ressource n'est pénalisée qu'au-delà de SEUIL_RESSOURCE ; le global suit le plus faible
    des deux (modules, ressources), jamais une moyenne qui ôte des points à une box saine."""
    # Le CPU n'entre pas : un pic instantané (redémarrage, tâche lourde) n'est pas une panne et faisait tomber le score à 5 %
    # sur gk2 (relevé du 16/12). Il reste affiché à part ; mémoire et disque, eux, signalent une saturation durable.
    del cpu
    mesures = [x for x in (_sante_ressource(mem), _sante_ressource(disk)) if x is not None]
    ressources = min(mesures) if mesures else None
    return {"overall": int(min(module_health, ressources) if ressources is not None else module_health),
            "module_health": int(module_health), "resource_health": None if ressources is None else int(ressources)}


def construire_apercu(menu: Optional[dict], stats: Optional[dict], notifications, uptime, sante: Optional[dict] = None) -> dict:
    menu, stats, sante = menu or {}, stats or {}, sante or {}
    espaces = [_espace(e, sante) for e in menu.get("espaces") or []]
    ressources = {"cpu": _arrondi(stats.get("cpu_percent")), "memoire": _arrondi(stats.get("memory_percent")),
                  "disque": _arrondi(stats.get("disk_percent")), "charge": stats.get("load_avg")}
    notifs = notifications if isinstance(notifications, list) else []
    etat = "inconnu"
    if espaces:
        etat = max((e["etat"] for e in espaces), key=_GRAVITE.get)
        if any(v is not None and v >= SEUIL_CRITIQUE for v in (ressources["cpu"], ressources["memoire"], ressources["disque"])):
            etat = "critique"
    return {"etat": etat, "uptime": uptime, "espaces": espaces, "ressources": ressources,
            "alertes": {"total": len(notifs), "recentes": notifs[:MAX_ALERTES]}}
