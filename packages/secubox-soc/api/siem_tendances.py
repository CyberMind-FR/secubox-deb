# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Tendances du SIEM (#4139) : le détail vit quelques heures (journal) ou semaines (fichiers .jsonl), le RÉSUMÉ du jour vit 2 ans.

Une ligne par jour, quelques centaines d'octets : volumes du journal (total, erreurs, avertissements, sources les plus bavardes),
requêtes DNS, événements du SIEM par source, charge et mémoire (moyenne et pointe). Assez pour comparer un mois à l'autre,
jamais assez pour reconstituer qui a fait quoi : aucune adresse, aucun nom de compte, aucun message.
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional

JOURS_GARDES = 730
TOP_SOURCES = 12
COMPTEURS = ("journal", "erreurs", "avertissements", "dns", "ssh", "sudo", "sudo_services", "paquets", "haproxy", "config",
             "drops")


def jour_de(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _vide() -> dict:
    d = {k: 0 for k in COMPTEURS}
    d.update({"sources": {}, "passages": 0, "charge_somme": 0.0, "charge_max": 0.0, "mem_somme": 0.0, "mem_max": 0.0})
    return d


def cumuler(tend: dict, ts: float, compteurs: Dict[str, int], sources: Optional[Dict[str, int]] = None,
            charge: Optional[float] = None, mem_pct: Optional[float] = None) -> dict:
    """Ajoute un passage du collecteur au jour de `ts`. `compteurs` : clés de COMPTEURS (les autres sont ignorées)."""
    jours = tend.setdefault("jours", {})
    j = jours.setdefault(jour_de(ts), _vide())
    for k, v in compteurs.items():
        if k in COMPTEURS and isinstance(v, int) and v > 0:
            j[k] = j.get(k, 0) + v
    for s, v in (sources or {}).items():
        if s and isinstance(v, int) and v > 0:
            j["sources"][s] = j["sources"].get(s, 0) + v
    if charge is not None and mem_pct is not None:
        j["passages"] += 1
        j["charge_somme"] += charge
        j["mem_somme"] += mem_pct
        j["charge_max"] = max(j["charge_max"], charge)
        j["mem_max"] = max(j["mem_max"], mem_pct)
    return tend


def elaguer(tend: dict, maintenant: float, jours_gardes: int = JOURS_GARDES, top: int = TOP_SOURCES) -> dict:
    """Retire les jours de plus de `jours_gardes` ; un jour clos ne garde que ses `top` sources, le reste en « autres »."""
    jours = tend.get("jours", {})
    limite = jour_de(maintenant - jours_gardes * 86400)
    aujourd_hui = jour_de(maintenant)
    for j in [j for j in jours if j < limite]:
        del jours[j]
    for j, d in jours.items():
        src = d.get("sources", {})
        if j != aujourd_hui and len(src) > top:
            garde = dict(sorted(src.items(), key=lambda kv: -kv[1])[:top])
            garde["autres"] = garde.get("autres", 0) + sum(v for k, v in src.items() if k not in garde)
            d["sources"] = garde
    return tend


def _ligne(nom: str, d: dict) -> dict:
    p = d.get("passages", 0)
    out = {"periode": nom, **{k: d.get(k, 0) for k in COMPTEURS}}
    out["charge_moy"] = round(d["charge_somme"] / p, 2) if p else None
    out["mem_moy"] = round(d["mem_somme"] / p, 1) if p else None
    out["charge_max"] = round(d.get("charge_max", 0.0), 2) if p else None
    out["mem_max"] = round(d.get("mem_max", 0.0), 1) if p else None
    out["sources"] = dict(sorted(d.get("sources", {}).items(), key=lambda kv: -kv[1])[:5])
    return out


def resume(tend: dict, maintenant: float, n_jours: int = 30) -> dict:
    """Vue pour la page : les `n_jours` derniers jours (du plus ancien au plus récent) et un cumul par mois (24 au plus)."""
    jours = tend.get("jours", {})
    debut = jour_de(maintenant - (n_jours - 1) * 86400)
    par_jour = [_ligne(j, jours[j]) for j in sorted(jours) if j >= debut]
    mois: Dict[str, dict] = {}
    for j in sorted(jours):
        m = mois.setdefault(j[:7], _vide())
        d = jours[j]
        for k in COMPTEURS:
            m[k] += d.get(k, 0)
        for s, v in d.get("sources", {}).items():
            m["sources"][s] = m["sources"].get(s, 0) + v
        m["passages"] += d.get("passages", 0)
        m["charge_somme"] += d.get("charge_somme", 0.0)
        m["mem_somme"] += d.get("mem_somme", 0.0)
        m["charge_max"] = max(m["charge_max"], d.get("charge_max", 0.0))
        m["mem_max"] = max(m["mem_max"], d.get("mem_max", 0.0))
    par_mois: List[dict] = [_ligne(k, mois[k]) for k in sorted(mois)][-24:]
    for ligne in par_mois:
        ligne["jours"] = sum(1 for j in jours if j.startswith(ligne["periode"]))
    return {"jours": par_jour, "mois": par_mois, "depuis": min(jours) if jours else None}
