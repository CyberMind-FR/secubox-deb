# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Consigne du dialogue (#4058, Task 7) : gabarit en sept parties + faits nouveaux + règles impératives."""
from __future__ import annotations

from typing import Any, Dict, List

REGLES = (
    "Règles impératives :",
    "- N'utilise QUE les faits et chiffres donnés ci-dessous ; n'invente aucun nombre, aucune date, aucun nom.",
    "- N'attribue jamais une activité à un hébergeur ou à un opérateur réseau : ils hébergent des adresses, ils "
    "n'agissent pas.",
    "- Ne prétends à aucune opération d'État, aucun financement, aucune coordination.",
    "- Distingue les bannissements (adresses bloquées par le pare-feu), les attaques réussies et les incidents : "
    "un ban n'est ni une attaque réussie ni un incident.",
    "- Aucune adresse IP, aucun nom de machine interne, aucun détail de configuration.",
    "- Pas de ton publicitaire, pas d'éloge de SecuBox.",
    "- Une supposition se dit comme telle (« peut-être », « il semble »).",
    "- Raconte l'activité observée, jamais l'outil : ne parle pas de « dossier », de « lecture », de « validation » "
    "ni de base de données.",
    "- S'il n'y a pas d'évolution par rapport à une lecture précédente, présente le sujet en entier à partir du "
    "résumé des faits.",
    "- Entre 30 et 50 répliques au total, pas davantage.",
)
FORMAT = ("Format : un dialogue entre deux voix, une réplique par ligne, chaque ligne commençant par « V1: » ou "
          "« V2: », sans autre texte. Répliques courtes (une à trois phrases).")


_PREMIERE = "Première lecture"
_CLES = ("periode", "chiffres", "vagues", "recurrences", "phases", "enchainement_type", "categories", "operateurs",
         "tendances")


def _liste(v: Any, n: int = 6) -> str:
    if isinstance(v, dict):
        return ", ".join(f"{k} {_liste(x)}" for k, x in list(v.items())[:n])
    if isinstance(v, list):
        return "; ".join(_liste(x) for x in v[:n])
    return str(v)


def resume(d: Dict[str, Any]) -> str:
    """Les faits d'un dossier gk2, en lignes lisibles (rien d'autre que ce que le vérificateur connaît)."""
    s = d.get("sujet") or {}
    lignes = [f"Sujet : {s.get('nom') or s.get('id')} ({s.get('genre', 'sujet')})"]
    for k in _CLES:
        if d.get(k) not in (None, [], {}, ""):
            lignes.append(f"- {k} : {_liste(d[k])}")
    vh = (d.get("profil") or {}).get("vhosts") or []
    cibles = [v[0] for v in vh if isinstance(v, (list, tuple)) and len(v) > 1 and v[1]]
    if cibles:
        lignes.append("- services visés (part en %) : " + ", ".join(f"{v[0]} {v[1]}" for v in vh if v[0] in cibles))
    for x in (d.get("lecture") or [])[:6]:
        if isinstance(x, dict) and x.get("texte"):
            lignes.append("- constat : " + str(x["texte"]))
    return "\n".join(lignes)


def consigne(sujets: List[Dict[str, Any]], faits: List[Dict[str, Any]], gabarit: str,
             dossiers: List[Dict[str, Any]] = ()) -> str:
    plan = "\n".join(ln for ln in gabarit.splitlines() if not ln.lstrip().startswith("#")).strip()
    noms = ", ".join(f"{s.get('nom') or s.get('id')} ({s.get('genre', 'sujet')})" for s in sujets) or "aucun"
    lignes = [f"- {'[marquant] ' if f.get('marquant') else ''}{f.get('texte', '')}" for f in faits
              if not str(f.get("texte", "")).startswith(_PREMIERE)]
    return "\n\n".join([
        "Tu écris une émission de décryptage à deux voix sur l'activité observée par le pare-feu.",
        "Sujets : " + noms,
        "Résumé des faits observés (source unique) :\n" + ("\n\n".join(resume(d) for d in dossiers) or "- aucun"),
        "Évolutions depuis la dernière émission :\n" + ("\n".join(lignes) or "- aucune : première émission sur ce "
                                                                                 "sujet, présente-le en entier"),
        plan, "\n".join(REGLES), FORMAT])
