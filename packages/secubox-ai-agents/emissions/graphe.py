# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Graphe des campagnes, acteurs et cibles (#4066), construit depuis les dossiers de faits de gk2.

Nœuds : sujets (campagne, acteur) et cibles (vhosts du profil, `population.nom_cible`). Arêtes : liens entre sujets
calculés par gk2 (`dossier.liens`, motifs : cibles, blocs /24 communs, adresses communes, rythme) et sujet → cible.
Aucune adresse n'est reprise : seuls des chiffres, noms et motifs ; toute chaîne qui ressemble à une adresse IP est
écartée par précaution.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6 = re.compile(r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")
CIBLES_MAX = 8          # cibles retenues par sujet


def _sur(v: Any) -> bool:
    return isinstance(v, str) and 0 < len(v) <= 120 and not _IPV4.search(v) and not _IPV6.search(v)


def _cle(genre: str, ident: str) -> str:
    return f"{genre}/{ident}"


def _cle_gk2(c: str) -> str:
    """gk2 écrit « genre:id » ; on garde « genre/id » (même forme que le magasin et la production)."""
    genre, sep, ident = c.partition(":")
    return _cle(genre, ident) if sep and genre in ("campagne", "acteur") else c


def _cibles(d: Dict[str, Any]) -> List[str]:
    vues: List[str] = []
    prof = d.get("profil") or {}
    vh = prof.get("vhosts")
    if isinstance(vh, dict):
        vh = sorted(vh, key=lambda k: -(vh[k] if isinstance(vh[k], (int, float)) else 0))
    for v in list(vh or []) + [(d.get("population") or {}).get("nom_cible")]:
        if isinstance(v, (list, tuple)):
            if not v or (len(v) > 1 and isinstance(v[1], (int, float)) and v[1] <= 0):
                continue                      # [nom, part] : une part nulle n'est pas une cible
            v = v[0]
        if _sur(v) and v not in vues:
            vues.append(v)
    return vues[:CIBLES_MAX]


def construire(sujets: Iterable[Dict[str, Any]], dossiers: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """`sujets` : index de `GET /rapports` ; `dossiers` : clé « genre/id » → dossier (`GET /rapports/{genre}/{id}`)."""
    noeuds: Dict[str, Dict[str, Any]] = {}
    aretes: Dict[tuple, Dict[str, Any]] = {}
    for s in sujets:
        genre, ident = s.get("genre"), s.get("id")
        if genre not in ("campagne", "acteur") or not _sur(ident):
            continue
        k = _cle(genre, ident)
        noeuds[k] = {"id": k, "type": genre, "nom": s.get("nom") if _sur(s.get("nom")) else ident,
                     "bans": int(s.get("bans_90j") or 0), "vagues": int(s.get("vagues") or 0),
                     "recurrences": int(s.get("recurrences") or 0)}
    for k, rep in dossiers.items():
        if k not in noeuds:
            continue
        d = (rep or {}).get("dossier") or rep or {}
        for lien in d.get("liens") or []:
            autre = _cle_gk2(str(lien.get("avec") or ""))
            if autre not in noeuds or autre == k:
                continue
            motifs = {m: v for m, v in (lien.get("motifs") or {}).items() if isinstance(v, (int, float))
                      or (isinstance(v, list) and all(_sur(x) for x in v))}
            paire = tuple(sorted((k, autre)))
            aretes[paire] = {"de": paire[0], "a": paire[1], "type": "lien", "motifs": motifs, "force": len(motifs)}
        for c in _cibles(d):
            kc = "cible/" + c
            noeuds.setdefault(kc, {"id": kc, "type": "cible", "nom": c, "bans": 0})
            noeuds[kc]["bans"] += noeuds[k]["bans"]
            aretes[(k, kc)] = {"de": k, "a": kc, "type": "cible", "force": 1}
    return {"noeuds": sorted(noeuds.values(), key=lambda n: (-n["bans"], n["id"])),
            "aretes": sorted(aretes.values(), key=lambda a: (a["de"], a["a"]))}
