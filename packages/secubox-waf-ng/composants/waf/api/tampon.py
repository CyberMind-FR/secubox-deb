# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Relevés en double tampon (#3011, généralisé par #4257 depuis `populations.ecrire_cache`).

Un producteur de fond calcule ; il écrit le relevé dans un temporaire du même dossier puis le renomme (atomique : un
lecteur voit l'ancien relevé entier ou le nouveau entier, jamais un morceau). Un relevé `complet: False` n'écrase pas
un relevé `complet: True` de moins de `garde_s` secondes : une passe dégradée ne remplace jamais le dernier complet.
Les routes ne font que `lire` : jamais de calcul dans une requête.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any, Callable, Dict, Optional

MODE = 0o640                 # groupe secubox-waf (dont l'utilisateur secubox du SOC) seulement


def _nombre(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def lire(chemin: str, valide: Optional[Callable[[Dict[str, Any]], bool]] = None) -> Optional[Dict[str, Any]]:
    """Le dernier relevé écrit, ou None s'il manque, est illisible ou ne passe pas `valide`."""
    try:
        with open(chemin, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or (valide is not None and not valide(d)):
        return None
    return d


def ecrire(chemin: str, releve: Dict[str, Any], garde_s: float,
           valide: Optional[Callable[[Dict[str, Any]], bool]] = None, prefixe: str = ".releve-") -> bool:
    """Écrit `releve` (qui porte `genere_le`) sauf si c'est un partiel et qu'un complet récent est en place. True si écrit."""
    if releve.get("complet") is False:
        ancien = lire(chemin, valide)
        if ancien and ancien.get("complet") is True:
            a, n = ancien.get("genere_le"), releve.get("genere_le")
            if _nombre(a) and _nombre(n) and n - a < garde_s:
                return False
    dossier = os.path.dirname(os.path.abspath(chemin))
    try:
        os.makedirs(dossier, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=prefixe, suffix=".tmp", dir=dossier)
    except OSError:
        return False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), MODE)
            json.dump(releve, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, chemin)
    except (OSError, TypeError, ValueError):
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    return True


def age(releve: Dict[str, Any], maintenant: Optional[float] = None) -> Optional[int]:
    g = releve.get("genere_le")
    if not _nombre(g):
        return None
    return max(0, int((time.time() if maintenant is None else maintenant) - g))
