# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: WAF :: débit de requêtes analysées, par tranches de 24 h (#4179)
CyberMind — https://cybermind.fr

sbxwaf publique dans visits-stats.json un compteur CUMULÉ depuis son démarrage
(remis à zéro à chaque redémarrage), sans historique. Toutes les 5 min, l'API
en relève la valeur dans debit.jsonl ; le débit d'une tranche est la somme des
écarts entre relevés (un compteur qui recule = sbxwaf redémarré : l'écart vaut
la nouvelle valeur). Une tranche que les relevés ne couvrent pas en entier vaut
None : jamais un débit inventé.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Optional

PERIODE_S = 300
GARDE_S = 15 * 86400   # au-delà, les relevés sont purgés
JOURNAL = Path(os.environ.get("SECUBOX_WAF_DEBIT", "/var/lib/secubox/waf/debit.jsonl"))


def _lire(journal: Path) -> list[tuple[float, int]]:
    out = []
    try:
        with open(journal, encoding="utf-8") as f:
            for ligne in f:
                try:
                    d = json.loads(ligne)
                    out.append((float(d["ts"]), int(d["total"])))
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        return []
    return sorted(out)


def echantillonner(visites: Path, journal: Path = JOURNAL, maintenant: Optional[float] = None) -> bool:
    """Ajoute un relevé du compteur de sbxwaf ; purge les relevés de plus de 15 jours. False si illisible."""
    maintenant = time.time() if maintenant is None else maintenant
    try:
        total = int(json.loads(Path(visites).read_text(encoding="utf-8"))["total"])
    except (OSError, ValueError, KeyError, TypeError):
        return False
    rel = [r for r in _lire(journal) if r[0] >= maintenant - GARDE_S] + [(maintenant, total)]
    tmp = Path(str(journal) + ".tmp")
    tmp.write_text("".join(json.dumps({"ts": int(t), "total": n}) + "\n" for t, n in rel), encoding="utf-8")
    os.replace(tmp, journal)
    return True


def fenetres(fin: float, nb: int, largeur: float, journal: Path = JOURNAL) -> list[Optional[int]]:
    """Débit de chaque tranche [fin-(k+1)·largeur, fin-k·largeur), plus ancienne d'abord ; None si non couverte."""
    rel = [r for r in _lire(journal) if r[0] <= fin]
    out: list[Optional[int]] = [None] * nb
    if len(rel) < 2:
        return out
    somme = [0] * nb
    for (t0, n0), (t1, n1) in zip(rel, rel[1:]):
        k = int((fin - t1) // largeur)
        if 0 <= k < nb:
            somme[k] += n1 - n0 if n1 >= n0 else n1
    premier = rel[0][0]
    for k in range(nb):
        debut = fin - (k + 1) * largeur
        if premier <= debut:
            out[nb - 1 - k] = somme[k]
    return out
