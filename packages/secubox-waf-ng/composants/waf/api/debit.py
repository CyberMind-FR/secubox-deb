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

# #4651 : même principe, mais par vhost — le champ `by_vhost` de visits-stats est un
# compteur CUMULÉ (depuis le démarrage de sbxwaf) des requêtes SERVIES (légitimes et
# laissées passer : ni 403 arrêté/refusé, ni 421, ni leurre d'IP détourné). On n'en
# garde qu'un peu plus de 24 h : la fenêtre glissante ne regarde pas plus loin.
GARDE_SITES_S = 26 * 3600
JOURNAL_SITES = Path(os.environ.get("SECUBOX_WAF_DEBIT_SITES", "/var/lib/secubox/waf/debit-sites.jsonl"))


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


def _lire_sites(journal: Path) -> list[tuple[float, dict[str, int]]]:
    out: list[tuple[float, dict[str, int]]] = []
    try:
        with open(journal, encoding="utf-8") as f:
            for ligne in f:
                try:
                    d = json.loads(ligne)
                    sites = d["sites"]
                    if isinstance(sites, dict):
                        out.append((float(d["ts"]), {str(k): int(v) for k, v in sites.items()}))
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        return []
    return sorted(out, key=lambda r: r[0])


def echantillonner_sites(visites: Path, journal: Path = JOURNAL_SITES, maintenant: Optional[float] = None) -> bool:
    """Ajoute un relevé du compteur `by_vhost` de sbxwaf ; purge au-delà de GARDE_SITES_S. False si illisible."""
    maintenant = time.time() if maintenant is None else maintenant
    try:
        par_vhost = json.loads(Path(visites).read_text(encoding="utf-8"))["by_vhost"]
        if not isinstance(par_vhost, dict):
            return False
        sites = {str(k): int(v) for k, v in par_vhost.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    except (OSError, ValueError, KeyError, TypeError):
        return False
    rel = [r for r in _lire_sites(journal) if r[0] >= maintenant - GARDE_SITES_S] + [(maintenant, sites)]
    tmp = Path(str(journal) + ".tmp")
    tmp.write_text("".join(json.dumps({"ts": int(t), "sites": s}, ensure_ascii=False) + "\n" for t, s in rel), encoding="utf-8")
    os.replace(tmp, journal)
    return True


def fenetre_sites(fin: float, largeur: float, journal: Path = JOURNAL_SITES) -> dict[str, int]:
    """Requêtes servies par vhost sur la tranche [fin-largeur, fin], par somme des écarts entre relevés (un compteur qui
    recule = sbxwaf redémarré : l'écart vaut la nouvelle valeur). Vide si les relevés ne couvrent pas la tranche entière
    (premier relevé après son début) : jamais un nombre inventé pour un site dont on n'a pas l'historique."""
    rel = [r for r in _lire_sites(journal) if r[0] <= fin]
    if len(rel) < 2 or rel[0][0] > fin - largeur:
        return {}
    debut = fin - largeur
    out: dict[str, int] = {}
    for (_t0, d0), (t1, d1) in zip(rel, rel[1:]):
        if not (debut < t1 <= fin):
            continue
        for v, n1 in d1.items():
            n0 = d0.get(v, 0)
            out[v] = out.get(v, 0) + (n1 - n0 if n1 >= n0 else n1)
    return out
