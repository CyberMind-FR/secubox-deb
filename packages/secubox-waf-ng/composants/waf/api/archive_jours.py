# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: WAF :: archive journalière longue durée des événements (#4355)
CyberMind — https://cybermind.fr

Les journaux de menaces (waf-threats.log*, tournés en 7-14 jours) et debit.jsonl (15 jours) ne gardent pas
l'historique. Cette archive en garde l'essentiel, sans journal brut : UNE ligne JSON par jour clos (total, sévérités,
catégories principales, débit de requêtes analysées et sa couverture), dans un fichier par mois AAAA-MM.jsonl, sur le
SSD (/data). Quelques centaines d'octets par jour : conservée indéfiniment.

Source des événements : l'agrégat de fond de l'historique (waf-history.json, balayage horaire de TOUS les journaux,
courant + tournés), donc aucun balayage de plus. Un jour n'est écrit qu'une fois, quand il est clos ET que l'agrégat a
été calculé après sa fin ; le plus ancien jour présent dans les journaux est marqué « partiel » (son début a pu partir à
la rotation). Rien n'est inventé : un jour absent des sources n'est pas écrit, un débit non couvert vaut None.
Tâche de fond seulement ; la route ne lit que les petits fichiers mensuels.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Optional

DEFAUT = "/data/secubox/waf/historique"
REPLI = "/var/lib/secubox/waf/historique"
MARGE_S = 900            # l'agrégat doit dater d'au moins 15 min après la fin du jour (écritures tardives, rotation)
TROU_MAX_S = 900         # deux relevés de débit écartés de plus de 15 min : le temps entre eux n'est pas couvert
TOP_CATEGORIES = 12
_FICHIER = re.compile(r"^\d{4}-\d{2}\.jsonl$")
_JOUR = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def repertoire() -> Path:
    """Dossier de l'archive : SECUBOX_WAF_HISTORIQUE_DIR (posée par l'unité) si son parent existe, sinon le repli."""
    voulu = Path(os.environ.get("SECUBOX_WAF_HISTORIQUE_DIR") or DEFAUT)
    if voulu.is_dir() or voulu.parent.is_dir():
        return voulu
    return Path(os.environ.get("SECUBOX_WAF_HISTORIQUE_REPLI") or REPLI)


def _bornes(jour: str) -> tuple[float, float]:
    """Début et fin (epoch) du jour LOCAL : les journaux de sbxwaf datent en heure locale, `jours` en découle."""
    d = date.fromisoformat(jour)
    debut = datetime(d.year, d.month, d.day).timestamp()
    fin = datetime.combine(d + timedelta(days=1), datetime.min.time()).timestamp()
    return debut, fin


def debit_du_jour(releves: list[tuple[float, int]], debut: float, fin: float) -> tuple[Optional[int], float]:
    """(requêtes analysées, couverture 0..1) entre debut et fin, depuis les relevés cumulés de sbxwaf.

    Seuls comptent les écarts entre deux relevés distants d'au plus TROU_MAX_S, tous deux dans le jour (un compteur qui
    recule = sbxwaf redémarré : l'écart vaut la nouvelle valeur, comme debit.fenetres). Aucun écart couvert : (None, 0).
    """
    somme, couvert, vu = 0, 0.0, False
    for (t0, n0), (t1, n1) in zip(releves, releves[1:]):
        if t0 < debut or t1 > fin or t1 - t0 > TROU_MAX_S or t1 <= t0:
            continue
        somme += n1 - n0 if n1 >= n0 else n1
        couvert += t1 - t0
        vu = True
    if not vu:
        return None, 0.0
    return somme, round(min(1.0, couvert / (fin - debut)), 4)


def lire_releves(journal: Path) -> list[tuple[float, int]]:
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


def lire(dossier: Path, depuis: Optional[str] = None) -> dict[str, dict]:
    """Jours archivés {AAAA-MM-JJ: fiche}, depuis la date donnée (incluse). Ligne illisible ignorée."""
    out: dict[str, dict] = {}
    try:
        noms = sorted(n for n in os.listdir(dossier) if _FICHIER.match(n))
    except OSError:
        return out
    for nom in noms:
        if depuis and nom[:7] < depuis[:7]:
            continue
        try:
            with open(Path(dossier) / nom, encoding="utf-8") as f:
                for ligne in f:
                    try:
                        d = json.loads(ligne)
                    except ValueError:
                        continue
                    j = d.get("jour") if isinstance(d, dict) else None
                    if isinstance(j, str) and _JOUR.match(j) and (not depuis or j >= depuis):
                        out[j] = d
        except OSError:
            continue
    return out


def _ecrire_mois(dossier: Path, mois: str, fiches: dict[str, dict]) -> None:
    """Réécrit AAAA-MM.jsonl (jours triés) par fichier temporaire + rename : jamais un fichier à moitié écrit."""
    cible = Path(dossier) / f"{mois}.jsonl"
    tmp = Path(dossier) / f".{mois}.jsonl.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for j in sorted(fiches):
            f.write(json.dumps(fiches[j], ensure_ascii=False, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, cible)


def _entiers(d) -> dict[str, int]:
    """Compteurs {clé: entier} ; une valeur non entière est écartée (jamais tout le passage en échec)."""
    out = {}
    for k, v in (d.items() if isinstance(d, dict) else ()):
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            out[str(k)] = v
    return out


def fiche(jour: str, d: dict, releves: list[tuple[float, int]], partiel: bool) -> dict:
    cats = _entiers(d.get("categories"))
    top = dict(sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_CATEGORIES])
    debit, couv = debit_du_jour(releves, *_bornes(jour))
    return {
        "jour": jour,
        "total": d["total"],
        "severites": _entiers(d.get("severites")),
        "categories": top,
        "categories_autres": sum(cats.values()) - sum(top.values()),
        "debit": debit,
        "debit_couverture": couv,
        "partiel": bool(partiel),
    }


def archiver(historique: Optional[dict], journal_debit: Path, dossier: Optional[Path] = None,
             maintenant: Optional[float] = None) -> list[str]:
    """Écrit les jours clos pas encore archivés ; rend la liste des jours écrits.

    `historique` : l'agrégat de fond (waf-history.json). Il doit être complet et calculé après la fin du jour + MARGE_S ;
    sinon le jour attend le passage suivant. Le premier passage amorce l'archive avec tous les jours qu'il contient.
    """
    if not historique or not historique.get("complet") or not isinstance(historique.get("jours"), dict):
        return []
    genere = float(historique.get("genere_le") or 0)
    maintenant = time.time() if maintenant is None else maintenant
    dossier = Path(dossier) if dossier is not None else repertoire()
    jours = sorted(j for j in historique["jours"] if isinstance(j, str) and _JOUR.match(j))
    if not jours:
        return []
    deja = lire(dossier)
    nouveaux: dict[str, dict] = {}
    releves = lire_releves(journal_debit)
    for j in jours:
        if j in deja:
            continue
        _, fin = _bornes(j)
        if fin + MARGE_S > genere or fin > maintenant:
            continue                                  # jour pas clos, ou agrégat d'avant sa fin
        d = historique["jours"][j]
        if not isinstance(d, dict) or not isinstance(d.get("total"), int) or isinstance(d.get("total"), bool):
            continue                                  # fiche illisible : jamais un total inventé
        nouveaux[j] = fiche(j, d, releves, partiel=(j == jours[0]))
    if not nouveaux:
        return []
    os.makedirs(dossier, mode=0o750, exist_ok=True)
    par_mois: dict[str, dict] = {}
    for j, f in nouveaux.items():
        par_mois.setdefault(j[:7], {})[j] = f
    for mois, fs in par_mois.items():
        existants = {j: f for j, f in deja.items() if j[:7] == mois}
        _ecrire_mois(dossier, mois, {**existants, **fs})
    return sorted(nouveaux)


def serie(dossier: Path, nb_jours: int, aujourdhui: Optional[date] = None) -> dict:
    """Série continue des nb_jours derniers jours clos, du premier jour archivé à hier ; un jour sans fiche vaut None."""
    aujourdhui = aujourdhui or date.today()
    debut = aujourdhui - timedelta(days=nb_jours)
    fiches = lire(dossier, depuis=debut.isoformat())
    if not fiches:
        return {"jours": [], "premier": None, "dossier": str(dossier), "taille_octets": taille(dossier)}
    premier = date.fromisoformat(min(fiches))
    out, d = [], max(premier, debut)
    while d < aujourdhui:
        j = d.isoformat()
        out.append(fiches.get(j) or {"jour": j, "total": None, "debit": None, "absent": True})
        d += timedelta(days=1)
    return {"jours": out, "premier": min(fiches), "dossier": str(dossier), "taille_octets": taille(dossier)}


def taille(dossier: Path) -> int:
    try:
        return sum(os.path.getsize(Path(dossier) / n) for n in os.listdir(dossier) if _FICHIER.match(n))
    except OSError:
        return 0

