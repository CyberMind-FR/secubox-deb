# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4666) — sursis du clone d'un passage à C2 vivant, base du pensionnaire.

Un passage dont le puits a vu un C2 vivant garde son clone au plus `SURSIS_S` secondes, le temps que l'admin l'arme en
pensionnaire. Depuis 0.35.0 le clone reste ALLUMÉ (`"allume": true`) : l'échantillon y est relancé en fin de passage et
la vie le reprend tel quel (constat gk6 : redémarré, le bot tient son verrou et ne recontacte plus son C2). Tant
qu'un sursis allumé court, aucun autre passage ne démarre (un seul clone vivant sur br-banc). Sans cela (repli),
le clone est gardé ARRÊTÉ comme avant. Un seul clone en sursis à la fois : le plus
récent remplace l'ancien, détruit proprement. Échu, le clone est détruit (nettoyage de chaque passage, tour de la file,
minuterie `secubox-sas-banc-sursis.timer`), sauf s'il est devenu le pensionnaire.

État : `<run>/sursis/<id>.json` = {"passage", "jusqu"} (epoch). Ce module est pur : la destruction est un appel
injecté (`detruire(nom) -> bool`), jamais une commande lancée ici."""
from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

SURSIS_S = 600
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
ETAT_MAX = 4096


def _dossier(run: Path) -> Path:
    return Path(run) / "sursis"


def _lire(p: Path) -> dict | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > ETAT_MAX:
            return None
        try:
            d = json.loads(f.read(ETAT_MAX + 1))
        except ValueError:
            return None
    if (not isinstance(d, dict) or not ID.fullmatch(str(d.get("passage") or ""))
            or d["passage"] + ".json" != p.name or not isinstance(d.get("jusqu"), (int, float))):
        return None
    return d


def entrees(run: Path) -> list[dict]:
    """Toutes les entrées lisibles (échues comprises), la plus récente d'abord."""
    d = _dossier(run)
    if not d.is_dir():
        return []
    out = [e for p in d.glob("*.json") if (e := _lire(p)) is not None]
    return sorted(out, key=lambda e: e["passage"], reverse=True)


def valide(run: Path, passage: str, maintenant: float | None = None) -> bool:
    """Le passage a un sursis non échu."""
    if not ID.fullmatch(passage or ""):
        return False
    e = _lire(_dossier(run) / f"{passage}.json")
    return e is not None and e["jusqu"] > (time.time() if maintenant is None else maintenant)


def allume(run: Path, maintenant: float | None = None) -> str | None:
    """Passage dont le clone est gardé ALLUMÉ en sursis non échu (le plus récent), sinon None."""
    t = time.time() if maintenant is None else maintenant
    return next((e["passage"] for e in entrees(run) if e["jusqu"] > t and e.get("allume") is True), None)


def liberer_courant(passage_courant: Path, run: Path, passage: str) -> bool:
    """Fin d'un sursis allumé : `<run>/passage` et `<run>/c2.json` retirés s'ils visent encore CE passage."""
    try:
        if Path(passage_courant).read_text().strip() != passage:
            return False
    except OSError:
        return False
    Path(passage_courant).unlink(missing_ok=True)
    (Path(run) / "c2.json").unlink(missing_ok=True)
    return True


def lever(run: Path, passage: str) -> None:
    if ID.fullmatch(passage or ""):
        (_dossier(run) / f"{passage}.json").unlink(missing_ok=True)


def _pensionnaire(run: Path) -> str | None:
    from . import permanence as pm  # noqa: PLC0415

    p = pm.lire_pensionnaire(SimpleNamespace(pensionnaire=Path(run) / "pensionnaire.json"))
    return p["passage"] if p else None


def garder(run: Path, maintenant: float | None = None) -> set[str]:
    """Noms de clones (« banc-<id> ») à épargner : sursis non échus + pensionnaire armé."""
    t = time.time() if maintenant is None else maintenant
    noms = {"banc-" + e["passage"] for e in entrees(run) if e["jusqu"] > t}
    p = _pensionnaire(run)
    if p:
        noms.add("banc-" + p)
    return noms


def poser(run: Path, passage: str, detruire: Callable[[str], bool], maintenant: float | None = None,
          duree: int = SURSIS_S, allume: bool = False) -> dict:
    """Met le clone du passage en sursis ; les autres sursis (sauf pensionnaire) sont détruits puis levés."""
    if not ID.fullmatch(passage or ""):
        raise ValueError("passage_invalide")
    t = time.time() if maintenant is None else maintenant
    pens = _pensionnaire(run)
    for e in entrees(run):
        if e["passage"] not in (passage, pens):
            detruire("banc-" + e["passage"])
            lever(run, e["passage"])
    d = _dossier(run)
    d.mkdir(mode=0o750, parents=True, exist_ok=True)
    etat = {"passage": passage, "jusqu": int(t + duree), "allume": bool(allume)}
    tmp = d / f".{passage}.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(etat, f)
    os.replace(tmp, d / f"{passage}.json")
    return etat


def echoir(run: Path, passage: str, gid: int | None = None) -> None:
    """Rend le sursis du passage ÉCHU (jusqu = 0) : la prochaine passe de fin le détruit. Sert au retrait d'un
    pensionnaire depuis le service root bridé (ProtectSystem=strict : il ne détruit pas lui-même le clone)."""
    if not ID.fullmatch(passage or ""):
        raise ValueError("passage_invalide")
    d = _dossier(run)
    d.mkdir(mode=0o750, parents=True, exist_ok=True)
    tmp = d / f".{passage}.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump({"passage": passage, "jusqu": 0}, f)
        if gid is not None:
            os.fchown(f.fileno(), 0, gid)
    os.replace(tmp, d / f"{passage}.json")


def expirer(run: Path, detruire: Callable[[str], bool], maintenant: float | None = None) -> list[str]:
    """Détruit les clones dont le sursis est échu (jamais le pensionnaire) ; rend les passages traités. Une entrée
    dont la destruction échoue est gardée pour la passe suivante."""
    t = time.time() if maintenant is None else maintenant
    pens = _pensionnaire(run)
    faits = []
    for e in entrees(run):
        if e["jusqu"] > t:
            continue
        if e["passage"] == pens:
            lever(run, e["passage"])  # devenu pensionnaire : la vie prend le relais
            continue
        if detruire("banc-" + e["passage"]):
            lever(run, e["passage"])
            faits.append(e["passage"])
    return faits
