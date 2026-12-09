# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Alerte d'un passage (#4574, 0.10.0) : niveau rouge ou ambre tiré des seules données du rapport, une alerte par
empreinte (échantillon ou session), journal borné alertes.jsonl. `niveau` est pur ; `noter` écrit le journal."""
from __future__ import annotations

import fcntl
import json
import os
import re
from pathlib import Path

TECHNIQUES_ROUGES = ("T1036.005", "T1053.003", "T1037.004")
LIGNES_MAX = 500
_SCORE = re.compile(r"FINAL SCORE:\s*(\d{1,4})", re.I)
_CRITERE = re.compile(r"^\[antire\]\s*([a-z_]{1,40}):\s*\+?(-?\d{1,4})\s*$", re.I | re.M)


def score_antianalyse(texte: str) -> tuple[int | None, list[tuple[str, int]]]:
    """(score final, [(critère, points)]) lus dans un .bot_debug.log ; (None, []) si rien de reconnu."""
    criteres = [(m.group(1), int(m.group(2))) for m in _CRITERE.finditer(texte or "")]
    m = _SCORE.search(texte or "")
    score = int(m.group(1)) if m else (sum(p for _, p in criteres) if criteres else None)
    return score, criteres


def _executee(r: dict) -> bool:
    return any(isinstance(s, dict) and int(s.get("appels") or 0) > 0 for s in r.get("executions") or []) \
        or r.get("code_sortie") is not None


def niveau(r: dict) -> tuple[str | None, list[str]]:
    """("rouge" | "ambre" | None, raisons en clair). Rouge : persistance, technique de persistance ou de
    déguisement, C2 contacté par une charge exécutée. Ambre : signature C2 inconnue, banc reconnu (score > 0),
    nouvelle famille."""
    rouges, ambres = [], []
    an = r.get("analyse") if isinstance(r.get("analyse"), dict) else {}
    pers = [p for p in r.get("persistance") or [] if isinstance(p, dict)]
    if pers:
        rouges.append(f"persistance : {str(pers[0].get('chemin') or '?')[:120]}"
                      + (f" (+{len(pers) - 1})" if len(pers) > 1 else ""))
    tids = {str(t.get("id")) for t in an.get("techniques") or [] if isinstance(t, dict)}
    for t in TECHNIQUES_ROUGES:
        if t in tids:
            rouges.append(f"technique {t} prouvée")
    c2 = [c for c in r.get("c2") or [] if isinstance(c, dict)]
    if c2 and _executee(r):
        ports = sorted({f"{c.get('proto', '?')}/{c.get('port', '?')}" for c in c2})
        rouges.append("C2 contacté : " + ", ".join(ports[:4]))
    inc = [i for i in an.get("inconnues") or [] if isinstance(i, dict)]
    if inc:
        ambres.append(f"signature C2 inconnue : {str(inc[0].get('signature') or '?')[:40]} "
                      f"({inc[0].get('proto', '?')}/{inc[0].get('port', '?')})")
    score = r.get("anti_analyse", {}).get("score") if isinstance(r.get("anti_analyse"), dict) else None
    if isinstance(score, int) and score > 0:
        ambres.append(f"banc reconnu en partie (score anti-analyse {score})")
    if an.get("nouvelle_famille") or r.get("nouvelle_famille"):
        ambres.append("nouvelle famille")
    if rouges:
        return "rouge", rouges + ambres
    if ambres:
        return "ambre", ambres
    return None, []


def empreinte(r: dict) -> str | None:
    rj = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else None
    if rj and isinstance(rj.get("session"), str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", rj["session"]):
        return "session:" + rj["session"]
    sha = r.get("sha256")
    return sha if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) else None


def lire(chemin: Path, n: int = 20) -> list[dict]:
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    with os.fdopen(fd, "rb") as f:
        lignes = f.read(4 << 20).splitlines()
    out = []
    for x in lignes:
        try:
            v = json.loads(x)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out[-n:] if n else out


def noter(chemin: Path, r: dict, t: str) -> dict | None:
    """Ajoute l'alerte du passage si son empreinte n'a jamais alerté ; rend l'alerte écrite, sinon None.
    Journal borné à LIGNES_MAX lignes (les plus anciennes tombent), réécrit atomiquement sous verrou."""
    niv, raisons = niveau(r)
    emp = empreinte(r)
    if niv is None or emp is None:
        return None
    verrou = os.open(chemin.with_name(".alertes.verrou"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        tout = lire(chemin, 0)
        if any(a.get("empreinte") == emp for a in tout):
            return None
        a = {"t": t, "passage": r.get("id"), "empreinte": emp, "niveau": niv, "raisons": raisons[:8],
             "arch": r.get("arch")}
        tout = (tout + [a])[-LIGNES_MAX:]
        tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            f.write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in tout))
        os.replace(tmp, chemin)
        return a
    finally:
        os.close(verrou)
