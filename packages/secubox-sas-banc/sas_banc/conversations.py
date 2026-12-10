# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Conversations des flux de commande (#4634) : passages/<id>/c2/<n>-<ip>_<port>.echange.json écrits par le puits
(simulateur de C2, ou relais par Tor). Chaque fichier est un « script » orienté et horodaté (segments reçus du robot /
envoyés au robot) ; ce module en tire un extrait assaini pour le rapport : adresses masquées hors puits, caractères non
imprimables remplacés, lignes bornées. Lecture d'octets seulement, jamais d'exécution."""
from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path

from . import apercu as ap

FORMAT = "secubox-sas-banc/c2-echange/1"
CONVERSATIONS_MAX = 16
SEGMENTS_AFFICHES = 8
LU_MAX = 1 << 20
_NOM = re.compile(r"([0-9]{1,6})-([0-9A-Za-z._-]{1,80})_([0-9]{1,5})\.echange\.json")


def _lire(p: Path) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        return f.read(LU_MAX + 1)


def _rendu(b: bytes) -> str:
    """Segment lisible : texte (lignes jointes par « ⏎ ») si imprimable, sinon 24 premiers octets en hexadécimal."""
    if b and sum(1 for x in b if x < 9 or 13 < x < 32 or x == 127) <= len(b) // 20:
        t = b.decode("utf-8", "replace").replace("\r\n", "\n").rstrip("\n").replace("\n", " ⏎ ")
        return ap.assainir(t)
    return "hex " + b[:24].hex(" ") + (" …" if len(b) > 24 else "")


def extrait(nom: str, e: dict) -> dict | None:
    m = _NOM.fullmatch(nom)
    if not m or not isinstance(e, dict) or e.get("format") != FORMAT:
        return None
    lignes = []
    segs = [s for s in e.get("segments") or [] if isinstance(s, dict)]
    for s in segs[:SEGMENTS_AFFICHES]:
        try:
            b = base64.b64decode(str(s.get("donnees") or ""), validate=True)
        except ValueError:
            b = b""
        fleche = "robot →" if s.get("sens") == "recu" else "→ robot"
        t = s.get("t_ms") if isinstance(s.get("t_ms"), int) else 0
        lignes.append(f"+{t / 1000:.3f}s {fleche} {int(s.get('octets') or 0)} o : {_rendu(b)}")
    reste = len(segs) - SEGMENTS_AFFICHES + int(e.get("segments_omis") or 0)
    if reste > 0:
        lignes.append(f"… {reste} autre(s) segment(s) dans l'archive")
    ent = lambda k: e.get(k) if isinstance(e.get(k), int) else 0  # noqa: E731
    return {"fichier": ap.assainir(f"c2/{nom}"), "dest": ap.assainir(m.group(2).replace("_", ":")), "port": int(m.group(3)),
            "mode": e.get("mode") if e.get("mode") in ("simulateur", "relais_tor") else "?",
            "reponse": e.get("reponse") if e.get("reponse") in ("rien", "echo", "ligne") else None,
            "relais": ap.assainir(str(e.get("relais") or "")) or None,
            "debut": ap.assainir(str(e.get("debut") or "")), "duree_ms": ent("duree_ms"),
            "recus": ent("recus"), "envoyes": ent("envoyes"), "segments": len(segs) + int(e.get("segments_omis") or 0),
            "lignes": lignes}


def lire(dossier: Path) -> list[dict]:
    """Au plus CONVERSATIONS_MAX extraits, dans l'ordre des flux."""
    try:
        noms = sorted(n for n in os.listdir(Path(dossier) / "c2") if _NOM.fullmatch(n))
    except OSError:
        return []
    out = []
    for n in noms:
        b = _lire(Path(dossier) / "c2" / n)
        if not b or len(b) > LU_MAX:
            continue
        try:
            x = extrait(n, json.loads(b))
        except ValueError:
            continue
        if x:
            out.append(x)
        if len(out) >= CONVERSATIONS_MAX:
            break
    return out
