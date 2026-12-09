# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rejeu chaîné des sessions liées (#4617, réf #4574).

Un robot se connecte, télécharge sa charge (wget -O /tmp/pkgd.armv4l …), se déconnecte ; un autre (ou le même) revient
quelques minutes plus tard vérifier qu'elle est en place (ls -l /tmp/pkgd.armv4l). Rejouées chacune dans un clone
vierge, la seconde ne trouve rien. Les sessions liées sont donc rejouées l'une après l'autre dans le MÊME clone
jetable (détruit à la fin, comme toujours).

Rattachement par preuve dans les commandes seulement, jamais par adresse : la session suivante cite, en mot entier,
un chemin absolu que la précédente a écrit. Fenêtre bornée, CHAINE_MAX sessions au plus, ordre de capture.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

CHAINE_MAX = 3
FENETRE_S = 6 * 3600
RE_IDENT = re.compile(r"(\d{8}T\d{6}Z)-[0-9a-f]{6,32}")
_CHEMIN = r"(/[A-Za-z0-9_.+-][A-Za-z0-9_./+-]*)"
# Cibles d'écriture : wget -O, curl -o, tftp -l, redirections > et >>, cp/mv/dd destination.
_ECRITURES = [re.compile(x) for x in (
    r"(?:^|\s)-O\s*" + _CHEMIN, r"(?:^|\s)-o\s*" + _CHEMIN, r"(?:^|\s)-l\s*" + _CHEMIN,
    r">>?\s*" + _CHEMIN, r"(?:^|[\s;&|])(?:cp|mv)\s+(?:-\S+\s+)*\S+\s+" + _CHEMIN, r"\bof=" + _CHEMIN)]
_EXCLUS = re.compile(r"^/(?:dev/(?:null|zero|random|urandom|tty\S*|pts/\S*)|proc/|sys/)")


def instant(ident: str) -> float | None:
    """Horodatage de capture d'un identifiant de session « 20261208T162142Z-73e8d0bac989 »."""
    m = RE_IDENT.fullmatch(ident or "")
    if not m:
        return None
    return datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()


def chemins_ecrits(commandes: list[str]) -> set[str]:
    """Chemins absolus qu'une session écrit (hors /dev/null, /proc, /sys ; un répertoire nu « / » ignoré)."""
    s: set[str] = set()
    for c in commandes:
        for r in _ECRITURES:
            for m in r.finditer(c):
                p = m.group(1).rstrip("/")
                if len(p) > 1 and not _EXCLUS.match(p):
                    s.add(p)
    return s


def cite(commandes: list[str], chemins: set[str]) -> bool:
    """Une commande de la session cite l'un des chemins en mot entier."""
    texte = "\n".join(commandes)
    return any(re.search(r"(?<![A-Za-z0-9_./+-])" + re.escape(p) + r"(?![A-Za-z0-9_./+-])", texte) for p in chemins)


def suivantes(premiere: str, candidates: list[str], commandes_de) -> list[str]:
    """Sessions qui prolongent `premiere`, dans l'ordre de capture, CHAINE_MAX - 1 au plus.

    commandes_de(ident) → liste de commandes (ou None si la session n'est pas lisible). Une candidate est retenue si
    elle est capturée après la dernière session retenue, dans FENETRE_S de la première, et cite un chemin écrit par
    l'une des sessions déjà retenues."""
    t0 = instant(premiere)
    if t0 is None:
        return []
    ecrits = chemins_ecrits(commandes_de(premiere) or [])
    retenues: list[str] = []
    dernier = t0
    for ident in sorted(i for i in candidates if i != premiere):
        if len(retenues) >= CHAINE_MAX - 1 or not ecrits:
            break
        t = instant(ident)
        if t is None or t <= dernier or t - t0 > FENETRE_S:
            continue
        cmds = commandes_de(ident)
        if cmds and cite(cmds, ecrits):
            retenues.append(ident)
            dernier = t
            ecrits |= chemins_ecrits(cmds)
    return retenues
