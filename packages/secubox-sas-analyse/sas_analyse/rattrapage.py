# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Demande de rattrapage du banc (#4574) : `secubox-sas-analysectl banc-rattrapage` (root) ou le postinst.

Dépose <racine>/var/lib/secubox-sas-analyse/banc/rattrapage (propriétaire secubox-sas-analyse, 0640), audite la
demande, et c'est le PASSAGE d'analyse (utilisateur dédié) qui l'exécute : curseur remis à zéro, toutes les attaques
archivées reprises de la plus ancienne, file bornée rechargée au fil des passages, rapports déjà reçus sautés.
Rien n'est mis en file ici : root ne touche ni la file ni les sessions."""
from __future__ import annotations

import json
import os
import time

from . import cle_banc

BANC = "var/lib/secubox-sas-analyse/banc"


class Refus(Exception):
    pass


def demander(racine: str = "/", utilisateur: str = "root", uid: int | None = None, gid: int | None = None) -> str:
    """Dépose la demande ; rend « demande » ou « deja_demande ». Refus si le dossier du banc est absent ou un lien."""
    dossier = os.path.join(racine, BANC)
    if os.path.islink(dossier) or not os.path.isdir(dossier):
        cle_banc.audit(racine, "refuse", "dossier_banc_absent", "banc-rattrapage")
        raise Refus("dossier du banc absent (paquet non configuré ?)")
    p = os.path.join(dossier, "rattrapage")
    if os.path.lexists(p):
        return "deja_demande"
    t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cle_banc.audit(racine, "demande", utilisateur, "banc-rattrapage")  # audit AVANT : pas de demande non auditée
    tmp = os.path.join(dossier, f".rattrapage.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, json.dumps({"t": t, "utilisateur": utilisateur}).encode())
        if uid is not None:
            os.fchown(fd, uid, gid if gid is not None else -1)
    finally:
        os.close(fd)
    os.replace(tmp, p)
    return "demande"
