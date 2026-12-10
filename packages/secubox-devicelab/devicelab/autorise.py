# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Demande de capture vivante (#4650, mode 1) : autorisation À USAGE UNIQUE posée par le geste d'un administrateur.

Ce fichier n'est PAS l'autorisation root : il dit seulement « un administrateur a demandé CE passage vers CETTE
destination ». L'orchestrateur le consomme (une fois, lié à l'identifiant, refusé s'il a expiré) APRÈS les preuves
d'isolement et de Tor ; seul le ctl root (`c2-armer`) écrit ensuite l'autorisation root et arme nft, et revalide la
destination. Un seul fichier (un passage à la fois), dans le répertoire d'exécution de DeviceLab, jamais suivi s'il
est un lien. Consommer = renommer d'abord (atomique : deux consommateurs ne peuvent pas réussir tous les deux), puis
lire, puis effacer.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

from . import c2
from .clone import MOTIF_ID, ErreurDevicelab

FICHIER = "c2-demande.json"
EXPIRATION = 15 * 60  # s : une demande non consommée en 15 min ne vaut plus rien
_TAILLE_MAX = 1024
_LIRE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def _verifier(ident: object, dest: object) -> None:
    if not isinstance(ident, str) or not MOTIF_ID.fullmatch(ident):
        raise ErreurDevicelab("autorisation_invalide")
    try:  # mêmes refus que le relais (IPv4 littérale publique, port) ; le ctl reste la barrière
        c2._relais_ok({"actif": True, "destination": dest, "socks": "127.0.0.1:9059"})
    except ErreurDevicelab:
        raise ErreurDevicelab("destination_invalide") from None


def poser(run: Path, ident: str, dest: str, maintenant: float | None = None) -> None:
    """Pose LA demande (création exclusive : une demande en attente refuse la suivante tant qu'elle n'est ni consommée
    ni expirée). Une demande expirée en place est remplacée."""
    _verifier(ident, dest)
    run = Path(run)
    cible = run / FICHIER
    t = time.time() if maintenant is None else maintenant
    try:
        ancienne = _lire(cible)
    except ErreurDevicelab:
        ancienne = None
    if ancienne is not None and not expiree(ancienne, t):
        raise ErreurDevicelab("autorisation_en_attente")
    tmp = run / f".{FICHIER}.{secrets.token_hex(6)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps({"passage": ident, "destination": dest, "pose_a": int(t)}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, cible)  # remplace un lien éventuel, ne le suit pas
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def expiree(a: dict, maintenant: float | None = None) -> bool:
    t = time.time() if maintenant is None else maintenant
    p = a.get("pose_a") if isinstance(a, dict) else None
    if type(p) is not int:
        return True
    return not (p <= t + 5 and t - p < EXPIRATION)  # date future (horloge) : refusée aussi


def _lire(chemin: Path) -> dict | None:
    try:
        fd = os.open(chemin, _LIRE)
    except FileNotFoundError:
        return None
    except OSError:
        raise ErreurDevicelab("autorisation_illisible") from None
    try:
        brut = os.read(fd, _TAILLE_MAX + 1)
    finally:
        os.close(fd)
    try:
        a = json.loads(brut[:_TAILLE_MAX])
    except ValueError:
        raise ErreurDevicelab("autorisation_illisible") from None
    if len(brut) > _TAILLE_MAX or not isinstance(a, dict):
        raise ErreurDevicelab("autorisation_illisible")
    return a


def consommer(run: Path, ident: str, maintenant: float | None = None) -> dict:
    """Prend LA demande pour `ident` : usage unique (la demande disparaît, même refusée), liée à l'identifiant,
    refusée si expirée. Rend {"passage", "destination", "pose_a"} revalidé."""
    run = Path(run)
    prise = run / f".{FICHIER}.pris.{secrets.token_hex(6)}"
    try:
        os.rename(run / FICHIER, prise)  # atomique : un seul consommateur l'obtient ; un lien est renommé, pas suivi
    except FileNotFoundError:
        raise ErreurDevicelab("autorisation_absente") from None
    try:
        a = _lire(prise)
    finally:
        try:
            os.unlink(prise)
        except OSError:
            pass
    if a is None:
        raise ErreurDevicelab("autorisation_absente")
    if a.get("passage") != ident:
        raise ErreurDevicelab("autorisation_autre_passage")
    if expiree(a, maintenant):
        raise ErreurDevicelab("autorisation_expiree")
    _verifier(a.get("passage"), a.get("destination"))
    return {"passage": a["passage"], "destination": a["destination"], "pose_a": a["pose_a"]}
