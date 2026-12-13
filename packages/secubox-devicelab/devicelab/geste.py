# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Gestes d'administrateur pendant un passage C2 (#4650, tâche 12) : fichiers d'échange entre l'API et le passage.

L'API (utilisateur secubox-devicelab, sans sudo : NoNewPrivileges) ne lance rien et n'appelle jamais le ctl root ;
elle dépose de petits fichiers JSON dans le répertoire d'exécution de DeviceLab, que le PASSAGE (même utilisateur,
lui seul autorisé à appeler `sudo secubox-devicelabctl`) relève, revalide et audite.

- `c2-suivi.json` : passage C2 demandé (identifiant, mode, date, destination en clair pour l'administrateur) ; sert
  à l'état du bouton « Relais C2 ». Remplacé à chaque nouvel armement.
- `c2-geste.json` : UNE commande émulée (mode 3) en attente, création exclusive (un second geste ⇒ 409), liée à
  l'identifiant du passage, expirée après GESTE_EXPIRATION, consommée une fois (renommage atomique puis lecture).
  Paramètres fermés {cible, port, duree} ; tout le reste est refusé (le passage revalide encore, ctl audite).
- `c2-coupe.json` : geste « couper » lié à un passage ; le passage désarme (audit root) et ne réarme jamais.
- `c2-fin.json` : écrit par le passage refusé ou en erreur (code fermé), pour l'état « terminé ».

Tous les fichiers : lus O_NOFOLLOW, bornés, jamais suivis s'ils sont des liens ; écrits par temporaire au nom
imprévisible (O_EXCL) puis lien/renommage atomique.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import time
from pathlib import Path

MOTIF_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")  # = clone.MOTIF_ID ; sans import de clone (le consommateur root
# importe ce module sans la bibliothèque sas_banc)

SUIVI = "c2-suivi.json"
GESTE = "c2-geste.json"
COUPE = "c2-coupe.json"
FIN = "c2-fin.json"
GESTE_EXPIRATION = 60   # s : un geste non relevé en une minute ne vaut plus rien
TAILLE_MAX = 2048
PAS = 0.2               # s entre deux relevés du guichet
MODES = ("capture", "rejeu", "emule", "detonation")
PARAMS = ("cible", "port", "duree")
_ID_COMMANDE = re.compile(r"[a-z0-9_]{1,32}")
_CODE = re.compile(r"[a-z0-9_]{1,40}")
_LIRE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def lire(chemin: Path) -> dict | None:
    """JSON borné d'un fichier régulier (jamais un lien) ; None si absent, illisible ou douteux."""
    try:
        fd = os.open(chemin, _LIRE)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        brut = os.read(fd, TAILLE_MAX + 1)
    finally:
        os.close(fd)
    if len(brut) > TAILLE_MAX:
        return None
    try:
        d = json.loads(brut)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _publier(run: Path, nom: str, obj: dict, exclusif: bool) -> None:
    """Temporaire O_EXCL (0640, fsync) puis `link` (exclusif : échoue si la cible existe → FileExistsError) ou
    `replace` (un lien en place est remplacé, jamais suivi)."""
    run = Path(run)
    tmp = run / f".{nom}.{secrets.token_hex(6)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(obj, ensure_ascii=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if exclusif:
            os.link(tmp, run / nom)
        else:
            os.replace(tmp, run / nom)
            tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def retirer(run: Path, nom: str) -> None:
    try:
        os.unlink(Path(run) / nom)
    except FileNotFoundError:
        pass


# ---------- suivi (état du bouton) ----------

def poser_suivi(run: Path, ident: str, mode: str, destination: str | None, acteur: str,
                maintenant: float | None = None) -> None:
    if not MOTIF_ID.fullmatch(ident) or mode not in MODES:
        raise ValueError("suivi invalide")
    _publier(run, SUIVI, {"passage": ident, "mode": mode, "destination": destination, "acteur": acteur,
                          "pose_a": int(time.time() if maintenant is None else maintenant)}, exclusif=False)
    retirer(run, FIN)
    retirer(run, COUPE)


def lire_suivi(run: Path) -> dict | None:
    s = lire(Path(run) / SUIVI)
    if not s or not isinstance(s.get("passage"), str) or not MOTIF_ID.fullmatch(s["passage"]) \
            or s.get("mode") not in MODES or type(s.get("pose_a")) is not int:
        return None
    return s


# ---------- geste d'émulation (mode 3) ----------

def deposer_geste(run: Path, ident: str, commande_id: str, params: dict, maintenant: float | None = None) -> None:
    """Un seul geste en attente : FileExistsError si un autre attend (l'API répond 409)."""
    if not MOTIF_ID.fullmatch(ident) or not _ID_COMMANDE.fullmatch(commande_id) or not isinstance(params, dict) \
            or any(k not in PARAMS for k in params):
        raise ValueError("geste invalide")
    ancien = lire(Path(run) / GESTE)
    t = time.time() if maintenant is None else maintenant
    if ancien is not None and type(ancien.get("pose_a")) is int and t - ancien["pose_a"] >= GESTE_EXPIRATION:
        retirer(run, GESTE)  # expiré, jamais relevé : remplacé
    _publier(run, GESTE, {"passage": ident, "commande_id": commande_id, "params": params, "pose_a": int(t)},
             exclusif=True)


def prendre_geste(run: Path, ident: str, maintenant: float | None = None):
    """(commande_id, params) du geste en attente POUR `ident`, consommé une fois ; None sinon. Un geste d'un autre
    passage, expiré ou mal formé est retiré sans être rendu."""
    run = Path(run)
    prise = run / f".{GESTE}.pris.{secrets.token_hex(6)}"
    try:
        os.rename(run / GESTE, prise)  # atomique : un lien est renommé, jamais suivi
    except FileNotFoundError:
        return None
    try:
        g = lire(prise)
    finally:
        try:
            os.unlink(prise)
        except OSError:
            pass
    t = time.time() if maintenant is None else maintenant
    if not g or g.get("passage") != ident or type(g.get("pose_a")) is not int \
            or not (g["pose_a"] <= t + 5 and t - g["pose_a"] < GESTE_EXPIRATION):
        return None
    cid, params = g.get("commande_id"), g.get("params")
    if not isinstance(cid, str) or not _ID_COMMANDE.fullmatch(cid) or not isinstance(params, dict) \
            or any(k not in PARAMS for k in params):
        return None
    return cid, dict(params)


# ---------- coupure ----------

def deposer_coupe(run: Path, ident: str) -> None:
    if not MOTIF_ID.fullmatch(ident):
        raise ValueError("passage invalide")
    _publier(run, COUPE, {"passage": ident, "pose_a": int(time.time())}, exclusif=False)


def coupe(run: Path, ident: str) -> bool:
    c = lire(Path(run) / COUPE)
    return bool(c) and c.get("passage") == ident


def guichet(run: Path, ident: str, fin: str = "fin"):
    """`gestes(delai)` de passage.passer_emule : relève un geste pour `ident` pendant au plus `delai` secondes ;
    rend `fin` si le passage a été coupé, None si rien n'est venu."""
    def gestes(delai: float):
        echeance = time.monotonic() + max(0.0, float(delai))
        while True:
            if coupe(run, ident):
                return fin
            g = prendre_geste(run, ident)
            if g is not None:
                return g
            reste = echeance - time.monotonic()
            if reste <= 0:
                return None
            time.sleep(min(PAS, reste))
    return gestes


# ---------- fin (refus ou erreur d'un passage C2) ----------

def ecrire_fin(run: Path, ident: str, erreur: str) -> None:
    if not MOTIF_ID.fullmatch(ident):
        return
    code = erreur if isinstance(erreur, str) and _CODE.fullmatch(erreur) else "autre"
    _publier(run, FIN, {"passage": ident, "erreur": code, "fin_a": int(time.time())}, exclusif=False)


def lire_fin(run: Path, ident: str) -> dict | None:
    f = lire(Path(run) / FIN)
    return f if f and f.get("passage") == ident else None
