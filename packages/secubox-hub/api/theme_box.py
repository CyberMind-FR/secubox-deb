# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Thème par défaut de la webui, par box (#4743).

`/etc/secubox/webui.toml` :

    [webui]
    theme_defaut = "aurora"   # ou "borealis"

Absent, illisible ou valeur inconnue : « aurora ». Le choix de l'usager (localStorage `sbx_theme`) prime toujours ;
ce réglage ne sert qu'à qui n'a rien choisi. Écriture : contenu validé → tampon unique (mkstemp) → fsync → rename
atomique, ancienne version en `.prev`, audit écrit AVANT la bascule. Aucun lien symbolique suivi (la CLI tourne en root
dans /etc/secubox, inscriptible par le compte du service).
"""
from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("secubox.hub.theme")

THEMES = ("aurora", "borealis")
DEFAUT = "aurora"


def chemin_conf() -> Path:
    return Path(os.environ.get("SECUBOX_WEBUI_TOML", "/etc/secubox/webui.toml"))


def chemin_audit() -> Path:
    return Path(os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log"))


def _lire_regulier(p: Path) -> bytes:
    """Lit un fichier régulier SANS suivre de lien (O_NOFOLLOW). FileNotFoundError si absent ; OSError si lien ou autre type."""
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{p} n'est pas un fichier régulier")
        morceaux = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                return b"".join(morceaux)
            morceaux.append(b)
    finally:
        os.close(fd)


def _valeur(donnees: bytes) -> str:
    try:
        d = tomllib.loads(donnees.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return DEFAUT
    w = d.get("webui")
    t = w.get("theme_defaut") if isinstance(w, dict) else None
    return t if t in THEMES else DEFAUT


def lire_defaut(chemin: Path | None = None) -> str:
    try:
        return _valeur(_lire_regulier(chemin or chemin_conf()))
    except OSError:
        return DEFAUT


def _fsync_dossier(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _ecrire_atomique(p: Path, donnees: bytes) -> None:
    """Tampon UNIQUE (mkstemp : O_CREAT|O_EXCL, aucun lien suivi) dans le même dossier, droits posés sur le descripteur,
    fsync, puis rename atomique et fsync du dossier. Un lien posé à la place de `p` est remplacé, jamais suivi."""
    fd, tampon = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tampon")
    try:
        os.fchmod(fd, 0o644)
        vue = memoryview(donnees)
        while vue:
            vue = vue[os.write(fd, vue):]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tampon, p)
        tampon = None
        _fsync_dossier(p.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tampon:
            try:
                os.unlink(tampon)
            except OSError:
                pass


def _auditer(evenement: str, **champs) -> None:
    entree = {"ts": datetime.now(timezone.utc).isoformat(), "module": "hub", "evenement": evenement}
    entree.update(champs)
    fd = os.open(chemin_audit(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, (json.dumps(entree, ensure_ascii=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def ecrire_defaut(theme: str, auteur: str, chemin: Path | None = None) -> dict:
    """Pose le thème par défaut de la box. ValueError si le thème est inconnu ; OSError si l'écriture échoue ou si le
    réglage en place n'est pas un fichier régulier (lien symbolique : refus, cible intacte).

    Ordre : valider → lire l'ancien sans suivre de lien → copie .prev (atomique ; échec journalisé, non bloquant) →
    audit → bascule atomique. Un audit impossible empêche la bascule : aucune décision non auditée."""
    if theme not in THEMES:
        raise ValueError("thème inconnu")
    p = chemin or chemin_conf()
    contenu = (
        "# SecuBox — webui : thème par défaut de cette box (#4743). Le choix de chaque navigateur prime.\n"
        "# Valeurs : \"aurora\" (sombre, défaut) ou \"borealis\" (clair).\n"
        "[webui]\n"
        f"theme_defaut = \"{theme}\"\n"
    ).encode()
    if _valeur(contenu) != theme:
        raise OSError("contenu invalide, rien n'est changé")
    try:
        ancien = _lire_regulier(p)
    except FileNotFoundError:
        ancien = None
    avant = _valeur(ancien) if ancien is not None else DEFAUT
    if ancien is not None:
        try:
            _ecrire_atomique(p.with_name(p.name + ".prev"), ancien)
        except OSError as e:
            log.warning("theme_defaut : copie de retour arrière impossible : %s", e)
    _auditer("webui_theme_defaut", avant=avant, apres=theme, auteur=auteur)
    try:
        _ecrire_atomique(p, contenu)
    except OSError as e:
        try:
            _auditer("webui_theme_defaut_echec", avant=avant, apres=theme, auteur=auteur, motif=type(e).__name__)
        except OSError:
            pass
        raise
    return {"theme_defaut": theme, "avant": avant}
