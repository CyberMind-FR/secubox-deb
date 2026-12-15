# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Thème par défaut de la webui, par box (#4743).

`/etc/secubox/webui.toml` :

    [webui]
    theme_defaut = "aurora"   # ou "borealis"

Absent, illisible ou valeur inconnue : « aurora ». Le choix de l'usager (localStorage `sbx_theme`) prime toujours ;
ce réglage ne sert qu'à qui n'a rien choisi. Écriture : tampon (fichier voisin) → relu et validé → rename atomique,
ancienne version gardée en `.prev` (retour arrière), une ligne JSON en ajout seul dans l'audit.
"""
from __future__ import annotations

import json
import os
import tomllib
from datetime import datetime, timezone
from pathlib import Path

THEMES = ("aurora", "borealis")
DEFAUT = "aurora"


def chemin_conf() -> Path:
    return Path(os.environ.get("SECUBOX_WEBUI_TOML", "/etc/secubox/webui.toml"))


def chemin_audit() -> Path:
    return Path(os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log"))


def lire_defaut(chemin: Path | None = None) -> str:
    p = chemin or chemin_conf()
    try:
        d = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return DEFAUT
    t = (d.get("webui") or {}).get("theme_defaut") if isinstance(d.get("webui"), dict) else None
    return t if t in THEMES else DEFAUT


def _auditer(evenement: str, **champs) -> None:
    entree = {"ts": datetime.now(timezone.utc).isoformat(), "module": "hub", "evenement": evenement}
    entree.update(champs)
    fd = os.open(chemin_audit(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, (json.dumps(entree, ensure_ascii=True) + "\n").encode())
    finally:
        os.close(fd)


def ecrire_defaut(theme: str, auteur: str, chemin: Path | None = None) -> dict:
    """Pose le thème par défaut de la box. ValueError si le thème est inconnu ; OSError si l'écriture échoue."""
    if theme not in THEMES:
        raise ValueError(f"thème inconnu : {theme!r} (attendu : {', '.join(THEMES)})")
    p = chemin or chemin_conf()
    avant = lire_defaut(p)
    contenu = (
        "# SecuBox — webui : thème par défaut de cette box (#4743). Le choix de chaque navigateur prime.\n"
        "# Valeurs : \"aurora\" (sombre, défaut) ou \"borealis\" (clair).\n"
        "[webui]\n"
        f"theme_defaut = \"{theme}\"\n"
    )
    tampon = p.with_name(p.name + ".tampon")
    tampon.write_text(contenu, encoding="utf-8")
    if lire_defaut(tampon) != theme:              # validation du tampon avant bascule
        tampon.unlink(missing_ok=True)
        raise OSError("tampon invalide, rien n'est changé")
    if p.exists():
        try:
            p.with_name(p.name + ".prev").write_bytes(p.read_bytes())
        except OSError:
            pass                                   # sans copie de retour arrière, l'ancienne valeur est dans l'audit
    os.chmod(tampon, 0o644)
    os.replace(tampon, p)
    _auditer("webui_theme_defaut", avant=avant, apres=theme, auteur=auteur)
    return {"theme_defaut": theme, "avant": avant}
