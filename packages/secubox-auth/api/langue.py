# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Langue de l'interface mémorisée dans le profil de l'utilisateur connecté (#4337, bêta 3).

Un fichier JSON plat `{compte: code}` à côté des sessions (/var/lib/secubox/auth/langues.json) : il n'entre pas dans le
registre des comptes (users.json, moteur de secubox-users), qu'une préférence d'affichage n'a pas à réécrire.
  - Liste blanche stricte des six codes ; toute autre valeur est refusée (jamais normalisée côté serveur).
  - Écriture sous verrou (deux processus servent auth : sa socket et l'agrégateur), fichier temporaire puis
    renommage atomique, mode 0640 ; un fichier illisible repart vide sans jamais lever.
  - Chaque changement : une ligne JSON en ajout seul dans /var/log/secubox/audit.log.

Langue PAR DÉFAUT de la box (#4386) : configuration de la box, /etc/secubox/langue/defaut.toml (`defaut = "en-US"`),
répertoire secubox:secubox 0750 posé par le postinst (/etc/secubox est root 0755 : le renommage atomique exige un
répertoire inscriptible). Absente ou illisible : aucune (le navigateur décide). Écrite par l'administrateur seul.
Préférence d'affichage, pas une décision de sécurité : renommage atomique sans double tampon 4R ; le dernier écrivain gagne.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

LANGUES = ("fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT")
_COMPTE = re.compile(r"^[A-Za-z0-9._@:+-]{1,128}$")
MAX_COMPTES = 10000


class RegistrePlein(ValueError):
    """Plus de MAX_COMPTES entrées : refus d'un nouveau compte (jamais d'éviction silencieuse)."""


def _fichier() -> Path:
    base = Path(os.environ.get("SECUBOX_AUTH_DATA_DIR", "/var/lib/secubox/auth"))
    return Path(os.environ.get("SECUBOX_AUTH_LANGUES", str(base / "langues.json")))


def _audit_path() -> Path:
    return Path(os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log"))


def _fichier_defaut() -> Path:
    return Path(os.environ.get("SECUBOX_LANGUE_DEFAUT", "/etc/secubox/langue/defaut.toml"))


def lire_defaut() -> Optional[str]:
    """Langue par défaut de la box, ou None (absente, illisible, hors liste blanche). Ne lève jamais."""
    try:
        import tomllib
        with open(_fichier_defaut(), "rb") as f:
            d = tomllib.load(f)
    except (OSError, ValueError):
        return None
    v = d.get("defaut") if isinstance(d, dict) else None
    return v if v in LANGUES else None


def ecrire_defaut(langue: Optional[str]) -> None:
    """Écrit (ou efface avec None) la langue par défaut : liste blanche, fichier temporaire puis renommage atomique."""
    if langue is not None and langue not in LANGUES:
        raise ValueError("langue hors liste")
    p = _fichier_defaut()
    if langue is None:
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        return
    texte = ("# Langue par défaut de l'interface SecuBox (#4386). Écrite par la page Système, ne pas éditer à la main.\n"
             f'defaut = "{langue}"\n')
    fd, tmp = tempfile.mkstemp(prefix=".defaut.", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def compte_valide(compte: object) -> bool:
    return isinstance(compte, str) and bool(_COMPTE.match(compte))


def _lire(p: Path) -> dict:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items() if compte_valide(k) and v in LANGUES}


def lire(compte: str) -> Optional[str]:
    if not compte_valide(compte):
        return None
    return _lire(_fichier()).get(compte)


def ecrire(compte: str, langue: str) -> Optional[str]:
    """Écrit la langue du compte ; rend l'ancienne valeur. ValueError si compte ou langue hors liste blanche."""
    if not compte_valide(compte):
        raise ValueError("compte invalide")
    if langue not in LANGUES:
        raise ValueError("langue hors liste")
    p = _fichier()
    p.parent.mkdir(parents=True, exist_ok=True)
    verrou = os.open(str(p) + ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        d = _lire(p)
        avant = d.get(compte)
        if avant == langue:
            return avant
        if avant is None and len(d) >= MAX_COMPTES:
            raise RegistrePlein("registre plein")
        d[compte] = langue
        fd, tmp = tempfile.mkstemp(prefix=".langues.", dir=str(p.parent))
        try:
            os.fchmod(fd, 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(d, f, ensure_ascii=True, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return avant
    finally:
        os.close(verrou)


def auditer(compte: str, avant: Optional[str], apres: Optional[str], ip: str = "",
            evenement: str = "langue_changee") -> None:
    """Ligne JSON en ajout seul dans audit.log. Lève OSError : l'appelant décide."""
    entree = {"ts": datetime.now(timezone.utc).isoformat(), "module": "auth", "evenement": evenement,
              "compte": compte, "avant": avant, "apres": apres}
    if ip:
        entree["ip"] = ip
    donnees = (json.dumps(entree, ensure_ascii=True) + "\n").encode()
    fd = os.open(_audit_path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, donnees)
    finally:
        os.close(fd)
