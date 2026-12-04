# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: Premier Pas — les profils de services OFFERTS à l'étape « Services » (#4316)

Une seule fonction pour le kiosque/la page (/choix) et la console : mêmes profils, même ordre, même défaut.

- LIBELLÉS : ceux des profils livrés (`label` de /usr/share/secubox/profiles/<id>.toml, paquet secubox-profiles) ; jamais
  recopiés ici. Les identifiants (`id` = nom du fichier) ne changent jamais.
- ORDRE : déterministe, pas alphabétique. Profils généraux du plus léger au plus complet, puis « Usages particuliers ».
  Un profil livré inconnu d'ici va à la fin des usages particuliers, par nom : il reste proposé.
- « GARDER LES MODULES ACTUELS » n'est offert QUE sur une box déjà configurée (réinstallation de paquets, assistant
  rejoué) : profil actif enregistré par secubox-profilectl (/etc/secubox/profiles/active), ou administrateur déjà en
  service (en_service.box_en_service). Il porte alors le nombre réel de services SecuBox activés, et il est présélectionné.
  Sur une box neuve il est absent : « Lite » est présélectionné, « Minimal » si la mémoire est petite (< SEUIL_MEMOIRE_MO).
"""
from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import en_service as E
from . import profil as P

GENERAUX = ("secure-gateway", "minimal", "mobile", "lite", "full")
PARTICULIERS = ("distante", "isp", "media-lab")
GROUPE_GENERAL = "general"
GROUPE_PARTICULIER = "particulier"
LIBELLES_GROUPES = {GROUPE_GENERAL: "Profils généraux", GROUPE_PARTICULIER: "Usages particuliers"}

DEFAUT = "lite"
DEFAUT_PETITE_BOX = "minimal"
# Le profil minimal est taillé pour une box de 1 Go (commentaire de minimal.toml). Une carte de 1 Go annonce ~ 900-980 Mo
# de MemTotal, une de 2 Go ~ 1,8-1,9 Go : le seuil passe entre les deux.
SEUIL_MEMOIRE_MO = 1536


def _actif() -> Path:
    return Path(os.environ.get("SECUBOX_PROFIL_ACTIF", "/etc/secubox/profiles/active"))


def _wants() -> Path:
    return Path(os.environ.get("SECUBOX_UNITES_ACTIVEES", "/etc/systemd/system/multi-user.target.wants"))


def _meminfo() -> Path:
    return Path(os.environ.get("SECUBOX_MEMINFO", "/proc/meminfo"))


def profil_actif() -> Optional[str]:
    """Nom écrit par `secubox-profilectl apply` ; None s'il manque, est vide ou n'est pas un nom de profil."""
    try:
        if _actif().is_symlink():
            return None
        nom = _actif().read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return nom if nom and all(c.isalnum() or c == "-" for c in nom) and len(nom) <= 64 else None


def modules_actives() -> int:
    """Services SecuBox réellement activés au démarrage (liens secubox-*.service de multi-user.target.wants)."""
    try:
        return sum(1 for p in _wants().iterdir() if p.name.startswith("secubox-") and p.name.endswith(".service"))
    except OSError:
        return 0


def memoire_mo() -> Optional[int]:
    try:
        for ligne in _meminfo().read_text().splitlines():
            if ligne.startswith("MemTotal:"):
                return int(ligne.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def deja_configuree(en_service: Callable[[], bool] = E.box_en_service) -> bool:
    if profil_actif():
        return True
    try:
        return bool(en_service())
    except Exception:  # noqa: BLE001 — un users.json illisible ne fait pas d'une box neuve une box configurée
        return False


def _rang(ident: str) -> tuple:
    if ident in GENERAUX:
        return (0, GENERAUX.index(ident), ident)
    if ident in PARTICULIERS:
        return (1, PARTICULIERS.index(ident), ident)
    return (1, len(PARTICULIERS), ident)


def profils_livres(dossier: Optional[Path] = None) -> List[Dict[str, Any]]:
    d = dossier or P.PROFILS_DIR
    out = []
    for p in d.glob("*.toml") if d.is_dir() else []:
        try:
            doc = tomllib.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({"id": p.stem, "libelle": str(doc.get("label") or p.stem), "modules": len(doc.get("on", [])),
                    "groupe": GROUPE_GENERAL if p.stem in GENERAUX else GROUPE_PARTICULIER})
    return sorted(out, key=lambda x: _rang(x["id"]))


def offre(dossier: Optional[Path] = None, en_service: Callable[[], bool] = E.box_en_service) -> Dict[str, Any]:
    """{"profils": [...], "propose": id présélectionné, "deja_configuree": bool, "profil_actif": nom|None}."""
    profils = profils_livres(dossier)
    actif = profil_actif()
    deja = deja_configuree(en_service)
    if deja or not profils:
        noms = {p["id"]: p["libelle"].split(" — ")[0] for p in profils}
        libelle = P.GARDER_LIBELLE + (f" (profil {noms.get(actif, actif)})" if actif else "")
        profils.insert(0, {"id": P.GARDER, "libelle": libelle, "modules": modules_actives(), "groupe": GROUPE_GENERAL})
        propose = P.GARDER
    else:
        ids = {p["id"] for p in profils}
        mem = memoire_mo()
        propose = DEFAUT_PETITE_BOX if mem is not None and mem < SEUIL_MEMOIRE_MO and DEFAUT_PETITE_BOX in ids else DEFAUT
        if propose not in ids:
            propose = profils[0]["id"] if profils else P.GARDER
    return {"profils": profils, "propose": propose, "deja_configuree": deja, "profil_actif": actif}
