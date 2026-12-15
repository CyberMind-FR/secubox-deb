# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Boîtes externes filtrées OVH / Gmail / IMAP (#4729) : filtrage sur place chez le fournisseur, à la demande.

L'API valide puis délègue à `mailctl externes …` (validation refaite, postfix check, configtest, retour arrière, audit).
Le mot de passe distant part sur l'ENTRÉE STANDARD de mailctl, jamais en argument ni dans l'environnement.
Profils : lecture (`require_lecture`) ; tout le reste : administrateur (`require_jwt`).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field
from secubox_core.auth import require_jwt, require_lecture

router = APIRouter(tags=["externes"])
logger = logging.getLogger("secubox.mail.externes")

MAILCTL = "/usr/sbin/mailctl"
_ADRESSE = re.compile(r"^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")
PROFILS = ("ovh", "gmail", "imap")


class ExterneCreate(BaseModel):
    local_user: str = Field(..., max_length=254)
    profil: str = "imap"
    user: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=512)
    adresse: Optional[str] = Field(None, max_length=254)
    host: Optional[str] = Field(None, max_length=253)
    port: Optional[int] = Field(None, ge=1, le=65535)
    smtp_host: Optional[str] = Field(None, max_length=253)
    smtp_port: Optional[int] = Field(None, ge=1, le=65535)
    envoi: bool = True
    deplacer: bool = False          # observation par défaut : mots-clés seulement
    remplacer: bool = False


def _acteur(qui) -> str:
    return str((qui or {}).get("sub") or (qui or {}).get("username") or "")[:64] if isinstance(qui, dict) else ""


def _mailctl(args: list, entree: Optional[dict] = None, timeout: int = 180, acteur: str = "") -> dict:
    # SBX_ACTEUR : identité du jeton vérifié, pour l'audit (jamais tirée du corps de la requête).
    env = {**os.environ, "SBX_ACTEUR": acteur} if acteur else None
    try:
        r = subprocess.run([MAILCTL, "externes", *args], input=json.dumps(entree) if entree is not None else None,
                           capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HTTPException(502, f"mailctl externes indisponible ({exc.__class__.__name__})") from exc
    try:
        d = json.loads((r.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        d = {}
    if r.returncode == 3 and isinstance(d, dict) and not d.get("error"):
        return d | {"avertissement": "enregistré, mais la pose Postfix/rspamd/webmail a été défaite : envoi non posé"}
    if r.returncode != 0 or not isinstance(d, dict) or d.get("error"):
        code = {2: 400, 4: 409}.get(r.returncode, 502)
        raise HTTPException(code, str(d.get("error") if isinstance(d, dict) else "")[:300] or "mailctl externes en échec")
    return d


def _boite(v: str) -> str:
    v = (v or "").strip().lower()
    if not _ADRESSE.match(v):
        raise HTTPException(400, "adresse locale invalide")
    return v


@router.get("/externes/profils", dependencies=[Depends(require_lecture)])
async def externes_profils():
    return await asyncio.to_thread(_mailctl, ["profils"], None, 20)


@router.get("/externes", dependencies=[Depends(require_jwt)])
async def externes_liste():
    """Boîtes externes : dernier filtrage, couleurs sur 30 jours, erreurs, attente après échec — jamais un mot de passe."""
    return await asyncio.to_thread(_mailctl, ["list"], None, 30)


@router.post("/externes", dependencies=[Depends(require_jwt)])
async def externes_ajout(req: ExterneCreate, qui: dict = Depends(require_jwt)):
    if req.profil not in PROFILS:
        raise HTTPException(400, "profil inconnu")
    corps = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    corps["local_user"] = _boite(corps["local_user"])
    return await asyncio.to_thread(_mailctl, ["add"], corps, 180, _acteur(qui))


@router.delete("/externes/{local_user}", dependencies=[Depends(require_jwt)])
async def externes_retrait(local_user: str, qui: dict = Depends(require_jwt)):
    return await asyncio.to_thread(_mailctl, ["del", _boite(local_user)], None, 180, _acteur(qui))


class Deplacer(BaseModel):
    actif: bool


@router.post("/externes/{local_user}/deplacer", dependencies=[Depends(require_jwt)])
async def externes_deplacer(local_user: str, req: Deplacer, qui: dict = Depends(require_jwt)):
    """Observation (mots-clés seulement) ou application des déplacements chez le fournisseur."""
    return await asyncio.to_thread(_mailctl, ["deplacer", _boite(local_user), "on" if req.actif else "off"], None, 30,
                                   _acteur(qui))


class Filtrer(BaseModel):
    forcer: bool = False            # passer outre l'attente après échecs d'authentification : geste explicite seulement


@router.post("/externes/{local_user}/filtrer", dependencies=[Depends(require_jwt)])
async def externes_filtrer(local_user: str, background_tasks: BackgroundTasks, req: Optional[Filtrer] = None,
                           qui: dict = Depends(require_jwt)):
    lu = _boite(local_user)
    forcer = bool(req and req.forcer)
    etat = await asyncio.to_thread(_mailctl, ["etat", lu], None, 20)
    if etat.get("en_cours"):
        raise HTTPException(409, "filtrage déjà en cours")
    if etat.get("attente") and not forcer:
        # Attente après échecs d'authentification : réessayer trop tôt peut faire verrouiller le compte chez le fournisseur.
        raise HTTPException(429, {"erreur": "attente_authentification", "prochain_essai": etat.get("prochain_essai")})
    env = {**os.environ, "SBX_ACTEUR": _acteur(qui)}
    args = [MAILCTL, "externes", "run", lu] + (["--forcer"] if forcer else [])

    # Geste MANUEL (aucune minuterie) : filtrage des seuls nouveaux messages de la boîte distante, appliqué chez le
    # fournisseur. Tâche de fond : le passage peut durer (plafond 600 s) ; le résultat se lit dans la liste.
    def do():
        try:
            subprocess.run(args, capture_output=True, text=True, timeout=1000,
                           check=False, env=env)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("externes : filtrage de %s non lancé (%s)", lu, exc.__class__.__name__)
    background_tasks.add_task(do)
    return {"success": True, "message": "Filtrage lancé ; le résultat se lit dans la liste"}
