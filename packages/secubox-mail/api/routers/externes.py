# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Boîtes externes filtrées OVH / Gmail / IMAP (#4729).

L'API valide puis délègue à `mailctl externes …` (validation refaite, postfix check, configtest, retour arrière, audit).
Le mot de passe distant part sur l'ENTRÉE STANDARD de mailctl, jamais en argument ni dans l'environnement.
Profils : lecture (`require_lecture`) ; tout le reste : administrateur (`require_jwt`).
"""
from __future__ import annotations

import asyncio
import json
import re
import subprocess
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field
from secubox_core.auth import require_jwt, require_lecture

router = APIRouter(tags=["externes"])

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
    envoyes: bool = False


def _mailctl(args: list, entree: Optional[dict] = None, timeout: int = 180) -> dict:
    try:
        r = subprocess.run([MAILCTL, "externes", *args], input=json.dumps(entree) if entree is not None else None,
                           capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HTTPException(502, f"mailctl externes indisponible ({exc.__class__.__name__})") from exc
    try:
        d = json.loads((r.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        d = {}
    if r.returncode != 0 or not isinstance(d, dict) or d.get("error"):
        code = 400 if r.returncode == 2 else 502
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
    """Boîtes externes : dernier relevé, couleurs sur 30 jours, erreurs, attente après échec — jamais un mot de passe."""
    return await asyncio.to_thread(_mailctl, ["list"], None, 30)


@router.post("/externes", dependencies=[Depends(require_jwt)])
async def externes_ajout(req: ExterneCreate):
    if req.profil not in PROFILS:
        raise HTTPException(400, "profil inconnu")
    corps = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    corps["local_user"] = _boite(corps["local_user"])
    return await asyncio.to_thread(_mailctl, ["add"], corps)


@router.delete("/externes/{local_user}", dependencies=[Depends(require_jwt)])
async def externes_retrait(local_user: str):
    return await asyncio.to_thread(_mailctl, ["del", _boite(local_user)])


@router.post("/externes/{local_user}/convertir", dependencies=[Depends(require_jwt)])
async def externes_convertir(local_user: str):
    """Rapatriement #3033 -> mode filtré (rspamd + Sieve). La réception seule change ; l'envoi reste à déclarer."""
    return await asyncio.to_thread(_mailctl, ["convertir", _boite(local_user)])


@router.post("/externes/{local_user}/run", dependencies=[Depends(require_jwt)])
async def externes_lancer(local_user: str, background_tasks: BackgroundTasks):
    lu = _boite(local_user)

    def do():
        subprocess.run([MAILCTL, "externes", "run", lu, "--forcer"], capture_output=True, text=True, timeout=1900, check=False)
    background_tasks.add_task(do)
    return {"success": True, "message": "Relève lancée ; l'état se lit dans la liste"}
