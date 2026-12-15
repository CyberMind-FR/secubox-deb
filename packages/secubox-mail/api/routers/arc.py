# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Messagerie arc-en-ciel, lot 2 (#4722) : Sieve à deux niveaux, calibrage, page « Mon courrier ».

L'API valide puis délègue à `mailctl arc …` / `mailctl couleurs …` (validation refaite là-bas, sievec, retour
arrière, audit). Lectures GET, gestes POST.

- Administrateur (`require_jwt`) : politique par couleur, état du calibrage et gel, aperçu des règles par boîte.
- Usager (`require_personne`) : SES règles seulement. La boîte vient de la session — le compte « email » lié à la
  personne (secubox_core.capacites.compte_lie, le même lien que l'ouverture sans mot de passe du webmail, #1562) —
  jamais d'un paramètre. Personne sans boîte liée : 403.
"""
from __future__ import annotations

import asyncio
import os
import json
import subprocess
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from secubox_core.auth import require_jwt, require_personne

router = APIRouter(tags=["couleurs"])

MAILCTL = "/usr/sbin/mailctl"
POLITIQUE_ACTIONS = {"rouge": ("indesirables", "quarantaine", "aucun"), "orange": ("aucun", "a_verifier", "indesirables")}


def _mailctl(args: list[str], entree: Optional[dict] = None, acteur: str = "", timeout: int = 120) -> dict:
    env = None
    if acteur:
        env = {**os.environ, "SBX_ACTEUR": acteur[:64]}
    try:
        r = subprocess.run([MAILCTL, *args], input=json.dumps(entree) if entree is not None else None,
                           capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="mailctl : délai dépassé")
    if r.returncode == 1:
        raise HTTPException(status_code=422, detail=(r.stderr.strip().splitlines() or ["refusé"])[-1][:300])
    if r.returncode != 0:
        raise HTTPException(status_code=502, detail=(r.stderr.strip().splitlines() or ["échec"])[-1][:300])
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise HTTPException(status_code=502, detail="réponse de mailctl illisible")


async def _ctl(*a, **kw) -> dict:
    return await asyncio.to_thread(_mailctl, *a, **kw)


def boite_de_session(qui: dict) -> str:
    try:
        from secubox_core import capacites
        boite = capacites.compte_lie(qui, "email")
    except Exception:  # noqa: BLE001 — base des personnes illisible : pas de boîte
        boite = None
    if not boite or "@" not in boite:
        raise HTTPException(status_code=403, detail="aucune boîte mail liée à cette session")
    return boite.strip().lower()


# ─── Administrateur ───────────────────────────────────────────────────────────
class Politique(BaseModel):
    rouge: str
    orange: str


@router.get("/couleurs/politique", dependencies=[Depends(require_jwt)])
async def lire_politique():
    return await _ctl(["arc", "politique"])


@router.post("/couleurs/politique")
async def ecrire_politique(p: Politique, qui: dict = Depends(require_jwt)):
    for c, v in (("rouge", p.rouge), ("orange", p.orange)):
        if v not in POLITIQUE_ACTIONS[c]:
            raise HTTPException(status_code=422, detail=f"{c} : valeur refusée")
    # violet n'est pas réglable : toujours quarantaine (le ctl le refuserait de toute façon)
    return await _ctl(["arc", "politique-ecrire"], {"violet": "quarantaine", "rouge": p.rouge, "orange": p.orange},
                      acteur=str(qui.get("sub", "")), timeout=180)


@router.get("/couleurs/regles", dependencies=[Depends(require_jwt)])
async def apercu_regles():
    return await _ctl(["arc", "apercu"])


@router.get("/couleurs/calibrage", dependencies=[Depends(require_jwt)])
async def calibrage_etat():
    return await _ctl(["couleurs", "calibrage-etat"])


class Gel(BaseModel):
    gel: bool


@router.post("/couleurs/calibrage/gel")
async def calibrage_gel(g: Gel, qui: dict = Depends(require_jwt)):
    return await _ctl(["couleurs", "gel", "on" if g.gel else "off"], acteur=str(qui.get("sub", "")))


@router.get("/couleurs/clamav", dependencies=[Depends(require_jwt)])
async def clamav_etat():
    """Lot 3a : état mis en cache par la minuterie secubox-mail-clamav (clamd, base SBX, RSS, collecte labo)."""
    return await _ctl(["clamav", "etat"], timeout=30)


# ─── Usager : « Mon courrier » ────────────────────────────────────────────────
class Regles(BaseModel):
    a_verifier: bool = False
    factures: bool = False
    alerte_paiement: bool = False
    renvoi_vert: bool = False
    promotions: bool = False
    renvoi_adresse: str = Field(default="", max_length=254)


@router.get("/mon-courrier")
async def mon_courrier(qui: dict = Depends(require_personne)):
    boite = boite_de_session(qui)
    return await _ctl(["arc", "regles", boite])


@router.post("/mon-courrier/regles")
async def mon_courrier_regles(r: Regles, qui: dict = Depends(require_personne)):
    boite = boite_de_session(qui)
    if r.renvoi_vert and not r.renvoi_adresse.strip():
        raise HTTPException(status_code=422, detail="renvoi : adresse attendue")
    return await _ctl(["arc", "regles-ecrire", boite], r.model_dump(), acteur=str(qui.get("sub", "")), timeout=180)
