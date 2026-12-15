# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Boîtes externes filtrées OVH / Gmail / IMAP (#4729) : filtrage sur place chez le fournisseur, à la demande.

L'API valide puis délègue à `mailctl externes …` (validation refaite, postfix check, configtest, retour arrière, audit).
Le mot de passe distant part sur l'ENTRÉE STANDARD de mailctl, jamais en argument ni dans l'environnement.
Profils : lecture (`require_lecture`) ; /externes… : administrateur (`require_jwt`).

Libre-service (#4740) : /mon-courrier/externes… (`require_personne` + personne SBX OS réelle, `_personne`). La boîte
locale vient de la session (compte « email » lié, comme « Mon courrier ») et le propriétaire est le user_uuid de la
personne SBX OS, jamais le corps de la requête.
Une boîte d'autrui (ou inexistante) répond 404, jamais 403 : pas d'énumération. mailctl revérifie le propriétaire
(`--proprietaire`). Filtrage demandé par une personne : délai minimal par boîte en plus du verrou ; jamais « forcer ».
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
from secubox_core.auth import require_jwt, require_lecture, require_personne

from .arc import boite_de_session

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
        code = {2: 400, 4: 409, 5: 404, 6: 429}.get(r.returncode, 502)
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
    if etat.get("suspendu"):
        raise HTTPException(423, "boîte suspendue")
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


class Suspendre(BaseModel):
    actif: bool


@router.post("/externes/{local_user}/suspendre", dependencies=[Depends(require_jwt)])
async def externes_suspendre(local_user: str, req: Suspendre, qui: dict = Depends(require_jwt)):
    """#4740 : une boîte suspendue n'est plus filtrée, et son propriétaire ne peut pas la retirer pour la redéclarer."""
    return await asyncio.to_thread(_mailctl, ["suspendre", _boite(local_user), "on" if req.actif else "off"], None, 30,
                                   _acteur(qui))


# ─── Libre-service : « Mon courrier » (#4740) ────────────────────────────────
class MonExterne(BaseModel):
    """Pas de boîte locale, de propriétaire, de « remplacer » ni de « deplacer » : la session et le défaut décident."""
    profil: str = "imap"
    user: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=512)
    adresse: Optional[str] = Field(None, max_length=254)
    host: Optional[str] = Field(None, max_length=253)
    smtp_host: Optional[str] = Field(None, max_length=253)
    envoi: bool = True
    # Pas de port : IMAPS 993 et SMTP 465 imposés en libre-service (un port reçu dans le corps est ignoré).


def _personne(qui: dict) -> str:
    """Identifiant (user_uuid) de la PERSONNE SBX OS derrière la session — sbxusers, onglet « Personnes SBX OS ».
    Refusés (403) : porteur délégué (pilotage) ou à portée restreinte, compte système non rattaché à une personne,
    appareil `sbx-…` sans personne. Le propriétaire enregistré est ce user_uuid, jamais le corps de la requête."""
    from secubox_core import auth as _auth
    sub = str((qui or {}).get("sub") or "")
    if not sub or sub.startswith(_auth.PREFIXE_PILOTAGE) or _auth._is_scope_token(qui):
        raise HTTPException(403, "réservé aux personnes SBX OS")
    try:
        from secubox_core import capacites
        per = capacites.personne_du_porteur(qui)
    except Exception:  # noqa: BLE001 — base des personnes illisible : dans le doute, non
        per = None
    uid = str((per or {}).get("user_uuid") or "")
    if not uid:
        raise HTTPException(403, "réservé aux personnes SBX OS")
    return uid


def _preconfig_en_fond(background_tasks: BackgroundTasks) -> None:
    """Domaines autorisés d'ident_switch régénérés après déclaration ou retrait, en tâche de fond : un échec ne défait
    pas la déclaration ; il se lit dans `preconfig` de la liste (écrit par mailctl webmail-preconfig)."""
    def do():
        try:
            r = subprocess.run([MAILCTL, "webmail-preconfig"], capture_output=True, text=True, timeout=300, check=False)
            if r.returncode != 0:
                logger.warning("externes : préconfiguration ident_switch non posée (code %s)", r.returncode)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("externes : préconfiguration ident_switch non lancée (%s)", exc.__class__.__name__)
    background_tasks.add_task(do)


async def _mienne(adresse: str, personne: str) -> dict:
    """La boîte externe `adresse` de CETTE personne, sinon 404 (inexistante et étrangère se confondent)."""
    a = (adresse or "").strip().lower()
    liste = await asyncio.to_thread(_mailctl, ["list", "--proprietaire", personne], None, 30)
    for e in liste.get("externes") or []:
        if isinstance(e, dict) and e.get("adresse") == a and e.get("proprietaire") == personne:
            return e
    raise HTTPException(404, "boîte inconnue")


@router.get("/mon-courrier/externes")
async def mes_externes(qui: dict = Depends(require_personne)):
    p = _personne(qui)
    d = await asyncio.to_thread(_mailctl, ["list", "--proprietaire", p], None, 30)
    mes = [e for e in d.get("externes") or [] if isinstance(e, dict) and e.get("proprietaire") == p]
    return {"externes": mes, "count": len(mes), "profils": d.get("profils") or {},
            "max_par_personne": d.get("max_par_personne"), "preconfig": d.get("preconfig")}


@router.post("/mon-courrier/externes")
async def mes_externes_ajout(req: MonExterne, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    if req.profil not in PROFILS:
        raise HTTPException(400, "profil inconnu")
    corps = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    corps |= {"local_user": boite_de_session(qui), "deplacer": False, "remplacer": False, "port": 993, "smtp_port": 465}
    r = await asyncio.to_thread(_mailctl, ["add", "--proprietaire", p], corps, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r | {"preconfig": "en_cours"}


@router.delete("/mon-courrier/externes/{adresse}")
async def mes_externes_retrait(adresse: str, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(adresse, p)
    r = await asyncio.to_thread(_mailctl, ["del", _boite(e["local_user"]), "--proprietaire", p], None, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r | {"preconfig": "en_cours"}


@router.post("/mon-courrier/externes/{adresse}/deplacer")
async def mes_externes_deplacer(adresse: str, req: Deplacer, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(adresse, p)
    return await asyncio.to_thread(_mailctl, ["deplacer", _boite(e["local_user"]), "on" if req.actif else "off",
                                              "--proprietaire", p], None, 30, _acteur(qui))


@router.post("/mon-courrier/externes/{adresse}/filtrer")
async def mes_externes_filtrer(adresse: str, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(adresse, p)
    lu = _boite(e["local_user"])
    etat = await asyncio.to_thread(_mailctl, ["etat", lu, "--proprietaire", p], None, 20)
    if etat.get("suspendu"):
        raise HTTPException(423, "boîte suspendue par l'administrateur")
    if etat.get("en_cours"):
        raise HTTPException(409, "filtrage déjà en cours")
    if etat.get("trop_tot"):
        raise HTTPException(429, {"erreur": "trop_tot", "delai_s": etat.get("delai_s")})
    if etat.get("attente"):
        # Jamais « forcer » en libre-service : réessayer trop tôt peut faire verrouiller le compte chez le fournisseur.
        raise HTTPException(429, {"erreur": "attente_authentification", "prochain_essai": etat.get("prochain_essai")})
    env = {**os.environ, "SBX_ACTEUR": _acteur(qui)}
    args = [MAILCTL, "externes", "run", lu, "--usager", "--proprietaire", p]

    def do():
        try:
            subprocess.run(args, capture_output=True, text=True, timeout=1000, check=False, env=env)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("externes : filtrage de %s non lancé (%s)", lu, exc.__class__.__name__)
    background_tasks.add_task(do)
    return {"success": True, "message": "Filtrage lancé ; le résultat se lit dans la liste"}
