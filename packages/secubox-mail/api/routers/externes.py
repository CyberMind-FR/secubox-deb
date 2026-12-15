# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Boîtes externes filtrées OVH / Gmail / IMAP (#4729) : filtrage sur place chez le fournisseur, à la demande ;
#4752 : ou automatiquement (toutes les 30 min) pour les seules boîtes où l'option « auto » a été activée.

L'API valide puis délègue à `mailctl externes …` (validation refaite, postfix check, configtest, retour arrière, audit).
Le mot de passe distant part sur l'ENTRÉE STANDARD de mailctl, jamais en argument ni dans l'environnement.
Profils : lecture (`require_lecture`) ; /externes… : administrateur (`require_jwt`).

Libre-service (#4740) : /mon-courrier/externes… (`require_personne` + personne SBX OS réelle, `_personne`). La boîte
locale vient de la session (compte « email » lié, comme « Mon courrier ») et le propriétaire est le user_uuid de la
personne SBX OS, jamais le corps de la requête.
Rattachement (#4744) : une boîte externe appartient à la PERSONNE (user_uuid) et porte un identifiant `ext-<12 hex>`,
utilisé dans les URL. Plusieurs boîtes par personne (plafond `[externes] max_par_personne`, lu par mailctl). La boîte
locale est FACULTATIVE : « lier à ma boîte locale » ne transmet que le compte « email » lié à la session (jamais une
adresse du corps) ; sans elle, filtrage seulement (ni identité webmail, ni envoi par le fournisseur).
Une boîte d'autrui (ou inexistante) répond 404, jamais 403 : pas d'énumération. mailctl revérifie le propriétaire
(`--proprietaire`). Filtrage demandé par une personne : délai minimal par boîte en plus du verrou ; jamais « forcer ».

Gmail par OAuth2 (#4750) : POST …/{ident}/oauth rend l'URL d'autorisation Google (state + PKCE tenus par mailctl, root) ;
Google ramène le navigateur sur GET /externes/oauth/callback, qui échange le code et garde le refresh_token dans le
fichier secret de la boîte. Aucun jeton n'est jamais rendu par cette API.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from secubox_core.auth import require_jwt, require_lecture, require_personne

from .arc import boite_de_session

router = APIRouter(tags=["externes"])
logger = logging.getLogger("secubox.mail.externes")

MAILCTL = "/usr/sbin/mailctl"
_ID = re.compile(r"^ext-[0-9a-f]{12}$")
_ADRESSE = re.compile(r"^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")
PROFILS = ("ovh", "gmail", "imap")
AUTHS = ("mot_de_passe", "oauth")
# Pages de retour après Google : chemins FIXES de la box (jamais une URL reçue : pas de redirection ouverte).
RETOURS = {"admin": "/mail/", "personne": "/mail/mon-courrier.html"}


class ExterneCreate(BaseModel):
    local_user: Optional[str] = Field(None, max_length=254)     # facultative (#4744)
    id: Optional[str] = Field(None, max_length=16)              # remplacement d'une boîte existante (avec remplacer)
    profil: str = "imap"
    user: str = Field(..., min_length=1, max_length=255)
    password: Optional[str] = Field(None, min_length=1, max_length=512)    # facultatif avec auth = oauth (#4750)
    auth: str = "mot_de_passe"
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
        code = {2: 400, 4: 409, 5: 404, 6: 429, 8: 503}.get(r.returncode, 502)
        raise HTTPException(code, str(d.get("error") if isinstance(d, dict) else "")[:300] or "mailctl externes en échec")
    return d


def _verifier_auth(req) -> None:
    if req.auth not in AUTHS or (req.auth == "oauth" and req.profil != "gmail"):
        raise HTTPException(400, "authentification inconnue (OAuth : Gmail seulement)")
    if req.auth != "oauth" and not req.password:
        raise HTTPException(400, "mot de passe requis")


def _boite(v: str) -> str:
    v = (v or "").strip().lower()
    if not _ADRESSE.match(v):
        raise HTTPException(400, "adresse locale invalide")
    return v


def _ident(v: str) -> str:
    v = (v or "").strip()
    if not _ID.match(v):
        raise HTTPException(404, "boîte inconnue")
    return v


@router.get("/externes/profils", dependencies=[Depends(require_lecture)])
async def externes_profils():
    return await asyncio.to_thread(_mailctl, ["profils"], None, 20)


@router.get("/externes", dependencies=[Depends(require_jwt)])
async def externes_liste():
    """Boîtes externes : dernier filtrage, couleurs sur 30 jours, erreurs, attente après échec — jamais un mot de passe."""
    return await asyncio.to_thread(_mailctl, ["list"], None, 30)


@router.post("/externes", dependencies=[Depends(require_jwt)])
async def externes_ajout(req: ExterneCreate, background_tasks: BackgroundTasks, qui: dict = Depends(require_jwt)):
    if req.profil not in PROFILS:
        raise HTTPException(400, "profil inconnu")
    _verifier_auth(req)
    corps = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    corps["local_user"] = _boite(corps["local_user"]) if corps.get("local_user") else None
    if corps.get("id") is not None:
        corps["id"] = _ident(corps["id"])
    else:
        corps.pop("id", None)
    r = await asyncio.to_thread(_mailctl, ["add"], corps, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r


@router.delete("/externes/{ident}", dependencies=[Depends(require_jwt)])
async def externes_retrait(ident: str, background_tasks: BackgroundTasks, qui: dict = Depends(require_jwt)):
    r = await asyncio.to_thread(_mailctl, ["del", _ident(ident)], None, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r


class Lier(BaseModel):
    local_user: Optional[str] = Field(None, max_length=254)     # None : délier


@router.post("/externes/{ident}/lier", dependencies=[Depends(require_jwt)])
async def externes_lier(ident: str, req: Lier, qui: dict = Depends(require_jwt)):
    """Lie la boîte externe à une boîte locale (identité webmail, envoi par le fournisseur) ou la délie."""
    lu = _boite(req.local_user) if req.local_user else "-"
    return await asyncio.to_thread(_mailctl, ["lier", _ident(ident), lu], None, 180, _acteur(qui))


class Deplacer(BaseModel):
    actif: bool


@router.post("/externes/{ident}/deplacer", dependencies=[Depends(require_jwt)])
async def externes_deplacer(ident: str, req: Deplacer, qui: dict = Depends(require_jwt)):
    """Observation (mots-clés seulement) ou application des déplacements chez le fournisseur."""
    return await asyncio.to_thread(_mailctl, ["deplacer", _ident(ident), "on" if req.actif else "off"], None, 30,
                                   _acteur(qui))


class Auto(BaseModel):
    actif: bool


@router.post("/externes/{ident}/auto", dependencies=[Depends(require_jwt)])
async def externes_auto(ident: str, req: Auto, qui: dict = Depends(require_jwt)):
    """#4752 : « filtrer automatiquement » (désactivé par défaut). Activé, la minuterie secubox-mail-externes-auto filtre
    la boîte toutes les 30 min, en respectant verrou, attente après échecs, suspension et reconnexion Google. Audité."""
    return await asyncio.to_thread(_mailctl, ["auto", _ident(ident), "on" if req.actif else "off"], None, 45,
                                   _acteur(qui))


class Filtrer(BaseModel):
    forcer: bool = False            # passer outre l'attente après échecs d'authentification : geste explicite seulement


@router.post("/externes/{ident}/filtrer", dependencies=[Depends(require_jwt)])
async def externes_filtrer(ident: str, background_tasks: BackgroundTasks, req: Optional[Filtrer] = None,
                           qui: dict = Depends(require_jwt)):
    lu = _ident(ident)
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


@router.post("/externes/{ident}/suspendre", dependencies=[Depends(require_jwt)])
async def externes_suspendre(ident: str, req: Suspendre, qui: dict = Depends(require_jwt)):
    """#4740 : une boîte suspendue n'est plus filtrée, et son propriétaire ne peut pas la retirer pour la redéclarer."""
    return await asyncio.to_thread(_mailctl, ["suspendre", _ident(ident), "on" if req.actif else "off"], None, 30,
                                   _acteur(qui))


# ─── Libre-service : « Mon courrier » (#4740) ────────────────────────────────
class MonExterne(BaseModel):
    """Pas de boîte locale, de propriétaire, de « remplacer » ni de « deplacer » : la session et le défaut décident.
    `lier_boite_locale` : lier au compte « email » de la session (lecture webmail + envoi) ; jamais une adresse reçue."""
    profil: str = "imap"
    user: str = Field(..., min_length=1, max_length=255)
    password: Optional[str] = Field(None, min_length=1, max_length=512)    # facultatif avec auth = oauth (#4750)
    auth: str = "mot_de_passe"
    adresse: Optional[str] = Field(None, max_length=254)
    host: Optional[str] = Field(None, max_length=253)
    smtp_host: Optional[str] = Field(None, max_length=253)
    envoi: bool = True
    lier_boite_locale: bool = False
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


async def _mienne(ident: str, personne: str) -> dict:
    """La boîte externe `ident` de CETTE personne, sinon 404 (inexistante et étrangère se confondent). mailctl
    revérifie de son côté (--proprietaire)."""
    i = _ident(ident)
    liste = await asyncio.to_thread(_mailctl, ["list", "--proprietaire", personne], None, 30)
    for e in liste.get("externes") or []:
        if isinstance(e, dict) and e.get("id") == i and e.get("proprietaire") == personne:
            return e
    raise HTTPException(404, "boîte inconnue")


def _compte_local(qui: dict) -> Optional[str]:
    """Compte « email » lié à la session, ou None (aucune boîte locale : filtrage seul)."""
    try:
        return boite_de_session(qui)
    except HTTPException:
        return None


@router.get("/mon-courrier/externes")
async def mes_externes(qui: dict = Depends(require_personne)):
    p = _personne(qui)
    d = await asyncio.to_thread(_mailctl, ["list", "--proprietaire", p], None, 30)
    mes = [e for e in d.get("externes") or [] if isinstance(e, dict) and e.get("proprietaire") == p]
    return {"externes": mes, "count": len(mes), "profils": d.get("profils") or {},
            "max_par_personne": d.get("max_par_personne"), "preconfig": d.get("preconfig"),
            "comptes_locaux": [c for c in (_compte_local(qui),) if c]}


@router.post("/mon-courrier/externes")
async def mes_externes_ajout(req: MonExterne, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    if req.profil not in PROFILS:
        raise HTTPException(400, "profil inconnu")
    _verifier_auth(req)
    corps = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    lier = corps.pop("lier_boite_locale", False)
    # Boîte locale facultative (#4744) : seulement celle de la session, et seulement si la personne le demande.
    corps |= {"local_user": boite_de_session(qui) if lier else None, "deplacer": False, "remplacer": False,
              "port": 993, "smtp_port": 465}
    r = await asyncio.to_thread(_mailctl, ["add", "--proprietaire", p], corps, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r | {"preconfig": "en_cours"}


@router.delete("/mon-courrier/externes/{ident}")
async def mes_externes_retrait(ident: str, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    r = await asyncio.to_thread(_mailctl, ["del", e["id"], "--proprietaire", p], None, 180, _acteur(qui))
    _preconfig_en_fond(background_tasks)
    return r | {"preconfig": "en_cours"}


class MonLien(BaseModel):
    actif: bool                     # True : lier au compte « email » de la session ; False : délier


@router.post("/mon-courrier/externes/{ident}/lier")
async def mes_externes_lier(ident: str, req: MonLien, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    lu = boite_de_session(qui) if req.actif else "-"
    return await asyncio.to_thread(_mailctl, ["lier", e["id"], lu, "--proprietaire", p], None, 180, _acteur(qui))


@router.post("/mon-courrier/externes/{ident}/deplacer")
async def mes_externes_deplacer(ident: str, req: Deplacer, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    return await asyncio.to_thread(_mailctl, ["deplacer", e["id"], "on" if req.actif else "off",
                                              "--proprietaire", p], None, 30, _acteur(qui))


@router.post("/mon-courrier/externes/{ident}/auto")
async def mes_externes_auto(ident: str, req: Auto, qui: dict = Depends(require_personne)):
    """#4752 : la personne propriétaire active ou coupe le filtrage automatique de SA boîte. Frein des déclarations
    (mailctl, code 6 -> 429) ; boîte suspendue : refus (400) ; boîte d'autrui : 404."""
    p = _personne(qui)
    e = await _mienne(ident, p)
    return await asyncio.to_thread(_mailctl, ["auto", e["id"], "on" if req.actif else "off", "--proprietaire", p],
                                   None, 45, _acteur(qui))


@router.post("/mon-courrier/externes/{ident}/filtrer")
async def mes_externes_filtrer(ident: str, background_tasks: BackgroundTasks, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    lu = e["id"]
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


# ─── Gmail par OAuth2 (#4750) ────────────────────────────────────────────────
COOKIE_LIEN = "sbx_oauth_lien"
_RE_LIEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")


def _avec_cookie(d: dict) -> JSONResponse:
    """Rend l'URL d'autorisation et pose l'aléa `lien` en cookie HttpOnly; Secure; SameSite=Lax limité au chemin du
    rappel : seul CE navigateur peut terminer le flux (relecture #4751, fixation). L'aléa n'est jamais dans le corps."""
    lien = str(d.pop("lien", "") or "")
    if not _RE_LIEN.match(lien):
        raise HTTPException(502, "mailctl externes : flux OAuth incomplet")
    r = JSONResponse(d, headers={"Cache-Control": "no-store"})
    r.set_cookie(COOKIE_LIEN, lien, max_age=600, path="/api/v1/mail/externes/oauth/", httponly=True, secure=True,
                 samesite="lax")
    return r


@router.post("/externes/{ident}/oauth", dependencies=[Depends(require_jwt)])
async def externes_oauth(ident: str, qui: dict = Depends(require_jwt)):
    """URL d'autorisation Google (portée mail, accès hors ligne, PKCE S256, state à usage unique lié à ce porteur)."""
    a = _acteur(qui)
    return _avec_cookie(await asyncio.to_thread(_mailctl, ["oauth-debut", _ident(ident)],
                                                {"porteur": a, "retour": "admin"}, 30, a))


@router.post("/externes/{ident}/oauth/revoquer", dependencies=[Depends(require_jwt)])
async def externes_oauth_revoquer(ident: str, qui: dict = Depends(require_jwt)):
    return await asyncio.to_thread(_mailctl, ["oauth-revoquer", _ident(ident)], None, 60, _acteur(qui))


@router.post("/mon-courrier/externes/{ident}/oauth")
async def mes_externes_oauth(ident: str, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    a = _acteur(qui)
    return _avec_cookie(await asyncio.to_thread(_mailctl, ["oauth-debut", e["id"], "--proprietaire", p],
                                                {"porteur": a, "retour": "personne"}, 30, a))


@router.post("/mon-courrier/externes/{ident}/oauth/revoquer")
async def mes_externes_oauth_revoquer(ident: str, qui: dict = Depends(require_personne)):
    p = _personne(qui)
    e = await _mienne(ident, p)
    return await asyncio.to_thread(_mailctl, ["oauth-revoquer", e["id"], "--proprietaire", p], None, 60, _acteur(qui))


_RE_PARAM = re.compile(r"^[A-Za-z0-9/_.~+-]{1,512}$")


class SessionIllisible(Exception):
    """Cookie de session joint mais invérifiable : le retour est REFUSÉ, jamais traité comme « sans session »."""


def _valideur_session():
    """Validation d'un jeton de session par secubox-core. Fonction publique si le cœur en offre une (`valider_jeton`) ;
    sinon celle du cœur déjà déployé (`_validate_token`, même contrat : payload ou None, sans exception). Aucune des
    deux : None, et l'appelant refuse (aucune dépendance nouvelle sur secubox-core)."""
    from secubox_core import auth as core_auth
    for nom in ("valider_jeton", "_validate_token"):
        f = getattr(core_auth, nom, None)
        if callable(f):
            return f, getattr(core_auth, "SESSION_COOKIE", "secubox_session")
    return None, getattr(core_auth, "SESSION_COOKIE", "secubox_session")


def _porteur_du_cookie(request: Request) -> Optional[str]:
    """Porteur de la session SecuBox du navigateur ; None si aucun cookie de session n'est joint. Cookie joint mais
    invérifiable (cœur sans validateur, erreur, jeton refusé) : SessionIllisible."""
    try:
        valider, nom = _valideur_session()
        tok = request.cookies.get(nom)
        if not tok:
            return None
        if valider is None:
            raise SessionIllisible("aucun validateur de session")
        payload = valider(tok)
    except SessionIllisible:
        raise
    except Exception as exc:  # noqa: BLE001 — garde-fou : on refuse, on n'avale pas
        raise SessionIllisible(exc.__class__.__name__) from exc
    if not isinstance(payload, dict) or not _acteur(payload):
        raise SessionIllisible("session refusée")
    return _acteur(payload)


@router.get("/externes/oauth/callback")
async def externes_oauth_retour(request: Request, state: str = "", code: str = "", error: str = ""):
    """Retour de Google (redirection du NAVIGATEUR) : pas de garde JWT, et c'est voulu (RULES-CODE § 3, exception).

    Un navigateur ramené par Google ne joint pas l'en-tête Authorization (le jeton vit dans le localStorage de la page).
    La preuve est le `state` : 32 octets aléatoires remis par une route gardée (require_jwt / require_personne) au
    seul porteur qui a ouvert le flux, gardé sous son empreinte par mailctl (root), à usage unique (consommé avant tout
    contrôle), valable 10 min, lié à la boîte, à son propriétaire et au porteur. Si le navigateur joint un cookie de
    session SecuBox, il doit être celui du même porteur (libre-service : session du porteur EXIGÉE). Le cookie
    `sbx_oauth_lien` (HttpOnly, Secure, SameSite=Lax, posé par la route gardée) est EXIGÉ : une URL transmise à un
    tiers ne termine rien dans son navigateur (fixation, relecture #4751). Le code n'est échangé qu'avec le vérificateur PKCE (jamais
    sorti de la box) : un code intercepté ne sert à rien. Cette route n'écrit que le refresh_token de la boîte désignée
    par le state ; elle ne rend rien d'autre qu'une redirection vers une page FIXE de la box, avec un code court."""
    try:
        porteur = _porteur_du_cookie(request)
    except SessionIllisible:
        return RedirectResponse(RETOURS["admin"] + "?oauth=echec&motif=session_illisible", status_code=303,
                                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    lien = request.cookies.get(COOKIE_LIEN) or ""
    corps = {"state": state if _RE_PARAM.match(state or "") else "",
             "code": code if _RE_PARAM.match(code or "") else "",
             "error": (error or "")[:64], "porteur": porteur, "lien": lien if _RE_LIEN.match(lien) else ""}
    try:
        r = await asyncio.to_thread(subprocess.run, [MAILCTL, "externes", "oauth-fin"], input=json.dumps(corps),
                                    capture_output=True, text=True, timeout=60, check=False)
        d = json.loads((r.stdout or "").strip().splitlines()[-1])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        d = {}
    d = d if isinstance(d, dict) else {}
    page = RETOURS.get(d.get("retour"), RETOURS["admin"])
    motif = str(d.get("motif") or "erreur")
    motif = motif if re.fullmatch(r"[a-z_]{1,40}", motif) else "erreur"
    suite = "oauth=ok" if d.get("ok") is True else "oauth=echec&motif=" + motif
    # 303 vers un chemin relatif de la box, sans le code ni le state : rien de sensible dans l'historique. Le cookie de
    # lien est effacé (usage unique, comme le state).
    rep = RedirectResponse(page + "?" + suite, status_code=303, headers={"Cache-Control": "no-store",
                                                                          "Referrer-Policy": "no-referrer"})
    rep.delete_cookie(COOKIE_LIEN, path="/api/v1/mail/externes/oauth/", secure=True, httponly=True, samesite="lax")
    return rep
