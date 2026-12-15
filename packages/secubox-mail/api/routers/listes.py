# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Listes de diffusion mlmmj (#4719) : /listes/* → `mailctl listes …`.

L'API ne touche jamais le conteneur elle-même : elle valide, puis délègue au ctl (validation refaite là-bas, audit,
sauvegarde et retour arrière de Postfix). Lectures : require_lecture ; gestes : require_jwt.

Deux routes PUBLIQUES (tests/publiques-assumees.txt) servent la page d'abonnement : leur protection est la double
confirmation par e-mail de mlmmj (-C), une limite de débit par adresse IP, par adresse e-mail et globale, et une
réponse IDENTIQUE quel que soit le cas (liste inconnue, déjà abonné, adresse invalide) : rien n'y révèle un abonné.
"""
from __future__ import annotations

import asyncio
import json
import re
import subprocess
import time
from typing import List, Optional
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from secubox_core.auth import adresse_client, require_jwt, require_lecture

router = APIRouter(prefix="/listes", tags=["listes"])

MAILCTL = "/usr/sbin/mailctl"
RE_NOM = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
RE_ADRESSE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
                        r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+$")
RE_COOKIE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
RE_DOMAINE = re.compile(r"^(?=.{3,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def nom_ou_422(nom: str) -> str:
    if not isinstance(nom, str) or not RE_NOM.fullmatch(nom):
        raise HTTPException(422, "nom de liste invalide")
    return nom


def adresse_ou_422(adr: str) -> str:
    if not isinstance(adr, str) or not RE_ADRESSE.fullmatch(adr) or ".." in adr:
        raise HTTPException(422, "adresse invalide")
    return adr.lower()


def domaine_ou_422(dom: str) -> str:
    dom = dom.lower() if isinstance(dom, str) else dom
    if not isinstance(dom, str) or not RE_DOMAINE.fullmatch(dom):
        raise HTTPException(422, "domaine invalide")
    return dom


def commande(*args: str) -> list:
    return [MAILCTL, "listes", *args]


def _executer(argv: list, entree: Optional[str], delai: int) -> tuple:
    try:
        r = subprocess.run(argv, input=entree, capture_output=True, text=True, timeout=delai)
    except subprocess.TimeoutExpired:
        return 1, {"error": "délai dépassé"}
    try:
        data = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except (ValueError, IndexError):
        data = {"error": (r.stderr or r.stdout or "réponse illisible").strip()[-300:]}
    return r.returncode, data


async def ctl(*args: str, corps: Optional[dict] = None, delai: int = 120) -> dict:
    entree = json.dumps(corps) if corps is not None else None
    code, data = await asyncio.to_thread(_executer, commande(*args), entree, delai)
    if code == 0:
        return data
    raise HTTPException(422 if code == 2 else 502, data.get("error") or "échec")


# ─── Modèles ─────────────────────────────────────────────────────────────────
class ListeCreation(BaseModel):
    nom: str = Field(..., max_length=31)
    domaine: str = Field(..., max_length=253)
    type: str = Field(..., pattern="^(annonces|discussion)$")
    proprietaire: str = Field(..., max_length=254)
    public: bool = False
    moderee: bool = False


class Adresses(BaseModel):
    adresses: List[str] = Field(..., min_length=1, max_length=500)
    bienvenue: bool = False


class Moderateurs(BaseModel):
    adresses: List[str] = Field(..., min_length=1, max_length=50)


class Annonce(BaseModel):
    sujet: str = Field(..., min_length=1, max_length=200)
    message: str = Field(..., min_length=1, max_length=100_000)
    test_a: Optional[str] = Field(None, max_length=254)


class Reglages(BaseModel):
    type: Optional[str] = Field(None, pattern="^(annonces|discussion)$")
    prefixe: Optional[str] = Field(None, max_length=40)
    pied: Optional[str] = Field(None, max_length=2000)
    moderee: Optional[bool] = None
    public: Optional[bool] = None


# ─── Lectures ────────────────────────────────────────────────────────────────
@router.get("", dependencies=[Depends(require_lecture)])
async def lister():
    return await ctl("list", delai=60)


@router.get("/domaines", dependencies=[Depends(require_lecture)])
async def domaines():
    return await ctl("domaines", delai=30)


@router.get("/domaines/verifier", dependencies=[Depends(require_jwt)])
async def verifier_domaine(domaine: str):
    """Domaine servi par Postfix et MX vers la box (#4755) : DNS résolu côté serveur, délai court, cache."""
    return await ctl("domain-check", domaine_ou_422(domaine), delai=20)


@router.get("/{nom}", dependencies=[Depends(require_jwt)])
async def detail(nom: str):
    # Modérateurs et propriétaires = adresses personnelles : administrateur seulement.
    return await ctl("show", nom_ou_422(nom), delai=60)


@router.get("/{nom}/abonnes", dependencies=[Depends(require_jwt)])
async def abonnes(nom: str):
    # Adresses personnelles : administrateur seulement, pas la simple lecture.
    return await ctl("subscribers", nom_ou_422(nom), "list", delai=60)


@router.get("/{nom}/confirmations", dependencies=[Depends(require_jwt)])
async def confirmations(nom: str):
    # Demandes d'abonnement non confirmées (spool subconf) : adresses personnelles, administrateur seulement.
    return await ctl("confirmations", nom_ou_422(nom), delai=60)


@router.get("/{nom}/moderation", dependencies=[Depends(require_jwt)])
async def file_moderation(nom: str):
    return await ctl("moderation", nom_ou_422(nom), "list", delai=60)


@router.get("/{nom}/archives", dependencies=[Depends(require_jwt)])
async def archives(nom: str, limite: int = 50):
    return await ctl("archives", nom_ou_422(nom), "list", str(max(1, min(limite, 200))), delai=60)


@router.get("/{nom}/archives/{numero}", dependencies=[Depends(require_jwt)])
async def archive(nom: str, numero: int):
    if numero < 0 or numero > 999_999_999:
        raise HTTPException(422, "numéro invalide")
    return await ctl("archives", nom_ou_422(nom), "read", str(numero), delai=60)


# ─── Gestes ──────────────────────────────────────────────────────────────────
@router.post("/init", dependencies=[Depends(require_jwt)])
async def init():
    return await ctl("init", delai=1800)


@router.post("/creer", dependencies=[Depends(require_jwt)])
async def creer(c: ListeCreation):
    args = ["create", nom_ou_422(c.nom), c.domaine.lower(), c.type, adresse_ou_422(c.proprietaire)]
    args += (["--public"] if c.public else []) + (["--moderee"] if c.moderee else [])
    return await ctl(*args)


@router.post("/{nom}/supprimer", dependencies=[Depends(require_jwt)])
async def supprimer(nom: str):
    return await ctl("delete", nom_ou_422(nom))


@router.post("/{nom}/abonnes/ajouter", dependencies=[Depends(require_jwt)])
async def ajouter(nom: str, c: Adresses):
    propres = [adresse_ou_422(a.strip()) for a in c.adresses]
    return await ctl("subscribers", nom_ou_422(nom), "add", "-", corps={"adresses": propres}, delai=600)


@router.post("/{nom}/abonnes/retirer", dependencies=[Depends(require_jwt)])
async def retirer(nom: str, c: Adresses):
    if len(c.adresses) != 1:
        raise HTTPException(422, "une adresse à la fois")
    return await ctl("subscribers", nom_ou_422(nom), "remove", adresse_ou_422(c.adresses[0]))


@router.post("/{nom}/moderateurs", dependencies=[Depends(require_jwt)])
async def moderateurs(nom: str, c: Moderateurs):
    return await ctl("moderators", nom_ou_422(nom), *[adresse_ou_422(a.strip()) for a in c.adresses])


@router.post("/{nom}/moderation/{cookie}/{decision}", dependencies=[Depends(require_jwt)])
async def moderer(nom: str, cookie: str, decision: str):
    if not RE_COOKIE.fullmatch(cookie) or decision not in ("accepter", "rejeter"):
        raise HTTPException(422, "requête invalide")
    return await ctl("moderation", nom_ou_422(nom), "accept" if decision == "accepter" else "reject", cookie)


@router.post("/{nom}/annonce", dependencies=[Depends(require_jwt)])
async def annonce(nom: str, c: Annonce):
    if "\n" in c.sujet or "\r" in c.sujet:
        raise HTTPException(422, "objet invalide")
    if c.test_a:
        adresse_ou_422(c.test_a)
    return await ctl("send", nom_ou_422(nom), corps=c.model_dump())


@router.post("/{nom}/reglages", dependencies=[Depends(require_jwt)])
async def reglages(nom: str, c: Reglages):
    return await ctl("set", nom_ou_422(nom), corps=c.model_dump(exclude_none=True))


# ─── Public : page d'abonnement (sans compte) ────────────────────────────────
class Limiteur:
    """Fenêtres glissantes en mémoire : par IP, par adresse e-mail, et un plafond global."""

    def __init__(self, par_ip=5, par_adresse=3, global_=60, fenetre=3600.0):
        self.par_ip, self.par_adresse, self.global_, self.fenetre = par_ip, par_adresse, global_, fenetre
        self.traces: dict = {}

    def _fenetre(self, cle: str, maintenant: float) -> list:
        t = [x for x in self.traces.get(cle, []) if maintenant - x < self.fenetre]
        self.traces[cle] = t
        return t

    def autoriser(self, ip: str, adresse: str, maintenant: Optional[float] = None) -> bool:
        """Les TROIS fenêtres sont vérifiées d'abord ; la demande n'est comptée que si toutes l'acceptent."""
        m = time.monotonic() if maintenant is None else maintenant
        if len(self.traces) > 10_000:   # mémoire bornée : on repart à zéro plutôt que de grossir
            self.traces.clear()
        cles = (("ip:" + ip, self.par_ip), ("a:" + adresse, self.par_adresse), ("*", self.global_))
        fenetres = [(self._fenetre(c, m), maxi) for c, maxi in cles]
        if any(len(t) >= maxi for t, maxi in fenetres):
            return False
        for t, _ in fenetres:
            t.append(m)
        return True


LIMITEUR = Limiteur()
REPONSE_PUBLIQUE = ("Si l'adresse est valide, un courriel de confirmation vient de lui être envoyé. "
                    "Rien ne change tant que le lien de ce courriel n'a pas été suivi.")


@router.get("/public/listes")
async def publiques_lister():
    """Public : noms et adresses des listes marquées publiques (jamais les abonnés)."""
    try:
        data = await ctl("publiques", delai=30)
    except HTTPException:
        data = {"listes": []}
    return {"listes": data.get("listes", [])}


def _page(message: str, statut: int = 200) -> HTMLResponse:
    from html import escape
    return HTMLResponse(
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
        "content=\"width=device-width,initial-scale=1\"><title>Listes de diffusion</title>"
        "<link rel=\"stylesheet\" href=\"/style.css\"></head><body><main class=\"carte\"><h1>Listes de diffusion</h1>"
        f"<p>{escape(message)}</p><p><a href=\"/\">Retour</a></p></main></body></html>", status_code=statut)


@router.post("/public/demande")
async def publiques_demande(request: Request):
    """Public : demande d'abonnement/désabonnement → courriel de confirmation de mlmmj. Réponse toujours identique."""
    brut = (await request.body())[:4096].decode("utf-8", "replace")
    if "json" in request.headers.get("content-type", ""):
        try:
            champs = json.loads(brut)
        except ValueError:
            champs = {}
        if not isinstance(champs, dict):   # [1], "x", 5… : même réponse qu'une demande invalide
            champs = {}
    else:
        champs = {k: v[0] for k, v in parse_qs(brut).items() if v}
    nom = str(champs.get("liste", ""))
    adresse = str(champs.get("adresse", "")).strip().lower()
    sens = str(champs.get("sens", "abonnement"))
    if str(champs.get("site", "")):          # pot de miel : champ caché que seul un robot remplit
        return _page(REPONSE_PUBLIQUE)
    if not LIMITEUR.autoriser(adresse_client(request) or "?", adresse):
        return _page("Trop de demandes : réessayez plus tard.", 429)
    if RE_NOM.fullmatch(nom) and RE_ADRESSE.fullmatch(adresse) and sens in ("abonnement", "desabonnement"):
        try:
            await ctl("public-request", nom, adresse, sens, delai=60)
        except HTTPException:
            pass   # liste inconnue ou non publique : même réponse, rien n'est révélé
    if "json" in request.headers.get("content-type", ""):
        return {"success": True, "message": REPONSE_PUBLIQUE}
    return _page(REPONSE_PUBLIQUE)
