# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Traduction des textes renvoyés par les API (bêta 3, lot G, #4382).

Un seul mécanisme, léger (bibliothèque standard + Starlette déjà présente), partagé par tous les modules FastAPI.
  - Le FRANÇAIS est la source : il est écrit dans le code (`t('clé', 'texte français', n=3)`), jamais dans un catalogue.
  - Catalogue par module : `api/i18n/<langue>.json`, objet plat `{"clé": "texte"}`, variables `{nom}`.
  - Langue de la requête : profil du compte connecté (#4337, magasin d'auth) si la session est valide ET le magasin
    lisible par le processus, sinon l'en-tête `X-SBX-Lang` (envoyé par /shared/i18n.js), sinon `Accept-Language`,
    sinon fr-FR. Liste blanche stricte des six codes ; toute autre valeur est ignorée.
  - Repli : en-GB → en-US → français ; de-DE, es-ES, it-IT → français. Clé ou catalogue absent : le français.
  - CONTRAT CLIENT : on n'altère JAMAIS une valeur consommée. Une erreur garde son `detail` français tel quel ; le
    gestionnaire AJOUTE `code` (clé stable) et `message` (texte dans la langue de la requête).
  - Jamais traduits : identifiants, clés JSON, statuts machine, journaux système et journal d'audit.
"""
from __future__ import annotations

import contextvars
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional, Union

LANGUES = ("fr-FR", "en-US", "en-GB", "de-DE", "es-ES", "it-IT")
SOURCE = "fr-FR"
REPLI = {"en-GB": ("en-US",)}
ENTETE = "x-sbx-lang"
TAILLE_MAX_CATALOGUE = 512 * 1024
_VAR = re.compile(r"\{(\w+)\}")
_CLE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")

# Requête en cours (scope ASGI), posée par le middleware ; la langue se résout à la première traduction demandée.
_scope: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar("sbx_i18n_scope", default=None)
_langue: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("sbx_i18n_langue", default=None)


def normaliser(valeur: Any) -> Optional[str]:
    """Code de la liste blanche pour `valeur` (« de », « de_DE », « EN-gb »…), sinon None. Même règle que i18n.js."""
    if not isinstance(valeur, str):
        return None
    v = valeur.strip().replace("_", "-")[:16]
    if not v:
        return None
    for code in LANGUES:
        if code.lower() == v.lower():
            return code
    base = v[:2].lower()
    if base == "en":
        return "en-US"
    for code in LANGUES:
        if code[:2].lower() == base:
            return code
    return None


def depuis_accept_language(valeur: Optional[str]) -> Optional[str]:
    """Première langue reconnue d'un `Accept-Language`, par poids décroissant (q absent = 1)."""
    if not valeur:
        return None
    choix = []
    for i, morceau in enumerate(valeur[:512].split(",")[:16]):
        parts = morceau.strip().split(";")
        q = 1.0
        for p in parts[1:]:
            p = p.strip()
            if p.startswith("q="):
                try:
                    q = float(p[2:])
                except ValueError:
                    q = 0.0
        code = normaliser(parts[0])
        if code and q > 0:
            choix.append((-q, i, code))
    return min(choix)[2] if choix else None


# ── Profil (#4337) ───────────────────────────────────────────────────────────────────────────────────────────────────
def _fichier_profils() -> Path:
    base = os.environ.get("SECUBOX_AUTH_DATA_DIR", "/var/lib/secubox/auth")
    return Path(os.environ.get("SECUBOX_AUTH_LANGUES", os.path.join(base, "langues.json")))


_cache_profils: Dict[str, Any] = {"cle": None, "d": {}}


def _profils(p: Path) -> Dict[str, Any]:
    """Magasin des langues relu seulement s'il a changé (mtime, taille) : pas de lecture disque par requête."""
    st = p.stat()
    cle = (str(p), st.st_mtime_ns, st.st_size)
    if _cache_profils["cle"] != cle:
        d = json.loads(p.read_text(encoding="utf-8")) if st.st_size <= TAILLE_MAX_CATALOGUE else {}
        _cache_profils.update(cle=cle, d=d if isinstance(d, dict) else {})
    return _cache_profils["d"]


def _langue_profil(entetes: Mapping[str, str]) -> Optional[str]:
    """Langue du profil de la session présentée, si le jeton est valide et le magasin lisible ; jamais d'exception.

    Le magasin est en 0640 secubox:secubox : un module sous utilisateur dédié ne le lit pas et passe à l'en-tête,
    que /shared/i18n.js aligne déjà sur le profil."""
    p = _fichier_profils()
    if not os.access(p, os.R_OK):
        return None
    jeton = None
    a = entetes.get("authorization", "")
    if a[:7].lower() == "bearer ":
        jeton = a[7:].strip()
    if not jeton:
        for morceau in entetes.get("cookie", "").split(";"):
            nom, _, val = morceau.strip().partition("=")
            if nom == "secubox_session" and val:
                jeton = val
                break
    if not jeton:
        return None
    try:
        from .auth import _validate_token   # import tardif : i18n reste utilisable sans la pile d'auth
        charge = _validate_token(jeton)
        if not charge:
            return None
        d = _profils(p)
        v = d.get(charge.get("sub"))
        return v if v in LANGUES else None
    except Exception:
        return None


def langue_des_entetes(entetes: Mapping[str, str], profil: bool = True) -> str:
    """Langue d'une requête à partir de ses en-têtes (noms en minuscules)."""
    if profil:
        code = _langue_profil(entetes)
        if code:
            return code
    return (normaliser(entetes.get(ENTETE)) or depuis_accept_language(entetes.get("accept-language")) or SOURCE)


def _entetes_scope(scope: Mapping[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in scope.get("headers") or ():
        try:
            out[k.decode("latin-1").lower()] = v.decode("latin-1")
        except Exception:
            continue
    return out


def langue_requete(request: Any = None, profil: bool = True) -> str:
    """Langue de la requête (`Request` FastAPI) ou, sans argument, de la requête en cours ; utilisable en `Depends`."""
    if request is not None:
        entetes = {k.lower(): v for k, v in request.headers.items()}
        return langue_des_entetes(entetes, profil=profil)
    deja = _langue.get()
    if deja:
        return deja
    scope = _scope.get()
    code = langue_des_entetes(_entetes_scope(scope)) if scope else SOURCE
    _langue.set(code)
    return code


# ── Catalogues ───────────────────────────────────────────────────────────────────────────────────────────────────────
class Catalogue:
    """Catalogues d'un module (`<dossier>/<langue>.json`), lus une fois puis gardés ; illisible = vide, sans erreur."""

    def __init__(self, dossier: Union[str, Path]):
        self.dossier = Path(dossier)
        self._cache: Dict[str, Dict[str, str]] = {}
        self._verrou = threading.Lock()

    def _lire(self, langue: str) -> Dict[str, str]:
        with self._verrou:
            if langue in self._cache:
                return self._cache[langue]
            d: Dict[str, str] = {}
            f = self.dossier / f"{langue}.json"
            try:
                if f.stat().st_size <= TAILLE_MAX_CATALOGUE:
                    brut = json.loads(f.read_text(encoding="utf-8"))
                    if isinstance(brut, dict):
                        d = {k: v for k, v in brut.items() if isinstance(k, str) and isinstance(v, str)}
            except (OSError, ValueError):
                d = {}
            self._cache[langue] = d
            return d

    def texte(self, cle: str, langue: str) -> Optional[str]:
        """Texte de `cle` dans `langue` avec repli (en-GB → en-US), None si absent (le français s'applique)."""
        if langue not in LANGUES or langue == SOURCE:
            return None
        for code in (langue,) + REPLI.get(langue, ()):
            v = self._lire(code).get(cle)
            if v is not None:
                return v
        return None


def remplir(texte: str, variables: Mapping[str, Any]) -> str:
    if not variables:
        return texte
    return _VAR.sub(lambda m: str(variables[m.group(1)]) if m.group(1) in variables else m.group(0), texte)


COMMUN = Catalogue(Path(__file__).resolve().parent / "i18n")


def t(cle: str, fr: str, *, langue: Optional[str] = None, catalogue: Optional[Catalogue] = None, **variables: Any) -> str:
    """Texte de `cle` dans la langue de la requête (ou `langue`), sinon `fr` ; variables `{nom}` remplies."""
    code = (normaliser(langue) if langue else langue_requete()) or SOURCE
    cat = catalogue or COMMUN
    v = cat.texte(cle, code)
    if v is None and cat is not COMMUN:
        v = COMMUN.texte(cle, code)
    return remplir(fr if v is None else v, variables)


class Traducteur:
    """`t` lié au catalogue d'un module : `T = Traducteur(Path(__file__).parent / "i18n")` puis `T('clé', 'fr')`."""

    def __init__(self, dossier: Union[str, Path]):
        self.catalogue = Catalogue(dossier)

    def __call__(self, cle: str, fr: str, *, langue: Optional[str] = None, **variables: Any) -> str:
        return t(cle, fr, langue=langue, catalogue=self.catalogue, **variables)


# ── Erreurs : `detail` intact, `code` + `message` ajoutés ────────────────────────────────────────────────────────────
from fastapi import HTTPException as _HTTPException  # noqa: E402 - FastAPI toujours présent avec secubox-core


class ErreurApi(_HTTPException):
    """HTTPException dont `detail` reste le français (contrat client inchangé) et qui porte une clé de traduction.

    `raise ErreurApi(404, 'vhost.inconnu', 'Vhost inconnu : {nom}', nom=n)` → `{"detail": "Vhost inconnu : x",
    "code": "vhost.inconnu", "message": "<texte dans la langue>"}` (si le module a appelé `installer_i18n`)."""

    def __init__(self, status_code: int, cle: str, fr: str, *, headers: Optional[Dict[str, str]] = None,
                 catalogue: Optional[Catalogue] = None, **variables: Any):
        super().__init__(status_code=status_code, detail=remplir(fr, variables), headers=headers)
        self.cle, self.fr, self.variables, self.catalogue = cle, fr, variables, catalogue


# `detail` déjà émis par secubox_core (gardes communes) : leur clé, pour ajouter `code`/`message` sans les changer.
DETAILS_COMMUNS: Dict[str, str] = {
    "Token invalide ou expiré": "auth.jeton_invalide",
    "Token Bearer ou session manquant": "auth.jeton_manquant",
    "Réservé aux administrateurs de la box": "auth.admin_requis",
    "Réservé aux personnes admises (profil user ou plus)": "auth.personne_requise",
    "Pilotage en lecture seule : écriture refusée": "auth.pilotage_lecture_seule",
    "Route exclue du pilotage délégué (comptes, sessions, secrets)": "auth.pilotage_route_exclue",
    "Écriture non ouverte au pilotage délégué par ce module": "auth.pilotage_ecriture_fermee",
    "Trop de connexions en cours, réessayez dans un instant": "auth.trop_de_connexions",
    "Identifiants incorrects": "auth.identifiants_incorrects",
}


def corps_erreur(exc: Any, langue: Optional[str] = None,
                 details: Optional[Mapping[str, str]] = None,
                 catalogue: Optional[Catalogue] = None) -> Optional[Dict[str, Any]]:
    """Corps JSON enrichi d'une HTTPException, ou None s'il n'y a rien à ajouter (réponse par défaut inchangée)."""
    detail = getattr(exc, "detail", None)
    if isinstance(exc, ErreurApi):
        cle, fr, variables, cat = exc.cle, exc.fr, exc.variables, exc.catalogue or catalogue
    elif isinstance(detail, str) and (details or DETAILS_COMMUNS).get(detail):
        cle, fr, variables, cat = (details or DETAILS_COMMUNS)[detail], detail, {}, catalogue
    else:
        return None
    if not isinstance(cle, str) or not _CLE.match(cle):
        return None
    return {"detail": detail, "code": cle, "message": t(cle, fr, langue=langue, catalogue=cat, **variables)}


class _MiddlewareLangue:
    """ASGI pur : garde le scope de la requête pour `t()` sans en-tête lu tant qu'aucune traduction n'est demandée."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        j1, j2 = _scope.set(scope), _langue.set(None)
        try:
            await self.app(scope, receive, send)
        finally:
            _scope.reset(j1)
            _langue.reset(j2)


def installer_i18n(app: Any, dossier: Union[str, Path, None] = None,
                   details: Optional[Mapping[str, str]] = None) -> Optional[Catalogue]:
    """Branche la traduction sur une app FastAPI : middleware de langue + gestionnaire d'HTTPException enrichi.

    `details` : table `{detail français déjà émis: clé}` propre au module (en plus de DETAILS_COMMUNS). Une erreur sans
    clé connue garde exactement la réponse précédente : le gestionnaire déjà posé par le module, sinon celui de FastAPI.
    À appeler APRÈS tout `add_exception_handler(HTTPException, …)` propre au module. Rend le catalogue (ou None)."""
    from fastapi.exception_handlers import http_exception_handler
    from fastapi.responses import JSONResponse
    from starlette.exceptions import HTTPException as StarletteHTTPException

    cat = Catalogue(dossier) if dossier else None
    table = dict(DETAILS_COMMUNS)
    table.update(details or {})
    precedent = app.exception_handlers.get(StarletteHTTPException) or http_exception_handler
    app.add_middleware(_MiddlewareLangue)

    async def _gestionnaire(request: Any, exc: Any):
        corps = None
        if exc.status_code not in (204, 304):
            try:
                # 401 : jeton invalide par définition, on ne le revalide pas pour chercher un profil.
                corps = corps_erreur(exc, langue=langue_requete(request, profil=exc.status_code != 401),
                                     details=table, catalogue=cat)
            except Exception:
                corps = None
        if corps is None:
            rep = precedent(request, exc)
            return await rep if hasattr(rep, "__await__") else rep
        return JSONResponse(corps, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    app.add_exception_handler(StarletteHTTPException, _gestionnaire)
    return cat


_APPEL_T = re.compile(r'\b_?[tT]\(\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"((?:[^"\\]|\\.)*)"')
_APPEL_ERREUR = re.compile(r'\bErreurApi\(\s*\d{3}\s*,\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"((?:[^"\\]|\\.)*)"')


def cles_utilisees(textes: Iterable[str]) -> Dict[str, str]:
    """{clé: français} des appels t, T et ErreurApi d'un code source."""
    out: Dict[str, str] = {}
    for texte in textes:
        for motif in (_APPEL_T, _APPEL_ERREUR):
            for k, fr in motif.findall(texte):
                out[k] = fr
    return out
