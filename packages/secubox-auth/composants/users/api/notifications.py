# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Options de notification par utilisateur (#4548) : alertes par courriel et avis de connexion.

Stockage : trois clés plates de l'enregistrement de `users.json` (un enregistrement qui ne les porte pas est valide :
défauts ci-dessous, aucune migration destructive, aucune réécriture de masse) :
  - `alertes_mail`       bool, défaut faux ;
  - `alertes_categories` liste de catégories d'alerte, vide = TOUTES ;
  - `avis_connexion`     liste de canaux, défaut vide.

POINTS D'EXTENSION (à remplir, rien d'autre à changer) :
  - `CATEGORIES_ALERTE` : catalogue des catégories d'alerte (« on dira lesquelles plus tard »). Tant qu'il est vide, la
    liste ne se choisit pas dans la page et vaut « toutes » ; une catégorie stockée reste valable si elle est un
    identifiant bien formé (le catalogue peut grandir sans migration).
  - `CANAUX_AVIS` : un canal passe à `True` quand son émetteur existe (`secubox-auth/api/avis_connexion.py`).
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

#: id de catégorie -> libellé fr-FR (la page le traduit par son catalogue). VIDE tant que le propriétaire n'a pas dit.
CATEGORIES_ALERTE: Dict[str, str] = {}

#: canal -> « réellement émis dans cette version ». Seul le courriel part ; les autres sont mémorisés (« bientôt »).
CANAUX_AVIS: Dict[str, bool] = {"mail": True, "sms": False, "ntfy": False}

_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
MAX_CATEGORIES = 32


class NotificationsError(ValueError):
    """Valeur refusée : message en français, destiné à l'administrateur."""


def _liste(valeur: Any, nom: str) -> List[str]:
    if valeur is None:
        return []
    if not isinstance(valeur, (list, tuple)):
        raise NotificationsError(f"{nom} : une liste est attendue")
    return list(valeur)


def normaliser_canaux(valeur: Any) -> List[str]:
    """Liste blanche des canaux, sans doublon, ordre stable."""
    out: List[str] = []
    for c in _liste(valeur, "avis_connexion"):
        if not isinstance(c, str) or c not in CANAUX_AVIS:
            raise NotificationsError(f"avis_connexion : canal inconnu ({str(c)[:20]!r})")
        if c not in out:
            out.append(c)
    return out


def normaliser_categories(valeur: Any) -> List[str]:
    """Identifiants bien formés, sans doublon ; si le catalogue est rempli, uniquement des catégories connues."""
    out: List[str] = []
    for c in _liste(valeur, "alertes_categories"):
        if not isinstance(c, str) or not _ID.match(c):
            raise NotificationsError("alertes_categories : identifiant de catégorie invalide")
        if CATEGORIES_ALERTE and c not in CATEGORIES_ALERTE:
            raise NotificationsError(f"alertes_categories : catégorie inconnue ({c})")
        if c not in out:
            out.append(c)
    if len(out) > MAX_CATEGORIES:
        raise NotificationsError("alertes_categories : trop de catégories")
    return out


def lire(user: Dict[str, Any]) -> Dict[str, Any]:
    """Options d'un enregistrement, avec les défauts pour un enregistrement ancien. Ne lève jamais : une valeur
    abîmée à la main dans users.json retombe sur le défaut sûr (rien n'est envoyé)."""
    try:
        canaux = normaliser_canaux(user.get("avis_connexion"))
    except NotificationsError:
        canaux = []
    try:
        cats = normaliser_categories(user.get("alertes_categories"))
    except NotificationsError:
        cats = []
    return {"alertes_mail": user.get("alertes_mail") is True, "alertes_categories": cats, "avis_connexion": canaux}


def adresse(user: Dict[str, Any]) -> Optional[str]:
    """Le champ courriel de l'utilisateur, ou None s'il manque ou n'est pas une adresse plausible."""
    e = user.get("email")
    if isinstance(e, str) and "@" in e and not re.search(r"[\s\r\n<>]", e) and len(e) <= 254:
        return e.strip()
    return None


def appliquer(user: Dict[str, Any], *, alertes_mail: Optional[bool] = None, alertes_categories: Optional[Iterable[str]] = None,
              avis_connexion: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Pose les options données (None = inchangé) sur l'enregistrement et rend `{clé: (avant, après)}` des seules
    clés modifiées. Refuse un canal courriel ou des alertes courriel pour un compte sans adresse."""
    avant = lire(user)
    nouveau = dict(avant)
    if alertes_mail is not None:
        nouveau["alertes_mail"] = bool(alertes_mail)
    if alertes_categories is not None:
        nouveau["alertes_categories"] = normaliser_categories(alertes_categories)
    if avis_connexion is not None:
        nouveau["avis_connexion"] = normaliser_canaux(avis_connexion)
    sans_adresse = adresse(user) is None
    if sans_adresse and (nouveau["alertes_mail"] and not avant["alertes_mail"]):
        raise NotificationsError("alertes par courriel : ce compte n'a pas d'adresse courriel")
    if sans_adresse and ("mail" in nouveau["avis_connexion"] and "mail" not in avant["avis_connexion"]):
        raise NotificationsError("avis de connexion par courriel : ce compte n'a pas d'adresse courriel")
    modif = {k: (avant[k], nouveau[k]) for k in nouveau if nouveau[k] != avant[k]}
    for k, (_, v) in modif.items():
        user[k] = v
    return modif


def catalogue() -> Dict[str, Any]:
    """Ce que la page affiche : catégories (vide = « toutes ») et canaux avec leur disponibilité."""
    return {"categories": [{"id": k, "libelle": v} for k, v in CATEGORIES_ALERTE.items()],
            "canaux": [{"id": k, "disponible": ok} for k, ok in CANAUX_AVIS.items()]}
