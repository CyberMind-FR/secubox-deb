# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Traduction des pages Jinja de Billets, côté serveur (bêta 3, lot F8, #4412).

Les pages sont rendues par le service : aucune ligne de script ajoutée, CSP inchangée. Le français reste écrit dans
les gabarits (`{{ t("clé", "texte français", n=3) }}`) ; les catalogues vivent dans `api/i18n/<langue>.json`.
Langue : `secubox_core.i18n.langue_requete` (profil de la session SecuBox si lisible, `X-SBX-Lang`, `Accept-Language`,
repli fr-FR), calculée une fois par requête. L'échappement automatique de Jinja s'applique au texte rendu (une
traduction n'est jamais du HTML). Sans `secubox_core.i18n` (secubox-core trop ancien), tout reste en français.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from jinja2 import pass_context

try:
    from secubox_core.i18n import Traducteur, langue_requete
except ImportError:  # pragma: no cover - secubox-core < 1.8.57
    Traducteur = None
    langue_requete = None

DOSSIER = Path(__file__).resolve().parent / "i18n"
_T = Traducteur(DOSSIER) if Traducteur else None
_VAR = re.compile(r"\{(\w+)\}")
logger = logging.getLogger("secubox.billets.i18n")


def langue(request: Any) -> str:
    """Langue de la requête, mémorisée dans `request.state` ; fr-FR sans requête ou sans le module commun."""
    if request is None or langue_requete is None:
        return "fr-FR"
    etat = getattr(request, "state", None)
    deja = getattr(etat, "sbx_langue", None) if etat is not None else None
    if deja:
        return deja
    try:
        code = langue_requete(request)
    except Exception as exc:  # noqa: BLE001 - une page publique ne casse jamais pour une langue ; repli tracé (#4430)
        logger.warning("langue_requete en échec, repli fr-FR : %s", exc)
        code = "fr-FR"
    if etat is not None:
        etat.sbx_langue = code
    return code


@pass_context
def t(ctx, cle: str, fr: str, **variables: Any) -> str:
    code = langue(ctx.get("request"))
    if _T is None or code == "fr-FR":
        return _VAR.sub(lambda m: str(variables[m.group(1)]) if m.group(1) in variables else m.group(0), fr)
    return _T(cle, fr, langue=code, **variables)


@pass_context
def lang_html(ctx) -> str:
    """Valeur de `<html lang>` : « fr », « en », « de »…"""
    return langue(ctx.get("request"))[:2]


def installer(templates: Any) -> None:
    """Rend `t` et `lang_html` disponibles dans tous les gabarits de cet environnement."""
    templates.env.globals["t"] = t
    templates.env.globals["lang_html"] = lang_html
