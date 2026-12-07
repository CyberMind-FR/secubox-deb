# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Avis de connexion (#4548) : prévenir l'utilisateur, par courriel, qu'une connexion vient d'ouvrir son compte.

Appelé APRÈS l'émission du jeton, par `declencher()`, qui rend la main aussitôt : l'envoi tourne dans un fil
d'arrière-plan et ne peut ni ralentir ni faire échouer la connexion (toute exception y est attrapée et journalisée).

Canaux : seul « mail » part (relais de la box, `secubox_core.courriel`). « sms » et « ntfy » sont mémorisés par la page
Utilisateurs mais n'envoient RIEN dans cette version : le point d'extension est `CANAUX` (un émetteur par canal).

Garde-fous : au plus `MAX_FILS` envois simultanés (le reste est abandonné, audité), au plus `MAX_PAR_HEURE` avis par
compte (un mot de passe deviné ne sert pas à inonder la boîte de la personne). L'adresse n'est jamais écrite au journal.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from api import langue as _langue

log = logging.getLogger("secubox.auth.avis")

MAX_FILS = 4
MAX_PAR_HEURE = 10
_FILS = threading.BoundedSemaphore(MAX_FILS)
_VERROU = threading.Lock()
_ENVOIS: Dict[str, list] = {}

#: Sources de session qui ne sont pas une connexion de la personne : console du kiosque, délégation d'assistance.
SOURCES_IGNOREES = ("console", "delegation")

_TXT = {
    "fr-FR": ("Connexion à votre compte SecuBox", "Une connexion vient d'ouvrir une session sur votre compte.",
              "Utilisateur", "Date", "Adresse source", "Navigateur", "Second facteur", "oui", "non",
              "Si ce n'est pas vous, changez votre mot de passe et prévenez l'administrateur de la box."),
    "en-US": ("Sign-in to your SecuBox account", "A sign-in has just opened a session on your account.",
              "User", "Date", "Source address", "Browser", "Second factor", "yes", "no",
              "If this was not you, change your password and tell the box administrator."),
    "de-DE": ("Anmeldung an Ihrem SecuBox-Konto", "Eine Anmeldung hat soeben eine Sitzung auf Ihrem Konto geöffnet.",
              "Benutzer", "Datum", "Quelladresse", "Browser", "Zweiter Faktor", "ja", "nein",
              "Waren Sie das nicht, ändern Sie Ihr Passwort und informieren Sie den Administrator der Box."),
    "es-ES": ("Inicio de sesión en su cuenta SecuBox", "Un inicio de sesión acaba de abrir una sesión en su cuenta.",
              "Usuario", "Fecha", "Dirección de origen", "Navegador", "Segundo factor", "sí", "no",
              "Si no fue usted, cambie su contraseña e informe al administrador de la caja."),
    "it-IT": ("Accesso al suo account SecuBox", "Un accesso ha appena aperto una sessione sul suo account.",
              "Utente", "Data", "Indirizzo di origine", "Browser", "Secondo fattore", "sì", "no",
              "Se non è stato lei, cambi la password e avvisi l'amministratore della box."),
}
_TXT["en-GB"] = _TXT["en-US"]


def abreger_ua(ua: Any) -> str:
    """« Firefox 131 sur Linux » en une ligne courte, jamais plus de 80 caractères, sans saut de ligne."""
    ua = re.sub(r"[\x00-\x1f\x7f]+", " ", str(ua or "")).strip()
    if not ua:
        return "?"
    nav = ""
    for motif, nom in (("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"),
                       ("Chromium", "Chromium"), ("Safari", "Safari"), ("SecuBox Companion", "SecuBox Companion"),
                       ("curl", "curl")):
        m = re.search(re.escape(motif) + r"[/ ]?(\d+)?", ua)
        if m:
            nav = nom + (" " + m.group(1) if m.group(1) else "")
            break
    systeme = next((s for p, s in (("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"), ("Windows", "Windows"),
                                   ("Mac OS X", "macOS"), ("Linux", "Linux")) if p in ua), "")
    court = (nav + (" / " + systeme if systeme and nav else systeme)) if (nav or systeme) else ua
    return court[:80]


def composer(username: str, details: Dict[str, Any], langue: Optional[str], maintenant: Optional[datetime] = None) -> Tuple[str, str]:
    t = _TXT.get(langue or "", _TXT["fr-FR"])
    quand = (maintenant or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S UTC")
    mfa = t[7] if details.get("second_facteur") is True else t[8]
    ip = re.sub(r"[^0-9A-Fa-f:.]", "", str(details.get("ip") or "")) or "?"
    corps = (f"{t[1]}\n\n{t[2]} : {username}\n{t[3]} : {quand}\n{t[4]} : {ip}\n"
             f"{t[5]} : {abreger_ua(details.get('user_agent'))}\n{t[6]} : {mfa}\n\n{t[9]}\n")
    return t[0], corps


def _auditer(evenement: str, compte: str, **champs: Any) -> None:
    try:
        from secubox_core import comptes_admin
        comptes_admin.auditer(evenement, compte=compte, **champs)
    except OSError as exc:
        log.warning("audit.log non écrit (%s) : %s %s", exc.__class__.__name__, evenement, compte)


def _sous_le_plafond(compte: str, maintenant: float) -> bool:
    with _VERROU:
        recents = [t for t in _ENVOIS.get(compte, []) if maintenant - t < 3600]
        if len(recents) >= MAX_PAR_HEURE:
            _ENVOIS[compte] = recents
            return False
        recents.append(maintenant)
        _ENVOIS[compte] = recents
        return True


def _envoyer_mail(destinataire: str, sujet: str, corps: str) -> None:
    from secubox_core import courriel
    courriel.envoie(destinataire, sujet, corps)


def notifier(username: str, details: Dict[str, Any], *, lire_compte: Optional[Callable[[str], Optional[dict]]] = None,
             envoyer: Optional[Callable[[str, str, str], None]] = None, maintenant: Optional[float] = None) -> Optional[str]:
    """Envoie l'avis (synchrone : à appeler depuis `declencher`). Rend le résultat (« envoye », « echec », « limite »)
    ou None si rien n'est demandé. Ne lève jamais."""
    try:
        if lire_compte is None:
            from secubox_core import user_store
            lire_compte = user_store.get_user
        u = lire_compte(username)
        if not isinstance(u, dict) or "mail" not in (u.get("avis_connexion") or []) or u.get("enabled") is False:
            return None
        dest = u.get("email")
        if not (isinstance(dest, str) and "@" in dest and not re.search(r"[\s\r\n<>]", dest)):
            _auditer("avis_connexion_sans_adresse", username, canal="mail")
            return None
        if not _sous_le_plafond(username, maintenant if maintenant is not None else time.time()):
            _auditer("avis_connexion_limite", username, canal="mail", ip=details.get("ip"))
            return "limite"
        envoyer = envoyer or _envoyer_mail
        sujet, corps = composer(username, details, _langue.lire(username) or _langue.lire_defaut())
        try:
            envoyer(dest, sujet, corps)
        except Exception as exc:  # noqa: BLE001 — relais absent, refusé, délai : la connexion est déjà ouverte
            log.warning("avis de connexion de %s non envoyé (%s)", username, exc.__class__.__name__)
            _auditer("avis_connexion_echec", username, canal="mail", ip=details.get("ip"), motif=exc.__class__.__name__)
            return "echec"
        _auditer("avis_connexion_envoye", username, canal="mail", ip=details.get("ip"),
                 second_facteur=details.get("second_facteur") is True)
        return "envoye"
    except Exception:  # noqa: BLE001 — filet : un avis ne fait jamais échouer quoi que ce soit
        log.exception("avis de connexion de %s : erreur inattendue", username)
        return None


def declencher(username: str, details: Dict[str, Any], **kw: Any) -> Optional[threading.Thread]:
    """Rend la main tout de suite. Source non humaine ou plafond de fils atteint : rien ne part (audité)."""
    if details.get("source") in SOURCES_IGNOREES:
        return None
    if not _FILS.acquire(blocking=False):
        _auditer("avis_connexion_abandonne", username, motif="trop_d_envois_simultanes")
        return None

    def _travail() -> None:
        try:
            notifier(username, dict(details), **kw)
        finally:
            _FILS.release()
    try:
        fil = threading.Thread(target=_travail, name="avis-connexion", daemon=True)
        fil.start()
    except RuntimeError:
        _FILS.release()
        log.warning("avis de connexion de %s : fil non démarré", username)
        return None
    return fil
