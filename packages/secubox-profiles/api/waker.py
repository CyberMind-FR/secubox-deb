# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: profiles — secubox-waker : activator (réveil-sur-accès + splash)
CyberMind — https://cybermind.fr

nginx route un vhost on-demand DOWN vers /_wake/<vhost>. Le waker : résout
vhost->module, prend un verrou par-module (UN seul réveil pour N requêtes
concurrentes), et soit signale « up » (nginx re-proxifie), soit tire le réveil
(sudo->secubox-wakectl) et sert le splash 503+Retry-After. Cap de fréquence de
réveil contre les tempêtes. Ne pilote JAMAIS le système en direct (webui->ctl).
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import subprocess
import threading
import time
from pathlib import Path

from fastapi import FastAPI, Request, Depends
from fastapi.responses import HTMLResponse, Response

from .etat_panne import qualifie
from .langue import EPINGLE, LANGUES, negocier, textes_panne
from .lifecycle import effective_lifecycle, wake_budget
from .manifest import Manifest, load_all
from .state import load_pins
from .observe import is_on
from .observe import observe as _observe_one

DEFAULT_ROOT = Path("/etc/secubox")
# Lu UNE fois au chargement du module, pas à chaque 503 : le splash s'auto-
# recharge (meta refresh) donc un client qui attend le réveil tape ce chemin
# en boucle — relire le fichier à chaque requête est de l'I/O disque inutile
# dans un chemin chaud.
_TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


def _gabarits(nom: str) -> dict[str, str]:
    """{langue: texte} : la page française et ses variantes traduites pré-générées (bêta 3, #4376). Une variante
    absente ou illisible n'empêche rien : la langue retombe sur le français."""
    out = {"fr-FR": (_TEMPLATES / f"{nom}.html").read_text(encoding="utf-8")}
    for lg in LANGUES[1:]:
        try:
            out[lg] = (_TEMPLATES / f"{nom}.{lg}.html").read_text(encoding="utf-8")
        except OSError:
            pass
    return out


_WAKING = _gabarits("waking")
_TEMPLATE_TEXT = _WAKING["fr-FR"]

# Page des VRAIES pannes. Distincte de la page d'attente, et c'est tout
# l'enjeu : un module always-on qui ne repond pas ne sera reveille par
# personne. Lui servir la page d'attente ferait esperer un reveil qui
# n'arriverait jamais.
_DOWN = _gabarits("down")
_DOWN_TEXT = _DOWN["fr-FR"]
_WAKE_MIN_INTERVAL_S = 20.0

# Chemin partagé avec api.sleeper.WAKE_LOCK_FILE (même valeur littérale — pas
# d'import croisé waker<->sleeper, les deux processus ne communiquent QUE par
# ce fichier). Le sleeper le lit en best-effort (_read_wake_locked) pour ne
# jamais rendormir un module que le waker vient de réveiller. TTL > à la fois
# _WAKE_MIN_INTERVAL_S (20s, sinon l'entrée serait purgée avant la fin de la
# fenêtre anti-rafale ci-dessous) et à l'intervalle de tick par défaut du
# sleeper (api/sleeper_daemon.py DEFAULT_INTERVAL_S=30s), avec une marge pour
# le jitter/latence d'un tick.
_WAKE_ACTIVE_PATH = Path("/run/secubox/waker-active.json")
_WAKE_ACTIVE_TTL_S = 90.0

_locks: dict[str, asyncio.Lock] = {}
_last_wake: dict[str, float] = {}


log = logging.getLogger("secubox-waker")


from . import streamlit_apps as _streamlit
import re

from fastapi import HTTPException
from secubox_core.auth import _bearer, require_lecture

# GARDE DU RÉVEIL (#4258). `/_wake/<vhost>` n'est joignable que par le front (sbxwaf, error_page de nginx) : c'est la
# page d'un vhost PUBLIC endormi, servie à l'internaute qui le visite. Depuis #1256 elle portait `require_lecture` :
# hors LAN, le visiteur recevait un 401 JSON et rien ne réveillait le module (gk2 : gitea ne s'éveillait que par la
# sonde interne secubox-webos-hotes, depuis le LAN). La garde est donc celle du visiteur anonyme, avec ce qu'elle
# autorise de PLUS ÉTROIT : un réveil d'un module déclaré à la demande (garde de wake() inchangée), au plus un toutes
# les _WAKE_MIN_INTERVAL_S, et JAMAIS pour un robot ou un client programmatique — seule une vraie visite réveille.
_UA_NON_VISITE = re.compile(
    r"bot\b|bot/|crawl|spider|slurp|externalhit|preview|monitor|uptime|scan|archiver|"
    r"^curl/|^wget/|python-|httpx|aiohttp|go-http-client|okhttp|java/|libwww|^secubox-",
    re.I)


def visite_reelle(ua: str) -> bool:
    """Un User-Agent de navigateur ? Vide ou robot/client programmatique = non (aucun réveil)."""
    ua = (ua or "").strip()
    return bool(ua) and _UA_NON_VISITE.search(ua) is None


async def garde_reveil(request: Request) -> dict:
    """Garde de `/_wake`. Lecteur reconnu (`require_lecture` : jeton ou tableau de bord LAN) : toutes les branches,
    comme avant. Sinon, visiteur ANONYME : il n'atteint QUE le réveil d'un module déclaré eager/on-demand, borné par
    _WAKE_MIN_INTERVAL_S ; toute autre branche (Streamlit, panne qualifiée, épingle, inconnu) lui rend la page
    d'attente statique sans rien tirer ni rien dire. Le filtre de User-Agent n'est PAS une garde (un UA se forge) :
    il écarte seulement les robots polis et les sondes ; la borne réelle est l'intervalle de réveil."""
    visite = visite_reelle(request.headers.get("user-agent", ""))
    try:
        creds = await _bearer(request)
        lecteur = await require_lecture(request, creds)
        return {"anonyme": False, "visite": visite, "lecteur": lecteur}
    except HTTPException:
        return {"anonyme": True, "visite": visite}


def _root() -> Path:
    """Racine de config — surchargeable en test via SECUBOX_PROFILES_ROOT
    (même motif que api/web.py::_root)."""
    return Path(os.environ.get("SECUBOX_PROFILES_ROOT", str(DEFAULT_ROOT)))


def _lock(mid: str) -> asyncio.Lock:
    lk = _locks.get(mid)
    if lk is None:
        lk = asyncio.Lock()
        _locks[mid] = lk
    return lk


def _resolve(vhost: str, manifests: dict[str, Manifest]) -> str | None:
    for mid, m in manifests.items():
        if m.portal_domain == vhost:
            return mid
    return None


def _fire_wake(mid: str) -> None:
    # webui->ctl : le réveil privilégié passe par le ctl root, jamais en process.
    # systemd-run (PAS sudo nu) : ce service tourne ProtectSystem=strict avec
    # ReadWritePaths réduit à /run/secubox ; un enfant sudo hériterait de ce
    # même sandbox et secubox-wakectl (qui écrit le snapshot 4R + l'audit et
    # pilote systemd/LXC) verrait tout le reste en lecture seule (EROFS) —
    # même leçon que secubox-profilectl 0.6.1 (MODULE-COMPLIANCE.md,
    # « systemd-run » section). --collect --quiet nettoie l'unit transitoire
    # automatiquement. Volontairement PAS --wait/--pipe : contrairement au
    # panel (qui attend le résultat de profilectl), le waker tire le réveil
    # et rend la main tout de suite (fire-and-forget) — il ne bloque jamais
    # une requête HTTP sur l'issue du réveil, sinon le splash lui-même
    # traînerait. Le sudoers grant matche ce préfixe fixe exact.
    p = subprocess.Popen(
        ["sudo", "-n", "/usr/bin/systemd-run", "--collect", "--quiet",
         "/usr/sbin/secubox-wakectl", "wake", mid, "--json"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Reaper : sans .wait(), l'enfant devient un zombie <defunct> permanent
    # (personne n'appelle waitpid) — sur un service long-vécu qui réveille
    # potentiellement des dizaines de modules, ça accumule sans borne (même
    # défaut que l'avalanche perf WireGuard déjà rencontrée sur ce dépôt). Un
    # thread daemon court-vif attend la fin sans bloquer la boucle asyncio.
    threading.Thread(target=p.wait, daemon=True).start()


_IP_STREAMLIT = os.environ.get("SECUBOX_STREAMLIT_IP", "10.100.0.50")
_ROUTES_PATH = Path(os.environ.get("SECUBOX_WAF_ROUTES",
                                   "/etc/secubox/waf/haproxy-routes.json"))


def _lire_routes() -> dict:
    """Le fichier de routes que lit sbxwaf. Illisible = aucune route.

    Rendre {} sur erreur n'est pas une facilite : c'est la garde. Sans routes,
    aucun vhost n'est reconnu comme Streamlit, et le repli ne s'ouvre pas — le
    comportement d'avant, jamais un reveil au hasard.
    """
    try:
        return json.loads(_ROUTES_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _fire_wake_streamlit(app: str) -> None:
    """Tire le reveil d'une application Streamlit par le ctl root.

    MEME REGLE QUE LE REVEIL DES MODULES : le privilege passe par
    `secubox-wakectl`, jamais en process. `systemd-run` et non `sudo` nu, pour
    la meme raison qu'au-dessus — ce service tourne sous ProtectSystem=strict,
    et un enfant sudo heriterait du meme bac a sable.

    Fire-and-forget, avec le meme faucheur : sans `.wait()`, chaque reveil
    laisserait un zombie sur un service long-vecu.
    """
    p = subprocess.Popen(
        ["sudo", "-n", "/usr/bin/systemd-run", "--collect", "--quiet",
         "/usr/sbin/secubox-wakectl", "wake-streamlit", app, "--json"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    threading.Thread(target=p.wait, daemon=True).start()


def _epingle_off(mid: str) -> bool:
    """Le module est-il epingle sur 'off' ? (#1028)

    RELU A CHAQUE APPEL, jamais mis en cache. Une epingle posee depuis le
    panneau doit valoir immediatement : la mettre en cache signifierait qu'un
    module reste reveillable jusqu'au prochain redemarrage du waker, et
    l'operateur constaterait que son geste « n'a pas pris ».

    Un fichier illisible ne bloque RIEN : on ne sait pas, donc on laisse le
    comportement d'avant. Refuser tous les reveils sur un pins.toml casse
    transformerait une erreur de syntaxe en panne generale.
    """
    try:
        return load_pins(_root() / "profiles" / "pins.toml").get(mid) == "off"
    except Exception:  # noqa: BLE001 — voir la docstring
        log.warning("wake: pins illisibles, epingles ignorees pour ce reveil")
        return False


def _reponse_epingle(mid: str, langue: str = "fr-FR") -> Response:
    """Ce module est eteint PAR DECISION. On le dit, sans page d'attente."""
    titre, phrase, suite = EPINGLE.get(langue, EPINGLE["fr-FR"])
    phrase = phrase.replace("{mid}", f"<b>{html.escape(mid)}</b>")
    return HTMLResponse(
        f"<!doctype html><html lang={langue[:2]}><meta charset=utf-8>"
        f"<title>{titre}</title>"
        "<style>body{font-family:'Courier Prime',monospace;background:#0b1014;"
        "color:#cfe3ea;display:grid;place-items:center;min-height:100vh;"
        "margin:0;padding:2rem;text-align:center;line-height:1.6}"
        "b{color:#00d4ff}</style>"
        f"<div><p>{phrase}</p><p>{suite}</p></div>",
        status_code=503, headers={"Vary": "Accept-Language"},
    )


def _write_wake_active() -> None:
    """Persiste l'ensemble des modules ayant un réveil récent (`_last_wake`)
    dans /run/secubox/waker-active.json — le seul canal par lequel le sleeper
    (api.sleeper._read_wake_locked / WAKE_LOCK_FILE) apprend qu'un réveil est
    en cours et ne doit pas rendormir le module immédiatement après. Purge
    d'abord les entrées plus vieilles que _WAKE_ACTIVE_TTL_S (évite une
    croissance non bornée de _last_wake sur un service long-vécu). Best-
    effort strict : le réveil lui-même (webui->ctl, déjà tiré via
    `_fire_wake`) ne doit JAMAIS échouer à cause d'une panne d'écriture ici —
    une IOError/OSError est donc avalée."""
    now = time.monotonic()
    for stale in [mid for mid, t in _last_wake.items() if now - t >= _WAKE_ACTIVE_TTL_S]:
        del _last_wake[stale]
    try:
        _WAKE_ACTIVE_PATH.write_text(json.dumps(sorted(_last_wake)), encoding="utf-8")
    except OSError:
        pass


def _unite_de(m) -> str:
    """Unite systemd d'un module, telle que la declare son manifeste."""
    return getattr(m, "unit", None) or getattr(m, "service", None) or f"secubox-{m.id}"


def _conteneur_de(m) -> str | None:
    """Nom du conteneur LXC quand le module y vit, sinon None (hote)."""
    return getattr(m, "lxc", None) or getattr(m, "container", None)


def _splash(module: str, budget: float, retry: int, langue: str = "fr-FR") -> HTMLResponse:
    # The splash is static + JS-driven (service name from the vhost hostname,
    # elapsed time from sessionStorage) — the SAME page nginx serves for phase-2
    # (backend up but still booting) — so it needs no server-side substitution.
    # module/budget stay in the signature: `retry` drives the Retry-After header
    # (derived from the wake budget by the caller); the body is served verbatim.
    return HTMLResponse(_WAKING.get(langue, _TEMPLATE_TEXT), status_code=503,
                        headers={"Retry-After": str(retry), "Cache-Control": "no-store", "Vary": "Accept-Language"})


def create_app() -> FastAPI:
    app = FastAPI(title="SecuBox Waker", docs_url=None, redoc_url=None)

    @app.get("/_wake/{vhost}")
    async def wake_vhost(vhost: str, request: Request, garde: dict = Depends(garde_reveil)) -> Response:
        manifests = load_all(_root() / "modules.d")
        mid = _resolve(vhost, manifests)
        lg = negocier(request.headers.get("accept-language"))   # bêta 3 (#4376) : la page dans la langue du navigateur
        # #4258 : un visiteur anonyme n'atteint QUE le réveil borné d'un module à la demande (cf. garde_reveil).
        if garde["anonyme"] and (mid is None or _epingle_off(mid)
                                 or effective_lifecycle(manifests[mid]) not in ("eager", "on-demand")):
            return _splash(vhost, 0.0, retry=300, langue=lg)
        if mid is None:
            # VHOST NON DECLARE. Un 404 ici remontait a nginx comme une page
            # brute — c'est ce que l'utilisateur voyait sur les vhosts tombes
            # apres un redemarrage. On rend la page d'attente, et on JOURNALISE
            # le nom : ce journal est la liste de ce qu'il reste a declarer.
            #
            # On ne reveille rien pour autant : `wake()` refuse les modules
            # inconnus, et c'est une garde voulue — un 5xx ne doit pas devenir
            # un droit de demarrer un service arbitraire.
            # REPLI STREAMLIT (#1018). Une application Streamlit n'a pas de
            # manifeste : elle est creee dynamiquement par la forge, et lui en
            # fabriquer un deriverait des la creation suivante. 28 vhosts
            # rendaient 502 en 0,1 s faute de ce repli, alors que leur unite
            # existait — simplement arretee.
            #
            # LA GARDE CI-DESSUS EST PRESERVEE. On ne se fie pas au nom du
            # vhost : l'autorite est le fichier de ROUTES. Un vhost inconnu
            # continue de ne rien reveiller, comme voulu — seul un vhost
            # effectivement route vers le conteneur Streamlit ouvre ce chemin.
            app = _streamlit.app_depuis_vhost(vhost)
            if app is not None and vhost in _streamlit.vhosts_streamlit(
                    _lire_routes(), _IP_STREAMLIT):
                if not garde["visite"]:                           # #4258 : un robot ne réveille rien
                    return _splash(app, 0.0, retry=300, langue=lg)
                log.info("wake: application Streamlit %s (vhost %s)", app, vhost)
                _fire_wake_streamlit(app)
                return _splash(app, 0.0, retry=10, langue=lg)
            log.warning("wake: vhost non declare, aucun reveil possible: %s", vhost)
            return _splash(vhost, 0.0, retry=10, langue=lg)
        m = manifests[mid]

        # UNE EPINGLE 'off' EST UNE DECISION, PAS UNE PANNE (#1028).
        #
        # Le waker rallumait un module que l'operateur avait explicitement
        # eteint : constate sur gk2, ou `glances` — epingle `off` — revenait
        # vingt secondes apres son arret, reveille par une simple visite de son
        # vhost. La decision etait ecrite dans pins.toml ; ce chemin-ci ne la
        # lisait pas.
        #
        # ON LE DIT PLUTOT QUE DE SERVIR UNE PAGE D'ATTENTE. Une page qui
        # annonce un reveil imminent pour un module qu'on ne reveillera pas
        # ferait patienter indefiniment — le meme mensonge que la page d'attente
        # servie a un module en vraie panne, corrige plus bas.
        if _epingle_off(mid):
            log.info("wake: %s est epingle 'off' — aucun reveil (decision operateur)", mid)
            return _reponse_epingle(mid, lg)

        if effective_lifecycle(m) in ("always-on", "manual"):
            # Backend cense tourner en permanence : ce n'est pas un endormi,
            # c'est une VRAIE panne. La page d'attente mentirait — personne ne
            # va le relever. On laisse remonter l'erreur.
            # 502 NU = page brute cote navigateur. C'est ce que voyait
            # l'utilisateur sur zigbee : un corps vide, aucune explication.
            # Le raisonnement (ne pas mentir avec une page d'attente) etait
            # juste ; il manquait la troisieme page.
            # QUALIFIER AVANT D'AFFICHER. « Ne repond pas » recouvre quatre
            # situations qui n'appellent pas la meme reaction : demarrage en
            # cours, boucle de redemarrage, arret franc, ou reponse trop lente
            # (504). Servir le meme texte aux quatre laisse deviner.
            #
            # Le cas zigbee l'a montre : la page disait « rien ne va le relever
            # tout seul » alors que le service se relançait une fois par minute
            # depuis 4050 tentatives — l'inverse de ce qui se passait.
            amont = request.headers.get("X-SecuBox-Origin-Status", "")
            statut = int(amont) if amont.isdigit() else 502
            p = qualifie(_unite_de(m), conteneur=_conteneur_de(m),
                         statut_amont=statut)
            log.warning("wake: %s est %s — etat %s (%d redemarrages)",
                        mid, effective_lifecycle(m), p.etat, p.redemarrages)
            titre, explication, action = textes_panne(p.etat, lg, p.redemarrages) or (p.titre, p.explication, p.action)
            corps = (_DOWN.get(lg, _DOWN_TEXT)
                     .replace("__TITRE__", html.escape(titre))
                     .replace("__EXPLICATION__", explication)
                     .replace("__ACTION__", html.escape(action)))
            entetes = {"Cache-Control": "no-store", "X-Sbx-Etat": p.etat, "Vary": "Accept-Language"}
            # Retry-After n'est pose QUE si reessayer a un sens. Le poser sur
            # une boucle de redemarrage inviterait le navigateur a insister sur
            # un service qui echoue de facon reproductible.
            if p.reessayer is not None:
                entetes["Retry-After"] = str(p.reessayer)
            return HTMLResponse(corps, status_code=statut, headers=entetes)
        if is_on(_observe_one(m)):
            return Response(status_code=200, headers={"X-Sbx-Wake": "up"})
        if not garde["visite"]:
            # #4258 : un robot ou une sonde ne réveille rien ; il reçoit la page d'attente (503 + Retry-After).
            log.info("wake: %s — pas une visite (robot/sonde), aucun reveil", mid)
            return _splash(mid, wake_budget(m), retry=300, langue=lg)
        async with _lock(mid):
            now = time.monotonic()
            if now - _last_wake.get(mid, 0.0) >= _WAKE_MIN_INTERVAL_S:
                _last_wake[mid] = now
                _fire_wake(mid)
                _write_wake_active()
            budget = wake_budget(m)
            return _splash(mid, budget, retry=max(3, int(budget / 5)), langue=lg)

    return app


app = create_app()
