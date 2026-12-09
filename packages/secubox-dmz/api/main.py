# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API de la page de suivi de la DMZ (#4482), socket /run/secubox/dmz.sock, utilisateur secubox-dmz.

  GET  /health
  GET  /releve     dernier relevé (cache, tâche de fond toutes les 60 s) + mini-séries 24 h (require_lecture ;
                   lecteur qui n'est pas un administrateur réel : agrégats seulement, ni adresse ni événement)
  POST /modifier   geste sur le réglage : ajouter (nom, http_port, dnat ; arrive coupée), editer (champs d'une redirection existante, #4597), activer, couper, mode, portee (wan, lan, maillage d'un vhost par nom, #4550 ; require_jwt)
  POST /reexaminer {"nom": ...}  remet un nom refusé en candidat et lance l'examen tout de suite (#4558 ; require_jwt)
  POST /revenir    retour à la version précédente du réglage (require_jwt)

Tout passe par `sudo -n /usr/sbin/secubox-dmzctl <verbe>` (sudoers à argv exact) : l'API ne lit ni n'écrit le réglage
(root 0640) ni aucune règle. Le ctl modifie par double tampon (ombre, validation, copie, remplacement atomique) et audite.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from secubox_core.auth import est_admin_reel, require_jwt, require_lecture
from secubox_core.i18n import ErreurApi, Traducteur, installer_i18n

log = logging.getLogger("secubox-dmz")
app = FastAPI(title="secubox-dmz", docs_url=None, redoc_url=None, openapi_url=None)
# Traduction des messages (bêta 3, lot G) : `detail` reste le français, `code` + `message` ajoutés (#4495).
I18N = Path(__file__).resolve().parent / "i18n"
CAT = installer_i18n(app, I18N)
T = Traducteur(I18N)

CTL = os.environ.get("SBX_DMZ_CTL", "/usr/sbin/secubox-dmzctl")
ETAT = Path(os.environ.get("SBX_DMZ_API_ETAT", "/var/lib/secubox-dmz-api"))
PERIODE_S = 60
ECHANTILLON_S = 290
ECHANTILLONS_MAX = 320          # ~26 h à un échantillon par 5 min
ACTEUR_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
ID_RE = r"^[a-z0-9][a-z0-9-]{0,39}$"
NOM_RE = r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
# Chemin facultatif (#4623) ; « .. », « // », segment « . » refusés par le ctl (validation complète).
CIBLE_RE = r"^https?://[0-9.]{7,15}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,128})?$"
IPV4_RE = r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"

_reveil = threading.Event()
_verrou = threading.Lock()


def _ctl(verbe: str, *args: str, entree: str | None = None, delai: float = 90) -> subprocess.CompletedProcess:
    argv = ["sudo", "-n", CTL, verbe, *args]
    try:
        return subprocess.run(argv, input=entree, capture_output=True, text=True, timeout=delai, check=False)
    except subprocess.TimeoutExpired as e:
        raise ErreurApi(502, "dmz.ctl_delai", "le contrôleur DMZ n'a pas répondu à temps", catalogue=CAT) from e
    except OSError as e:
        raise ErreurApi(502, "dmz.ctl_injoignable", "contrôleur DMZ injoignable : {erreur}", catalogue=CAT, erreur=e) from e


def _ecrire(chemin: Path, contenu: str) -> None:
    tmp = chemin.with_name(chemin.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(contenu)
    os.replace(tmp, chemin)


def _lire_json(chemin: Path, defaut):
    try:
        with open(chemin, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return defaut
    except (OSError, ValueError) as e:
        log.warning("%s illisible : %s", chemin, e)
        return defaut


def echantillon(releve: dict) -> dict:
    """Compteurs cumulés et jauges retenus pour les mini-séries (aucune adresse)."""
    nft = releve.get("nft") or {}
    regles = nft.get("regles") or {}
    ens = nft.get("ensembles") or {}
    conn = {}
    for cle, c in regles.items():
        chaine, _, comm = cle.partition("|")
        if chaine == "prerouting" and comm.startswith("dmz:"):
            conn[comm[4:]] = c.get("paquets", 0)
    coupes = sum(c.get("paquets", 0) for k, c in regles.items() if k.endswith(":ban") or k.endswith(":debit")
                 or k.endswith("dmz:passerelle"))
    return {"t": int(time.time()), "conn": conn, "coupes": coupes,
            "bans": ens.get("bans4"), "observes": ens.get("observes4")}


def releve_maintenant() -> None:
    """Relevé par le ctl (root, lecture seule) → cache fichier ; échantillon d'historique toutes les ~5 min."""
    with _verrou:
        r = _ctl("releve")
        if r.returncode != 0:
            log.warning("relevé refusé (%s) : %s", r.returncode, (r.stderr or "")[-300:])
            return
        try:
            releve = json.loads(r.stdout)
        except ValueError:
            log.warning("relevé illisible")
            return
        ETAT.mkdir(parents=True, exist_ok=True)
        _ecrire(ETAT / "releve.json", json.dumps(releve, ensure_ascii=False))
        hist = _lire_json(ETAT / "historique.json", [])
        if not isinstance(hist, list):
            hist = []
        if not hist or time.time() - hist[-1].get("t", 0) >= ECHANTILLON_S:
            hist.append(echantillon(releve))
            _ecrire(ETAT / "historique.json", json.dumps(hist[-ECHANTILLONS_MAX:]))


async def _boucle() -> None:
    dernier = 0.0
    while True:
        if time.time() - dernier >= PERIODE_S or _reveil.is_set():
            _reveil.clear()
            dernier = time.time()
            try:
                await asyncio.to_thread(releve_maintenant)
            except HTTPException as e:
                log.warning("relevé : %s", e.detail)
        await asyncio.sleep(3)


@app.on_event("startup")
async def _demarrer() -> None:
    if os.environ.get("SBX_DMZ_SANS_FOND") != "1":
        asyncio.get_running_loop().create_task(_boucle())


def series(hist: list[dict]) -> dict:
    """24 cases d'une heure (la plus récente à droite). Compteur cumulé : somme des écarts (une remise à zéro du
    compteur, après une application, repart de la nouvelle valeur) ; jauge : dernière valeur de l'heure. Heure sans
    échantillon : None (jamais 0)."""
    fin = time.time()
    conn: list[int | None] = [None] * 24
    coupes: list[int | None] = [None] * 24
    bans: list[int | None] = [None] * 24
    for prec, cour in zip(hist, hist[1:]):
        h = int((fin - cour.get("t", 0)) // 3600)
        if not 0 <= h <= 23:
            continue
        i = 23 - h
        dc = 0
        for rid, v in (cour.get("conn") or {}).items():
            a = (prec.get("conn") or {}).get(rid)
            dc += v - a if isinstance(a, int) and v >= a else v
        conn[i] = (conn[i] or 0) + dc
        a, v = prec.get("coupes") or 0, cour.get("coupes") or 0
        coupes[i] = (coupes[i] or 0) + (v - a if v >= a else v)
        if isinstance(cour.get("bans"), int):
            bans[i] = cour["bans"]
    return {"connexions_dnat": conn, "coupes": coupes, "bans": bans,
            "echantillons": len(hist), "premier": hist[0]["t"] if hist else None}


def _restreint(user: Any) -> bool:
    return not (isinstance(user, dict) and est_admin_reel(user))


def _pour_lecteur(releve: dict) -> dict:
    """Lecteur non administrateur : état et agrégats, ni destination, ni adresse, ni événement, ni acteur."""
    garder = ("ts", "reglage_present", "reglage_valide", "actif", "mode", "applique", "emissions_7j")
    out = {k: releve.get(k) for k in garder}
    out["redirections"] = [{k: r.get(k) for k in ("id", "type", "actif", "ports", "port", "protocole")}
                           for r in releve.get("redirections", [])]
    m = releve.get("menaces") or {}
    out["menaces"] = {k: {"heures": (m.get(k) or {}).get("heures"), "actions": (m.get(k) or {}).get("actions")}
                      for k in ("waf", "authwatch")}
    out["menaces"]["lisible"] = bool(m.get("lisible"))
    out["nft"] = {"present": (releve.get("nft") or {}).get("present"),
                  "ensembles": (releve.get("nft") or {}).get("ensembles")}
    return out


@app.get("/health")
async def health():
    return {"status": "ok"}


def _releve_de(user: Any) -> dict:
    releve = _lire_json(ETAT / "releve.json", None)
    if not isinstance(releve, dict):
        raise ErreurApi(503, "dmz.premier_releve", "premier relevé en cours : réessayer dans une minute", catalogue=CAT)
    hist = _lire_json(ETAT / "historique.json", [])
    try:
        age = int((datetime.now(timezone.utc) - datetime.fromisoformat(releve["ts"])).total_seconds())
    except (KeyError, ValueError, TypeError):
        age = None
    restreint = _restreint(user)
    return {"releve": _pour_lecteur(releve) if restreint else releve, "age_s": age, "restreint": restreint,
            "series": series(hist if isinstance(hist, list) else []), "periode_s": PERIODE_S}


@app.get("/releve")
def releve(user=Depends(require_lecture)):
    return _releve_de(user)


class Geste(BaseModel):
    geste: Literal["ajouter", "editer", "activer", "couper", "mode", "portee"]
    id: str | None = Field(default=None, pattern=ID_RE)
    type: Literal["nom", "http_port", "dnat"] | None = None
    mode: Literal["observation", "protection"] | None = None
    description: str | None = Field(default=None, max_length=200)
    destination: str | None = Field(default=None, pattern=IPV4_RE)
    port: int | None = Field(default=None, ge=1, le=65535)
    port_destination: int | None = Field(default=None, ge=1, le=65535)
    ports: list[int] | None = Field(default=None, min_length=1, max_length=16)
    # Redirection par nom (#4495) : noms DNS → cible http(s)://ip[:port][/chemin] sur un port source (validé en entier par le ctl).
    noms: list[Annotated[str, Field(pattern=NOM_RE, min_length=4, max_length=253)]] | None = Field(default=None, min_length=1,
                                                                                    max_length=20)
    protocole: Literal["http", "https"] | None = None
    cible: str | None = Field(default=None, pattern=CIBLE_RE)
    verifier_certificat: bool | None = None
    # Portée d'un vhost (#4550) : où il est joignable ; liste validée en entier (et à nouveau) par le ctl.
    portee: list[Literal["wan", "lan", "maillage"]] | None = Field(default=None, min_length=1, max_length=3)


CHAMPS_EDITABLES = ("description", "destination", "port", "port_destination", "ports", "noms", "protocole", "cible",
                    "verifier_certificat")


def _acteur(user: Any) -> str:
    sub = str(user.get("sub") or "") if isinstance(user, dict) else ""
    if not ACTEUR_RE.fullmatch(sub):
        raise ErreurApi(400, "dmz.acteur_invalide", "identité de l'administrateur invalide", catalogue=CAT)
    return sub


def _geste_ctl(verbe: str, acteur: str, entree: str | None = None) -> dict:
    r = _ctl(verbe, acteur, entree=entree, delai=60)
    if r.returncode != 0:
        msg = (r.stderr or "").strip().splitlines()
        # `detail` inchangé (motif français du contrôleur) ; `message` : préfixe traduit, motif tel quel.
        motif = (msg[-1] if msg else "geste refusé par le contrôleur").replace("[dmz] ERREUR : ", "")
        raise ErreurApi(409, "dmz.refus_ctl", "{motif}", catalogue=CAT, motif=motif)
    _reveil.set()
    return {"ok": True, "note": T("dmz.note_applique", "réglage remplacé ; appliqué par secubox-dmz-appliquer (quelques secondes)")}


@app.post("/modifier")
def modifier(geste: Geste, user=Depends(require_jwt)):
    acteur = _acteur(user)
    if geste.geste in ("activer", "couper") and not geste.id:
        raise ErreurApi(400, "dmz.id_requis", "id requis", catalogue=CAT)
    if geste.geste == "portee" and not (geste.id and geste.portee):
        raise ErreurApi(400, "dmz.portee_requise", "id et portee requis", catalogue=CAT)
    if geste.geste == "mode" and not geste.mode:
        raise ErreurApi(400, "dmz.mode_requis", "mode requis", catalogue=CAT)
    if geste.geste == "editer":
        if not geste.id:
            raise ErreurApi(400, "dmz.id_requis", "id requis", catalogue=CAT)
        if geste.type or geste.mode or geste.portee:
            raise ErreurApi(400, "dmz.editer_hors_champ", "type, mode et portée ne se changent pas par « editer »", catalogue=CAT)
        if all(getattr(geste, k) is None for k in CHAMPS_EDITABLES):
            raise ErreurApi(400, "dmz.editer_champ_requis", "au moins un champ à modifier", catalogue=CAT)
    if geste.geste == "ajouter":
        if geste.type == "nom":
            if not (geste.id and geste.noms and geste.cible):
                raise ErreurApi(400, "dmz.nom_champs_requis", "id, noms et cible requis", catalogue=CAT)
        elif not (geste.id and geste.type and geste.destination):
            raise ErreurApi(400, "dmz.champs_requis", "id, type et destination requis", catalogue=CAT)
        if geste.type == "http_port" and not geste.port:
            raise ErreurApi(400, "dmz.port_requis", "port requis", catalogue=CAT)
        if geste.type == "dnat" and not geste.ports:
            raise ErreurApi(400, "dmz.ports_requis", "ports requis", catalogue=CAT)
    # ensure_ascii : un caractère non encodable (demi-paire isolée) devient un échappement, jamais une 500.
    corps = json.dumps(geste.model_dump(exclude_none=True), ensure_ascii=True)
    return _geste_ctl("modifier", acteur, corps)


@app.post("/revenir")
def revenir(user=Depends(require_jwt)):
    return _geste_ctl("revenir", _acteur(user))


class Reexamen(BaseModel):
    nom: str = Field(pattern=NOM_RE, min_length=4, max_length=253)


@app.post("/reexaminer")
def reexaminer(corps: Reexamen, user=Depends(require_jwt)):
    r = _ctl("reexaminer", _acteur(user), corps.nom, delai=60)
    if r.returncode != 0:
        msg = (r.stderr or "").strip().splitlines()
        motif = (msg[-1] if msg else "réexamen refusé par le contrôleur").replace("[dmz] ERREUR : ", "")
        raise ErreurApi(409, "dmz.refus_ctl", "{motif}", catalogue=CAT, motif=motif)
    _reveil.set()
    return {"ok": True, "note": T("dmz.note_reexamen", "nom remis en candidat ; examen lancé (quelques secondes)")}
