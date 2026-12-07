# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SecuBox-Deb :: connecteur Freebox — API locale (socket /run/secubox/freebox.sock).

  GET  /status          état de la connexion à la Freebox, droits (lecture gardée : require_lecture)
  GET  /autoriser/etat  état de la demande d'autorisation en cours
  GET  /appareils       appareils du réseau (noms, adresses) vus par la Freebox
  GET  /connexion       état de la connexion Internet, IPv6 délégué
  GET  /pare-feu        pare-feu IPv6 et exceptions
  GET  /redirections    redirections de ports IPv4
  POST /redirections   pose une redirection {proto, port_externe, ip_lan, port_local, commentaire, confirme:true} (administrateur, #4209)
  DELETE /redirections/{id}  retire une redirection « SecuBox : » (administrateur, #4209)
  POST /autoriser       demande d'autorisation       (administrateur : require_jwt)
  POST /revoquer        oublier l'autorisation       (administrateur)
  GET  /explorer        lecture brute d'un chemin    (administrateur)
  GET  /maillage-distant  redirection UDP du maillage, exception IPv6, contrôle de l'IPv6 fixe (lecture)
  POST /maillage-distant  pose/corrige la redirection et l'exception IPv6 {confirme:true} (administrateur, #3742)
  GET  /dmz             état de la DMZ (activée ? vers la box ?) (lecture, #4439)
  POST /dmz             {actif, confirme:true, confirme_dmz:true} active/désactive la DMZ vers la box (administrateur, #4439)
  GET  /sas-telnet      redirection TCP 23 du sas telnet comparée à la demande du sas (lecture, #4439)
  POST /sas-telnet      {confirme:true} pose/corrige/retire la redirection TCP 23 « SecuBox » (administrateur, #4439)
  GET  /maillage-auto   redirection UDP du port wg-mesh comparée à la demande du maillage (lecture, #4566)
  POST /maillage-auto   {confirme:true} pose/corrige/retire la redirection « SecuBox : maillage auto (wg-mesh) » (administrateur, #4566)
  GET  /health          vivacité (publique)

Le jeton d'application ne sort jamais de la box : aucune route ne le rend.
"""
from __future__ import annotations

import os
import re

from fastapi import Depends, FastAPI, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from secubox_core.auth import require_jwt, require_lecture

from . import client as C
from . import dnscontrole as DC
from . import maillage as MA
from . import automesh as AM
from . import sas as SAS
from . import magasin as M
from . import service as S

app = FastAPI(title="SecuBox Freebox", version="0.5.0")

CHEMIN_MAGASIN = os.environ.get("SECUBOX_FREEBOX_MAGASIN", "/var/lib/secubox/freebox/app.json")
HOTE = os.environ.get("SECUBOX_FREEBOX_HOTE", C.HOTE_DEFAUT)


def _fabriquer():
    mag = M.Magasin(CHEMIN_MAGASIN)
    return S.Freebox(C.Client(C.transport_http, mag, hote=HOTE), mag)


_service = _fabriquer()

# Lecture brute (administrateur) : seulement ce qui décrit le réseau, jamais la session, le système ni les redémarrages.
_EXPLORER_OK = re.compile(r"^(lan|connection|fw|network|dhcp|nat|ipv6|wifi)/[a-z0-9_./-]*$")


def _repondre(f):
    """Exécute `f` et traduit les erreurs en codes HTTP et messages clairs (jamais de trace technique)."""
    try:
        return f()
    except C.NonAutorise as e:
        return JSONResponse({"erreur": str(e)}, status_code=409)
    except C.DroitManquant as e:
        return JSONResponse({"erreur": str(e), "droit_manquant": True}, status_code=403)
    except C.Injoignable as e:
        return JSONResponse({"erreur": str(e)}, status_code=503)
    except C.ErreurFreebox as e:
        return JSONResponse({"erreur": str(e)}, status_code=502)
    except ValueError as e:
        return JSONResponse({"erreur": str(e)}, status_code=400)


@app.get("/health")
async def health():
    return {"status": "ok", "module": "freebox"}


@app.get("/status", dependencies=[Depends(require_lecture)])
def status():
    return _service.statut()


@app.get("/autoriser/etat", dependencies=[Depends(require_lecture)])
def autoriser_etat():
    return _repondre(_service.etat_autorisation)


@app.get("/appareils", dependencies=[Depends(require_lecture)])
def appareils():
    return _repondre(lambda: {"appareils": _service.appareils()})


@app.get("/appareils-non-classes", dependencies=[Depends(require_jwt)])
def appareils_non_classes(macs_connues: str = ""):
    """Suggestions de classement (#2940) : appareils vus par la Freebox dont la MAC n'est
    pas dans `macs_connues` (liste separee par des virgules, deja classes cote NAC)."""
    macs = {m.strip().lower() for m in macs_connues.split(",") if m.strip()}
    return _repondre(lambda: {"appareils": _service.appareils_non_classes(macs)})


@app.get("/connexion", dependencies=[Depends(require_lecture)])
def connexion():
    return _repondre(_service.connexion)


@app.get("/pare-feu", dependencies=[Depends(require_lecture)])
def pare_feu():
    return _repondre(_service.pare_feu)


@app.get("/redirections", dependencies=[Depends(require_lecture)])
def redirections():
    return _repondre(lambda: {"redirections": _service.redirections()})


class CorpsRedirection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    proto: str = Field(pattern="^(tcp|udp)$")
    port_externe: int = Field(ge=1, le=65535)
    ip_lan: str = Field(max_length=15)
    port_local: int = Field(ge=1, le=65535)
    commentaire: str = Field(default="", max_length=60)
    confirme: bool


@app.post("/redirections", dependencies=[Depends(require_jwt)])
def poser_redirection(corps: CorpsRedirection):
    if corps.confirme is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise."}, status_code=400)
    return _repondre(lambda: _service.poser_redirection(corps.proto, corps.port_externe, corps.ip_lan, corps.port_local, corps.commentaire))


@app.delete("/redirections/{ident}", dependencies=[Depends(require_jwt)])
def retirer_redirection(ident: int):
    return _repondre(lambda: _service.retirer_redirection(ident))


@app.post("/autoriser", dependencies=[Depends(require_jwt)])
def autoriser():
    return _repondre(_service.autoriser)


@app.post("/pare-feu/ipv6", dependencies=[Depends(require_jwt)])
def regler_pare_feu_ipv6(corps: dict):
    # Écriture : administrateur, valeur voulue ET confirmation explicite dans le corps.
    if corps.get("confirme") is not True or not isinstance(corps.get("actif"), bool):
        return JSONResponse({"erreur": "Confirmation explicite et valeur « actif » (vrai/faux) requises."}, status_code=400)
    return _repondre(lambda: _service.regler_pare_feu_ipv6(corps["actif"]))


def _ip_box():
    """Adresse de la box sur le réseau local : variable d'environnement, sinon celle que le noyau choisit pour joindre la Freebox."""
    env = os.environ.get("SECUBOX_FREEBOX_IP_BOX")
    if env:
        return env
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((HOTE.split("://")[-1].split("/")[0].split(":")[0], 80))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def _maillage():
    """Paramètres du maillage distant (#3742) : annonce publique de p2p.toml + IPv6 fixe (déclarée, sinon relevée par le contrôle).
    None si ce nœud n'annonce aucun point d'accès public : l'item n'a alors pas lieu d'être."""
    an = MA.annonce()
    if not an:
        return None
    ipv6 = MA.ipv6_configuree() or ((MA.lire_controle() or {}).get("ipv6_attendue") or "")
    return {"port": an["port"], "port_local": an["port_local"], "ipv6": ipv6}


@app.get("/autoconfig", dependencies=[Depends(require_lecture)])
def autoconfig():
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: _service.autoconfig(ip, _maillage(), SAS.etat()))


@app.get("/maillage-distant", dependencies=[Depends(require_lecture)])
def maillage_distant():
    m = _maillage()
    controle = MA.lire_controle()
    if not m:
        return {"annonce": None, "controle": controle, "message": "Aucune annonce publique (p2p.toml : [wireguard] public_endpoint)."}
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: {**_service.etat_maillage_distant(ip, m["ipv6"], m["port"], m["port_local"]),
                              "annonce": MA.annonce(), "controle": controle})


@app.post("/maillage-distant", dependencies=[Depends(require_jwt)])
def appliquer_maillage_distant(corps: dict):
    if corps.get("confirme") is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise."}, status_code=400)
    m = _maillage()
    if not m:
        return JSONResponse({"erreur": "Aucune annonce publique du maillage (p2p.toml : [wireguard] public_endpoint)."}, status_code=409)
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: _service.appliquer_maillage_distant(ip, m["ipv6"], m["port"], m["port_local"]))


@app.post("/autoconfig", dependencies=[Depends(require_jwt)])
def appliquer_autoconfig(corps: dict):
    ids = corps.get("ids")
    if corps.get("confirme") is not True or not isinstance(ids, list) or not ids:
        return JSONResponse({"erreur": "Confirmation explicite et liste d'éléments requises."}, status_code=400)
    if "dmz" in ids and corps.get("confirme_dmz") is not True:
        return JSONResponse({"erreur": "La DMZ expose toute la machine : confirmation dédiée (confirme_dmz) requise."}, status_code=400)
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: _service.appliquer_autoconfig(ids, ip, corps.get("confirme_dmz") is True, _maillage(), SAS.etat()))


# ── DMZ et redirection TCP 23 du sas telnet (#4439) ─────────────────────────────────────────────────────────────────
class CorpsDmz(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    actif: bool
    confirme: bool
    confirme_dmz: bool = False


class CorpsConfirme(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    confirme: bool


def _avec_ip(f):
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: f(ip))


@app.get("/dmz", dependencies=[Depends(require_lecture)])
def dmz():
    return _avec_ip(_service.etat_dmz)


@app.post("/dmz", dependencies=[Depends(require_jwt)])
def regler_dmz(corps: CorpsDmz):
    # Double confirmation : la DMZ expose TOUTE la machine (activation) ou coupe ce qui y passe (désactivation).
    if corps.confirme is not True or corps.confirme_dmz is not True:
        return JSONResponse({"erreur": "La DMZ demande deux confirmations (confirme et confirme_dmz)."}, status_code=400)
    return _avec_ip(lambda ip: _service.regler_dmz(ip, corps.actif))


@app.get("/sas-telnet", dependencies=[Depends(require_lecture)])
def sas_telnet():
    sas = SAS.etat()
    if not sas["installe"]:
        return {"sas": sas, "etat": "non_installe", "message": "Le sas telnet (secubox-sas-telnet) n'est pas installé."}
    return _avec_ip(lambda ip: _service.etat_sas23(ip, sas))


@app.post("/sas-telnet", dependencies=[Depends(require_jwt)])
def appliquer_sas_telnet(corps: CorpsConfirme):
    if corps.confirme is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise."}, status_code=400)
    sas = SAS.etat()
    if not sas["installe"]:
        return JSONResponse({"erreur": "Le sas telnet n'est pas installé."}, status_code=409)
    return _avec_ip(lambda ip: _service.appliquer_sas23(ip, sas))


# ── Maillage automatique : redirection UDP du port wg-mesh (#4566) ───────────────────────────────────────────────────
@app.get("/maillage-auto", dependencies=[Depends(require_lecture)])
def maillage_auto():
    return _avec_ip(lambda ip: _service.etat_maillage_auto(ip, AM.etat()))


@app.post("/maillage-auto", dependencies=[Depends(require_jwt)])
def appliquer_maillage_auto(corps: CorpsConfirme):
    if corps.confirme is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise."}, status_code=400)
    return _avec_ip(lambda ip: _service.appliquer_maillage_auto(ip, AM.etat()))


# ── Contrôle des DNS distribués par la Freebox (#3769) ─────────────────────────────────────────────────────────────────
@app.get("/dns", dependencies=[Depends(require_lecture)])
def dns_etat():
    """Réglage, attendus et dernier contrôle (fichier du minuteur) : aucune requête à la Freebox."""
    r = DC.lire_reglage()
    v4, v6 = DC.attendus(r, _ip_box(), DC.ipv6_stable() or DC.ipv6_auto_relevee())
    return {"reglage": r, "attendu": {"ipv4": v4, "ipv6": v6}, "controle": DC.lire_etat()}


@app.post("/dns/reglage", dependencies=[Depends(require_jwt)])
def dns_reglage(corps: dict):
    try:
        r = DC.ecrire_reglage(corps.get("reglage"))
    except ValueError as e:
        return JSONResponse({"erreur": str(e)}, status_code=400)
    _service.journal({"action": "dns_controle_reglage", "reglage": r})
    return {"reglage": r}


@app.post("/dns/appliquer", dependencies=[Depends(require_jwt)])
def dns_appliquer(corps: dict):
    """Contrôle immédiat ; avec `corriger: true`, pose les DNS attendus quel que soit le mode (geste « Appliquer maintenant »)."""
    if corps.get("confirme") is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise."}, status_code=400)
    ip = _ip_box()
    if not ip:
        return JSONResponse({"erreur": "adresse de la box introuvable"}, status_code=503)
    return _repondre(lambda: DC.controler(_service, ip, corriger_force=corps.get("corriger") is True))


@app.post("/dns/reinitialiser", dependencies=[Depends(require_jwt)])
def dns_reinitialiser(corps: dict):
    if corps.get("confirme") is not True:
        return JSONResponse({"erreur": "Confirmation explicite requise : TV Privacy et le blocage cesseront pour tout le réseau."}, status_code=400)
    return _repondre(lambda: DC.reinitialiser(_service))


@app.get("/upnp", dependencies=[Depends(require_lecture)])
def upnp():
    return _repondre(_service.upnp)


@app.post("/upnp", dependencies=[Depends(require_jwt)])
def regler_upnp(corps: dict):
    if corps.get("confirme") is not True or not isinstance(corps.get("actif"), bool):
        return JSONResponse({"erreur": "Confirmation explicite et valeur « actif » (vrai/faux) requises."}, status_code=400)
    return _repondre(lambda: _service.regler_upnp(corps["actif"]))


@app.post("/revoquer", dependencies=[Depends(require_jwt)])
def revoquer():
    return _repondre(_service.revoquer)


@app.get("/explorer", dependencies=[Depends(require_jwt)])
def explorer(chemin: str = Query(..., max_length=120)):
    if not _EXPLORER_OK.match(chemin) or ".." in chemin or "//" in chemin:
        return JSONResponse({"erreur": "chemin non autorisé"}, status_code=400)
    return _repondre(lambda: {"chemin": chemin, "resultat": _service.explorer(chemin)})
