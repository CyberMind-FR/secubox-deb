# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API de SecuBox Sensor (#4604) sur /run/secubox/sensor.sock — lecture seule, aucune route mutante.

Sonde en coupure (ESPRESSObin gk5) : page servie par le maître (pilotage, admin.<box>.secubox.in), appels relayés par
secubox-pilotage-agent jusqu'à cette socket ; le porteur délégué est reconnu par `require_lecture` (secubox_core.auth).

Routes : /health (publique), /status, /etat, /flux, /appareils (require_lecture).
Mesures en tâche de fond : un fil échantillonne les interfaces toutes les PAS_S secondes (débits, mini-séries), un fil lit
le distributeur nDPIsrvd ; les routes ne rendent que l'instantané en mémoire (jamais de balayage par requête).
Routes synchrones (fil de travail de Starlette) : leurs petites lectures de /sys et /proc ne bloquent pas la boucle.
"""
from __future__ import annotations

import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends, FastAPI, Query

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secubox_core.auth import require_lecture  # noqa: E402

from api import flux, mesures  # noqa: E402

VERSION = "0.1.2"
PAS_S = 3.0

router = APIRouter()
AGREGAT = flux.Agregat()
ECHANTILLONNEUR = mesures.Echantillonneur()
FABRICANTS = mesures.Fabricants()
_etat_fils: Dict[str, Any] = {"lance": False, "lecteur": None, "echantillonneur": None, "arret": threading.Event()}
_verrou = threading.Lock()


def _boucle(arret: threading.Event) -> None:
    while not arret.is_set():
        try:
            ECHANTILLONNEUR.tic()
            AGREGAT.tic()
        except Exception:  # noqa: BLE001 — une mesure ratée ne tue pas le fil
            pass
        arret.wait(PAS_S)


def demarrer() -> None:
    """Idempotent : lance les deux fils une fois (au démarrage, ou à la première requête si l'hôte n'a pas de lifespan)."""
    with _verrou:
        if _etat_fils["lance"]:
            return
        _etat_fils["lance"] = True
        t = threading.Thread(target=_boucle, args=(_etat_fils["arret"],), name="sensor-echantillon", daemon=True)
        t.start()
        lecteur = flux.Lecteur(AGREGAT)
        lecteur.start()
        _etat_fils.update(echantillonneur=t, lecteur=lecteur)


def arreter() -> None:
    _etat_fils["arret"].set()
    if _etat_fils["lecteur"] is not None:
        _etat_fils["lecteur"].arret.set()


@asynccontextmanager
async def _vie(_app):
    demarrer()
    yield
    arreter()


@router.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok", "module": "sensor", "version": VERSION}


@router.get("/status")
def status(_=Depends(require_lecture)) -> Dict[str, Any]:
    demarrer()
    return {"module": "sensor", "version": VERSION, "pas_s": PAS_S,
            "dernier_echantillon": ECHANTILLONNEUR.dernier,
            "distributeur": {"connecte": AGREGAT.connecte, "evenements": AGREGAT.evenements}}


def _etat() -> Dict[str, Any]:
    ifaces = ECHANTILLONNEUR.instantane()
    m = mesures.maillage()
    vivants = m.get("vivants")
    lien = "inconnu" if not m.get("mesure") else ("vivant" if vivants else "silencieux")
    age = min((p["age_s"] for p in m.get("pairs", []) if p["age_s"] is not None), default=None)
    sock = Path(flux.DISTRIBUTEUR)
    return {
        "horodatage": time.time(),
        "pas_s": PAS_S,
        "dernier_echantillon": ECHANTILLONNEUR.dernier,
        "pont": {"mode": mesures.mode_pont(ifaces),
                 "ponts": {p: (ifaces.get(p) or {}).get("ports") for p in mesures.PONTS}},
        "interfaces": ifaces,
        "gestion": mesures.adresses(),
        "systeme": {**mesures.systeme(), "historique_charge": list(ECHANTILLONNEUR.charge)},
        "moteur_dpi": {"socket": sock.exists(), "connecte": AGREGAT.connecte, "depuis": AGREGAT.depuis,
                       "evenements": AGREGAT.evenements, "flux_actifs": len(AGREGAT.flux)},
        "maillage": m,
        # la page est servie par le maître et ses appels passent par le maillage : un pair vivant = lien au maître constaté
        "lien_maitre": {"etat": lien, "age_s": age},
    }


@router.get("/etat")
def etat(_=Depends(require_lecture)) -> Dict[str, Any]:
    demarrer()
    return _etat()


@router.get("/flux")
def flux_route(n: int = Query(12, ge=1, le=50), _=Depends(require_lecture)) -> Dict[str, Any]:
    demarrer()
    return AGREGAT.apercu(n)


def _appareils() -> Dict[str, Any]:
    entrees = mesures.fdb(mesures.PONT_APPAREILS)
    voisins = mesures.voisins_ipv4()
    par_ip = AGREGAT.par_ip()
    macs = sorted({e["mac"] for e in entrees if not e["locale"]})
    noms = FABRICANTS.nommer(macs)
    res = []
    for e in entrees:
        if e["locale"]:
            continue
        ips = voisins.get(e["mac"], [])
        trafic = [par_ip[i] for i in ips if i in par_ip]
        res.append({"mac": e["mac"], "cote": "appareils" if e["port"] == mesures.PORT_APPAREILS else "amont",
                    "port": e["port"], "age_s": e["age_s"], "ips": ips, "fabricant": noms.get(e["mac"]),
                    "aleatoire": mesures.mac_aleatoire(e["mac"]),
                    "octets": sum(t["octets"] for t in trafic) if trafic else None,
                    "actifs": sum(t["actifs"] for t in trafic) if trafic else None,
                    "apps": sorted({a for t in trafic for a in t["apps"]})[:6]})
    res.sort(key=lambda a: (a["cote"] != "appareils", -(a["octets"] or 0), a["age_s"]))
    connues = {i for a in res for i in a["ips"]}
    sans_mac = sorted((x for ip, x in par_ip.items() if ip not in connues), key=lambda x: -x["octets"])[:32]
    return {"pont": mesures.PONT_APPAREILS, "port_appareils": mesures.PORT_APPAREILS, "appareils": res[:256],
            "total": len(res), "adresses_sans_mac": sans_mac}


@router.get("/appareils")
def appareils(_=Depends(require_lecture)) -> Dict[str, Any]:
    demarrer()
    return _appareils()


app = FastAPI(title="SecuBox Sensor", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_vie)
# Chemin complet (nginx local) et chemin court : le relais du pilotage retire /api/v1/sensor (#4604).
app.include_router(router, prefix="/api/v1/sensor")
app.include_router(router)
