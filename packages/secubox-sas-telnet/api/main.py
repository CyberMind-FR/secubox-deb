# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SecuBox-Deb :: sas telnet — API de LECTURE (#4398), socket /run/secubox/sas-telnet.sock.

  GET /health                      vivacité (publique)
  GET /status                      état, compteurs, preuve d'isolement — SANS aucune adresse (require_lecture)
  GET /arriere-plans               simulé actif ; réel et hybride VERROUILLÉS (require_lecture)
  GET /sessions                    résumé des sessions, adresses comprises (require_jwt)
  GET /sessions/{id}               événements d'une session, pour le rejeu (require_jwt)
  GET /campagnes, /indicateurs     scripts regroupés, indicateurs PROPOSÉS (require_jwt)

AUCUNE route d'action : le mode et la redirection se changent par secubox-sas-telnetctl (root), sur décision du
propriétaire. Tout ce qui vient des captures est HOSTILE : servi en JSON, jamais interprété ; le rendu échappe.
"""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException

from secubox_core.auth import require_jwt, require_lecture

app = FastAPI(title="SecuBox sas telnet", version="0.3.0")

ETAT = Path("/run/secubox-sas-telnet/etat.json")
HOTE = Path("/var/lib/secubox-sas-telnet/hote")
SESSIONS = Path("/var/lib/secubox-sas-telnet/capture/sessions")
MAX_FICHIER = 512 * 1024
ID_SESSION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")


def _json(chemin: Path, defaut, maxi: int = 32 * 1024 * 1024):
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return defaut
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return defaut
        b = f.read(maxi + 1)
    if len(b) > maxi:
        return defaut
    try:
        return json.loads(b)
    except ValueError:
        return defaut


def _rapport() -> dict:
    r = _json(HOTE / "analyse.json", {})
    return r if isinstance(r, dict) else {}


@app.get("/health")
async def health():
    return {"status": "ok", "module": "sas-telnet"}


@app.get("/status", dependencies=[Depends(require_lecture)])
def status():
    etat = _json(ETAT, {}, 64 * 1024)
    r = _rapport()
    sessions = r.get("sessions") or []
    seuil = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    jour = [s for s in sessions if isinstance(s, dict) and str(s.get("debut", "")) >= seuil[:19]]
    familles: dict[str, int] = {}
    for s in jour:
        for f in s.get("famille") or []:
            nom = str(f).split(" (")[0].replace("ressemble à ", "")
            familles[nom] = familles.get(nom, 0) + 1
    preuve = _json(HOTE / "preuve.json", None, 64 * 1024)
    return {
        "mode": etat.get("mode"),
        "redirection_demandee": bool(etat.get("redirection_demandee")),
        "redirection_active": bool(etat.get("redirection_active")),
        "sonde_ok": bool(etat.get("sonde_ok")),
        "sorties_bloquees": etat.get("sorties_bloquees"),
        "sorties_reelles": 0,
        "maj": etat.get("t"),
        "erreur": etat.get("erreur") or None,
        "sessions_24h": len(jour),
        "connexions_acceptees_24h": sum(1 for s in jour if s.get("accepte")),
        "campagnes": len(r.get("campagnes") or []),
        "familles_24h": familles,
        "preuve_isolement": preuve if isinstance(preuve, dict) else None,
        "collecte": False,
    }


@app.get("/arriere-plans", dependencies=[Depends(require_lecture)])
def arriere_plans():
    raison = "hors POC : exécute du vrai code ; décision explicite du propriétaire et relecture de sécurité requises"
    return {"arriere_plans": [
        {"id": "simule", "actif": True, "verrouille": False},
        {"id": "reel", "actif": False, "verrouille": True, "raison": raison},
        {"id": "hybride", "actif": False, "verrouille": True, "raison": raison},
    ]}


@app.get("/sessions", dependencies=[Depends(require_jwt)])
def sessions(limite: int = 200):
    limite = max(1, min(limite, 2000))
    out = []
    for s in (_rapport().get("sessions") or [])[:limite]:
        if isinstance(s, dict):
            s = dict(s)
            s["commandes"] = len(s.get("commandes") or [])
            out.append(s)
    return {"sessions": out}


@app.get("/sessions/{ident}", dependencies=[Depends(require_jwt)])
def session(ident: str):
    if not ID_SESSION.match(ident):
        raise HTTPException(status_code=400, detail="identifiant invalide")
    try:
        fd = os.open(SESSIONS / f"{ident}.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise HTTPException(status_code=404, detail="session inconnue") from None
    evenements = []
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise HTTPException(status_code=404, detail="session inconnue")
        for ligne in f.read(MAX_FICHIER).splitlines()[:5000]:
            try:
                e = json.loads(ligne)
            except ValueError:
                continue
            if isinstance(e, dict):
                evenements.append(e)
    resume = next((s for s in _rapport().get("sessions") or [] if isinstance(s, dict) and s.get("id") == ident), None)
    return {"id": ident, "resume": resume, "evenements": evenements}


@app.get("/campagnes", dependencies=[Depends(require_jwt)])
def campagnes():
    return {"campagnes": _rapport().get("campagnes") or []}


@app.get("/indicateurs", dependencies=[Depends(require_jwt)])
def indicateurs():
    return {"observation": True, "indicateurs": _rapport().get("indicateurs") or []}
