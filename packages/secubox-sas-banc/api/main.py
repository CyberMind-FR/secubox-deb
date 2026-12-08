# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API locale du banc simulateur (#4574), socket /run/secubox/sas-banc.sock.

  GET  /passages             résumé des passages (require_lecture) : aucune adresse
  GET  /passages/{id}        événement banc_rapport du passage, destinations des flux masquées (require_lecture)
  GET  /passages/{id}.zip    passage-<id>.zip complet, AES « infected » (require_jwt)
  POST /passer               demande un tour de file maintenant (require_jwt, en-tête X-SBX-Geste: 1) : l'API ne
                             lance rien elle-même, elle dépose /run/secubox-sas-banc/demande-file (unité .path).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response

from secubox_core.auth import require_jwt, require_lecture

app = FastAPI(title="secubox-sas-banc", docs_url=None, redoc_url=None, openapi_url=None)

PASSAGES = Path(os.environ.get("SBX_SAS_BANC_PASSAGES", "/var/lib/secubox-sas-banc/passages"))
RUN = Path(os.environ.get("SBX_SAS_BANC_RUN", "/run/secubox-sas-banc"))
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
ZIP_MAX = 96 << 20
LISTE_MAX = 500


def _lire(p: Path, maxi: int) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    return None if len(b) > maxi else b


def _json(p: Path, maxi: int = 1 << 20):
    b = _lire(p, maxi)
    try:
        return json.loads(b) if b else None
    except ValueError:
        return None


def _resume(d: Path) -> dict | None:
    r = _json(d / "rapport.json")
    if not isinstance(r, dict):
        return None
    ev = _json(d / "rapport.jsonl", 64 * 1024)
    don = ev.get("donnees") if isinstance(ev, dict) else None
    out = {k: r.get(k) for k in ("id", "sha256", "arch", "debut", "fin", "erreur", "echeance")}
    out["rapport"] = isinstance(don, dict)
    out["envoye"] = (d / "envoye").exists()
    out["zip"] = (d / f"passage-{d.name}.zip").is_file()
    if isinstance(don, dict):
        out.update(issue=don.get("issue"), appels=don.get("appels"),
                   **{f"n_{k}": len(don.get(k) or []) for k in ("fichiers", "flux", "charges")})
    return out


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/passages", dependencies=[Depends(require_lecture)])
def passages():
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        noms = []
    return {"passages": [r for r in (_resume(PASSAGES / n) for n in noms) if r]}


@app.get("/passages/{ident}.zip", dependencies=[Depends(require_jwt)])
def passage_zip(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    b = _lire(PASSAGES / ident / f"passage-{ident}.zip", ZIP_MAX)
    if b is None:
        raise HTTPException(404, "zip absent")
    return Response(b, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="passage-{ident}.zip"',
        "X-Avertissement": "fichiers malveillants, zip chiffre (mot de passe infected)"})


@app.get("/passages/{ident}", dependencies=[Depends(require_lecture)])
def passage(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    r = _resume(PASSAGES / ident)
    if r is None:
        raise HTTPException(404, "passage inconnu")
    ev = _json(PASSAGES / ident / "rapport.jsonl", 64 * 1024)
    if isinstance(ev, dict) and isinstance(ev.get("donnees"), dict):
        d = dict(ev["donnees"])
        # Lecture : aucune adresse (une destination peut être l'infrastructure de l'attaquant) ; le zip (admin) l'a.
        d["flux"] = [dict(f, dest="masquée") for f in d.get("flux") or [] if isinstance(f, dict)]
        r["donnees"] = d
        r["empreinte"] = ev.get("empreinte")
        r["zip_sha256"] = (ev.get("origine") or {}).get("empreinte")
    return r


@app.post("/passer")
def passer(request: Request, utilisateur=Depends(require_jwt)):
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    tmp = RUN / f".demande-file.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            json.dump({"acteur": acteur}, f)
        os.replace(tmp, RUN / "demande-file")
    except OSError:
        raise HTTPException(503, "banc indisponible") from None
    return {"etat": "demande"}
