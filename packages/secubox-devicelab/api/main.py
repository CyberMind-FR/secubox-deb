# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""API locale de SBX DeviceLab (ref #4637), socket /run/secubox/devicelab.sock.

  GET  /health               {"status": "ok"}
  GET  /modeles              modèles de victimes (nom, emoji, type, arch, services) (require_lecture)
  GET  /passages             résumés des passages, sans adresse (require_lecture)
  GET  /passages/{id}        rapport figé du passage, toute chaîne masquée (« <ip> ») (require_lecture)
  GET  /passages/{id}.zip    textes.zip du passage, AES « infected » (require_jwt)
  POST /passer               {modele, session} (require_jwt, en-tête X-SBX-Geste: 1) : l'API ne lance rien elle-même,
                             elle dépose /run/secubox-devicelab/demande-file ; le passage (et son audit) est l'affaire
                             du consommateur root. Aucun démarrage automatique.
LOT 1 = relecture : aucune route /direct ni flux SSE. Aucun chemin ne vient du client : identifiant AAAAMMJJhhmmss-<8 hex>,
modèle connu, session = simple nom validé par motif (résolu par le consommateur, jamais par l'API).
Masquage : sas_banc.analyste.masquer (R6, réutilisé, jamais copié).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

for _p in ("/usr/lib/secubox/sas-banc", "/usr/lib/secubox/devicelab"):  # R2
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi import Depends, FastAPI, HTTPException, Request, Response  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field  # noqa: E402

from sas_banc.analyste import masquer  # noqa: E402
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from devicelab import modeles  # noqa: E402

app = FastAPI(title="secubox-devicelab", docs_url=None, redoc_url=None, openapi_url=None)

PASSAGES = Path(os.environ.get("SBX_DEVICELAB_PASSAGES", "/var/lib/secubox-devicelab/passages"))
RUN = Path(os.environ.get("SBX_DEVICELAB_RUN", "/run/secubox-devicelab"))
MODELES = Path(os.environ.get("SBX_DEVICELAB_MODELES", "/etc/secubox/devicelab/modeles.d"))
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
RAPPORT_MAX = 8 << 20
ZIP_MAX = 96 << 20
LISTE_MAX = 500
PROFONDEUR_MAX = 12


def _lire(p: Path, maxi: int) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    return None if len(b) > maxi else b


def _rapport(ident: str) -> dict | None:
    b = _lire(PASSAGES / ident / "rapport.json", RAPPORT_MAX)
    try:
        r = json.loads(b) if b else None
    except ValueError:
        return None
    return r if isinstance(r, dict) else None


def _masquer_tout(x, prof: int = 0):
    """Toute chaîne (valeurs ET clés) passe par masquer, même si le rapport figé l'a déjà fait (défense en profondeur)."""
    if prof > PROFONDEUR_MAX:
        return None
    if isinstance(x, str):
        return masquer(x)
    if isinstance(x, list):
        return [_masquer_tout(v, prof + 1) for v in x[:2000]]
    if isinstance(x, dict):
        return {masquer(str(k)): _masquer_tout(v, prof + 1) for k, v in x.items()}
    return x


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/modeles", dependencies=[Depends(require_lecture)])
def liste_modeles():
    try:
        ms = modeles.charger(MODELES)
    except (OSError, ValueError):
        raise HTTPException(503, "modèles illisibles") from None
    return {"modeles": [{"nom": m.nom, "emoji": m.emoji, "type": m.type, "arch": m.arch, "services": list(m.services)}
                        for m in ms.values()]}


def _resume(ident: str) -> dict | None:
    r = _rapport(ident)
    if r is None:
        return None
    out = {k: r.get(k) for k in ("id", "modele", "version", "arch", "debut", "fin", "erreur", "clone_detruit",
                                 "compteurs", "octets_sortis")}
    out["id"] = ident
    out["persistance"] = len(r.get("persistance") or []) if isinstance(r.get("persistance"), list) else 0
    out["zip"] = (PASSAGES / ident / "textes.zip").is_file()
    return _masquer_tout(out)


@app.get("/passages", dependencies=[Depends(require_lecture)])
def passages():
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        noms = []
    return {"passages": [r for r in (_resume(n) for n in noms) if r]}


@app.get("/passages/{ident}.zip", dependencies=[Depends(require_jwt)])
def passage_zip(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    b = _lire(PASSAGES / ident / "textes.zip", ZIP_MAX)
    if b is None:
        raise HTTPException(404, "zip absent")
    return Response(b, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="devicelab-{ident}.zip"',
        "X-Avertissement": "fichiers malveillants, zip chiffre (mot de passe infected)"})


@app.get("/passages/{ident}", dependencies=[Depends(require_lecture)])
def passage(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    r = _rapport(ident)
    if r is None:
        raise HTTPException(404, "passage inconnu")
    r["id"] = ident
    r["zip"] = (PASSAGES / ident / "textes.zip").is_file()
    return _masquer_tout(r)


class Demande(BaseModel):
    model_config = ConfigDict(extra="forbid")
    modele: str = Field(max_length=63)
    session: str = Field(max_length=128)


@app.post("/passer")
def passer(corps: Demande, request: Request, utilisateur=Depends(require_jwt)):
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    if not modeles.RE_NOM.fullmatch(corps.modele) or not SESSION.fullmatch(corps.session):
        raise HTTPException(400, "modèle ou session invalide")
    try:
        connus = modeles.charger(MODELES)
    except (OSError, ValueError):
        raise HTTPException(503, "modèles illisibles") from None
    if corps.modele not in connus:
        raise HTTPException(404, "modèle inconnu")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    tmp = RUN / f".demande-file.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            json.dump({"acteur": acteur, "modele": corps.modele, "session": corps.session}, f)
        os.replace(tmp, RUN / "demande-file")
    except OSError:
        raise HTTPException(503, "devicelab indisponible") from None
    return {"etat": "demande"}
