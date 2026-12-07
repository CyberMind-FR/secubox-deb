# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API de l'analyse des échantillons du sas telnet (#4460), socket /run/secubox/sas-analyse.sock.

  GET  /etat        services configurés ou non, quotas, réglage de partage — sans clé ni adresse (require_lecture)
  GET  /resultats   résultats par empreinte : ClamAV, YARA, ELF, VirusTotal, MalwareBazaar, URLhaus (require_jwt)
  GET  /campagnes   suivi des campagnes et chaîne de preuve (require_jwt, #4463)
  GET  /rapport/<sha256>  rapport SOC Markdown sans adresse IP réelle (require_jwt, #4468)
  GET  /regroupements/<nom>.zip  zip AES multi-architectures par campagne ou chargeur (require_jwt, #4481)
  GET  /regroupements/<nom>.json dossier : toutes les architectures proposées (collectées ou non), scripts (#4519)
  GET  /scripts      index des scripts reçus par les leurres, sans contenu ni adresse (require_jwt, #4519)
  GET  /scripts/<sha256>.zip  script archivé + RAPPORT.md, zip AES « infected », jamais exécuté (require_jwt, #4519)
  GET  /archives/<sha256>.zip binaire + RAPPORT.md (fiche de suivi), zip AES « infected » (require_jwt, #4519)
  POST /partage     DEMANDE d'envoi d'un échantillon à MalwareBazaar (require_jwt) : refusée tant que
                    partage_echantillons = false ; double confirmation (en-tête de geste + 12 premiers caractères
                    de l'empreinte) ; auditée ; exécutée par sbx-sas-analyse qui relit le réglage.
Cette API ne lit jamais de clé : elles ne sont passées qu'au passage d'analyse (LoadCredential).
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel

from secubox_core.auth import require_jwt, require_lecture

app = FastAPI(title="secubox-sas-analyse", docs_url=None, redoc_url=None, openapi_url=None)

ECHANTILLONS = Path(os.environ.get("SBX_SAS_ECHANTILLONS", "/data/secubox/sas/echantillons"))
SITES = Path(os.environ.get("SBX_SAS_SITES", "/data/secubox/sas/sites"))  # charges remontées des sites (#4489)
ANALYSE = Path(os.environ.get("SBX_SAS_ANALYSE", "/data/secubox/sas/analyse"))
# #4519 : sous ANALYSE sauf réglage contraire, résolus à l'appel
SCRIPTS: Path | None = Path(os.environ["SBX_SAS_SCRIPTS"]) if os.environ.get("SBX_SAS_SCRIPTS") else None
ARCHIVES: Path | None = Path(os.environ["SBX_SAS_ARCHIVES"]) if os.environ.get("SBX_SAS_ARCHIVES") else None
ETAT = Path(os.environ.get("SBX_SAS_ETAT", "/var/lib/secubox-sas-analyse"))
CONF = Path(os.environ.get("SBX_SAS_ANALYSE_CONF", "/etc/secubox/sas-analyse.toml"))
AUDIT = Path(os.environ.get("SBX_AUDIT", "/var/log/secubox/audit.log"))
SHA = re.compile(r"[0-9a-f]{64}")


def _json(p: Path, defaut, maxi: int = 1024 * 1024):
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return defaut
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    if len(b) > maxi:
        return defaut
    try:
        return json.loads(b)
    except ValueError:
        return defaut


def _partage_actif() -> bool:
    try:
        with open(CONF, "rb") as f:
            return tomllib.load(f).get("partage_echantillons") is True
    except (OSError, tomllib.TOMLDecodeError):
        return False


def _auditer(evenement: str, **champs) -> None:
    e = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "module": "sas-analyse",
         "evenement": evenement}
    e.update({k: v for k, v in champs.items() if v is not None})
    try:
        fd = os.open(AUDIT, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as err:
        raise HTTPException(503, "audit indisponible : geste refusé") from err
    try:
        os.write(fd, (json.dumps(e, ensure_ascii=True) + "\n").encode())
    finally:
        os.close(fd)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/etat", dependencies=[Depends(require_lecture)])
def etat():
    e = _json(ANALYSE / "etat.json", None)
    if not isinstance(e, dict):
        return {"etat": "aucun_passage", "partage_echantillons": _partage_actif()}
    e["partage_echantillons"] = _partage_actif()  # le réglage courant, pas celui du dernier passage
    return e


@app.get("/resultats", dependencies=[Depends(require_jwt)])
def resultats(limite: int = 500):
    limite = max(1, min(limite, 2000))
    out = {}
    try:
        noms = sorted(os.listdir(ANALYSE))
    except OSError:
        noms = []
    for n in noms:
        if len(out) >= limite:
            break
        if n.endswith(".json") and SHA.fullmatch(n[:-5]):
            r = _json(ANALYSE / n, None)
            if isinstance(r, dict):
                out[n[:-5]] = r
    return {"resultats": out}


@app.get("/campagnes", dependencies=[Depends(require_jwt)])
def suivi_campagnes():
    """Suivi des campagnes et chaîne de preuve (#4463) : états 🔎 🧪 ✅ 🛡️ 💤 📦."""
    d = _json(ANALYSE / "campagnes.json", {}, 8 * 1024 * 1024)
    return d if isinstance(d, dict) else {"campagnes": []}


@app.get("/rapport/{sha}", dependencies=[Depends(require_jwt)])
def rapport(sha: str):
    """Rapport SOC Markdown (#4468), sans adresse IP réelle : exportable depuis la vue Captures."""
    if not SHA.fullmatch(sha):
        raise HTTPException(400, "empreinte invalide")
    p = ANALYSE / f"rapport-{sha}.md"
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            corps = f.read(1024 * 1024)
    except OSError:
        raise HTTPException(404, "rapport absent") from None
    return Response(corps, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="rapport-soc-{sha[:12]}.md"'})


REGROUPEMENT = re.compile(r"(campagne|chargeur)-[0-9a-f]{16}")
REGROUPEMENT_MAX = 128 * 1024 * 1024


@app.get("/regroupements/{nom}.zip", dependencies=[Depends(require_jwt)])
def regroupement_zip(nom: str):
    """Zip de regroupement multi-architectures (#4481) : AES, mot de passe « infected », MANIFESTE.json inclus."""
    if not REGROUPEMENT.fullmatch(nom):
        raise HTTPException(400, "nom invalide")
    try:
        fd = os.open(ANALYSE / "regroupements" / f"{nom}.zip", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            corps = f.read(REGROUPEMENT_MAX + 1)
    except OSError:
        raise HTTPException(404, "regroupement absent") from None
    if len(corps) > REGROUPEMENT_MAX:
        raise HTTPException(413, "regroupement trop gros")
    return Response(corps, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{nom}.zip"',
        "X-Avertissement": "fichiers malveillants, zip chiffre (mot de passe infected)"})


@app.get("/regroupements/{nom}.json", dependencies=[Depends(require_jwt)])
def regroupement_dossier(nom: str):
    """Dossier de regroupement (#4519) : architectures proposées par la campagne, binaires collectés (lien vers
    l'échantillon), URL proposées non collectées (texte masqué), scripts de la campagne."""
    if not REGROUPEMENT.fullmatch(nom):
        raise HTTPException(400, "nom invalide")
    d = _json(ANALYSE / "regroupements" / f"{nom}.json", None, 4 * 1024 * 1024)
    if not isinstance(d, dict):
        raise HTTPException(404, "dossier absent")
    return d


@app.get("/scripts", dependencies=[Depends(require_jwt)])
def scripts_index():
    """Scripts reçus par les leurres (#4519) : empreinte, genre, taille, origines ; jamais le contenu."""
    d = _json((SCRIPTS or ANALYSE / "scripts") / "index.json", {}, 16 * 1024 * 1024)
    s = d.get("scripts") if isinstance(d, dict) and isinstance(d.get("scripts"), dict) else {}
    return {"t": d.get("t") if isinstance(d, dict) else None, "scripts": s,
            "ignores": d.get("ignores", 0) if isinstance(d, dict) else 0}


SCRIPT_MAX = 1024 * 1024
ARCHIVE_MAX = 64 * 1024 * 1024


def _zip(chemin: Path, maxi: int, nom: str, avertissement: str) -> Response:
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            corps = f.read(maxi + 1)
    except OSError:
        raise HTTPException(404, "archive absente") from None
    if len(corps) > maxi:
        raise HTTPException(413, "archive trop grosse")
    return Response(corps, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{nom}"', "X-Avertissement": avertissement})


@app.get("/scripts/{sha}.zip", dependencies=[Depends(require_jwt)])
def script_zip(sha: str):
    """Script archivé (#4519) : zip AES « infected » (script + RAPPORT.md), servi tel quel, jamais déchiffré."""
    if not SHA.fullmatch(sha):
        raise HTTPException(400, "empreinte invalide")
    return _zip((SCRIPTS or ANALYSE / "scripts") / f"{sha}.zip", SCRIPT_MAX, f"script-{sha[:12]}.zip",
                "script malveillant, zip chiffre (mot de passe infected)")


@app.get("/archives/{sha}.zip", dependencies=[Depends(require_jwt)])
def archive_zip(sha: str):
    """Archive de suivi d'un binaire (#4519) : échantillon + RAPPORT.md, zip AES « infected »."""
    if not SHA.fullmatch(sha):
        raise HTTPException(400, "empreinte invalide")
    return _zip((ARCHIVES or ANALYSE / "archives") / f"{sha}.zip", ARCHIVE_MAX, f"archive-{sha[:12]}.zip",
                "fichier malveillant, zip chiffre (mot de passe infected)")


class Demande(BaseModel):
    sha256: str
    confirmation: str


@app.post("/partage")
def partage(d: Demande, request: Request, utilisateur=Depends(require_jwt)):
    nom = utilisateur.get("sub") if isinstance(utilisateur, dict) else str(utilisateur)
    if request.headers.get("X-SBX-Geste") != "1":
        raise HTTPException(400, "geste requis")
    if not SHA.fullmatch(d.sha256):
        raise HTTPException(400, "empreinte invalide")
    if not _partage_actif():
        _auditer("sas_partage_refuse", sha256=d.sha256, utilisateur=nom, raison="partage_echantillons = false")
        raise HTTPException(403, "partage des échantillons désactivé (partage_echantillons = false)")
    if d.confirmation != d.sha256[:12]:
        _auditer("sas_partage_refuse", sha256=d.sha256, utilisateur=nom, raison="confirmation incorrecte")
        raise HTTPException(400, "confirmation incorrecte")
    if not (ECHANTILLONS / f"{d.sha256}.zip").is_file() and not any(SITES.glob(f"*/echantillons/{d.sha256}.zip")):
        raise HTTPException(404, "échantillon absent")
    dossier = ETAT / "demandes"
    p = dossier / f"{d.sha256}.json"
    if p.exists():
        return {"etat": "deja_demande"}
    # Audit AVANT la demande : une demande non auditée n'existe pas.
    _auditer("sas_partage_demande", sha256=d.sha256, utilisateur=nom, destination="malwarebazaar")
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    except FileExistsError:
        return {"etat": "deja_demande"}
    with os.fdopen(fd, "w") as f:
        json.dump({"sha256": d.sha256, "utilisateur": nom,
                   "t": datetime.now(timezone.utc).isoformat(timespec="seconds")}, f)
    return {"etat": "demande", "public": True}
