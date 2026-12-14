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
Banc simulateur (#4574) — modèle TIRÉ par le banc (gk6), cette box n'écrit jamais sur lui :
  POST /banc/mettre-en-file  geste d'administrateur (require_jwt, X-SBX-Geste: 1) : met en file un échantillon déjà
                             connu (sha256). Analyseur automatique : sas_analyse.banc_auto (passage d'analyse) met en
                             file chaque échantillon et chaque session avec commandes, file bornée, rattrapage.
  GET  /banc/file            éléments en attente [{type: echantillon|session, id}]   } compte de service Ed25519
  GET  /banc/echantillon/<sha256>.zip  zip « infected » (en file, ou au catalogue    } `sas-banc` (méthode + chemin
                             d'une session en file)                                  } exact, jeton à usage unique,
  GET  /banc/session/<id>    session RÉDUITE (début + commandes) en file seulement   } clé privée sur le banc),
  GET  /banc/catalogue       charges collectées par nom de fichier → sha256          } publiées sur l'écouteur
  POST /banc/rapport         événement banc_rapport scellé (+ résumé de décomptes)   } maillé :8799 seulement.
  GET  /banc/rapports/<sha256|s-<id>>  rapport reçu (require_jwt) ; /resultats porte `banc` par empreinte.
Rapports PDF (#4574) — générés par sbx-sas-rapports (unité bornée en mémoire), JAMAIS dans ce processus :
  GET  /rapports                          fiches rangées (30 jours, 12 semaines), rapports d'acteur en cache et
                                          acteurs qui ont assez de matière (require_jwt)
  GET  /rapports/fiche?periode=jour|semaine&date=AAAA-MM-JJ   le PDF s'il est à jour, sinon demande déposée et
                                          202 « en_preparation » (require_jwt)
  GET  /rapports/acteur/<sha256|campagne>.pdf  idem ; 404 si l'acteur n'a pas assez de matière (require_jwt)
Cette API ne lit jamais de clé : elles ne sont passées qu'au passage d'analyse (LoadCredential).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from secubox_core.auth import require_jwt, require_lecture
from secubox_core.compte_service import garde_compte_service

from sas_analyse import banc_auto, botnets, honeyevent, rapports_depot, rapports_pdf, relance

#: #4574 : le banc simulateur tire la file et renvoie ses rapports par le maillage.
require_sas_banc = garde_compte_service("sas-banc")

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
                r["banc"] = _etat_banc(n[:-5])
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


# --- Banc simulateur (#4574) -------------------------------------------------------------------------------------------
BANC_FORMAT_ZIP = "banc-zip/1"
BANC_FILE_MAX = 1000


def _banc() -> Path:
    return ETAT / "banc"


def _connu(sha: str) -> Path | None:
    """Zip AES de l'échantillon, local ou remonté d'un site (#4489) ; None s'il n'est pas connu."""
    p = ECHANTILLONS / f"{sha}.zip"
    if p.is_file() and not p.is_symlink():
        return p
    for q in sorted(SITES.glob(f"*/echantillons/{sha}.zip")):
        if q.is_file() and not q.is_symlink():
            return q
    return None


def _en_file(cle: str) -> bool:
    p = _banc() / "file" / cle
    return p.is_file() and not p.is_symlink()


def _etat_banc(cle: str) -> dict | None:
    """Champ `banc` d'un échantillon (ou d'une session) : en file, ou rapport reçu (résumé) ; None sinon."""
    r = banc_auto.resume(_banc(), cle, _json)
    if r is not None:
        return r | {"lien": f"/api/v1/sas-analyse/banc/rapports/{cle}"}
    return {"etat": "en_file"} if _en_file(cle) else None


RE_SESSION = banc_auto.RE_SESSION
RE_CLE = re.compile(r"[0-9a-f]{64}|s-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")
CATALOGUE_MAX = 2000
NOM_CHARGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RESUME_MAX = 2**31


def _catalogue() -> dict[str, str]:
    """Nom de fichier demandé par le chargeur (fin de l'URL) → sha256 d'une charge COLLECTÉE et connue ici. Le plus
    récent l'emporte ; borné."""
    out: dict[str, str] = {}
    try:
        fd = os.open(ECHANTILLONS / "historique.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return out
    with os.fdopen(fd, "rb") as f:
        for i, brut in enumerate(f):
            if i >= 50000:
                break
            try:
                d = json.loads(brut)
            except ValueError:
                continue
            if not isinstance(d, dict) or not isinstance(d.get("sha256"), str) or not SHA.fullmatch(d["sha256"]):
                continue
            nom = str(d.get("url") or "").split("?")[0].rstrip("/").rsplit("/", 1)[-1]
            if NOM_CHARGE.fullmatch(nom) and ".." not in nom:
                out.pop(nom, None)
                out[nom] = d["sha256"]
    out = {n: s for n, s in out.items() if _connu(s) is not None}
    return dict(list(out.items())[-CATALOGUE_MAX:])


def _sessions_en_file() -> bool:
    return any(n.startswith("s-") for n in banc_auto.en_file(_banc()))


def _ecrire_atomique(p: Path, b: bytes) -> None:
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.replace(tmp, p)


class MiseEnFile(BaseModel):
    sha256: str


@app.post("/banc/mettre-en-file")
def banc_mettre_en_file(d: MiseEnFile, request: Request, utilisateur=Depends(require_jwt)):
    nom = utilisateur.get("sub") if isinstance(utilisateur, dict) else str(utilisateur)
    if request.headers.get("X-SBX-Geste") != "1":
        raise HTTPException(400, "geste requis")
    if not SHA.fullmatch(d.sha256):
        raise HTTPException(400, "empreinte invalide")
    if _connu(d.sha256) is None:
        raise HTTPException(404, "échantillon inconnu")
    f = _banc() / "file"
    if _en_file(d.sha256):
        return {"etat": "deja_en_file"}
    try:
        if len(os.listdir(f)) >= BANC_FILE_MAX:
            raise HTTPException(409, "file du banc pleine")
    except FileNotFoundError:
        raise HTTPException(503, "file du banc absente") from None
    _auditer("sas_banc_mise_en_file", sha256=d.sha256, utilisateur=nom)
    try:
        os.close(os.open(f / d.sha256, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640))
    except FileExistsError:
        return {"etat": "deja_en_file"}
    return {"etat": "en_file"}


class Relance(BaseModel):
    passage: str
    sha256: str


@app.post("/banc/relancer")
def banc_relancer(d: Relance, request: Request, utilisateur=Depends(require_jwt)):
    """#4666 : demande que cette box TIRE du banc une charge collectée pendant le passage, et l'admette comme
    échantillon (site « banc »). Dépose seulement une demande ; secubox-sas-relance.path la traite."""
    nom = utilisateur.get("sub") if isinstance(utilisateur, dict) else str(utilisateur)
    if request.headers.get("X-SBX-Geste") != "1":
        raise HTTPException(400, "geste requis")
    if not relance.ID.fullmatch(d.passage) or not SHA.fullmatch(d.sha256):
        raise HTTPException(400, "identifiant invalide")
    if _connu(d.sha256) is not None:
        return {"etat": "deja_connu"}
    try:
        r = relance.demander(ETAT, d.passage, d.sha256)
    except relance.Refus as e:
        _auditer("sas_charge_relance_demandee", passage=d.passage, sha256=d.sha256, utilisateur=nom,
                 resultat="refus_" + str(e))
        raise HTTPException(409 if str(e) == "file_pleine" else 503, str(e)) from None
    _auditer("sas_charge_relance_demandee", passage=d.passage, sha256=d.sha256, utilisateur=nom, resultat=r)
    return {"etat": r}


@app.get("/banc/file", dependencies=[Depends(require_sas_banc)])
def banc_file():
    """Éléments en attente, le plus ancien d'abord : [{type: echantillon|session, id}] (aucun paramètre : le jeton ne
    lie que le chemin)."""
    d = _banc() / "file"
    try:
        noms = [(e.stat(follow_symlinks=False).st_mtime, e.name) for e in os.scandir(d)
                if RE_CLE.fullmatch(e.name) and e.is_file(follow_symlinks=False)]
    except OSError:
        noms = []
    return {"file": [{"type": "session", "id": n[2:]} if n.startswith("s-") else {"type": "echantillon", "id": n}
                     for _, n in sorted(noms)[:BANC_FILE_MAX]]}


@app.get("/banc/session/{ident}", dependencies=[Depends(require_sas_banc)])
def banc_session(ident: str):
    """Session RÉDUITE (début + commandes, ni adresse ni identifiants tentés) d'une session EN FILE seulement."""
    if not RE_SESSION.fullmatch(ident):
        raise HTTPException(400, "session invalide")
    if not _en_file("s-" + ident):
        raise HTTPException(404, "session non en file")
    try:
        fd = os.open(_banc() / "sessions" / f"{ident}.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            corps = f.read(banc_auto.SESSION_MAX + 1)
    except OSError:
        raise HTTPException(404, "session absente") from None
    if len(corps) > banc_auto.SESSION_MAX:
        raise HTTPException(413, "session trop grosse")
    return Response(corps, media_type="application/x-ndjson")


@app.get("/banc/catalogue", dependencies=[Depends(require_sas_banc)])
def banc_catalogue():
    """Charges déjà collectées, par nom de fichier (fin de l'URL) : le banc les remet au chargeur rejoué."""
    return {"catalogue": _catalogue()}


@app.get("/banc/echantillon/{sha}.zip", dependencies=[Depends(require_sas_banc)])
def banc_echantillon(sha: str):
    """Zip AES « infected » d'un échantillon EN FILE, ou du catalogue tant qu'une session ou un échantillon est en file
    (un script chargeur rejoué tire les robots qu'il nomme, #4574) (404 sinon),
    servi tel quel, jamais déchiffré ici."""
    if not SHA.fullmatch(sha):
        raise HTTPException(400, "empreinte invalide")
    permis = _en_file(sha) or (bool(banc_auto.en_file(_banc())) and sha in _catalogue().values())
    p = _connu(sha) if permis else None
    if p is None:
        raise HTTPException(404, "échantillon non en file")
    return _zip(p, ARCHIVE_MAX, f"{sha}.zip", "fichier malveillant, zip chiffre (mot de passe infected)")


@app.post("/banc/rapport")
async def banc_rapport(request: Request, compte=Depends(require_sas_banc)):
    """Événement `banc_rapport` scellé d'un passage (corps ≤ 16 Kio, borné par la garde) ; l'échantillon ou la session
    doit être en file — sauf un échantillon hors file portant `resume.botnet` (#4713) : seul le botnet est intégré,
    rien n'est rangé. Conforme au contrat HoneyEvent (empreinte comprise) ou refusé (422). `resume` facultatif :
    décomptes entiers (contacts, c2, catalogue, sortie_octets, etapes), hors sceau, gardés à côté. Range, retire de la
    file, audite."""
    try:
        corps = json.loads(await request.body())
    except ValueError:
        raise HTTPException(422, "JSON attendu") from None
    cles = set(corps) - {"resume"} if isinstance(corps, dict) else set()
    if cles not in ({"echantillon", "evenement"}, {"session", "evenement"}):
        raise HTTPException(422, "corps attendu : {echantillon|session, evenement[, resume]}")
    ev = corps["evenement"]
    if "session" in corps:
        ident = corps["session"]
        if not isinstance(ident, str) or not RE_SESSION.fullmatch(ident):
            raise HTTPException(400, "session invalide")
        sha, cle = None, "s-" + ident
    else:
        sha = corps["echantillon"]
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise HTTPException(400, "empreinte invalide")
        ident, cle = None, sha
    resume = corps.get("resume", {})
    if not isinstance(resume, dict) or set(resume) - set(banc_auto.RESUME_CLES) - {"attaques", "analyse_resume", "botnet"} or not all(
            type(v) is int and 0 <= v < RESUME_MAX for k, v in resume.items() if k not in ("attaques", "analyse_resume", "botnet")):
        raise HTTPException(422, "resume : décomptes entiers attendus")
    if "attaques" in resume:  # #4574 : types d'attaque réels de la charge, validés (ni IP, ASCII imprimable, bornés)
        att = banc_auto.attaques_valides(resume["attaques"])
        if att is None:
            raise HTTPException(422, "resume : attaques mal formées")
        resume = resume | {"attaques": att}
    if "analyse_resume" in resume:  # #4574 : couche analyste du banc (facultative), validée strictement
        an = banc_auto.analyse_valide(resume["analyse_resume"])
        if an is None:
            raise HTTPException(422, "resume : analyse_resume mal formé")
        resume = resume | {"analyse_resume": an}
    if "botnet" in resume:  # #4713 : registre des botnets du banc (hors sceau), revalidé strictement
        bn = botnets.resume_valide(resume["botnet"])
        if bn is None:
            raise HTTPException(422, "resume : botnet mal formé")
        resume = resume | {"botnet": bn}
    hors_file = not _en_file(cle)
    if hors_file and not (sha and "botnet" in resume):
        raise HTTPException(404, "échantillon non en file" if sha else "session non en file")
    erreurs = honeyevent.valider(ev)
    if not erreurs and ev.get("type") != "banc_rapport":
        erreurs = ["type banc_rapport attendu"]
    if not erreurs and ("empreinte" not in ev or "precedent" in ev):
        erreurs = ["événement scellé seul attendu"]
    o = ev.get("origine") if isinstance(ev, dict) else None
    if not erreurs and not (isinstance(o, dict) and o.get("format") == BANC_FORMAT_ZIP):
        erreurs = ["origine banc-zip/1 attendue"]
    if erreurs:
        _auditer("sas_banc_rapport_refuse", sha256=sha, session=ident, raison=erreurs[0][:120])
        raise HTTPException(422, "événement refusé : " + erreurs[0][:120])
    if hors_file:  # #4713 : échantillon trouvé par le banc lui-même (collecte gk6) : seul le botnet est retenu
        _auditer("sas_banc_rapport_hors_file", sha256=sha, passage=ev["session"], empreinte=ev["empreinte"],
                 botnet=resume["botnet"]["cle"], compte=compte.get("sub") if isinstance(compte, dict) else None)
        try:
            await asyncio.to_thread(botnets.integrer, _banc() / "botnets", cle, resume["botnet"],
                                    datetime.now(timezone.utc), evincer=False)
        except botnets.RegistrePlein:
            _auditer("sas_banc_botnet_erreur", cle=cle, sha256=sha, raison="registre plein")
            raise HTTPException(409, "registre des botnets plein : botnet neuf hors file refusé") from None
        except (OSError, ValueError, TypeError, AttributeError, botnets.RegistreIllisible):
            _auditer("sas_banc_botnet_erreur", cle=cle, sha256=sha)
            raise HTTPException(503, "registre des botnets indisponible") from None
        return {"etat": "botnet_seul", "empreinte": ev["empreinte"]}
    r = _banc() / "rapports"
    # Site d'origine (#4489) : connu de CETTE box (mise en file automatique), jamais déclaré par le banc.
    site = banc_auto.lire_etat(_banc(), _json)["origines"].get(cle)
    _auditer("sas_banc_rapport", sha256=sha, session=ident, site=site, passage=ev["session"], empreinte=ev["empreinte"],
             compte=compte.get("sub") if isinstance(compte, dict) else None)
    _ecrire_atomique(r / f"{cle}.json", honeyevent.canonique(ev))
    _ecrire_atomique(r / f"{cle}.resume.json",
                     json.dumps(resume | ({"site": site} if site else {}), sort_keys=True).encode())
    if "botnet" in resume:
        try:
            await asyncio.to_thread(botnets.integrer, _banc() / "botnets", cle, resume["botnet"], datetime.now(timezone.utc))
        except (OSError, ValueError, TypeError, AttributeError, botnets.RegistreIllisible):
            _auditer("sas_banc_botnet_erreur", cle=cle)
    (_banc() / "file" / cle).unlink(missing_ok=True)
    if ident:
        (_banc() / "sessions" / f"{ident}.jsonl").unlink(missing_ok=True)
    return {"etat": "recu", "empreinte": ev["empreinte"]}


_IP_BN = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])"
                    r"|\[?(?<![0-9A-Fa-f:])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])\]?")


def _masque_c2(c: str) -> str:
    """Adresse masquée, port gardé : « <ip>:443 » (IPv4 et IPv6)."""
    hote, _, port = c.rpartition(":")
    return f"<ip>:{port}" if hote and port.isdigit() else _IP_BN.sub("<ip>", c)


@app.get("/botnets", dependencies=[Depends(require_lecture)])
def botnets_liste():
    """Registre des botnets (#4713) : état prouvé par le banc, sessions telnet reliées, rafales WAF après chaque ordre
    (confiance temporelle). Adresses des C2 masquées."""
    reg = botnets.charger_ou_vide(_banc() / "botnets")  # rafales calculées par banc_auto, jamais ici
    out = []
    for k, b in reg["botnets"].items():
        out.append({"cle": k, "etat": b.get("etat"), "c2": [_masque_c2(c) for c in b.get("c2", []) if isinstance(c, str)][:8],
                    "noms": [_IP_BN.sub("<ip>", n) for n in b.get("noms", []) if isinstance(n, str)][:4],
                    "elements": len(b.get("elements", [])), "telnet": b.get("telnet"),
                    "ordres": [r for r in b.get("rafales", []) if isinstance(r, dict)][-10:], "maj": b.get("maj")})
    return {"botnets": sorted(out, key=lambda x: x.get("maj") or "", reverse=True), "correle": reg.get("correle")}


@app.get("/banc/rapports/{cle}", dependencies=[Depends(require_jwt)])
def banc_rapport_lu(cle: str):
    if not RE_CLE.fullmatch(cle):
        raise HTTPException(400, "empreinte invalide")
    r = _json(_banc() / "rapports" / f"{cle}.json", None, 64 * 1024)
    if not isinstance(r, dict):
        raise HTTPException(404, "rapport absent")
    return r


@app.get("/banc/auto", dependencies=[Depends(require_jwt)])
def banc_auto_etat(limite: int = 200):
    """Analyseur automatique (#4574) : file, progression du rattrapage, derniers rapports de sessions rejouées."""
    limite = max(1, min(limite, 1000))
    e = banc_auto.lire_etat(_banc(), _json)
    file = banc_auto.en_file(_banc())
    try:
        noms = sorted((n[2:-5] for n in os.listdir(_banc() / "rapports")
                       if n.startswith("s-") and n.endswith(".json") and not n.endswith(".resume.json")
                       and RE_SESSION.fullmatch(n[2:-5])), reverse=True)[:limite]
    except OSError:
        noms = []
    return {"actif": _conf_banc_auto(), "curseur": e["curseur"] or None, "rattrapage": e.get("rattrapage"),
            "fini": e["fini"], "en_file": len(file), "sessions_en_file": sum(1 for n in file if n.startswith("s-")),
            "echantillons_vus": len(e["echantillons"]), "scripts_distincts": len(e["signatures"]),
            "sessions": {i: _etat_banc("s-" + i) for i in noms}}


def _conf_banc_auto() -> bool:
    try:
        with open(CONF, "rb") as f:
            return tomllib.load(f).get("banc_auto", True) is not False
    except (OSError, tomllib.TOMLDecodeError):
        return True


# ── Rapports PDF (#4574) ─────────────────────────────────────────────────────────────────────────────────────
def _rapports() -> Path:
    return ETAT / "rapports"


def _pdf_ou_demande(genre: str, cle: str, nom: str) -> Response:
    """Le PDF rangé s'il est à jour ; sinon une demande pour sbx-sas-rapports et 202. Un PDF périmé (période en
    cours, analyse plus récente) n'est jamais servi."""
    racine = _rapports()
    if rapports_depot.a_jour(racine, genre, cle):
        b = rapports_depot.lire(racine, genre, cle)
        if b is not None:
            return Response(b, media_type="application/pdf", headers={
                "Content-Disposition": f'attachment; filename="{nom}"', "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff"})
    try:
        rapports_depot.demander(racine, genre, cle)
    except OSError:
        raise HTTPException(503, "demande de rapport impossible") from None
    return JSONResponse({"etat": "en_preparation", "reessayer_s": 20}, status_code=202,
                        headers={"Retry-After": "20", "Cache-Control": "no-store"})


@app.get("/rapports", dependencies=[Depends(require_jwt)])
def rapports_liste():
    return rapports_depot.lister(_rapports()) | {"acteurs_eligibles": rapports_pdf.acteurs_eligibles()[:500]}


@app.get("/rapports/fiche", dependencies=[Depends(require_jwt)])
def rapports_fiche(periode: str = "jour", date: str = ""):
    if periode not in ("jour", "semaine"):
        raise HTTPException(400, "période invalide (jour ou semaine)")
    aujourd_hui = datetime.now(rapports_pdf.fuseau()).date()
    d = rapports_depot.date_valide(date, aujourd_hui) if date else aujourd_hui
    if d is None:
        raise HTTPException(400, "date invalide (AAAA-MM-JJ, ni future ni plus vieille que 400 jours)")
    return _pdf_ou_demande(periode, d.isoformat(), f"sas-fiche-{periode}-{d.isoformat()}.pdf")


@app.get("/rapports/acteur/{cle}.pdf", dependencies=[Depends(require_jwt)])
def rapports_acteur(cle: str):
    if not rapports_depot.cle_valide("acteurs", cle):
        raise HTTPException(400, "clé invalide (sha256 ou campagne de 16 caractères hexadécimaux)")
    if rapports_pdf.source_acteur(cle) is None:
        raise HTTPException(404, "acteur inconnu ou sans assez de matière pour un rapport")
    return _pdf_ou_demande("acteurs", cle, f"sas-acteur-{cle[:16]}.pdf")
