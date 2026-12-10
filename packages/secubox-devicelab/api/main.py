# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""API locale de SBX DeviceLab (ref #4637), socket /run/secubox/devicelab.sock.

  GET  /health               {"status": "ok"}
  GET  /modeles              modèles de victimes (nom, emoji, type, arch, services) (require_lecture)
  GET  /passages             résumés des passages, sans adresse (require_lecture)
  GET  /passages/{id}        champs NON TEXTUELS du rapport : en-tête validé, niveaux (phrase fixe par
                             phase), compteurs, scénario en {longueur, sha256}, persistance en catégorie + sha256 ;
                             aucun texte de l'attaquant (require_lecture, lisible sans jeton depuis le LAN)
  GET  /passages/{id}/complet  rapport figé entier, NON masqué : IP, domaines, URL en clair (require_jwt)
  GET  /passages/{id}.zip    textes.zip du passage, AES « infected » (require_jwt)
  POST /passer               {modele, session} (require_jwt, en-tête X-SBX-Geste: 1) : l'API ne lance rien elle-même,
                             elle dépose /run/secubox-devicelab/demande-file ; le passage (et son audit) est l'affaire
                             du consommateur root. Aucun démarrage automatique.
LOT 1 = relecture : aucune route /direct ni flux SSE. Aucun chemin ne vient du client : identifiant AAAAMMJJhhmmss-<8 hex>,
modèle connu, session = simple nom validé par motif (résolu par le consommateur, jamais par l'API).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

for _p in ("/usr/lib/secubox/sas-banc", "/usr/lib/secubox/devicelab"):  # R2
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi import Depends, FastAPI, HTTPException, Request, Response  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field  # noqa: E402

from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from devicelab import modeles, niveaux  # noqa: E402

app = FastAPI(title="secubox-devicelab", docs_url=None, redoc_url=None, openapi_url=None)

PASSAGES = Path(os.environ.get("SBX_DEVICELAB_PASSAGES", "/var/lib/secubox-devicelab/passages"))
RUN = Path(os.environ.get("SBX_DEVICELAB_RUN", "/run/secubox-devicelab"))
MODELES = Path(os.environ.get("SBX_DEVICELAB_MODELES", "/etc/secubox/devicelab/modeles.d"))
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
RAPPORT_MAX = 8 << 20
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


def _rapport(ident: str) -> dict | None:
    b = _lire(PASSAGES / ident / "rapport.json", RAPPORT_MAX)
    try:
        r = json.loads(b) if b else None
    except ValueError:
        return None
    return r if isinstance(r, dict) else None


# Lecture anonyme (require_lecture) : AUCUN texte libre écrit par l'attaquant n'est servi (un masquage par motif fuit :
# TLD inconnu, punycode, « [.] », point pleine chasse, hôte nu, IP hexa/décimale). Seuls des champs non textuels,
# des codes en liste fermée et des phrases fixes. L'administrateur a tout via /complet.
ERREURS = frozenset({
    "arch_incompatible", "cible_hors_pont", "cible_injoignable", "clone_detruit", "clone_echec", "demarrage_echec",
    "duree_invalide", "duree_max", "modele_inconnu", "modele_invalide", "nom_invalide", "non_demarre",
    "passage_en_cours", "preuve_isolement", "redemarrage_echec", "session_invalide", "veth_introuvable"})
PHRASES = {  # phase (niveaux.classer) → phrase fixe ; la preuve détaillée reste dans /complet
    "persistance": "persistance prouvée après redémarrage", "depot": "fichier survivant au redémarrage",
    "c2": "contact C2 par une charge exécutée", "c2_contacte": "C2 contacté sans charge exécutée",
    "execution": "charge exécutée", "acces": "identifiants par défaut acceptés",
    "tentative_effacement": "effacement refusé", "evasion": "évasion (effacement ou fichier caché)",
    "lateral": "tentative de mouvement latéral", "telechargement": "commande de téléchargement",
    "decouverte": "commande de découverte", "puits": "étapes jouées, contacts captés par le puits"}
_JETON = re.compile(r"[A-Za-z0-9._-]{1,32}")      # niveau, technique, phase, type : jamais de texte libre
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_SHA = re.compile(r"[0-9a-f]{64}")


def _scalaire(v):
    return v if v is None or isinstance(v, (bool, int, float)) else None


def _jeton(v, permis=None):
    if not isinstance(v, str) or not _JETON.fullmatch(v):
        return None
    return v if permis is None or v in permis else None


def _sha(v):
    return v if isinstance(v, str) and _SHA.fullmatch(v) else None


def _empreinte(v) -> dict | None:
    """Texte libre → {longueur, sha256} : rien de lisible, seulement de quoi comparer."""
    if v is None:
        return None
    b = str(v).encode("utf-8", "replace")
    return {"longueur": len(b), "sha256": hashlib.sha256(b).hexdigest()}


def _erreur(v):
    if v is None:
        return None
    return v if isinstance(v, str) and v in ERREURS else "autre"


def _date(v):
    return v if isinstance(v, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z", v) else None


def _categorie(chemin) -> str:
    ch = str(chemin or "")
    if niveaux._CRON.search(ch):
        return "cron"
    return "init" if niveaux._INIT.search(ch) else "autre"


def _compteurs(c) -> dict | None:
    if not isinstance(c, dict):
        return None
    return {n: _scalaire(c.get(n)) for n in ("L4", "L3", "L2", "L1", "L0")}


def _scenario(s) -> dict | None:
    if not isinstance(s, dict):
        return None
    etapes = []
    for e in (s.get("etapes") or [])[:200]:
        if isinstance(e, dict):
            x = {k: _scalaire(e.get(k)) for k in ("n", "t_session", "jouee", "debut", "fin")}
            x["commande"] = _empreinte(e.get("commande"))
            x["sortie"] = _empreinte(e.get("sortie"))
            etapes.append(x)
    return {"etapes": etapes, "interrompu_a": _scalaire(s.get("interrompu_a")), "erreur": _erreur(s.get("erreur"))}


def _niveau(e: dict) -> dict:
    phase = _jeton(e.get("phase"), PHRASES)
    return {"niveau": _jeton(e.get("niveau"), niveaux.EMOJIS), "emoji": niveaux.EMOJIS.get(e.get("niveau")),
            "technique": (e.get("technique") if isinstance(e.get("technique"), str)
                          and _TECHNIQUE.fullmatch(e["technique"]) else None), "phase": phase, "preuve": PHRASES.get(phase)}


def _persistance(f: dict) -> dict:
    return {"categorie": _categorie(f.get("chemin")), "sha256": _sha(f.get("sha256")),
            "taille": _scalaire(f.get("taille")), "survit": _scalaire(f.get("survit")),
            "persistance_prouvee": _scalaire(f.get("persistance_prouvee"))}


def _entete(r: dict, modeles_connus: dict) -> dict:
    modele = r.get("modele") if r.get("modele") in modeles_connus else None
    m = modeles_connus.get(modele)
    return {"modele": modele, "version": (r.get("version") if m and r.get("version") in m.versions else None),
            "arch": _jeton(r.get("arch"), modeles.ARCHS), "debut": _date(r.get("debut")), "fin": _date(r.get("fin")),
            "duree": _scalaire(r.get("duree")), "erreur": _erreur(r.get("erreur")),
            "clone_detruit": _scalaire(r.get("clone_detruit")), "octets_sortis": _scalaire(r.get("octets_sortis")),
            "persistance_statut": _jeton(r.get("persistance_statut"), ("evaluee", "non_evaluable"))}


def _modeles_ou_vide() -> dict:
    try:
        return modeles.charger(MODELES)
    except (OSError, ValueError):
        return {}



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


def _resume(ident: str, connus: dict) -> dict | None:
    r = _rapport(ident)
    if r is None:
        return None
    out = {"id": ident, **_entete(r, connus), "compteurs": _compteurs(r.get("compteurs"))}
    out["persistance"] = len(r["persistance"]) if isinstance(r.get("persistance"), list) else 0
    out["zip"] = (PASSAGES / ident / "textes.zip").is_file()
    return out


@app.get("/passages", dependencies=[Depends(require_lecture)])
def passages():
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        noms = []
    connus = _modeles_ou_vide()
    return {"passages": [r for r in (_resume(n, connus) for n in noms) if r]}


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
    return {
        "id": ident, **_entete(r, _modeles_ou_vide()),
        "niveaux": [_niveau(e) for e in (r.get("niveaux") or [])[:200] if isinstance(e, dict)],
        "compteurs": _compteurs(r.get("compteurs")),
        "scenario": _scenario(r.get("scenario")),
        "persistance": [_persistance(f) for f in (r.get("persistance") or [])[:64] if isinstance(f, dict)],
        "zip": (PASSAGES / ident / "textes.zip").is_file(),
    }


@app.get("/passages/{ident}/complet", dependencies=[Depends(require_jwt)])
def passage_complet(ident: str):
    """Rapport figé entier pour l'administrateur, SANS masquage (IP, domaines et URL du C2 en clair : traces)."""
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    r = _rapport(ident)
    if r is None:
        raise HTTPException(404, "passage inconnu")
    r["id"] = ident
    r["zip"] = (PASSAGES / ident / "textes.zip").is_file()
    return r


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
    cible = RUN / "demande-file"
    if os.path.lexists(cible):
        raise HTTPException(409, "une demande est déjà en attente")
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".demande-file.", dir=RUN)  # 0600, O_EXCL : nom imprévisible
        with os.fdopen(fd, "w") as f:
            json.dump({"acteur": acteur, "modele": corps.modele, "session": corps.session}, f)
        os.chmod(tmp, 0o640)
        os.link(tmp, cible)  # échoue si une demande est apparue entre-temps : jamais d'écrasement
    except FileExistsError:
        raise HTTPException(409, "une demande est déjà en attente") from None
    except OSError:
        raise HTTPException(503, "devicelab indisponible") from None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return {"etat": "demande"}
