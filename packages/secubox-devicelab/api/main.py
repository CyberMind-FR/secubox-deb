# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""API locale de SBX DeviceLab (ref #4637), socket /run/secubox/devicelab.sock.

  GET  /health               {"status": "ok"}
  GET  /modeles              modèles de victimes (nom, emoji, type, arch, services) (require_lecture)
  GET  /passages             résumés des passages, sans adresse (require_lecture)
  GET  /passages/{id}        liste blanche du rapport figé : en-tête, niveaux, compteurs, scénario, persistance ;
                             IP, URL et domaines masqués (require_lecture, lisible sans jeton depuis le LAN)
  GET  /passages/{id}/complet  rapport figé entier, IP masquées, domaines/URL du C2 en clair (require_jwt)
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
import tempfile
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


# URL et noms de domaine (C2 possibles) : jamais servis en lecture, même anonyme depuis le LAN (masquer() ne
# traite que les adresses IP). Liste de TLD bornée : un nom de fichier (« libc.so », « bot.arm7 ») reste lisible.
_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s'\"<>]+")
_DOMAINE = re.compile(r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9-]{1,63}\.)+(?:com|net|org|info|biz|io|co|cc|me|tv|ru|su|cn|"
                      r"xyz|top|tk|pw|club|online|site|onion|in|de|fr|uk|eu|nl|us|br|ir|kr|jp|vn|ws|link|live|"
                      r"shop|cloud|ddns|duckdns|no-ip)(?![A-Za-z0-9-])", re.IGNORECASE)


def _masque(v, n: int = 512):
    """Chaîne servie en lecture : IP → « <ip> » (sas_banc.analyste.masquer), URL → « <url> », domaine → « <domaine> »."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    return masquer(_DOMAINE.sub("<domaine>", _URL.sub("<url>", str(v))))[:n]


def _masquer_ip(x, prof: int = 0):
    """Lecture admin : toute chaîne (clés et valeurs) passe par masquer ; URL et domaines restent en clair."""
    if prof > 12:
        return None
    if isinstance(x, str):
        return masquer(x)
    if isinstance(x, list):
        return [_masquer_ip(v, prof + 1) for v in x[:2000]]
    if isinstance(x, dict):
        return {masquer(str(k)): _masquer_ip(v, prof + 1) for k, v in x.items()}
    return x


def _choisir(d, cles: tuple) -> dict:
    """Liste blanche : seules les clés nommées, scalaires masqués ; le reste n'est jamais servi."""
    d = d if isinstance(d, dict) else {}
    return {k: _masque(d.get(k)) for k in cles}


def _scalaire(v):
    return v if v is None or isinstance(v, (bool, int, float)) else None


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
            x["commande"] = _masque(e.get("commande"))
            x["sortie"] = _masque(e.get("sortie"), 4096)
            etapes.append(x)
    return {"etapes": etapes, "interrompu_a": _scalaire(s.get("interrompu_a")), "erreur": _masque(s.get("erreur"), 64)}


ENTETE = ("modele", "version", "arch", "debut", "fin", "duree", "erreur", "clone_detruit", "octets_sortis",
          "persistance_statut")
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
    out = {"id": ident, **_choisir(r, ENTETE), "compteurs": _compteurs(r.get("compteurs"))}
    out["persistance"] = len(r["persistance"]) if isinstance(r.get("persistance"), list) else 0
    out["zip"] = (PASSAGES / ident / "textes.zip").is_file()
    return out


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
    return {
        "id": ident, **_choisir(r, ENTETE),
        "niveaux": [_choisir(e, ("niveau", "emoji", "technique", "phase", "preuve"))
                    for e in (r.get("niveaux") or [])[:200] if isinstance(e, dict)],
        "compteurs": _compteurs(r.get("compteurs")),
        "scenario": _scenario(r.get("scenario")),
        "persistance": [_choisir(f, ("chemin", "taille", "sha256", "type", "survit", "persistance_prouvee"))
                        for f in (r.get("persistance") or [])[:64] if isinstance(f, dict)],
        "zip": (PASSAGES / ident / "textes.zip").is_file(),
    }


@app.get("/passages/{ident}/complet", dependencies=[Depends(require_jwt)])
def passage_complet(ident: str):
    """Rapport figé entier pour l'administrateur : adresses IP masquées, domaines et URL du C2 en clair (traces)."""
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    r = _rapport(ident)
    if r is None:
        raise HTTPException(404, "passage inconnu")
    r = _masquer_ip(r)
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
