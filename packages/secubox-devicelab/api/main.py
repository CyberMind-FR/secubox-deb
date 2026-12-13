# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""API locale de SBX DeviceLab (ref #4637), socket /run/secubox/devicelab.sock.

  GET  /health               {"status": "ok"}
  GET  /modeles              modèles de victimes (nom, emoji, type, arch, services, versions, memoire_max, duree,
                             priorite ; tous non textuels, aucune adresse) (require_lecture)
  GET  /passages             résumés des passages, sans adresse (require_lecture)
  GET  /passages/{id}        champs NON TEXTUELS du rapport : en-tête validé, niveaux (phrase fixe par
                             phase), compteurs, scénario en {longueur, sha256}, persistance en catégorie + sha256 ;
                             aucun texte de l'attaquant (require_lecture, lisible sans jeton depuis le LAN)
  GET  /passages/{id}/complet  rapport figé entier, NON masqué : IP, domaines, URL en clair (require_jwt)
  GET  /passages/{id}.zip    textes.zip du passage, AES « infected » (require_jwt)
  POST /passer               {modele, session} (require_jwt, en-tête X-SBX-Geste: 1) : l'API ne lance rien elle-même,
                             elle dépose /run/secubox-devicelab/demande-file ; le passage (et son audit) est l'affaire
                             du consommateur root. Aucun démarrage automatique.
Lot 2 (#4650) — Relais C2 (toutes les actions : require_jwt + X-SBX-Geste: 1 ; l'API ne lance rien, n'appelle aucun
ctl root : elle dépose une demande, le consommateur root et le passage agissent et auditent) :
  GET    /c2                 état du bouton (eteint|arme|en_cours|termine), MASQUÉ : destination masquer_destination,
                             codes fermés et compteurs seulement (require_lecture)
  GET    /c2/vivant          dialogue C2 orienté en clair + réaction de la victime (require_jwt ; anonyme : 401)
  GET    /c2/scenarios       scénarios et catalogues (lignes_ignorees) en clair (require_jwt)
  POST   /c2/capture         {modele, session, destination, confirmation} : IPv4 publique ip:port, contactée en TCP par
                             ce robot dans un passage de cette session ; autorise.poser + demande mode capture
  POST   /c2/rejeu           {modele, session, scenario?, catalogue?} : demande mode rejeu (mode emule si catalogue)
  POST   /c2/couper          coupe le passage C2 armé ou en cours (le passage désarme et audite)
  POST   /c2/emuler          {commande, arguments: {ip?, port?, duree?}} : UN geste pour le passage émulé en cours
  DELETE /c2/scenarios/{modele}/{empreinte}  demande de retrait (verbe root scenario-retirer, audité)
LOT 1 = relecture : aucune route /direct ni flux SSE. Aucun chemin ne vient du client : identifiant AAAAMMJJhhmmss-<8 hex>,
modèle connu, session = simple nom validé par motif (résolu par le consommateur, jamais par l'API).
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

for _p in ("/usr/lib/secubox/sas-banc", "/usr/lib/secubox/devicelab"):  # R2
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi import Depends, FastAPI, HTTPException, Request, Response  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt  # noqa: E402

from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from devicelab import autorise, c2, geste, grammaire, modeles, niveaux, scenario  # noqa: E402
from devicelab.clone import ErreurDevicelab  # noqa: E402
from sas_banc.reglage import masquer_destination, valider_destination  # noqa: E402

app = FastAPI(title="secubox-devicelab", docs_url=None, redoc_url=None, openapi_url=None)

PASSAGES = Path(os.environ.get("SBX_DEVICELAB_PASSAGES", "/data/devicelab/passages"))
RUN = Path(os.environ.get("SBX_DEVICELAB_RUN", "/run/secubox-devicelab"))
MODELES = Path(os.environ.get("SBX_DEVICELAB_MODELES", "/etc/secubox/devicelab/modeles.d"))
SESSIONS = Path(os.environ.get("SBX_DEVICELAB_SESSIONS", "/var/lib/secubox-devicelab-sessions"))
SCENARIOS = Path(os.environ.get("SBX_DEVICELAB_SCENARIOS", "/data/devicelab/scenarios"))
GRAMMAIRES = Path(os.environ.get("SBX_DEVICELAB_GRAMMAIRES", "/data/devicelab/grammaires"))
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
    "passage_en_cours", "preuve_isolement", "redemarrage_echec", "session_invalide", "veth_introuvable",
    # lot 2 (#4650) : codes fermés du relais, du rejeu et de l'émulation
    "autorisation_absente", "autorisation_autre_passage", "autorisation_en_attente", "autorisation_expiree",
    "autorisation_illisible", "autorisation_invalide", "c2_armement", "c2_purge", "coupe_proprietaire",
    "destination_invalide", "emule_compteurs_illisibles", "emule_fuite", "emule_gestes_invalides",
    "emule_grammaire_illisible", "emule_sans_observee", "passage_invalide", "preuve_tor",
    "rejeu_destination_refusee", "rejeu_sans_scenario"})
MODES_RAPPORT = ("capture_vivante", "rejeu_simule", "c2_emule")
PHRASES = {  # phase (niveaux.classer) → phrase fixe ; la preuve détaillée reste dans /complet
    "persistance": "persistance prouvée après redémarrage", "depot": "fichier survivant au redémarrage",
    "c2": "contact C2 par une charge exécutée", "c2_contacte": "C2 contacté sans charge exécutée",
    "execution": "charge exécutée", "acces": "identifiants par défaut acceptés",
    "tentative_effacement": "effacement refusé", "evasion": "évasion (effacement ou fichier caché)",
    "lateral": "tentative de mouvement latéral", "telechargement": "commande de téléchargement",
    "decouverte": "commande de découverte", "puits": "étapes jouées, contacts captés par le puits",
    "rejeu": "scénario C2 rejoué hors ligne", "emule": "commande C2 émulée"}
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
            "persistance_statut": _jeton(r.get("persistance_statut"), ("evaluee", "non_evaluable")),
            # lot 2 : mode en code fermé, destination C2 MASQUÉE ; c2_scenario, rejeu_source, session : jamais servis
            "mode": _jeton(r.get("mode"), MODES_RAPPORT), "c2_destination_masquee": masquer_destination(
                valider_destination(r.get("c2_destination")) if isinstance(r.get("c2_destination"), str) else None)}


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
    # Champs du descripteur (tous NON textuels, aucune adresse) : la carte des émulations les affiche en lecture seule.
    return {"modeles": [{"nom": m.nom, "emoji": m.emoji, "type": m.type, "arch": m.arch, "services": list(m.services),
                         "versions": list(m.versions), "memoire_max": m.memoire_max, "duree": m.duree,
                         "priorite": m.priorite}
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
    with _verrou_armement():
        if _occupe():
            raise HTTPException(409, "une demande est déjà en attente ou un passage tourne")
        _deposer({"acteur": _acteur(utilisateur), "modele": corps.modele, "session": corps.session})
    return {"etat": "demande"}


# ---------- dépôt de demande (lot 1, étendu au lot 2 par le champ `mode`) ----------

def _acteur(utilisateur) -> str:
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    return (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]


def _geste(request: Request) -> None:
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")


@contextlib.contextmanager
def _verrou_armement():
    """I-1 : UN verrou exclusif (flock) couvre « occupé ? » → suivi → dépôt, pour /passer, /c2/capture, /c2/rejeu
    et le retrait d'un scénario : deux armements simultanés (même avec plusieurs processus uvicorn) ne passent jamais tous les deux."""
    try:
        fd = os.open(RUN / "c2-armement.verrou", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise HTTPException(503, "devicelab indisponible") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _session_presente(nom: str) -> None:
    """Rejeu/émulé : la session doit exister (fichier régulier, jamais un lien), sinon 404 avant tout dépôt."""
    try:
        if stat.S_ISREG(os.lstat(SESSIONS / (nom + ".jsonl")).st_mode):
            return
    except OSError:
        pass
    raise HTTPException(404, "session inconnue")


def _deposer(demande: dict) -> None:
    """demande-file : temporaire 0600 O_EXCL, puis lien (jamais d'écrasement : 409 si une demande attend)."""
    cible = RUN / "demande-file"
    if os.path.lexists(cible):
        raise HTTPException(409, "une demande est déjà en attente")
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".demande-file.", dir=RUN)  # 0600, O_EXCL : nom imprévisible
        with os.fdopen(fd, "w") as f:
            json.dump(demande, f)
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


def _passage_courant() -> str | None:
    b = _lire(RUN / "passage", 64)
    t = b.decode("ascii", "replace").strip() if b else ""
    return t if ID.fullmatch(t) else None


def _verrou_pris() -> bool:
    """Un passage tient le verrou (flock) de passage.verrou, de sa préparation à sa fin."""
    try:
        fd = os.open(RUN / "passage.verrou", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _occupe() -> bool:
    """Une demande attend, un passage tourne, ou un passage C2 est armé (un seul à la fois)."""
    return os.path.lexists(RUN / "demande-file") or _passage_courant() is not None or _verrou_pris() \
        or _etat_c2()["etat"] in ("arme", "en_cours")


# ---------- état du bouton « Relais C2 » ----------

TERMINE_AFFICHE = 600  # s : « terminé » reste affiché 10 min après la fin, puis « éteint »
ECHANGES_MAX = 64
ECHANGE_OCTETS = 4 << 20
SEGMENT_TEXTE = 512


def _mtime(p: Path) -> float | None:
    try:
        return os.lstat(p).st_mtime
    except OSError:
        return None


def _etat_c2() -> dict:
    s = geste.lire_suivi(RUN)
    if s is None:
        return {"etat": "eteint", "suivi": None}
    ident, now = s["passage"], time.time()
    out = {"etat": "eteint", "suivi": s}
    if _passage_courant() == ident:
        out["etat"] = "en_cours"
        return out
    fin = geste.lire_fin(RUN, ident)
    r = _rapport(ident)
    coupe = geste.coupe(RUN, ident)
    if r is not None or fin is not None or coupe:
        out["rapport"], out["fin"] = r, fin
        t = max(x for x in (_mtime(PASSAGES / ident / "rapport.json"), _mtime(RUN / geste.FIN),
                            _mtime(RUN / geste.COUPE), float(s["pose_a"])) if x is not None)
        if now - t <= TERMINE_AFFICHE:
            out["etat"] = "termine"
        return out
    if 0 <= now - s["pose_a"] < autorise.EXPIRATION:
        out["etat"] = "arme"
    return out


def _echanges_c2(ident: str) -> list[dict]:
    """.echange.json du passage, lus bornés sans suivre de lien (répertoire par descripteur)."""
    try:
        dfd = os.open(PASSAGES / ident / "c2", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    out = []
    try:
        noms = sorted((n for n in os.listdir(dfd) if n.endswith(".echange.json")),
                      key=lambda n: (int(n.split("-", 1)[0]) if n.split("-", 1)[0].isdigit() else 1 << 30, n))
        for nom in noms[:ECHANGES_MAX]:
            try:
                fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
            except OSError:
                continue
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                brut = os.read(fd, ECHANGE_OCTETS + 1)
            finally:
                os.close(fd)
            try:
                e = json.loads(brut) if len(brut) <= ECHANGE_OCTETS else None
            except ValueError:
                e = None
            if isinstance(e, dict):
                out.append(e)
    finally:
        os.close(dfd)
    return out


def _segments(e: dict) -> list[dict]:
    return [x for x in (e.get("segments") or [])[:256] if isinstance(x, dict)] \
        if isinstance(e.get("segments"), list) else []


def _compte_dialogue(echanges: list[dict]) -> dict:
    """Compteurs seuls (lecture masquée) : aucun octet ni texte du dialogue."""
    c = {"connexions": len(echanges), "segments_haut": 0, "segments_bas": 0, "octets_haut": 0, "octets_bas": 0}
    for e in echanges:
        for x in _segments(e):
            o = x.get("octets") if type(x.get("octets")) is int and x.get("octets") >= 0 else 0
            sens = "haut" if x.get("sens") == "recu" else "bas" if x.get("sens") == "envoye" else None
            if sens:
                c["segments_" + sens] += 1
                c["octets_" + sens] += o
    return c


@app.get("/c2", dependencies=[Depends(require_lecture)])
def c2_etat():
    """Lecture MASQUÉE : état, codes fermés, compteurs. Jamais de texte ni d'adresse de l'attaquant."""
    e = _etat_c2()
    s = e["suivi"]
    if s is None or e["etat"] == "eteint":
        return {"etat": "eteint", "mode": None, "passage": None}
    dest = valider_destination(s.get("destination")) if isinstance(s.get("destination"), str) else None
    out = {"etat": e["etat"], "mode": s["mode"], "passage": s["passage"], "pose_a": s["pose_a"],
           "expire_a": s["pose_a"] + autorise.EXPIRATION if e["etat"] == "arme" else None,
           "destination_masquee": masquer_destination(dest), "erreur": None, "coupe": geste.coupe(RUN, s["passage"]),
           "dialogue": _compte_dialogue(_echanges_c2(s["passage"]))}
    r, fin = e.get("rapport"), e.get("fin")
    if fin is not None:
        out["erreur"] = _erreur(fin.get("erreur"))
    elif isinstance(r, dict):
        out["erreur"] = _erreur(r.get("erreur"))
        out["emulations"] = len(r["emulations"]) if isinstance(r.get("emulations"), list) else None
        out["alarme"] = _jeton(r.get("alarme"), ERREURS)
    return out


def _texte(donnees) -> str | None:
    try:
        b = base64.b64decode(donnees, validate=True) if isinstance(donnees, str) else b""
    except ValueError:
        return None
    return b[:SEGMENT_TEXTE].decode("utf-8", "replace")


@app.get("/c2/vivant", dependencies=[Depends(require_jwt)])
def c2_vivant():
    """Administrateur : dialogue C2 orienté (haut = victime → C2, bas = C2 → victime) en clair, horodaté, et réaction
    de la victime dès que le rapport existe. Tout texte reste choisi par un robot : la page le pose en textContent."""
    e = _etat_c2()
    s = e["suivi"]
    if s is None:
        return {"etat": "eteint", "passage": None, "dialogue": [], "reaction": None}
    ident = s["passage"]
    dialogue = []
    for x in _echanges_c2(ident):
        dialogue.append({"debut": _date(x.get("debut")) or (x.get("debut") if isinstance(x.get("debut"), str)
                                                              and len(x["debut"]) <= 40 else None),
                         "mode": _jeton(x.get("mode")), "relais": _jeton(x.get("relais")),
                         "port": _scalaire(x.get("port")),
                         "segments": [{"t_ms": _scalaire(g.get("t_ms")),
                                       "sens": "haut" if g.get("sens") == "recu" else "bas",
                                       "octets": _scalaire(g.get("octets")),
                                       "origine": _jeton(g.get("origine"), c2.ORIGINES),
                                       "texte": _texte(g.get("donnees"))} for g in _segments(x)]})
    r = _rapport(ident)
    reaction = None
    if isinstance(r, dict):
        reaction = {k: r.get(k) for k in ("mode", "erreur", "c2_dialogue", "c2_relais_connexions", "ordre_attaque",
                                          "emulations", "alarme", "infection_persistante", "comparaison",
                                          "octets_sortis", "octets_tor_c2", "fuite", "contacts_groupes")}
        reaction["executions"] = len(r["executions"]) if isinstance(r.get("executions"), list) else None
    fin = geste.lire_fin(RUN, ident)
    return {"etat": e["etat"], "mode": s["mode"], "passage": ident, "destination": s.get("destination"),
            "erreur": fin.get("erreur") if fin else None, "dialogue": dialogue, "reaction": reaction}


# ---------- scénarios et catalogues (administrateur) ----------

SCENARIOS_MAX = 100
CATALOGUES_MAX = 50
_LIRE_JSON_MAX = 4 << 20


def _sous_repertoires(racine: Path) -> list[str]:
    try:
        if not stat.S_ISDIR(os.lstat(racine).st_mode):
            return []
        return sorted(n for n in os.listdir(racine)
                      if scenario._NOM.fullmatch(n) and stat.S_ISDIR(os.lstat(racine / n).st_mode))
    except OSError:
        return []


def _fichiers(rep: Path, suffixe: str) -> list[tuple[str, int]]:
    out = []
    try:
        for n in sorted(os.listdir(rep)):
            if n.endswith(suffixe) and scenario._NOM.fullmatch(n[: -len(suffixe)]):
                st = os.lstat(rep / n)
                if stat.S_ISREG(st.st_mode):  # un lien n'est jamais pris
                    out.append((n[: -len(suffixe)], st.st_size))
    except OSError:
        pass
    return out


@app.get("/c2/scenarios", dependencies=[Depends(require_jwt)])
def c2_scenarios():
    scen = []
    for m in _sous_repertoires(SCENARIOS):
        for nom, taille in _fichiers(SCENARIOS / m, ".json"):
            if len(scen) >= SCENARIOS_MAX:
                break
            b = _lire(SCENARIOS / m / (nom + ".json"), _LIRE_JSON_MAX)
            try:
                d = json.loads(b) if b else None
            except ValueError:
                d = None
            d = d if isinstance(d, dict) else {}
            p = d.get("passage")
            scen.append({"modele": m, "empreinte": nom, "taille": taille,
                         "destination": valider_destination(d.get("destination"))
                         if isinstance(d.get("destination"), str) else None,
                         "passage": p if isinstance(p, str) and ID.fullmatch(p) else None})
    cats = []
    for fam in _sous_repertoires(GRAMMAIRES):
        for nom, _taille in _fichiers(GRAMMAIRES / fam, ".jsonl"):
            if len(cats) >= CATALOGUES_MAX:
                break
            try:
                entrees, ignorees = grammaire.charger_diagnostic(GRAMMAIRES / fam / (nom + ".jsonl"))
            except (grammaire.GrammaireRefuse, OSError, ValueError):
                cats.append({"famille": fam, "empreinte": nom, "lisible": False, "entrees": None, "observees": None,
                             "lignes_ignorees": None, "commandes": []})
                continue
            etat = grammaire.etat_courant(entrees)
            cats.append({"famille": fam, "empreinte": nom, "lisible": True, "entrees": len(etat),
                         "observees": sum(1 for x in etat.values() if x.get("etat") == "observee"),
                         "lignes_ignorees": ignorees,
                         "commandes": [{"id": k, "etat": v.get("etat"), "effet": v.get("effet")}
                                       for k, v in sorted(etat.items())]})
    return {"scenarios": scen, "catalogues": cats}


# ---------- gestes C2 ----------

class Capture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    modele: str = Field(max_length=63)
    session: str = Field(max_length=128)
    destination: str = Field(max_length=32)
    confirmation: StrictBool


class Rejeu(BaseModel):
    model_config = ConfigDict(extra="forbid")
    modele: str = Field(max_length=63)
    session: str = Field(max_length=128)
    scenario: Optional[str] = Field(default=None, max_length=128)
    catalogue: Optional[str] = Field(default=None, max_length=257)


class Detonation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    modele: str = Field(max_length=63)
    charge: str = Field(pattern=r"^[0-9a-f]{64}$")  # sha256 d'une charge collectée (#4666)


class Arguments(BaseModel):
    """Ensemble FERMÉ de paramètres typés : jamais de texte libre."""
    model_config = ConfigDict(extra="forbid")
    ip: Optional[str] = Field(default=None, max_length=15)
    port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    duree: Optional[StrictInt] = Field(default=None, ge=1, le=60)


class Emulation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    commande: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    arguments: Arguments = Field(default_factory=Arguments)


for _m in (Arguments, Emulation, Capture, Rejeu, Detonation):  # annotations différées (__future__) résolues ici, une fois
    _m.model_rebuild(_types_namespace={"Optional": Optional, "StrictInt": StrictInt, "StrictBool": StrictBool,
                                       "Arguments": Arguments})


def _modele_connu(nom: str) -> None:
    if not modeles.RE_NOM.fullmatch(nom):
        raise HTTPException(400, "modèle invalide")
    try:
        connus = modeles.charger(MODELES)
    except (OSError, ValueError):
        raise HTTPException(503, "modèles illisibles") from None
    if nom not in connus:
        raise HTTPException(404, "modèle inconnu")


def _contacts_c2(modele: str, session: str) -> set[str]:
    """Destinations TCP « ip:port » réellement contactées par ce robot (contacts du pcap, destination C2 d'une
    capture) dans les passages de cette session et de ce modèle."""
    vus: set[str] = set()
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        return vus
    for n in noms:
        r = _rapport(n)
        if not r or r.get("modele") != modele or r.get("session") != session:
            continue
        for x in (r.get("contacts") or [])[:5000] if isinstance(r.get("contacts"), list) else []:
            if isinstance(x, dict) and x.get("proto") == "tcp" and isinstance(x.get("dest"), str) \
                    and type(x.get("port")) is int:
                vus.add(f"{x['dest']}:{x['port']}")
        if isinstance(r.get("c2_destination"), str):
            vus.add(r["c2_destination"])
    return vus


def _suivi_puis_depot(ident: str, mode: str, dest, acteur: str, demande: dict, autorisation: bool = False) -> None:
    """Sous le verrou d'armement : suivi D'ABORD (l'état « armé » est visible avant que la demande puisse être prise),
    puis dépôt ; un dépôt en échec retire le suivi (et la demande d'autorisation de capture)."""
    try:
        geste.poser_suivi(RUN, ident, mode, dest, acteur)
        _deposer(demande)
    except BaseException:
        s = geste.lire_suivi(RUN)
        if s and s["passage"] == ident:
            geste.retirer(RUN, geste.SUIVI)
        if autorisation:
            geste.retirer(RUN, autorise.FICHIER)
        raise


def _nouvel_id() -> str:
    return time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)


@app.post("/c2/capture")
def c2_capture(corps: Capture, request: Request, utilisateur=Depends(require_jwt)):
    _geste(request)
    if corps.confirmation is not True:
        raise HTTPException(400, "confirmation requise")
    if not SESSION.fullmatch(corps.session):
        raise HTTPException(400, "session invalide")
    _modele_connu(corps.modele)
    dest = valider_destination(corps.destination)
    if dest is None or dest != corps.destination:  # IPv4 publique littérale, port ; ni IPv6, ni nom, ni privé
        raise HTTPException(400, "destination refusée : ip:port IPv4 publique seulement")
    if dest not in _contacts_c2(corps.modele, corps.session):
        raise HTTPException(400, "destination jamais contactée par ce robot dans cette session")
    ident, acteur = _nouvel_id(), _acteur(utilisateur)
    with _verrou_armement():
        if _occupe():
            raise HTTPException(409, "un passage est déjà armé, en attente ou en cours")
        try:
            autorise.poser(RUN, ident, dest)
        except ErreurDevicelab as e:
            raise HTTPException(409 if e.raison == "autorisation_en_attente" else 400, e.raison) from None
        _suivi_puis_depot(ident, "capture", dest, acteur, {"acteur": acteur, "modele": corps.modele,
                                                           "session": corps.session, "mode": "capture",
                                                           "passage": ident}, autorisation=True)
    return {"etat": "arme", "passage": ident, "expire_a": int(time.time()) + autorise.EXPIRATION}


@app.post("/c2/rejeu")
def c2_rejeu(corps: Rejeu, request: Request, utilisateur=Depends(require_jwt)):
    _geste(request)
    if not SESSION.fullmatch(corps.session):
        raise HTTPException(400, "session invalide")
    if corps.scenario is not None and not scenario._NOM.fullmatch(corps.scenario):
        raise HTTPException(400, "scénario invalide")
    if corps.catalogue is not None:
        parts = corps.catalogue.split("/")
        if len(parts) != 2 or not all(grammaire._NOM.fullmatch(x) for x in parts):
            raise HTTPException(400, "catalogue invalide (famille/empreinte)")
    _modele_connu(corps.modele)
    _session_presente(corps.session)
    ident, acteur = _nouvel_id(), _acteur(utilisateur)
    mode = "emule" if corps.catalogue else "rejeu"
    d = {"acteur": acteur, "modele": corps.modele, "session": corps.session, "mode": mode, "passage": ident}
    if corps.scenario:
        d["scenario"] = corps.scenario
    if corps.catalogue:
        d["catalogue"] = corps.catalogue
    with _verrou_armement():
        if _occupe():
            raise HTTPException(409, "un passage est déjà armé, en attente ou en cours")
        _suivi_puis_depot(ident, mode, None, acteur, d)
    return {"etat": "arme", "passage": ident, "mode": mode}


@app.post("/detoner")
def detoner(corps: Detonation, request: Request, utilisateur=Depends(require_jwt)):
    """#4666 Partie C : détone une charge COLLECTÉE (sha256) dans un clone du modèle choisi, en boucle locale fermée.
    L'API ne lance rien : elle dépose une demande (mode detonation), appliquée en root (gk6 uniquement) comme /passer."""
    _geste(request)
    _modele_connu(corps.modele)
    ident, acteur = _nouvel_id(), _acteur(utilisateur)
    d = {"acteur": acteur, "modele": corps.modele, "mode": "detonation", "passage": ident, "charge": corps.charge}
    with _verrou_armement():
        if _occupe():
            raise HTTPException(409, "un passage est déjà armé, en attente ou en cours")
        _suivi_puis_depot(ident, "detonation", None, acteur, d)
    return {"etat": "arme", "passage": ident, "mode": "detonation"}


@app.post("/c2/couper")
def c2_couper(request: Request, utilisateur=Depends(require_jwt)):
    """Coupe le passage C2 armé ou en cours : le passage relève la coupure, désarme (audit root) et ne réarme
    jamais. Armé sans avoir démarré : la demande d'autorisation et la demande de passage C2 sont aussi retirées."""
    _geste(request)
    e = _etat_c2()
    if e["etat"] not in ("arme", "en_cours"):
        raise HTTPException(409, "aucun passage C2 armé ou en cours")
    ident = e["suivi"]["passage"]
    try:
        geste.deposer_coupe(RUN, ident)
    except OSError:
        raise HTTPException(503, "devicelab indisponible") from None
    if e["etat"] == "arme":
        a = geste.lire(RUN / autorise.FICHIER)
        if a and a.get("passage") == ident:
            geste.retirer(RUN, autorise.FICHIER)
        d = geste.lire(RUN / "demande-file")
        if d and d.get("passage") == ident:  # jamais une demande du lot 1 ni d'un autre passage
            geste.retirer(RUN, "demande-file")
    return {"etat": "coupe", "passage": ident}


@app.post("/c2/emuler")
def c2_emuler(corps: Emulation, request: Request, utilisateur=Depends(require_jwt)):
    _geste(request)
    a = corps.arguments
    if a.ip is not None and not c2.cible_autorisee(a.ip):
        raise HTTPException(400, "cible refusée : plages de documentation ou pont br-devlab seulement")
    e = _etat_c2()
    s = e["suivi"]
    if e["etat"] != "en_cours" or s is None or s["mode"] != "emule":
        raise HTTPException(409, "aucun passage émulé en cours")
    params = {k: v for k, v in (("cible", a.ip), ("port", a.port), ("duree", a.duree)) if v is not None}
    try:
        geste.deposer_geste(RUN, s["passage"], corps.commande, params)
    except FileExistsError:
        raise HTTPException(409, "un geste est déjà en attente") from None
    except ValueError:
        raise HTTPException(400, "geste invalide") from None
    return {"etat": "geste_depose", "passage": s["passage"]}


@app.delete("/c2/scenarios/{modele}/{empreinte}")
def c2_retirer_scenario(modele: str, empreinte: str, request: Request, utilisateur=Depends(require_jwt)):
    _geste(request)
    if not scenario._NOM.fullmatch(empreinte):
        raise HTTPException(400, "empreinte invalide")
    _modele_connu(modele)
    try:
        if not stat.S_ISREG(os.lstat(SCENARIOS / modele / (empreinte + ".json")).st_mode):
            raise HTTPException(404, "scénario absent")
    except OSError:
        raise HTTPException(404, "scénario absent") from None
    with _verrou_armement():  # M3 : jamais pendant un passage (un rejeu en cours peut lire ce scénario)
        if _occupe():
            raise HTTPException(409, "un passage est déjà armé, en attente ou en cours")
        _deposer({"acteur": _acteur(utilisateur), "mode": "scenario_retirer", "modele": modele,
                  "empreinte": empreinte})
    return {"etat": "demande"}
