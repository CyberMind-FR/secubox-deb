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

Page « Labo d'analyses » /sas-banc/ (0.7.0) :
  GET  /passages/en-cours           passage en cours (identifiant, début, durée, échéance, commandes prévues masquées)
  GET  /passages/{id}/analyse       groupes de contacts et de flux c2, fichiers, sortie, scénario du rejeu (masqués)
  GET  /passages/{id}/analyse       porte aussi `c2_conversations` (0.15.0 : dialogue ligne par ligne avec le C2, borné, masqué) ;
                                    /direct la porte pendant le passage (conversations déjà écrites par le puits)
  GET  /passages/{id}/analyse       porte aussi `agents_c2` (0.19.0, #4661 : chronologie par agent iothunt / nœud DHT, masquée)
  GET  /passages/{id}/direct        suite de strace.txt et sortie.txt depuis un décalage (64 Kio au plus par flux et par
                                    appel, lignes complètes seulement), groupes c2 du puits : lecture bornée par sondage,
                                    pas de flux SSE (aucune connexion longue à tenir à travers HAProxy, sbxwaf et nginx)
  GET  /passages/{id}/analyse       porte aussi `analyse` (couche analyste 0.8.0 : exploits reconnus, CVE, techniques
                                    ATT&CK et preuves, impact, score, verdict, chronologie) : celle de rapport.json, ou
                                    calculée à la volée pour un passage antérieur (jamais réécrite par l'API)
  GET  /passages/{id}/flux.pcap     capture brute (require_jwt : elle porte les adresses)
  GET  /passages/{id}/rapport.pdf   rapport PDF du passage, 4 pages (require_jwt, comme le zip ; 0.10.0)
  GET  /alertes                     20 dernières alertes (rouge/ambre) des passages, une par empreinte (require_lecture,
                                    adresses masquées ; 0.10.0)
Réglage du relais Tor du simulateur de C2 (0.15.0, #4634) :
  GET  /relais[?passage=ID]  état de [c2.relais_tor] (require_lecture) : actif, destination MASQUÉE (« 203.x.x.x:6667 »),
                             sous-système tor en lecture seule (SOCKS dédié à l'écoute, drop-in posé), demande en
                             attente, dernier résultat du ctl ; avec ?passage= : destination suggérée par le C2 du
                             rapport (masquée aussi)
  POST /relais               {actif, destination?|depuis_passage?, mode?} (#4671 : mode « passage » sans destination) (require_jwt, en-tête X-SBX-Geste: 1) : l'API
                             N'ÉCRIT PAS la config (aucun droit sur /etc) ; elle dépose /run/secubox-sas-banc/demande-relais,
                             l'unité .path lance en root `secubox-sas-bancctl relais-appliquer` (double tampon, audit).
                             `depuis_passage` : la destination est lue ICI dans le rapport du passage, jamais envoyée à la page.
SBX Vivarium, permanence (0.22.0, #4667 ; geste depuis la page en 0.24.0, #4674) :
  GET  /propositions         50 dernières propositions de permanence (propositions.jsonl, require_lecture, masquées)
  GET  /pensionnaire         pensionnaire courant {passage, depuis} ou null, demande_en_attente, dernier résultat
                             (pensionnaire.json, resultat-pensionnaire.json, require_lecture)
  POST /pensionnaire         {action: armer|retirer, id} (require_jwt, en-tête X-SBX-Geste: 1) : dépose
                             /run/secubox-sas-banc/demande-pensionnaire ; l'unité .path lance en root
                             `secubox-sas-bancctl permanence-appliquer` (quota d'un seul pensionnaire, audit).
SBX Vivarium, bandeau vivant (0.26.0, #4677) :
  GET  /pensionnaire/vivant  bandeau vivant du pensionnaire (require_lecture), sur DONNÉES ENREGISTRÉES : pensionnaire
                             armé, à défaut dernier passage à C2 vivant (propositions.jsonl). RESTITUTION seule (aucun
                             score, verdict ni gravité calculés) regroupée PAR C2 DISTINCT : pour chaque C2 (dest
                             masquée, port, proto), ses échanges DÉCODÉS (exploit nommé par exploits.json, 1re ligne de
                             requête, commandes LITTÉRALES relevées — jamais exécutées) et la/les charge(s) LIÉE(S)
                             (secondes_charges : collectée sha/taille, ou demandée non collectée). Plus famille/arch, nb
                             de C2 actifs, flux d'alertes TEXTUELLES horodatées, état BRUT (vivant/éteint, compteurs,
                             fraîcheur). Champ `evolution` réservé à l'étape 2 (non implémenté). Objet « vide » propre
                             sans C2. Adresses masquées (<ip>) puis remasquées en profondeur ; borne 20 échanges.
Lecture (require_lecture) : toute adresse IPv4 ou IPv6 des textes servis devient « <ip> », les exemples de destinations
des groupes sont retirés. Aucun chemin ne vient du client : seul un identifiant AAAAMMJJhhmmss-<8 hex> est accepté.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from secubox_core.auth import require_jwt, require_lecture
from secubox_core.compte_service import require_sas_analyse

from sas_banc import alerte, analyste, bandeau, reglage
from sas_banc import botnets as bt
from sas_banc import rapport_botnet as rb
from sas_banc import permanence as pm
from sas_banc import conversations as cv
from sas_banc.contacts import lire_c2_groupes

app = FastAPI(title="secubox-sas-banc", docs_url=None, redoc_url=None, openapi_url=None)

PASSAGES = Path(os.environ.get("SBX_SAS_BANC_PASSAGES", "/var/lib/secubox-sas-banc/passages"))
RUN = Path(os.environ.get("SBX_SAS_BANC_RUN", "/run/secubox-sas-banc"))
ALERTES = Path(os.environ.get("SBX_SAS_BANC_ALERTES", "/var/lib/secubox-sas-banc/alertes.jsonl"))
CONF = Path(os.environ.get("SBX_SAS_BANC_CONF", "/etc/secubox/sas-banc.toml"))
RESULTAT_RELAIS = Path(os.environ.get("SBX_SAS_BANC_RESULTAT_RELAIS", "/run/secubox-sas-banc-reglage/resultat.json"))
PROPOSITIONS = Path(os.environ.get("SBX_SAS_BANC_PROPOSITIONS", "/run/secubox-sas-banc/propositions.jsonl"))
PENSIONNAIRE = Path(os.environ.get("SBX_SAS_BANC_PENSIONNAIRE", "/run/secubox-sas-banc/pensionnaire.json"))
RESULTAT_PENSIONNAIRE = Path(os.environ.get("SBX_SAS_BANC_RESULTAT_PENSIONNAIRE",
                                           "/run/secubox-sas-banc-reglage/resultat-pensionnaire.json"))
PROPOSITIONS_MAX = 50
PROC_TCP = Path("/proc/net/tcp")
TORRC_D = Path("/etc/tor/torrc.d")
PDF_MAX = 16 << 20
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
ZIP_MAX = 96 << 20
PCAP_MAX = 16 << 20
LISTE_MAX = 500
RAPPORT_MAX = 8 << 20
SCENARIO_MAX = 8 << 20
DIRECT_MAX = 64 << 10       # octets de texte servis par flux et par appel
ETAPE_SORTIE_MAX = 8 << 10  # sortie d'une étape du scénario
GROUPES_MAX = 200
_IPV4 = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")
# IPv6 non compressée : au moins trois « : » (une heure hh:mm:ss n'en a que deux et reste lisible).
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
# IPv6 COMPRESSÉE (« :: », ex. ::1, fe80::1, 2a01:e0a::1), zone facultative (%eth0), aussi entre crochets d'URL
# ([2a01::1]) : bornée au contexte d'une adresse ; un mot hex sans « :: » (deadbeef, un sha) ou une heure n'est pas
# touché (#4677, relecture sécurité). Identique à sas_banc/analyste._IPV6_COMP.
_IPV6_COMP = re.compile(
    r"(?<![0-9A-Za-z:.%])"
    r"(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"
    r"(?:%[0-9A-Za-z._-]{1,16})?"
    r"(?![0-9A-Za-z.%])")


def masquer(texte) -> str:
    """Toute adresse IPv4/IPv6 (compressée comprise) devient « <ip> » (une destination peut être l'infrastructure de
    l'attaquant)."""
    return _IPV6_COMP.sub("<ip>", _IPV6.sub("<ip>", _IPV4.sub("<ip>", str(texte if texte is not None else ""))))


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


def _masquer_tout(x, prof: int = 0):
    """Toute chaîne d'une structure JSON passe par masquer (défense en profondeur : l'analyse n'en porte pas)."""
    if prof > 8:
        return None
    if isinstance(x, str):
        return masquer(x)
    if isinstance(x, list):
        return [_masquer_tout(v, prof + 1) for v in x[:600]]
    if isinstance(x, dict):
        return {str(k): _masquer_tout(v, prof + 1) for k, v in x.items()}
    return x


def _analyse_de(r: dict, d: Path) -> dict | None:
    a = r.get("analyse")
    if not (isinstance(a, dict) and a.get("format") == analyste.FORMAT):
        try:
            a = analyste.analyser(r, d)
        except Exception:  # noqa: BLE001 — une analyse impossible ne casse pas la page
            return None
    return _masquer_tout(a)


def _badges(r: dict) -> dict | None:
    """Badges de la liste : nature (ver…), catégorie principale, score, nombre de CVE et de KEV."""
    a = r.get("analyse")
    if not isinstance(a, dict):
        return None
    vc, m = a.get("verdict_cles") or {}, a.get("mesures") or {}
    return {"nature": vc.get("nature"), "categorie": vc.get("categorie"), "score": a.get("score"),
            "exploits": m.get("familles"), "cves": m.get("cves"), "kev": m.get("kev")}


def _compte(r: dict) -> str:
    """Compte d'exécution du passage (#4574, 0.9.0) ; un passage antérieur tournait sous l'invité."""
    return r.get("compte") if r.get("compte") in ("invite", "racine") else "invite"


def _liste_masquee(liste, cles: tuple, n: int = 64) -> list[dict]:
    out = []
    for x in (liste if isinstance(liste, list) else [])[:n]:
        if isinstance(x, dict):
            out.append({k: (masquer(x.get(k))[:512] if isinstance(x.get(k), str) else x.get(k)) for k in cles})
    return out


def _executions(liste) -> list[dict]:
    """Sections par charge exécutée (#4574, 0.9.0) : chemins et connexions masqués, listes bornées."""
    out = []
    for x in (liste if isinstance(liste, list) else [])[:32]:
        if not isinstance(x, dict):
            continue
        e = {k: x.get(k) for k in ("genre", "pid", "trace", "sha256", "appels", "forks", "setsid", "pids", "vivants",
                                   "auto_suppression", "gardee", "programme")}
        e["chemin"] = masquer(x.get("chemin"))[:512] if x.get("chemin") else None
        for k in ("ouverts", "crees", "supprimes", "renommes", "connexions", "noms", "memfd", "execve"):
            e[k] = [masquer(v)[:256] for v in (x.get(k) or [])[:64] if isinstance(v, str)]
        out.append(e)
    return out


def _resume(d: Path) -> dict | None:
    r = _json(d / "rapport.json", RAPPORT_MAX)
    if not isinstance(r, dict):
        return None
    ev = _json(d / "rapport.jsonl", 64 * 1024)
    don = ev.get("donnees") if isinstance(ev, dict) else None
    out = {k: r.get(k) for k in ("id", "sha256", "arch", "debut", "fin", "erreur", "echeance", "duree",
                                 "contacts_total", "c2_total")}
    out["compte"] = _compte(r)
    rj = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else None
    out["type"] = "session" if rj else "echantillon"
    out["decor"] = rj.get("decor") if rj else None
    out["etapes"] = rj.get("etapes") if rj else None
    # Rejeu chaîné (#4617) : nombre de sessions et étapes où chacune commence (jamais leurs identifiants ici).
    ch = rj.get("chaine") if rj else None
    if isinstance(ch, list) and 1 < len(ch) <= 4:
        out["sessions"] = len(ch)
        deb = rj.get("debuts")
        out["debuts"] = [x for x in (deb if isinstance(deb, list) else []) if isinstance(x, int) and not isinstance(x, bool)][:3]
    out["rapport"] = isinstance(don, dict)
    out["envoye"] = (d / "envoye").exists()
    out["zip"] = (d / f"passage-{d.name}.zip").is_file()
    out["analyste"] = _badges(r)
    if isinstance(don, dict):
        out.update(issue=don.get("issue"), appels=don.get("appels"),
                   **{f"n_{k}": len(don.get(k) or []) for k in ("fichiers", "flux", "charges")})
    return out


@app.get("/health")
async def health():
    return {"status": "ok"}


def _en_cours_id() -> str | None:
    b = _lire(RUN / "passage", 128)
    ident = b.decode("ascii", "replace").strip() if b else ""
    return ident if ID.fullmatch(ident) and (PASSAGES / ident).is_dir() else None


def _instant(s) -> float | None:
    try:
        return datetime.fromisoformat(str(s)).timestamp()
    except ValueError:
        return None


@app.get("/passages/en-cours", dependencies=[Depends(require_lecture)])
def en_cours():
    ident = _en_cours_id()
    if ident is None:
        return {"en_cours": False}
    d = _json(PASSAGES / ident / "depart.json", 1 << 20)
    d = d if isinstance(d, dict) and d.get("id") == ident else {}
    debut = _instant(d.get("debut"))
    if debut is None:  # orchestrateur antérieur à 0.7.0 : début = écriture de l'identifiant courant
        try:
            debut = os.stat(RUN / "passage", follow_symlinks=False).st_mtime
        except OSError:
            debut = None
    duree = d.get("duree") if isinstance(d.get("duree"), int) else None
    maint = time.time()
    out = {"en_cours": True, "id": ident, "type": d.get("type"), "arch": d.get("arch"), "decor": d.get("decor"),
           "debut": d.get("debut"), "duree": duree, "compte": _compte(d),
           "ecoule_s": round(maint - debut, 1) if debut is not None else None}
    out["reste_s"] = round(max(0.0, debut + duree - maint), 1) if debut is not None and duree else None
    cmds = d.get("commandes")
    out["commandes"] = [masquer(c) for c in cmds[:400]] if isinstance(cmds, list) else None
    return out


def _groupes(liste, champs: tuple) -> list[dict]:
    out = []
    for g in (liste or [])[:GROUPES_MAX]:
        if isinstance(g, dict):
            out.append({k: (masquer(g[k]) if isinstance(g.get(k), str) else g.get(k)) for k in champs if k in g})
    return out


CONV_MAX, CONV_LIGNES_MAX, CONV_LIGNE_LONG = 50, 40, 600


def _conversations(liste) -> list[dict]:
    """Dialogues du simulateur de C2 / du relais Tor (0.15.0, #4634) : chaque conversation bornée (50, 40 lignes de 600
    caractères) et TOUTE chaîne repassée par masquer (défense en profondeur : le rapport les masque déjà)."""
    out = []
    for x in (liste if isinstance(liste, list) else [])[:CONV_MAX]:
        if not isinstance(x, dict):
            continue
        e = {k: (masquer(v)[:128] if isinstance(v, str) else v) for k, v in x.items()
             if k in ("fichier", "dest", "port", "mode", "reponse", "relais", "debut", "duree_ms", "recus", "envoyes",
                      "segments") and (v is None or isinstance(v, (str, int, bool)))}
        e["lignes"] = [masquer(v)[:CONV_LIGNE_LONG] for v in (x.get("lignes") or [])[:CONV_LIGNES_MAX] if isinstance(v, str)]
        out.append(e)
    return out


def _scenario(d: Path) -> dict | None:
    sc = _json(d / "scenario.json", SCENARIO_MAX)
    if not isinstance(sc, dict) or not isinstance(sc.get("etapes"), list):
        return None
    etapes = []
    for e in sc["etapes"][:400]:
        if not isinstance(e, dict):
            continue
        sortie = str(e.get("sortie") or "")
        etapes.append({"n": e.get("n"), "commande": masquer(e.get("commande"))[:4096], "code": e.get("code"),
                       "jouee": bool(e.get("jouee")), "debut": e.get("debut"), "fin": e.get("fin"),
                       "strace_lignes": e.get("strace_lignes"), "flux": len(e.get("flux") or []),
                       "sortie": masquer(sortie[:ETAPE_SORTIE_MAX]), "sortie_tronquee": len(sortie) > ETAPE_SORTIE_MAX})
    return {"decor": sc.get("decor"), "interrompu_a": sc.get("interrompu_a"), "etapes": etapes}


@app.get("/passages/{ident}/analyse", dependencies=[Depends(require_lecture)])
def analyse(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    d = PASSAGES / ident
    r = _json(d / "rapport.json", RAPPORT_MAX)
    if not isinstance(r, dict):
        if ident == _en_cours_id():
            return {"id": ident, "en_cours": True}
        if not d.is_dir():
            raise HTTPException(404, "passage inconnu")
        # Passage dont le service a été interrompu (redémarrage, déploiement) avant l'écriture du rapport : on le dit
        # franchement au lieu d'un 404 (page vide). Les mesures déjà écrites (flux, contacts) restent consultables.
        r = {"erreur": "passage interrompu avant la fin (service redémarré) : rapport non écrit"}
    sortie = r.get("sortie") if isinstance(r.get("sortie"), dict) else {}
    strace = r.get("strace") if isinstance(r.get("strace"), dict) else {}
    rejeu = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else None
    return {
        "id": ident, "en_cours": False,
        **{k: r.get(k) for k in ("arch", "sha256", "taille", "duree", "debut", "fin", "echeance", "code_sortie",
                                 "erreur", "pcap", "pcap_tronque", "contacts_total", "c2_total", "couche_haute_tronquee")},
        "contacts_groupes": _groupes(r.get("contacts_groupes"),
                                     ("proto", "port", "destinations", "paquets", "octets", "syn", "premier", "dernier")),
        "c2_groupes": _groupes(r.get("c2_groupes"),
                               ("proto", "port", "signature", "flux", "octets", "destinations", "premier", "dernier")),
        "fichiers": [{"zone": f.get("zone"), "chemin": masquer(f.get("chemin") or "?")[:512], "taille": f.get("taille"),
                      "sha256": f.get("sha256")} for f in (r.get("fichiers") or [])[:200] if isinstance(f, dict)],
        "sortie": {"octets": sortie.get("octets"), "tronque": sortie.get("tronque"),
                   "apercu": masquer(sortie.get("apercu") or "")[:4096]},
        "strace": {"octets": strace.get("octets"), "tronque": strace.get("tronque")},
        "rejeu": {k: rejeu.get(k) for k in ("decor", "etapes", "interrompu_a")} if rejeu else None,
        "scenario": _scenario(d),
        "compte": _compte(r),
        "persistance": _liste_masquee(r.get("persistance"), ("chemin", "taille", "sha256", "type")),
        "textes": _liste_masquee(r.get("textes"), ("zone", "chemin", "taille", "sha256", "entree"), 32),
        "executions": _executions(r.get("executions")),
        # #4631 : extrait de chaque fichier déposé, lignes cron, contexte de persistance (masqués en profondeur)
        "extraits": _masquer_tout([x for x in (r.get("extraits") or [])[:32] if isinstance(x, dict)]),
        # #4634 : conversations du simulateur de C2 / du relais Tor (extraits déjà assainis, masqués à nouveau)
        "c2_conversations": _conversations(r.get("c2_conversations")),
        # #4661 : chronologie par agent (SBX C2 Catcher), champs connus seulement, chaînes masquées en profondeur
        "agents_c2": _masquer_tout(_groupes(r.get("agents_c2"), (
            "famille", "agent", "premier", "dernier", "duree_s", "intervalle_s", "total", "appels", "destinations",
            "info_hash", "arch"))),
        "c2_reglage": r.get("c2_reglage") if isinstance(r.get("c2_reglage"), dict) else None,
        "cron": _masquer_tout([x for x in (r.get("cron") or [])[:16] if isinstance(x, dict)]),
        "persistance_contexte": _masquer_tout([x for x in (r.get("persistance_contexte") or [])[:16]
                                               if isinstance(x, dict)]),
        "zip": (d / f"passage-{ident}.zip").is_file(),
        "pdf": (d / "rapport.pdf").is_file(),
        "analyse": _analyse_de(r, d),
    }


def _suite(p: Path, decalage: int) -> dict:
    """Morceau de p depuis `decalage` : DIRECT_MAX octets au plus, coupé à la dernière fin de ligne (une adresse n'est
    jamais coupée entre deux appels, donc toujours masquée) sauf ligne seule plus longue que la borne."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return {"present": False, "decalage": decalage, "suivant": decalage, "taille": None, "texte": ""}
    with os.fdopen(fd, "rb") as f:
        taille = os.fstat(f.fileno()).st_size
        depart = min(decalage, taille)
        f.seek(depart)
        b = f.read(DIRECT_MAX)
    if b and not b.endswith(b"\n"):
        coupe = b.rfind(b"\n")
        if coupe >= 0:
            b = b[:coupe + 1]
        elif len(b) < DIRECT_MAX:
            b = b""  # ligne en cours d'écriture : attendre la fin de ligne
    return {"present": True, "decalage": depart, "suivant": depart + len(b), "taille": taille,
            "texte": masquer(b.decode("utf-8", "replace"))}


@app.get("/passages/{ident}/direct", dependencies=[Depends(require_lecture)])
def direct(ident: str, strace: int = Query(0, ge=0, le=1 << 40), sortie: int = Query(0, ge=0, le=1 << 40)):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    d = PASSAGES / ident
    if not d.is_dir():
        raise HTTPException(404, "passage inconnu")
    groupes, total = lire_c2_groupes(d)
    return {"id": ident, "en_cours": ident == _en_cours_id(), "fini": (d / "rapport.json").is_file(),
            "strace": _suite(d / "strace.txt", strace), "sortie": _suite(d / "sortie.txt", sortie),
            "c2_total": total, "c2_groupes": _groupes(groupes, ("proto", "port", "signature", "flux", "octets",
                                                               "destinations", "premier", "dernier"))[:50],
            # 0.15.0 : dialogues déjà écrits par le puits pendant le passage (lecture bornée, masquée)
            "c2_conversations": _conversations(cv.lire(d) if ident == _en_cours_id() else [])}


@app.get("/passages/{ident}/flux.pcap", dependencies=[Depends(require_jwt)])
def passage_pcap(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    if ident == _en_cours_id():
        raise HTTPException(409, "passage en cours")
    b = _lire(PASSAGES / ident / "flux.pcap", PCAP_MAX)
    if b is None:
        raise HTTPException(404, "capture absente")
    return Response(b, media_type="application/vnd.tcpdump.pcap", headers={
        "Content-Disposition": f'attachment; filename="flux-{ident}.pcap"'})


_CACHE_RESUME: dict[str, tuple] = {}


def _resume_memo(d: Path) -> dict | None:
    """_resume gardé tant que rapport.json, rapport.jsonl, envoye et le zip n'ont pas changé : la liste est relue par
    la page toutes les 30 s, sans relire chaque rapport (jusqu'à 8 Mio) à chaque fois."""
    cle = []
    for n in ("rapport.json", "rapport.jsonl", "envoye", f"passage-{d.name}.zip"):
        try:
            st = os.stat(d / n, follow_symlinks=False)
            cle.append((st.st_mtime_ns, st.st_size))
        except OSError:
            cle.append(None)
    cle = tuple(cle)
    vu = _CACHE_RESUME.get(d.name)
    if vu and vu[0] == cle:
        return vu[1]
    r = _resume(d)
    _CACHE_RESUME[d.name] = (cle, r)
    return r


@app.get("/passages", dependencies=[Depends(require_lecture)])
def passages():
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        noms = []
    for n in set(_CACHE_RESUME) - set(noms):
        _CACHE_RESUME.pop(n, None)
    return {"passages": [r for r in (_resume_memo(PASSAGES / n) for n in noms) if r]}


_RE_CHARGE = re.compile(r"([0-9a-f]{64})\.zip")
CHARGES_MAX = 500


def _charges_passage(n: str) -> list[dict]:
    """Charges collectées d'un passage : charges/<sha256>.zip. Rend {sha256, taille, passage, arch, nom, debut},
    adresses masquées. Le nom (chemin de téléchargement) vient du rapport si présent, sinon le sha court."""
    d = PASSAGES / n
    try:
        noms = sorted(x for x in os.listdir(d / "charges") if _RE_CHARGE.fullmatch(x))
    except OSError:
        return []
    r = _json(d / "rapport.json", RAPPORT_MAX)
    arch = r.get("arch") if isinstance(r, dict) else None
    debut = r.get("debut") if isinstance(r, dict) else None
    # Correspondance sha256 → nom de chemin, depuis banc.charges du rapport enregistré (best-effort).
    par_sha: dict[str, str] = {}
    banc = r.get("banc") if isinstance(r, dict) else None
    for c in (banc.get("charges") if isinstance(banc, dict) else []) or []:
        if isinstance(c, dict) and isinstance(c.get("sha256"), str) and c.get("chemin"):
            par_sha.setdefault(c["sha256"], masquer(str(c["chemin"]))[:256])
    out = []
    for nom_fichier in noms:
        sha = _RE_CHARGE.fullmatch(nom_fichier).group(1)
        try:
            taille = os.stat(d / "charges" / nom_fichier, follow_symlinks=False).st_size
        except OSError:
            continue
        out.append({"sha256": sha, "taille": taille, "passage": n, "arch": arch,
                    "nom": par_sha.get(sha) or sha[:12], "debut": debut})
    return out


@app.get("/charges", dependencies=[Depends(require_lecture)])
def charges():
    """Collecteur visible (#4666, console de détonation) : toutes les charges collectées des passages récents, la plus
    récente d'abord, CHARGES_MAX au plus. Lecture seule ; aucune adresse (noms masqués). Jamais exécuté ici."""
    try:
        noms = sorted((n for n in os.listdir(PASSAGES) if ID.fullmatch(n)), reverse=True)[:LISTE_MAX]
    except OSError:
        noms = []
    out: list[dict] = []
    for n in noms:
        out.extend(_charges_passage(n))
        if len(out) >= CHARGES_MAX:
            break
    return {"charges": out[:CHARGES_MAX]}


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


_SHA = re.compile(r"[0-9a-f]{64}")


@app.get("/banc/charge-session/{ident}/{sha}.zip", dependencies=[Depends(require_sas_analyse)])
def charge_session(ident: str, sha: str):
    """#4666 : la box d'analyse (compte de service `sas-analyse`, écouteur maillé :8799 seulement) tire une charge déjà
    collectée dans un passage, pour la relancer comme échantillon vivant. Zip AES « infected » servi tel quel, jamais
    déchiffré ici ; l'empreinte du contenu est revérifiée par la box d'analyse."""
    if not ID.fullmatch(ident) or not _SHA.fullmatch(sha):
        raise HTTPException(400, "identifiant invalide")
    b = _lire(PASSAGES / ident / "charges" / f"{sha}.zip", ZIP_MAX)
    if b is None:
        raise HTTPException(404, "charge absente")
    return Response(b, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{sha}.zip"',
        "X-Avertissement": "fichier malveillant, zip chiffre (mot de passe infected)"})


@app.get("/passages/{ident}/rapport.pdf", dependencies=[Depends(require_jwt)])
def passage_pdf(ident: str):
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    b = _lire(PASSAGES / ident / "rapport.pdf", PDF_MAX)
    if b is None:
        raise HTTPException(404, "rapport PDF absent")
    return Response(b, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="rapport-{ident}.pdf"'})


@app.get("/alertes", dependencies=[Depends(require_lecture)])
def alertes():
    out = []
    for a in reversed(alerte.lire(ALERTES, 20)):
        if a.get("niveau") not in ("rouge", "ambre") or not ID.fullmatch(str(a.get("passage"))):
            continue
        d = PASSAGES / a["passage"]
        out.append({"t": str(a.get("t") or "")[:32], "passage": a["passage"], "niveau": a["niveau"],
                    "arch": masquer(a.get("arch") or "")[:16],
                    "raisons": [masquer(x)[:200] for x in (a.get("raisons") or [])[:8] if isinstance(x, str)],
                    "pdf": (d / "rapport.pdf").is_file(), "zip": (d / f"passage-{a['passage']}.zip").is_file()})
    return {"alertes": out}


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


def _demander_tour(request: Request, utilisateur, extra: dict | None = None) -> dict:
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    tmp = RUN / f".demande-file.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            json.dump({"acteur": acteur, **(extra or {})}, f)
        os.replace(tmp, RUN / "demande-file")
    except OSError:
        raise HTTPException(503, "banc indisponible") from None
    return {"etat": "demande", **(extra or {})}


@app.post("/passer")
def passer(request: Request, utilisateur=Depends(require_jwt)):
    return _demander_tour(request, utilisateur)


class Rejeu(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passage: str = Field(pattern=r"^[0-9]{14}-[0-9a-f]{8}$")


@app.post("/rejouer")
def rejouer(d: Rejeu, request: Request, utilisateur=Depends(require_jwt)):
    """#4666 : rejoue SUR LE BANC l'échantillon gardé par un passage, sans passer par la box d'analyse (le tour
    root le relit dans `passages/<ID>/echantillon`). Une session telnet rejouée n'a pas d'échantillon : 409."""
    if not (PASSAGES / d.passage).is_dir():
        raise HTTPException(404, "passage inconnu")
    ech = PASSAGES / d.passage / "echantillon"
    if not (ech.is_dir() and any(re.fullmatch(r"[0-9a-f]{64}\.zip", x.name) for x in ech.iterdir())):
        raise HTTPException(409, "ce passage ne garde pas d'échantillon rejouable")
    return _demander_tour(request, utilisateur, {"rejouer": d.passage})


# ---------------------------------------------------------------- registre des botnets (0.40.0, #4713)
BOTNETS = Path(os.environ.get("SBX_SAS_BANC_BOTNETS", "/var/lib/secubox-sas-banc/botnets"))
CLE_BOTNET = re.compile(r"b-[0-9a-f]{12}")
ORDRE_ETATS = {"attaquant": 0, "vivant": 1, "orphelin": 2, "inconnu": 3, "mort": 4}


def _registre():
    return bt.charger_ou_vide(BOTNETS / bt.REGISTRE)["botnets"], bt.charger_ou_vide(BOTNETS / bt.REGLAGES)


def _botnet(cle: str):
    if not CLE_BOTNET.fullmatch(cle):
        raise HTTPException(400, "clé invalide")
    bots, regs = _registre()
    if cle not in bots:
        raise HTTPException(404, "botnet inconnu")
    return bots[cle], bt.reglage_de(regs, cle)


@app.get("/botnets", dependencies=[Depends(require_lecture)])
def botnets():
    """Liste des botnets, état prouvé, adresses masquées ; attaquants d'abord."""
    bots, regs = _registre()
    m = datetime.now(timezone.utc)
    out = []
    for k, b in bots.items():
        rg = bt.reglage_de(regs, k)
        out.append({"cle": k, "etat": bt.etat(b, m, rg), "force": rg["force"], "surveillance": rg["surveillance"],
                    "pensionnaire": rg["pensionnaire"], "c2": [masquer(c) for c in sorted(b.get("c2", {}))][:8],
                    "noms": [masquer(n) for n in b.get("noms", [])[:4]], "echantillons": len(b.get("echantillons", [])), "pairs": b.get("pairs", 0),
                    "ordres": len(b.get("ordres", [])), "passages": len(b.get("preuves", [])), "vu": b.get("vu")})
    out.sort(key=lambda x: (ORDRE_ETATS.get(x["etat"], 9), x["vu"] or ""), reverse=False)
    return {"botnets": out, "compteurs": dict(Counter(x["etat"] for x in out))}


@app.get("/botnets/{cle}", dependencies=[Depends(require_lecture)])
def botnet_detail(cle: str):
    b, rg = _botnet(cle)
    return rb.detail(cle, b, PASSAGES, datetime.now(timezone.utc), rg)


@app.get("/botnets/{cle}/rapport.pdf", dependencies=[Depends(require_jwt)])
def botnet_pdf(cle: str):
    b, rg = _botnet(cle)
    return Response(rb.pdf(cle, b, PASSAGES, datetime.now(timezone.utc), rg), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="botnet-{cle}.pdf"'})


class ReglageBotnet(BaseModel):
    model_config = ConfigDict(extra="forbid")
    force: str | None = Field(None, pattern=r"^(|inconnu|vivant|attaquant|mort|orphelin)$")
    surveillance: bool | None = None
    pensionnaire: bool | None = None


@app.post("/botnets/{cle}/reglage")
def botnet_reglage(cle: str, d: ReglageBotnet, request: Request, utilisateur=Depends(require_jwt)):
    """Réglage manuel (état forcé, surveillance, pensionnaire permis) : seul fichier écrit par l'API, audité."""
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    _botnet(cle)
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    champs = {k: v for k, v in d.model_dump().items() if v is not None}
    if not bt.deposer_audit(RUN / "audit-botnet", cle, acteur, champs):  # audit d'abord : sans audit, pas de réglage
        raise HTTPException(503, "audit indisponible : réglage refusé")
    try:
        b = bt.mettre_a_jour_reglage(BOTNETS, cle, d.force, d.surveillance, d.pensionnaire, acteur)
    except (OSError, bt.RegistreIllisible):
        raise HTTPException(503, "registre indisponible") from None
    if b is None:
        raise HTTPException(404, "botnet inconnu")
    return {"cle": cle, "reglage": b}


# ---------------------------------------------------------------- relais Tor du simulateur de C2 (0.15.0, #4634)
class ReglageRelais(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actif: bool
    destination: str | None = None
    depuis_passage: str | None = None
    # #4671 : « passage » = C2 propres à chaque échantillon ; #4675 : « transparent » = C2 établi par le robot (1er passage)
    mode: str | None = Field(None, pattern=r"^(fixe|passage|transparent)$")


def _suggestion(ident: str) -> str | None:
    """Destination C2 publique (« ip:port », en clair : usage serveur seulement) du rapport d'un passage."""
    if not ID.fullmatch(ident):
        raise HTTPException(400, "identifiant invalide")
    return reglage.suggerer(_json(PASSAGES / ident / "rapport.json", RAPPORT_MAX))


@app.get("/relais", dependencies=[Depends(require_lecture)])
def relais(passage: str | None = Query(None, max_length=64)):
    e = reglage.lire(CONF)
    dernier = _json(RESULTAT_RELAIS, 4096)
    out = {"actif": e["actif"], "mode": e["mode"], "valide": e["valide"], "destination_masquee": e["destination_masquee"],
           "socks_local": e["socks_local"], "duree_max": e["duree_max"], "octets_max": e["octets_max"],
           "tor": reglage.tor_etat(PROC_TCP, TORRC_D), "demande_en_attente": (RUN / "demande-relais").exists(),
           "dernier": {k: (dernier.get(k) if isinstance(dernier.get(k), (str, bool)) else None)
                       for k in ("t", "ok", "raison", "acteur", "actif", "destination", "mode")} if isinstance(dernier, dict) else None}
    if passage is not None:
        dest = _suggestion(passage)
        out["suggestion"] = {"disponible": dest is not None, "destination_masquee": reglage.masquer_destination(dest)}
    return out


@app.post("/relais")
def regler_relais(corps: ReglageRelais, request: Request, utilisateur=Depends(require_jwt)):
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    dest = None
    if corps.actif and corps.mode in ("passage", "transparent"):
        # #4671 passage / #4675 transparent : aucune destination (C2 de l'échantillon, resp. C2 établi par le robot).
        if corps.destination or corps.depuis_passage:
            raise HTTPException(400, "ce mode ne prend aucune destination (choisie par l'échantillon)")
    elif corps.actif:
        if corps.destination:
            dest = reglage.valider_destination(corps.destination)
            if dest is None:
                raise HTTPException(400, "destination invalide (ip:port publique)")
        elif corps.depuis_passage:
            dest = _suggestion(corps.depuis_passage)
            if dest is None:
                raise HTTPException(404, "aucun C2 exploitable dans ce passage")
        else:
            actuel = reglage.lire(CONF)
            if not actuel["destination"] and not (corps.mode is None and actuel["mode"] in ("passage", "transparent")):
                raise HTTPException(400, "destination requise")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    try:
        reglage.ecrire_demande(RUN, acteur, corps.actif, dest, corps.mode)
    except OSError:
        raise HTTPException(503, "banc indisponible") from None
    return {"etat": "demande"}


# ---------------------------------------------------------------- SBX Vivarium, permanence (0.22.0, #4667)
class _CheminsLecture:
    """Seul `pensionnaire` est lu par permanence.lire_pensionnaire (O_NOFOLLOW, fichier ordinaire, 64 Kio au plus)."""

    def __init__(self, pensionnaire: Path):
        self.pensionnaire = pensionnaire


@app.get("/propositions", dependencies=[Depends(require_lecture)])
def propositions():
    """Propositions de permanence, plus récente d'abord. Armer passe par POST /pensionnaire (demande appliquée en
    root, #4674). Lecture bornée par permanence.lire (O_NOFOLLOW, 4 Mio) ; champs connus seulement."""
    out = []
    for p in reversed(pm.lire(PROPOSITIONS, PROPOSITIONS_MAX)):
        if not ID.fullmatch(str(p.get("passage") or "")):
            continue
        out.append({"t": masquer(p.get("t") or "")[:32], "passage": p["passage"],
                    "arch": masquer(p.get("arch") or "")[:16] or None,
                    "c2": [masquer(x)[:32] for x in (p.get("c2") or [])[:8] if isinstance(x, str)],
                    "arme": p.get("arme") is True})
    return {"propositions": out}


@app.get("/pensionnaire", dependencies=[Depends(require_lecture)])
def pensionnaire():
    d = pm.lire_pensionnaire(_CheminsLecture(PENSIONNAIRE))
    r = _json(RESULTAT_PENSIONNAIRE, 4096)
    dernier = {k: (r.get(k) if isinstance(r.get(k), (str, bool)) else None)
               for k in ("t", "ok", "raison", "acteur", "action", "passage")} if isinstance(r, dict) else None
    if dernier is not None and dernier["passage"] is not None and not ID.fullmatch(dernier["passage"]):
        dernier["passage"] = None
    return {"pensionnaire": None if d is None else
            {"passage": d["passage"], "depuis": masquer(d.get("depuis") or "")[:32] or None},
            "demande_en_attente": (RUN / "demande-pensionnaire").exists(), "dernier": dernier,
            # #4666 Partie B : adhésion DHT réelle (V5) armée pour le pensionnaire : réglage PERSISTANT
            # pensionnaire-c2.json (réappliqué par sa vie), lecture seule.
            "dht_arme": bool(isinstance(c2 := _json(RUN / "pensionnaire-c2.json", 4096), dict) and c2.get("v5") is True
                             and d is not None and c2.get("passage") == d["passage"]),
            # #4666 Partie A restante : relais de collecte (Tor, mode transparent) armé pour ce passage.
            "collecte_armee": bool(isinstance(c2, dict) and isinstance(c2.get("relais"), dict)
                                   and c2["relais"].get("actif") is True and c2["relais"].get("mode") == "transparent"
                                   and d is not None and c2.get("passage") == d["passage"])}


class GestePensionnaire(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., pattern=r"^(armer|retirer|dht-armer|dht-retirer|collecte-armer|collecte-retirer)$")
    id: str = Field(..., max_length=23)
    # #4663 : modèle de device DeviceLab choisi pour armer (facultatif) ; absent ⇒ le pont retombe sur le défaut.
    modele: str | None = Field(default=None, max_length=63)


# Nom de modèle DeviceLab (miroir de devicelab.modeles.RE_NOM).
_MODELE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


@app.post("/pensionnaire")
def geste_pensionnaire(corps: GestePensionnaire, request: Request, utilisateur=Depends(require_jwt)):
    """#4674 : seul geste d'armement de la page. L'API n'a aucun droit root : elle dépose une demande, appliquée par
    `secubox-sas-bancctl permanence-appliquer` (unité .path, quota d'un seul pensionnaire, refus et audit). #4663 : un
    `modele` facultatif (armement seulement) choisit le device DeviceLab à cloner."""
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(400, "geste requis (X-SBX-Geste: 1)")
    if not ID.fullmatch(corps.id):
        raise HTTPException(400, "identifiant invalide")
    if corps.modele is not None and not _MODELE.fullmatch(corps.modele):
        raise HTTPException(400, "modèle invalide")
    if corps.action in ("dht-armer", "dht-retirer", "collecte-armer", "collecte-retirer"):
        # #4666 Partie B (DHT) / Partie A restante (collecte) : geste du pensionnaire armé seulement ; revérifié en
        # root (pas_ce_pensionnaire, hors banc, relais opérateur déjà actif pour la collecte).
        pens = pm.lire_pensionnaire(_CheminsLecture(PENSIONNAIRE))
        if pens is None or pens.get("passage") != corps.id:
            raise HTTPException(409, "ce passage n'est pas le pensionnaire armé")
    if corps.action == "armer" and not any(p.get("passage") == corps.id
                                           for p in pm.lire(PROPOSITIONS, 0)):
        raise HTTPException(404, "aucune proposition pour ce passage")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (re.sub(r"[^A-Za-z0-9._@-]", "", str(sub or "admin")) or "admin")[:64]
    modele = corps.modele if corps.action == "armer" else None
    try:
        pm.ecrire_demande(RUN, acteur, corps.action, corps.id, modele)
    except OSError:
        raise HTTPException(503, "banc indisponible") from None
    return {"etat": "demande"}


# ---------------------------------------------------------------- SBX Vivarium, bandeau vivant (0.26.0, #4677)
def _dernier_c2_vivant() -> str | None:
    """Dernier passage à C2 VIVANT, selon le journal des propositions du puits (une proposition = un C2 vivant vu).
    Plus récent d'abord ; le dossier du passage doit exister. Lecture bornée (permanence.lire, O_NOFOLLOW)."""
    for p in reversed(pm.lire(PROPOSITIONS, 0)):
        pid = str(p.get("passage") or "")
        if ID.fullmatch(pid) and (PASSAGES / pid).is_dir():
            return pid
    return None


@app.get("/pensionnaire/vivant", dependencies=[Depends(require_lecture)])
def pensionnaire_vivant(passage: str | None = None):
    """Bandeau vivant du pensionnaire (#4677), sur DONNÉES ENREGISTRÉES : passage CHOISI dans la page s'il est donné,
    sinon pensionnaire armé, à défaut dernier passage à C2 vivant. Objet « vide » propre si aucun passage à C2 (jamais
    d'erreur). Échanges décodés côté serveur, exploit nommé (exploits.json), commandes relevées (jamais exécutées), santé
    mesurée ; toute adresse masquée (<ip>), puis remasquée en profondeur."""
    if passage is not None and not ID.fullmatch(passage):
        raise HTTPException(400, "identifiant invalide")
    d = pm.lire_pensionnaire(_CheminsLecture(PENSIONNAIRE))
    if passage is not None and not (d is not None and d["passage"] == passage):
        d = None
        ident, source, depuis = passage, "choisi", None
    elif d is not None:
        ident, source, depuis = d["passage"], "pensionnaire", d.get("depuis")
    else:
        ident, source, depuis = _dernier_c2_vivant(), "dernier", None
    if ident is None or not ID.fullmatch(ident) or not (PASSAGES / ident).is_dir():
        return {"present": False, "source": None, "passage": None}
    resp = _masquer_tout(bandeau.vivant(PASSAGES / ident, ident, source, depuis, maintenant=time.time()))
    # Modèle de device du pensionnaire armé (#4666) : la device map (DeviceLab) allume son badge « lié » dessus.
    # Nom de modèle (slug [a-z0-9-]), jamais une adresse ; exposé seulement pour un pensionnaire armé.
    if isinstance(resp, dict) and source == "pensionnaire" and d and _MODELE.fullmatch(str(d.get("modele") or "")):
        resp["modele"] = d["modele"]
    return resp
