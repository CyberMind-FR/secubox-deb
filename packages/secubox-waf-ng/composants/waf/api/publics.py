# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Annonce publique (#4159) : réglages de robots.txt, security.txt et humans.txt servis par sbxwaf.

- `GET  /publics` (lecture) : réglages en vigueur (lus par `wafctl publics lister`, root : /etc/secubox/waf est 0750)
  et compteurs de preuve sur 7 jours, pris dans le relevé `stats7j` déjà calculé en tâche de fond (jamais de
  balayage du journal par requête).
- `GET  /publics/apercu?hote=…&reglages=<json>` (lecture) : texte EXACT que sbxwaf servirait, rendu ici par la
  même génération que `rendrePublic` (sbxwaf/publics.go) ; les deux sont tenues égales par des rendus de
  référence communs (tests/donnees/publics-rendu/).
- `GET /visibilite` (lecture), `POST /visibilite/relancer` (administrateur) : relevé hebdomadaire de visibilité
  (#4160, logique dans visibilite.py) ; la lecture ne lance jamais de recherche.
- `POST /publics` (administrateur) : écriture par `wafctl publics ecrire` (ombre → validation → copie de retour →
  échange atomique → relecture, retour arrière), intention et issue auditées. sbxwaf relit à chaud : aucun
  redémarrage.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from secubox_core.auth import require_jwt, require_lecture

try:
    from api import modes as _modes
except ImportError:  # standalone
    import modes as _modes

router = APIRouter()

# Mêmes bornes et motifs que sbxwaf (publics.go) et wafctl.
CHOIX = ("refuser", "admettre")
CONTACTS_MAX, CONTACT_LONG, HUMAINS_LONG, VHOSTS_MAX = 8, 256, 2000, 256
CONTACT = re.compile(r'^(mailto:[^\s<>"]+@[^\s<>"]+|https://[^\s<>"]+|tel:\+?[0-9 .-]+)$')
LANGUES = re.compile(r"^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})?( ?, ?[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})?){0,9}$")
HOTE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
POLITIQUE_TDM = re.compile(r'^https://[^\s<>"\\]+$')
EXPIRES = timedelta(days=180)
LECTURE_TTL = 30.0          # s : réglages lus par wafctl gardés en mémoire (invalidés à l'écriture)

# Morceaux du robots.txt : copies EXACTES des constantes de publics.go.
IA_REFUSES_TETE = "# Robots d'IA (entraînement, collecte, assistants) : refusés."
IA_ADMIS = "# Robots d'IA : admis (réglage du propriétaire ; leur passage reste tracé)."
IA_ADMIS_API = "# Robots d'IA : admis (réglage du propriétaire ; leur passage reste tracé), hors des chemins d'API."
MOTEURS_ADMIS = "# Moteurs de recherche et autres robots : admis, hors des chemins d'API.\nUser-agent: *\nDisallow: /api/"
MOTEURS_REFUS = "# Moteurs de recherche et autres robots : refusés.\nUser-agent: *\nDisallow: /"
SIGNAL_TETE = ("# Content-Signal : search = indexation par les moteurs, ai-input = réponses d'IA à partir du\n"
               "# contenu, ai-train = entraînement d'IA ; yes = permis, no = refusé (réserve déclarée, pas une barrière).")


def _bloc_moteurs(ia: str, moteurs: str) -> str:
    """Comme blocRobotsMoteurs : groupe « * » avec sa ligne Content-Signal (Cloudflare, sept. 2025)."""
    tete, _, reste = (MOTEURS_REFUS if moteurs == "refuser" else MOTEURS_ADMIS).partition("\nUser-agent: *\n")
    oui = lambda b: "yes" if b else "no"  # noqa: E731
    a = oui(ia == "admettre")
    return (f"{tete}\n{SIGNAL_TETE}\nUser-agent: *\n"
            f"Content-Signal: search={oui(moteurs == 'admettre')}, ai-input={a}, ai-train={a}\n{reste}")


def json_tdmrep(politique: str) -> str:
    """Comme jsonTDMRep : TDMRep (W3C CG), tdm-policy seulement si configurée."""
    if not politique:
        return '[{"location":"/*","tdm-reservation":1}]'
    return '[{"location":"/*","tdm-reservation":1,"tdm-policy":' + json.dumps(politique) + '}]'

_verrou = threading.Lock()
_lecture: Dict[str, object] = {"quand": 0.0, "donnees": None}


# ── validation (miroir de lireConfigPublics) ─────────────────────────────

def valider(d: dict) -> dict:
    """Rend les réglages normalisés ; lève ValueError (message en français) sur toute valeur refusée."""
    if not isinstance(d, dict) or set(d) - {"ia", "moteurs", "contact", "langues", "humains", "politique_tdm", "vhosts"}:
        raise ValueError("clé inconnue")
    ia, mo = d.get("ia", "refuser"), d.get("moteurs", "admettre")
    if ia not in CHOIX or mo not in CHOIX:
        raise ValueError("ia et moteurs : « refuser » ou « admettre »")
    contacts = d.get("contact", [])
    contacts = [contacts] if isinstance(contacts, str) else contacts
    if not isinstance(contacts, list) or len(contacts) > CONTACTS_MAX:
        raise ValueError(f"contact : {CONTACTS_MAX} au plus")
    for c in contacts:
        if not isinstance(c, str) or len(c) > CONTACT_LONG or CONTROLE.search(c) or not CONTACT.match(c):
            raise ValueError("contact : mailto:, https:// ou tel:, sur une seule ligne")
    langues = d.get("langues", "fr, en")
    if not isinstance(langues, str) or not LANGUES.match(langues):
        raise ValueError("langues : codes séparés par des virgules (ex. « fr, en »)")
    humains = d.get("humains", "")
    if not isinstance(humains, str) or len(humains) > HUMAINS_LONG or CONTROLE.search(humains.replace("\n", "")):
        raise ValueError(f"humains : {HUMAINS_LONG} caractères au plus, sans caractère de contrôle")
    politique = d.get("politique_tdm", "")
    if not isinstance(politique, str) or (politique and (len(politique) > CONTACT_LONG or not POLITIQUE_TDM.match(politique))):
        raise ValueError("politique_tdm : adresse https:// sur une seule ligne")
    vhosts = d.get("vhosts", {})
    if not isinstance(vhosts, dict) or len(vhosts) > VHOSTS_MAX:
        raise ValueError(f"exceptions : {VHOSTS_MAX} au plus")
    out = {}
    for h, e in vhosts.items():
        if not isinstance(h, str) or len(h) > 253 or not HOTE.match(h):
            raise ValueError(f"exception : nom de site invalide « {str(h)[:64]} »")
        if not isinstance(e, dict) or set(e) - {"ia", "moteurs"} or any(v not in CHOIX for v in e.values()):
            raise ValueError(f"exception {h} : ia / moteurs à « refuser » ou « admettre »")
        if e:
            out[h] = {k: e[k] for k in ("ia", "moteurs") if k in e}
    return {"ia": ia, "moteurs": mo, "contact": list(contacts), "langues": langues, "humains": humains,
            "politique_tdm": politique, "vhosts": dict(sorted(out.items()))}


# ── génération (miroir de rendrePublic) ──────────────────────────────────

def retirer_entete(s: str) -> str:
    """Comme retirerEnteteLicence : ôte le bloc SPDX de tête des modèles livrés."""
    if not s.startswith("# SPDX-License-Identifier:"):
        return s
    while s.startswith("#"):
        ligne, _, s = s.partition("\n")
        if "LICENCE-CMSD-1.0.md" in ligne:
            break
    return s


def _pour(r: dict, hote: str):
    e = r["vhosts"].get(hote.lower(), {})
    return e.get("ia") or r["ia"], e.get("moteurs") or r["moteurs"]


def _bloc_ia(ia: str, moteurs: str, robots_ia: List[str]) -> str:
    if ia == "refuser":
        return IA_REFUSES_TETE + "\n" + "".join(f"User-agent: {j}\n" for j in robots_ia) + "Disallow: /"
    if moteurs == "refuser":
        return IA_ADMIS_API + "\n" + "".join(f"User-agent: {j}\n" for j in robots_ia) + "Disallow: /api/"
    return IA_ADMIS


def _remplacer(modele: str, paires: List[tuple]) -> str:
    """strings.NewReplacer : un seul passage, à chaque position la première paire qui correspond."""
    motif = re.compile("|".join(re.escape(a) for a, _ in paires))
    table = dict(paires)
    return motif.sub(lambda m: table[m.group(0)], modele)


def rendre(nom: str, modele: str, r: dict, hote: str, robots_ia: List[str], maintenant: datetime) -> Optional[str]:
    """Texte servi pour `nom` (modèle sans en-tête), ou None (security.txt sans contact)."""
    paires = [("{host}", hote)]
    if nom == "robots.txt":
        ia, mo = _pour(r, hote)
        paires += [("{robots_ia}", _bloc_ia(ia, mo, robots_ia)),
                   ("{robots_moteurs}", _bloc_moteurs(ia, mo))]
    elif nom == "tdmrep.json.modele":
        if _pour(r, hote)[0] != "refuser":
            return None
        paires.append(("{tdmrep}", json_tdmrep(r["politique_tdm"])))
    elif nom == "humans.txt":
        paires.append(("{humains}", r["humains"]))
    elif nom == "security.txt.modele":
        if not r["contact"]:
            return None
        expires = (maintenant.astimezone(timezone.utc) + EXPIRES).strftime("%Y-%m-%dT%H:%M:%SZ")
        paires += [("{contacts}", "\n".join("Contact: " + c for c in r["contact"])), ("{expires}", expires),
                   ("{langues}", r["langues"])]
    return _remplacer(modele, paires)


# ── lecture (wafctl, mémoire courte) et compteurs (relevé 7 j) ──────────

def _invalider() -> None:
    with _verrou:
        _lecture.update(quand=0.0, donnees=None)


def _lire() -> dict:
    with _verrou:
        if _lecture["donnees"] is not None and time.monotonic() - float(_lecture["quand"]) < LECTURE_TTL:
            return _lecture["donnees"]  # type: ignore[return-value]
    d = _modes._ctl([_modes.WAFCTL, "publics", "lister"])
    with _verrou:
        _lecture.update(quand=time.monotonic(), donnees=d)
    return d


def compteurs() -> dict:
    """Lignes `ai_crawler` et `robots_contournement` des 7 derniers jours, prises dans le relevé stats7j."""
    s = _modes.stats7j()
    cats = s.get("categories")
    if not isinstance(cats, dict):
        return {"ia_vues_7j": None, "contournements_7j": None, "ia_par_jour": None, "contournements_par_jour": None,
                "genere_le": s.get("genere_le"), "etat": s.get("etat")}
    ia, co = cats.get("ai_crawler") or {}, cats.get("robots_contournement") or {}
    return {"ia_vues_7j": int(ia.get("touches") or 0), "contournements_7j": int(co.get("touches") or 0),
            "ia_par_jour": ia.get("par_jour") or [0] * 7, "contournements_par_jour": co.get("par_jour") or [0] * 7,
            "genere_le": s.get("genere_le"), "etat": None}


def _vue(d: dict) -> dict:
    return {"present": bool(d.get("present")), "valide": d.get("valide", True) is not False,
            "erreur": d.get("erreur"), "reglages": valider(d.get("reglages") or {}),
            "robots_ia": d.get("robots_ia"), "compteurs": compteurs(),
            "note": "Servis par le WAF seulement quand le site ne sert pas son propre fichier (404). Les robots d'IA "
                    "restent tracés même admis ; un contournement est une observation, jamais un ban."}


@router.get("/publics", dependencies=[Depends(require_lecture)])
def publics():
    try:
        return _vue(_lire())
    except ValueError:
        raise HTTPException(503, detail={"motif": "ctl"}) from None


@router.get("/publics/apercu", dependencies=[Depends(require_lecture)])
def publics_apercu(hote: str = Query("site.exemple", max_length=253),
                   reglages: str = Query("{}", max_length=8192)):
    """Rendu exact des trois fichiers pour `hote`, avec des réglages pas encore enregistrés."""
    hote = hote.strip().lower()
    if not HOTE.match(hote):
        raise HTTPException(422, detail={"motif": "refus", "erreur": "nom de site invalide"})
    try:
        r = valider(json.loads(reglages))
    except (ValueError, TypeError) as e:
        raise HTTPException(422, detail={"motif": "refus", "erreur": str(e)[:200]}) from None
    d = _lire()
    modeles, robots_ia = d.get("modeles") or {}, d.get("robots_ia")
    if not isinstance(robots_ia, list):
        raise HTTPException(503, detail={"motif": "liste des robots d'IA absente"})
    maintenant = datetime.now(timezone.utc).replace(microsecond=0)
    sortie = {}
    for nom, cle in (("robots.txt", "robots.txt"), ("humans.txt", "humans.txt"), ("security.txt.modele", "security.txt"),
                     ("tdmrep.json.modele", "tdmrep.json")):
        m = modeles.get(nom)
        sortie[cle] = None if m is None else rendre(nom, retirer_entete(m), r, hote, robots_ia, maintenant)
    return {"hote": hote, "fichiers": sortie}


class Exception_(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ia: Optional[Literal["refuser", "admettre"]] = None
    moteurs: Optional[Literal["refuser", "admettre"]] = None


class Reglages(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ia: Literal["refuser", "admettre"] = "refuser"
    moteurs: Literal["refuser", "admettre"] = "admettre"
    contact: Union[List[str], str] = Field(default_factory=list)
    langues: str = "fr, en"
    humains: str = ""
    politique_tdm: str = ""
    vhosts: Dict[str, Exception_] = Field(default_factory=dict)


@router.post("/publics")
def publics_ecrire(corps: Reglages, user: dict = Depends(require_jwt)):
    brut = corps.model_dump()
    brut["vhosts"] = {h.strip().lower(): {k: v for k, v in e.items() if v} for h, e in brut["vhosts"].items()}
    try:
        r = valider(brut)
    except ValueError as e:
        raise HTTPException(422, detail={"motif": "refus", "erreur": str(e)}) from None
    detail = f"ia={r['ia']} moteurs={r['moteurs']} contacts={len(r['contact'])} exceptions={len(r['vhosts'])}"
    _modes._ecrire([_modes.WAFCTL, "publics", "ecrire"], {"acteur": _modes._acteur(user), "reglages": r},
                   "waf-publics", detail, user)
    _invalider()
    return publics()


# ── Visibilité (#4160) : lecture du cache de la passe hebdomadaire, relance de l'unité ─────────

try:
    from api import visibilite as _visibilite
except ImportError:  # standalone
    import visibilite as _visibilite

#: argv exact du sudoers (SBX_WAF_VISIBILITE) : démarrage sans attente de l'unité oneshot.
RELANCER = ["/usr/bin/systemctl", "start", "--no-block", _visibilite.UNITE]


@router.get("/visibilite", dependencies=[Depends(require_lecture)])
def visibilite():
    """Dernier relevé (jamais de recherche à l'affichage), historique hebdomadaire et compteurs IA du relevé 7 j."""
    r = _visibilite.lire(_visibilite.RELEVE)
    h = _visibilite.lire(_visibilite.HISTORIQUE)
    return {"releve": r if isinstance(r, dict) else None, "historique": h if isinstance(h, list) else [],
            "en_cours": _visibilite.en_cours(), "ia": compteurs(), "bareme": _visibilite.BAREME,
            "moteurs": list(_visibilite.MOTEURS)}


@router.post("/visibilite/relancer")
def visibilite_relancer(user: dict = Depends(require_jwt)):
    """Démarre la passe (unité oneshot, verrou : un seul exemplaire). Intention et issue dans audit.log."""
    _modes._auditer("waf-visibilite", "relance demandée", user)
    try:
        r = _modes._executer(_modes._SUDO + RELANCER, b"")
    except (OSError, subprocess.TimeoutExpired) as e:
        _modes._auditer_issue("waf-visibilite", f"refus {type(e).__name__}", user)
        raise HTTPException(503, detail={"motif": "ctl"}) from None
    if r.returncode != 0:
        _modes._auditer_issue("waf-visibilite", f"refus rc={r.returncode}", user)
        raise HTTPException(503, detail={"motif": "ctl"})
    _modes._auditer_issue("waf-visibilite", "ok relance", user)
    return {"ok": True, "en_cours": True}
