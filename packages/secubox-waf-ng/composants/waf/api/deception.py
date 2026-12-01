# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: WAF :: Deception Center (#4105, SAD — docs/security/SBX-ADAPTIVE-DECEPTION-SPEC.md)

Une seule lecture, `GET /deception`, rassemble ce qui existe déjà, sans rien recalculer :
  - les propositions d'actord (cran DECEIVE en mode propose, /run/secubox/actord-leurres-propositions.json, #4103) ;
  - les décors déclarés (/etc/secubox/waf/decors.json, #4096) ;
  - les adresses détournées en ce moment (/var/lib/secubox/waf/leurres-ip.json, geste `leurre`) ;
  - ce que les détournés ont tenté (journal des menaces, catégorie `leurre_redirige`, fin du fichier seulement) ;
  - les crans en cours d'actord (/run/secubox/actord-mesures.json) ;
  - les faux positifs signalés ici.

Gestes (administrateur seulement, chacun audité) : détourner une adresse (`wafctl leurre <ip> <N>s`, qui refuse le privé
et les plages protégées, 1 h à 7 j), lever un détournement (`wafctl leurre-lever`), signaler un faux positif (ligne
ajoutée à /var/lib/secubox/waf/deception-faux-positifs.jsonl, la mesure exigée avant tout mode appliqué).

Tout texte venu du journal est choisi par un attaquant : la page le pose en textContent. Toutes les routes en
`require_jwt` : la vue complète montre des adresses.
"""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import time
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from secubox_core.auth import require_jwt

PROPOSITIONS = Path(os.environ.get("SECUBOX_DECEPTION_PROPOSITIONS", "/run/secubox/actord-leurres-propositions.json"))
DECORS = Path(os.environ.get("SECUBOX_DECEPTION_DECORS", "/etc/secubox/waf/decors.json"))
DETOURNES = Path(os.environ.get("SECUBOX_DECEPTION_DETOURNES", "/var/lib/secubox/waf/leurres-ip.json"))
MESURES = Path(os.environ.get("SECUBOX_DECEPTION_MESURES", "/run/secubox/actord-mesures.json"))
JOURNAL = Path(os.environ.get("SECUBOX_WAF_THREATS_LOG") or "/var/log/secubox/waf/waf-threats.log")
FAUX_POSITIFS = Path(os.environ.get("SECUBOX_DECEPTION_FAUX_POSITIFS", "/var/lib/secubox/waf/deception-faux-positifs.jsonl"))
WAFCTL = "/usr/sbin/wafctl"
CONFIG = Path(os.environ.get("SECUBOX_DECEPTION_CONFIG", "/etc/secubox/waf/deception.toml"))
ETAT_AUTO = Path(os.environ.get("SECUBOX_DECEPTION_ETAT_AUTO", "/var/lib/secubox/waf/deception-auto.json"))
PERIODE_AUTO_S = 60
DEFAUTS = {"mode": "propose", "duree_s": 86400, "max_heure": 50, "risque_min": 0}
OCTETS_MAX = 2 * 1024 * 1024
JOURNAL_OCTETS = 4 * 1024 * 1024
EVENEMENTS_MAX = 60
DECORS_CONNUS = ("nextcloud", "gitea")

router = APIRouter(prefix="/deception", dependencies=[Depends(require_jwt)])
_config: Dict[str, Callable[..., Any]] = {}


def configurer(**fonctions: Callable[..., Any]) -> None:
    _config.update(fonctions)


def _json(chemin: Path) -> tuple:
    """(données, None) ou (None, motif) : absent, illisible, invalide."""
    try:
        with open(chemin, "rb") as f:
            brut = f.read(OCTETS_MAX + 1)
    except FileNotFoundError:
        return None, "absent"
    except OSError:
        return None, "illisible"
    if len(brut) > OCTETS_MAX:
        return None, "invalide"
    try:
        return json.loads(brut.decode("utf-8")), None
    except (UnicodeDecodeError, ValueError):
        return None, "invalide"


def _fin_du_journal(chemin: Path, octets: int = JOURNAL_OCTETS) -> List[dict]:
    """Les lignes JSON de la fin du journal (la première, coupée, est écartée)."""
    try:
        with open(chemin, "rb") as f:
            f.seek(0, os.SEEK_END)
            taille = f.tell()
            f.seek(max(0, taille - octets))
            brut = f.read()
    except OSError:
        return []
    lignes = brut.split(b"\n")
    if taille > octets:
        lignes = lignes[1:]
    out = []
    for ligne in lignes:
        if b"leurre_redirige" not in ligne:
            continue
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("category") == "leurre_redirige":
            out.append(e)
    return out


def _texte(v: Any, n: int = 200) -> str:
    return str(v)[:n] if v is not None else ""


def config() -> Dict[str, Any]:
    """/etc/secubox/waf/deception.toml validé ; absent ou invalide : mode propose (rien d'automatique)."""
    c = dict(DEFAUTS)
    try:
        brut = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return c
    if brut.get("mode") in ("propose", "auto"):
        c["mode"] = brut["mode"]
    for cle, mini, maxi in (("duree_s", 3600, 7 * 86400), ("max_heure", 1, 500), ("risque_min", 0, 100)):
        v = brut.get(cle)
        if isinstance(v, int) and not isinstance(v, bool) and mini <= v <= maxi:
            c[cle] = v
    return c


def appliquer_auto(maintenant: Optional[float] = None) -> Dict[str, Any]:
    """Mode auto (#4110) : détourne les propositions d'actord, une fois chacune, par `wafctl leurre` (qui refuse le privé
    et les plages protégées). Jamais une adresse signalée en faux positif ni déjà détournée ; au plus `max_heure`
    détournements par heure glissante (au-delà : attendre, jamais forcer) ; chaque geste audité au nom « auto-actord »."""
    now = time.time() if maintenant is None else maintenant
    c = config()
    if c["mode"] != "auto":
        return {"mode": c["mode"], "poses": 0}
    props, motif = _json(PROPOSITIONS)
    if motif:
        return {"mode": "auto", "poses": 0, "motif": motif}
    try:
        etat = json.loads(ETAT_AUTO.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        etat = {}
    recents = [t for t in etat.get("recents", []) if isinstance(t, (int, float)) and now - t < 3600]
    deja = set(etat.get("deja", []))
    detournes_brut, _ = _json(DETOURNES)
    actifs = {ip for ip, e in ((detournes_brut or {}).get("entrees") or {}).items()
              if isinstance(e, dict) and isinstance(e.get("fin"), (int, float)) and e["fin"] > now}
    exclus = {f["ip"] for f in _faux_positifs()} | actifs
    poses, refus = 0, 0
    for p in (props or {}).get("propositions") or []:
        if len(recents) >= c["max_heure"]:
            break
        ip = p.get("ip") if isinstance(p, dict) else None
        if not isinstance(ip, str) or ip in exclus or ip in deja:
            continue
        if not isinstance(p.get("risque"), (int, float)) or p["risque"] < c["risque_min"]:
            continue
        try:
            ip = Cible(ip=ip).ip
        except ValueError:
            continue
        ok, message = _wafctl(["leurre", ip, f"{c['duree_s']}s"])
        _auditer("deception-auto-detourner" if ok else "deception-auto-refuse",
                 f"{ip} {c['duree_s']}s acteur={_texte(p.get('actor'), 40)} risque={p.get('risque')} {message}", {"sub": "auto-actord"})
        deja.add(ip)                      # un refus (plage protégée…) n'est pas retenté à chaque tour
        if ok:
            poses += 1
            recents.append(now)
        else:
            refus += 1
    etat = {"recents": recents, "deja": sorted(deja)[-20000:], "dernier": int(now)}
    try:
        tmp = ETAT_AUTO.with_name(ETAT_AUTO.name + ".tmp")
        tmp.write_text(json.dumps(etat), encoding="utf-8")
        tmp.replace(ETAT_AUTO)
    except OSError:
        pass
    return {"mode": "auto", "poses": poses, "refus": refus, "plafond_atteint": len(recents) >= c["max_heure"]}


def lire(maintenant: Optional[float] = None) -> Dict[str, Any]:
    now = time.time() if maintenant is None else maintenant
    props, motif_props = _json(PROPOSITIONS)
    decors_brut, motif_decors = _json(DECORS)
    detournes_brut, motif_det = _json(DETOURNES)
    mesures_brut, motif_mes = _json(MESURES)

    propositions = []
    for p in (props or {}).get("propositions") or []:
        if isinstance(p, dict) and isinstance(p.get("ip"), str):
            propositions.append({"ip": p["ip"], "acteur": _texte(p.get("actor"), 40), "risque": p.get("risque"),
                                 "confiance": p.get("confiance"), "hostiles": p.get("hostiles"),
                                 "expire": p.get("expire"), "raison": _texte(p.get("raison"))})

    decors = []
    for hote, nom in ((decors_brut or {}).get("hotes") or {}).items():
        if isinstance(hote, str) and isinstance(nom, str):
            decors.append({"hote": hote[:253], "decor": nom.lower()[:40], "connu": nom.lower() in DECORS_CONNUS})

    detournes = []
    for ip, e in ((detournes_brut or {}).get("entrees") or {}).items():
        if isinstance(e, dict) and isinstance(e.get("fin"), (int, float)) and e["fin"] > now:
            detournes.append({"ip": ip, "fin": int(e["fin"]), "motif": _texte(e.get("motif"), 120)})
    detournes.sort(key=lambda x: -x["fin"])

    crans: Counter = Counter()
    for m in (mesures_brut or {}).get("mesures") or []:
        if isinstance(m, dict) and isinstance(m.get("niveau"), str):
            crans[m["niveau"]] += len(m.get("ips") or [])

    evts = _fin_du_journal(JOURNAL)
    par_ip: Dict[str, Dict[str, Any]] = {}
    for e in evts:                       # pages servies par adresse : le détail d'un détournement
        ip = _texte(e.get("client_ip"), 64)
        x = par_ip.setdefault(ip, {"servies": 0, "derniere": "", "hotes": Counter()})
        x["servies"] += 1
        x["derniere"] = _texte(e.get("timestamp"), 40)
        x["hotes"][_texte(e.get("host"), 253)] += 1
    try:
        par_auto = set(json.loads(ETAT_AUTO.read_text(encoding="utf-8")).get("deja", []))
    except (OSError, ValueError):
        par_auto = set()
    for d in detournes:
        d["auto"] = d["ip"] in par_auto     # posé par le mode auto d'actord (#4110), pas par un geste
        x = par_ip.get(d["ip"])
        d["servies"] = x["servies"] if x else 0
        d["derniere"] = x["derniere"] if x else None
        d["hotes"] = [h for h, _ in x["hotes"].most_common(3)] if x else []
    par_page: Counter = Counter(_texte(e.get("leurre") or "théâtre", 60) for e in evts)
    recents = [{"ts": _texte(e.get("timestamp"), 40), "ip": _texte(e.get("client_ip"), 64), "hote": _texte(e.get("host"), 253),
                "chemin": _texte(e.get("path"), 200), "page": _texte(e.get("leurre") or "théâtre", 60),
                "marque_revenue": bool(e.get("marque_revenue"))} for e in evts[-EVENEMENTS_MAX:]][::-1]

    faux = _faux_positifs()
    return {
        "genere_le": int(now),
        "mode": config()["mode"],
        "auto": config(),
        "auto_etat": _etat_auto(now),
        "sources": {"propositions": motif_props, "decors": motif_decors, "detournes": motif_det, "mesures": motif_mes},
        "propositions_le": (props or {}).get("genere_le"),
        "propositions": propositions,
        "decors": decors,
        "detournes": detournes,
        "crans": dict(crans),
        "pages": dict(par_page.most_common(20)),
        "evenements": recents,
        "faux_positifs": {"total": len(faux), "adresses": sorted({f["ip"] for f in faux})[:500]},
    }


def _etat_auto(now: float) -> Dict[str, Any]:
    """Ce que le mode auto a fait : détournements de la dernière heure, dernier passage (aucune adresse)."""
    try:
        e = json.loads(ETAT_AUTO.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"heure": 0, "dernier": None, "traitees": 0}
    rec = [t for t in e.get("recents", []) if isinstance(t, (int, float)) and now - t < 3600]
    return {"heure": len(rec), "dernier": e.get("dernier"), "traitees": len(e.get("deja", []))}


def _faux_positifs() -> List[dict]:
    try:
        lignes = FAUX_POSITIFS.read_text(encoding="utf-8").splitlines()[-5000:]
    except OSError:
        return []
    out = []
    for ligne in lignes:
        try:
            d = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("ip"), str):
            out.append(d)
    return out


class Cible(BaseModel):
    ip: str = Field(max_length=64)

    @field_validator("ip")
    @classmethod
    def _publique(cls, v: str) -> str:
        try:
            a = ipaddress.ip_address(v.strip())
        except ValueError as e:
            raise ValueError("adresse invalide") from e
        if not a.is_global:
            raise ValueError("adresse non publique : jamais détournée")
        return str(a)


class Detour(Cible):
    duree_s: int = Field(default=86400, ge=3600, le=7 * 86400)


def _wafctl(argv: List[str]) -> tuple:
    try:
        r = subprocess.run(["sudo", "-n", WAFCTL, *argv], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"wafctl injoignable : {e}"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or "échec sans message").strip()[:300]
    return True, (r.stdout or "").strip()[:300]


def _auditer(action: str, detail: str, user: dict) -> None:
    if "audit" in _config:
        _config["audit"](action, detail, user)


@router.get("")
def vue() -> Dict[str, Any]:
    return lire()


@router.post("/detourner")
def detourner(corps: Detour, user: dict = Depends(require_jwt)) -> Dict[str, Any]:
    ok, message = _wafctl(["leurre", corps.ip, f"{corps.duree_s}s"])
    _auditer("deception-detourner" if ok else "deception-detourner-refuse", f"{corps.ip} {corps.duree_s}s {message}", user)
    if not ok:
        raise HTTPException(409, message)
    return {"ok": True, "ip": corps.ip, "duree_s": corps.duree_s}


@router.post("/lever")
def lever(corps: Cible, user: dict = Depends(require_jwt)) -> Dict[str, Any]:
    ok, message = _wafctl(["leurre-lever", corps.ip])
    _auditer("deception-lever" if ok else "deception-lever-refuse", f"{corps.ip} {message}", user)
    if not ok:
        raise HTTPException(409, message)
    return {"ok": True, "ip": corps.ip}


@router.post("/faux-positif")
def faux_positif(corps: Cible, user: dict = Depends(require_jwt)) -> Dict[str, Any]:
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ip": corps.ip,
                        "par": str((user or {}).get("sub") or "")}, ensure_ascii=False) + "\n"
    try:
        fd = os.open(FAUX_POSITIFS, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, ligne.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as e:
        raise HTTPException(500, f"faux positif non noté : {e}")
    _auditer("deception-faux-positif", corps.ip, user)
    return {"ok": True, "ip": corps.ip}
