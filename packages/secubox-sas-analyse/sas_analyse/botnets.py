# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Registre des botnets de la box d'analyse (#4713).

Le banc (gk6) prouve l'état ; il arrive ici dans le résumé du rapport (`resume.botnet`, hors sceau, revalidé). Ce
registre y ajoute ce que seule cette box voit :
  * corrélation (1) : sessions telnet dont les commandes nomment un C2 ou un nom du botnet (compteur, dernière vue) ;
  * observation : une session d'un botnet `mort` est auditée `sas_banc_ecart_observation` ; elle n'est écartée du banc
    que si `ecart_morts = true` (défaut faux) — jamais un botnet vivant ;
  * corrélation (2) : rafales du WAF dans les 5 minutes qui suivent un ordre capté (confiance « temporelle »).
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REGISTRE, VERROU = "registre.json", ".verrou"
ETATS = ("inconnu", "vivant", "attaquant", "mort", "orphelin")
BOTNETS_MAX, C2_MAX, NOMS_MAX, ORDRES_MAX, ELEMENTS_MAX = 500, 32, 16, 100, 200
FICHIER_MAX = 16 << 20
LOG_MAX = 8 << 20
FENETRE = timedelta(minutes=5)
WAF_MENACES = Path(os.environ.get("SBX_WAF_MENACES", "/var/log/secubox/waf/waf-threats.log"))
_CLE = re.compile(r"b-[0-9a-f]{12}")
_C2 = re.compile(r"[0-9a-fA-F.:\[\]]{3,64}:\d{1,5}")
_NOM = re.compile(r"[A-Za-z0-9.-]{1,253}")
_T = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_ELEMENT = re.compile(r"[0-9a-f]{64}|s-[A-Za-z0-9._-]{1,80}")
_HOTES = re.compile(r"(?<![\w.-])((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![\w-])")


def resume_valide(x) -> dict | None:
    if not isinstance(x, dict) or not _CLE.fullmatch(str(x.get("cle", ""))) or x.get("etat") not in ETATS:
        return None
    liste = lambda k, rx, n: [v for v in (x.get(k) or []) if isinstance(v, str) and rx.fullmatch(v)][:n]  # noqa: E731
    return {"cle": x["cle"], "etat": x["etat"], "c2": liste("c2", _C2, C2_MAX), "noms": liste("noms", _NOM, NOMS_MAX),
            "ordres": liste("ordres", _T, ORDRES_MAX)}


class RegistreIllisible(Exception):
    """Registre présent mais illisible : on n'écrit RIEN par-dessus."""


def _lire(p: Path, maxi: int) -> bytes | None:
    """Fichier ordinaire seulement (jamais lien, FIFO, périphérique) ; None si absent, refusé ou trop grand."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > maxi:
            return None
        morceaux, reste = [], maxi + 1
        while reste > 0:
            b = os.read(fd, min(reste, 1 << 20))
            if not b:
                break
            morceaux.append(b)
            reste -= len(b)
        brut = b"".join(morceaux)
        return None if len(brut) > maxi else brut
    finally:
        os.close(fd)


def _entree_valide(b) -> bool:
    return (isinstance(b, dict) and isinstance(b.get("elements", []), list)
            and all(isinstance(b.get(k, []), list) for k in ("c2", "noms", "ordres"))
            and isinstance(b.get("telnet", {}) or {}, dict))


def charger(dossier: Path) -> dict:
    """Absent : vide. Présent mais illisible : RegistreIllisible (jamais d'écrasement silencieux)."""
    p = dossier / REGISTRE
    try:
        os.lstat(p)
    except FileNotFoundError:
        return {"version": 1, "botnets": {}}
    except OSError as e:
        raise RegistreIllisible(type(e).__name__) from None
    brut = _lire(p, FICHIER_MAX)
    if brut is None:
        raise RegistreIllisible("lecture refusée ou trop grand")
    try:
        r = json.loads(brut)
    except ValueError:
        raise RegistreIllisible("JSON") from None
    if not isinstance(r, dict) or not isinstance(r.get("botnets"), dict):
        raise RegistreIllisible("forme")
    r["botnets"] = {k: v for k, v in r["botnets"].items() if isinstance(k, str) and _CLE.fullmatch(k) and _entree_valide(v)}
    return r


def charger_ou_vide(dossier: Path) -> dict:
    """Lecture seule (API) : illisible s'affiche vide, sans jamais être réécrit."""
    try:
        return charger(dossier)
    except RegistreIllisible:
        return {"version": 1, "botnets": {}}


def _enregistrer(dossier: Path, reg: dict) -> None:
    tmp = dossier / (REGISTRE + ".tmp")
    try:
        os.unlink(tmp)  # création exclusive : jamais un .tmp posé par un autre
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(reg, f, ensure_ascii=False)
    os.replace(tmp, dossier / REGISTRE)


class _Verrou:
    def __init__(self, dossier: Path):
        self.d = dossier

    def __enter__(self):
        self.d.mkdir(mode=0o750, exist_ok=True)
        self.fd = os.open(self.d / VERROU, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o640)
        for _ in range(100):  # 10 s au plus
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                time.sleep(0.1)
        os.close(self.fd)
        raise RegistreIllisible("verrou occupé")

    def __exit__(self, *a):
        os.close(self.fd)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RegistrePlein(Exception):
    """Botnet neuf refusé : registre plein et éviction interdite (rapport hors file, #4713)."""


def integrer(dossier: Path, element: str, resume: dict, maintenant: datetime, evincer: bool = True) -> None:
    """Dernier état reçu du banc pour ce botnet ; l'élément (sha ou s-<session>) y est rattaché. `evincer=False`
    (rapport hors file) : un botnet neuf ne chasse jamais un botnet connu, il est refusé (RegistrePlein)."""
    r = resume_valide(resume)
    if r is None or not _ELEMENT.fullmatch(element or ""):
        return
    with _Verrou(dossier):
        reg = charger(dossier)
        if not evincer and r["cle"] not in reg["botnets"] and len(reg["botnets"]) >= BOTNETS_MAX:
            raise RegistrePlein(r["cle"])
        b = reg["botnets"].setdefault(r["cle"], {"elements": [], "telnet": {"sessions": 0, "derniere": None},
                                                 "cree": _iso(maintenant)})
        b.update({"etat": r["etat"], "c2": r["c2"], "noms": r["noms"], "ordres": r["ordres"], "maj": _iso(maintenant)})
        if element not in b["elements"]:
            b["elements"] = (b["elements"] + [element])[-ELEMENTS_MAX:]
        if len(reg["botnets"]) > BOTNETS_MAX:
            for k in sorted(reg["botnets"], key=lambda k: reg["botnets"][k].get("maj", ""))[:len(reg["botnets"]) - BOTNETS_MAX]:
                del reg["botnets"][k]
        _enregistrer(dossier, reg)


def _hotes(cmds: list[dict]) -> set[str]:
    out = set()
    for c in cmds[:400]:
        t = c.get("commande") if isinstance(c, dict) else None
        if isinstance(t, str):
            out.update(h.lower() for h in _HOTES.findall(t[:4096]))
    return out


def botnet_de(reg: dict, cmds: list[dict]) -> str | None:
    """Botnet dont un C2 (adresse) ou un nom apparaît dans les commandes ; le plus récent si plusieurs."""
    h = _hotes(cmds)
    if not h:
        return None
    vus = [(b.get("maj", ""), k) for k, b in reg["botnets"].items()
           if h & ({c.rsplit(":", 1)[0].strip("[]").lower() for c in b.get("c2", [])} | {n.lower() for n in b.get("noms", [])})]
    return max(vus)[1] if vus else None


def observer(dossier: Path, session: str, cmds: list[dict], auditer, ecart: bool, maintenant: datetime) -> bool:
    """Corrélation (1) et observation des morts. Rend True seulement si la session doit être ÉCARTÉE du banc."""
    if not (dossier / REGISTRE).exists():
        return False
    with _Verrou(dossier):
        reg = charger(dossier)
        cle = botnet_de(reg, cmds)
        if cle is None:
            return False
        b = reg["botnets"][cle]
        n = (b.get("telnet") or {}).get("sessions", 0)
        b["telnet"] = {"sessions": (n if type(n) is int and n >= 0 else 0) + 1, "derniere": _iso(maintenant)}
        _enregistrer(dossier, reg)
        mort = b.get("etat") == "mort"
    if mort:
        auditer("sas_banc_ecart_observation", botnet=cle, session=session[:80], applique=bool(ecart))
    return bool(mort and ecart)


def _quand(s) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def rafales_toutes(log: Path, ordres: list[str], fenetre: timedelta = FENETRE) -> dict[str, dict]:
    """Corrélation (2), UNE passe sur la fin du journal WAF pour tous les ordres captés."""
    bornes = {o: _quand(o) for o in ordres}
    bornes = {o: t for o, t in bornes.items() if t is not None}
    comptes = {o: [0, set()] for o in bornes}
    if bornes:
        try:
            fd = os.open(log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            fd = None
        if fd is not None:
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if stat.S_ISREG(st.st_mode):
                    f.seek(max(0, st.st_size - LOG_MAX))
                    for ligne in f:
                        try:
                            x = json.loads(ligne)
                        except ValueError:
                            continue
                        t = _quand(x.get("timestamp")) if isinstance(x, dict) else None
                        if t is None:
                            continue
                        for o, t0 in bornes.items():
                            if t0 <= t <= t0 + fenetre:
                                comptes[o][0] += 1
                                comptes[o][1].add(str(x.get("client_ip", ""))[:64])
    return {o: {"t": o, "evenements": n, "sources": len(src), "confiance": "temporelle"} for o, (n, src) in comptes.items()}


def rafales(log: Path, ordre: str, fenetre: timedelta = FENETRE) -> dict:
    return rafales_toutes(log, [ordre], fenetre).get(ordre) or {"t": ordre, "evenements": 0, "sources": 0,
                                                                "confiance": "temporelle"}


def correler(dossier: Path, log: Path, maintenant: datetime) -> None:
    """Tâche de fond (passe banc_auto) : calcule les rafales WAF et les range au registre ; l'API ne fait que lire."""
    if not (dossier / REGISTRE).exists():
        return
    with _Verrou(dossier):
        reg = charger(dossier)
        ordres = sorted({o for b in reg["botnets"].values() for o in b.get("ordres", []) if isinstance(o, str)})
        r = rafales_toutes(log, ordres)
        for b in reg["botnets"].values():
            b["rafales"] = [r[o] for o in b.get("ordres", []) if o in r][-ORDRES_MAX:]
        reg["correle"] = _iso(maintenant)
        _enregistrer(dossier, reg)
