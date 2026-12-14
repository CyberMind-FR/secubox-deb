# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Registre des botnets (#4713) : état PROUVÉ de chaque botnet vu par le banc.

Un botnet = l'ensemble des C2 (ip:port) contactés par ses échantillons ; deux passages qui partagent un C2 tombent dans
le même botnet. États : `inconnu`, `vivant` (un C2 a répondu), `attaquant` (un message du C2 hors du rythme des
battements), `mort` (tous les C2 muets, essais espacés d'au moins 24 h et 7 jours sans réponse), `orphelin` (pairs P2P
sans maître). Un état forcé à la main prime. Le registre est borné ; illisible = vide, jamais d'exception.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import statistics
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

BOTNETS_MAX = 500
C2_MAX = 32
PREUVES_MAX = 50
ORDRES_MAX = 100
FICHIER_MAX = 16 << 20
FLUX_MAX = 8 << 20
ECHANGE_MAX = 1 << 20
NOMS_MAX = 16
PORTS_RESOLVEURS = (53, 853)
ETATS = ("inconnu", "vivant", "attaquant", "mort", "orphelin")
MORT_APRES = timedelta(days=7)
ECART_MIN = timedelta(hours=24)
_C2 = re.compile(r"[0-9a-fA-F.:\[\]]{3,64}:\d{1,5}")
_NOM = re.compile(r"[A-Za-z0-9.-]{1,253}")
_ECHANGE = re.compile(r"c2/[A-Za-z0-9._:-]{1,128}\.json")


def _lire(chemin: Path, maxi: int) -> bytes | None:
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not (st.st_mode & 0o170000 == 0o100000) or st.st_size > maxi:
            return None
        return os.read(fd, maxi + 1)[:maxi]
    finally:
        os.close(fd)


def hors_rythme(segments: list[dict]) -> list[dict]:
    """Messages du C2 (sens « envoye ») APRÈS le premier battement et hors du rythme : taille vue < 3 fois alors qu'au moins 3 battements de même taille
    existent, ou intervalle < 0,5 × médiane. Battements seuls ou échange trop court : aucun ordre."""
    du_c2 = [s for s in segments if isinstance(s, dict) and s.get("sens") == "envoye" and type(s.get("octets")) is int
             and type(s.get("t_ms", 0)) is int]
    tailles = Counter(s["octets"] for s in du_c2)
    if not tailles or tailles.most_common(1)[0][1] < 3:
        return []
    battement = tailles.most_common(1)[0][0]
    rythme = [s for s in du_c2 if s["octets"] == battement]
    ecarts = [b.get("t_ms", 0) - a.get("t_ms", 0) for a, b in zip(rythme, rythme[1:])]
    mediane = statistics.median(ecarts) if ecarts else 0
    ordres, prec = [], None
    debut = next(i for i, s in enumerate(du_c2) if s["octets"] == battement)
    for s in du_c2[debut:]:  # avant le 1er battement : poignée de main, jamais un ordre
        rare = tailles[s["octets"]] < 3
        serre = prec is not None and s["octets"] == battement and mediane > 0 and s.get("t_ms", 0) - prec < 0.5 * mediane
        if s["octets"] == battement:
            prec = s.get("t_ms", 0)
        if rare or serre:
            ordres.append(s)
    return ordres


def constats_passage(dossier: Path) -> dict:
    """C2 essayés et leurs réponses, ordres hors rythme, noms résolus par Tor, indice d'orphelin (DHT sans C2 vivant)."""
    c2: dict[str, dict] = {}
    ordres: list[dict] = []
    noms: list[str] = []
    krpc = False
    brut = _lire(dossier / "flux.jsonl", FLUX_MAX) or b""
    for ligne in brut.splitlines():
        try:
            x = json.loads(ligne)
        except ValueError:
            continue
        if not isinstance(x, dict):
            continue
        if x.get("krpc"):
            krpc = True
        if x.get("proto") == "dns" and x.get("raison") == "dns_tor":
            n = str(x.get("dest", ""))
            if _NOM.fullmatch(n) and n not in noms and len(noms) < NOMS_MAX:
                noms.append(n)
            continue
        raison = str(x.get("raison", ""))
        if x.get("proto") != "tcp" or not raison.startswith(("c2_tor", "c2_transparent", "c2_dot")):
            continue
        if raison.startswith("c2_dot"):
            continue
        if x.get("port") in PORTS_RESOLVEURS:  # DNS / DoT vers un résolveur public : jamais un C2
            continue
        cle = f"{x.get('dest')}:{x.get('port')}"
        if not _C2.fullmatch(cle) or (cle not in c2 and len(c2) >= 4 * C2_MAX):
            continue
        e = c2.setdefault(cle, {"essais": 0, "reponse": False, "t": str(x.get("t", ""))[:32]})
        e["essais"] += 1
        envoyes = x.get("envoyes") if isinstance(x.get("envoyes"), int) else 0
        if x.get("verdict") == "relaye" and envoyes > 0:
            e["reponse"] = True
            nom = str(x.get("echange", ""))
            if _ECHANGE.fullmatch(nom):
                try:
                    segs = json.loads(_lire(dossier / nom, ECHANGE_MAX) or b"{}")
                except ValueError:
                    segs = {}
                segs = (segs.get("segments") or segs.get("echange") or []) if isinstance(segs, dict) else []
                for s in hors_rythme(segs if isinstance(segs, list) else []):
                    if len(ordres) < ORDRES_MAX:
                        ordres.append({"t": e["t"], "c2": cle, "t_ms": s.get("t_ms", 0), "octets": s["octets"],
                                       "echange": nom})  # contenu jamais copié : relu depuis l'échange
    pairs = sum(1 for v in c2.values() if v["essais"] < 2 and not v["reponse"])
    c2 = {k: v for k, v in c2.items() if v["essais"] >= 2 or v["reponse"]}  # contact unique et muet : un pair, pas un C2
    orphelin = krpc and not any(v["reponse"] for v in c2.values())
    return {"c2": c2, "ordres": ordres, "noms": noms, "orphelin": orphelin, "pairs": pairs}


def charger_vide() -> dict:
    return {"version": 1, "botnets": {}}


class RegistreIllisible(Exception):
    """Registre présent mais illisible (taille, type, JSON) : on n'écrit RIEN par-dessus."""


def _entree_valide(b) -> bool:
    return (isinstance(b, dict) and isinstance(b.get("c2"), dict)
            and all(isinstance(k, str) and isinstance(v, dict) for k, v in b["c2"].items())
            and all(isinstance(b.get(k, []), list) for k in ("noms", "ordres", "preuves", "echantillons")))


def charger(chemin: Path) -> dict:
    """Absent : registre vide. Présent mais illisible : RegistreIllisible (jamais d'écrasement silencieux)."""
    try:
        os.lstat(chemin)
    except FileNotFoundError:
        return charger_vide()
    except OSError as e:
        raise RegistreIllisible(type(e).__name__) from None
    brut = _lire(chemin, FICHIER_MAX)
    if brut is None:
        raise RegistreIllisible("lecture refusée ou trop grand")
    try:
        reg = json.loads(brut)
    except ValueError:
        raise RegistreIllisible("JSON") from None
    if not isinstance(reg, dict) or not isinstance(reg.get("botnets"), dict):
        raise RegistreIllisible("forme")
    valide = _entree_valide if chemin.name == REGISTRE else (lambda v: isinstance(v, dict))
    reg["botnets"] = {k: v for k, v in reg["botnets"].items() if isinstance(k, str) and valide(v)}
    return reg


def charger_ou_vide(chemin: Path) -> dict:
    """Lecture seule (API) : un registre illisible s'affiche vide, sans jamais être réécrit."""
    try:
        return charger(chemin)
    except RegistreIllisible:
        return charger_vide()


def enregistrer(chemin: Path, reg: dict) -> None:
    tmp = chemin.with_name(chemin.name + ".tmp")
    try:
        os.unlink(tmp)  # jamais ouvrir un .tmp posé par un autre (lien, FIFO) : création exclusive
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(reg, f, ensure_ascii=False)
    os.replace(tmp, chemin)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dt(s: str | None) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if s else None
    except (TypeError, ValueError):
        return None


def integrer(reg: dict, ident: str, sha: str, constats: dict, maintenant: datetime) -> str | None:
    """Rattache le passage au botnet qui partage un de ses C2 (ou en crée un). Rend la clé, None sans C2."""
    cles = sorted(constats.get("c2") or {})
    if not cles:
        return None
    bots = reg["botnets"]
    cle = next((k for k, b in bots.items() if set(b.get("c2", {})) & set(cles)), None)
    if cle is None:
        cle = "b-" + hashlib.sha256(cles[0].encode()).hexdigest()[:12]
        bots[cle] = {"c2": {}, "noms": [], "ordres": [], "preuves": [], "echantillons": [], "cree": _iso(maintenant)}
    b = bots[cle]
    m = _iso(maintenant)
    for k in cles:
        if k not in b["c2"] and len(b["c2"]) >= C2_MAX:
            continue
        v = constats["c2"][k]
        e = b["c2"].setdefault(k, {"premier_essai": m, "dernier_essai": m, "derniere_reponse": None, "essais": 0})
        e["dernier_essai"] = m
        e["essais"] += int(v.get("essais", 1))
        if v.get("reponse"):
            e["derniere_reponse"] = m
    for n in constats.get("noms", []):
        if n not in b["noms"] and len(b["noms"]) < NOMS_MAX:
            b["noms"].append(n)
    b["ordres"] = (b["ordres"] + list(constats.get("ordres", [])))[-ORDRES_MAX:]
    if constats.get("orphelin"):
        b["orphelin"] = True
    b["pairs"] = max(int(b.get("pairs", 0)), int(constats.get("pairs", 0)))
    if sha and sha not in b["echantillons"]:
        b["echantillons"] = (b["echantillons"] + [sha])[-PREUVES_MAX:]
    rep = sum(1 for v in constats["c2"].values() if v.get("reponse"))
    b["preuves"] = (b["preuves"] + [{"t": m, "passage": ident, "c2": len(cles), "reponses": rep,
                                     "ordres": len(constats.get("ordres", []))}])[-PREUVES_MAX:]
    b["vu"] = m
    if len(bots) > BOTNETS_MAX:
        for k in sorted(bots, key=lambda k: bots[k].get("vu", ""))[: len(bots) - BOTNETS_MAX]:
            del bots[k]
    return cle if cle in bots else None


def etat(b: dict, maintenant: datetime, reglage: dict | None = None) -> str:
    if (reglage or {}).get("force") in ETATS:
        return reglage["force"]
    c2 = b.get("c2", {}).values()
    reponses = [_dt(e.get("derniere_reponse")) for e in c2 if e.get("derniere_reponse")]
    derniere = max((r for r in reponses if r), default=None)
    mort = bool(c2) and all(
        (_dt(e["dernier_essai"]) or maintenant) - (_dt(e["premier_essai"]) or maintenant) >= ECART_MIN
        and (_dt(e["dernier_essai"]) or maintenant) - max(filter(None, [_dt(e.get("derniere_reponse")), _dt(e["premier_essai"])])) >= MORT_APRES
        for e in c2)
    if mort:
        return "mort"
    if derniere and b.get("ordres"):
        return "attaquant"
    if derniere:
        return "vivant"
    if b.get("orphelin"):
        return "orphelin"
    return "inconnu"


REGLAGE_DEFAUT = {"force": None, "surveillance": True, "pensionnaire": False}


def reglage_de(reglages: dict, cle: str) -> dict:
    return {**REGLAGE_DEFAUT, **(reglages.get("botnets", {}).get(cle) or {})}


def regler(reglages: dict, cle: str, force: str | None, surveillance: bool | None, pensionnaire: bool | None,
           acteur: str) -> dict:
    """Réglage manuel (fichier séparé, seul écrit par l'API). force="" efface l'état forcé."""
    b = reglages.setdefault("botnets", {}).setdefault(cle, dict(REGLAGE_DEFAUT))
    if force is not None:
        b["force"] = force if force in ETATS else None
    if surveillance is not None:
        b["surveillance"] = bool(surveillance)
    if pensionnaire is not None:
        b["pensionnaire"] = bool(pensionnaire)
    b["acteur"], b["t"] = str(acteur)[:64], _iso(datetime.now(timezone.utc))
    return b


def resume(cle: str, b: dict, maintenant: datetime, reglage: dict | None = None) -> dict:
    """Résumé borné transmis à gk2 dans banc_rapport (adresses gardées : gk2 est le registre propriétaire)."""
    return {"cle": cle, "etat": etat(b, maintenant, reglage), "c2": sorted(b.get("c2", {}))[:C2_MAX], "noms": b.get("noms", [])[:NOMS_MAX],
            "ordres": [o.get("t", "") for o in b.get("ordres", [])][-ORDRES_MAX:]}


def resume_propre(v) -> dict | None:
    """Résumé de botnet revalidé (types, bornes) avant de quitter gk6 ; None si invalide."""
    if not isinstance(v, dict) or not re.fullmatch(r"b-[0-9a-f]{12}", str(v.get("cle", ""))) or v.get("etat") not in ETATS:
        return None
    c2 = [x for x in v.get("c2", []) if isinstance(x, str) and _C2.fullmatch(x)][:C2_MAX]
    noms = [x for x in v.get("noms", []) if isinstance(x, str) and _NOM.fullmatch(x)][:NOMS_MAX]
    ordres = [x for x in v.get("ordres", []) if isinstance(x, str) and len(x) <= 32][-ORDRES_MAX:]
    return {"cle": v["cle"], "etat": v["etat"], "c2": c2, "noms": noms, "ordres": ordres}


REGISTRE, REGLAGES, VERROU = "registre.json", "reglages.json", ".verrou"


class _Verrou:
    def __init__(self, dossier: Path):
        self.chemin = dossier / VERROU

    def __enter__(self):
        import fcntl
        import time
        self.fd = os.open(self.chemin, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o640)
        for _ in range(100):  # 10 s au plus, jamais de blocage indéfini
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                time.sleep(0.1)
        os.close(self.fd)
        raise RegistreIllisible("verrou occupé")

    def __exit__(self, *a):
        os.close(self.fd)


def mettre_a_jour_passage(dossier_reg: Path, dossier: Path, rapport: dict, maintenant: datetime) -> dict | None:
    """Fin de passage : constats → registre (verrou exclusif, écriture atomique) → résumé du botnet, ou None sans C2."""
    constats = constats_passage(dossier)
    if not constats["c2"]:
        return None
    with _Verrou(dossier_reg):
        reg = charger(dossier_reg / REGISTRE)
        cle = integrer(reg, str(rapport.get("id", ""))[:64], str(rapport.get("sha256", ""))[:64], constats, maintenant)
        if cle is None:
            return None
        enregistrer(dossier_reg / REGISTRE, reg)
        return resume(cle, reg["botnets"][cle], maintenant, reglage_de(charger(dossier_reg / REGLAGES), cle))


def mettre_a_jour_reglage(dossier_reg: Path, cle: str, force, surveillance, pensionnaire, acteur: str) -> dict | None:
    """Réglage manuel sous verrou ; None si la clé est inconnue du registre."""
    with _Verrou(dossier_reg):
        if cle not in charger(dossier_reg / REGISTRE)["botnets"]:
            return None
        regs = charger(dossier_reg / REGLAGES)
        b = regler(regs, cle, force, surveillance, pensionnaire, acteur)
        enregistrer(dossier_reg / REGLAGES, regs)
        return b


AUDITS_MAX = 200
_ACTEUR = re.compile(r"[A-Za-z0-9._@-]{1,64}")


def deposer_audit(dossier: Path, cle: str, acteur: str, champs: dict) -> bool:
    """API (sans ctl root) : dépose la demande d'audit AVANT d'appliquer le réglage ; False = refuser le réglage."""
    try:
        dossier.mkdir(mode=0o750, exist_ok=True)
        if sum(1 for _ in dossier.iterdir()) >= AUDITS_MAX:
            return False
        nom = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}-{cle}.json"
        fd = os.open(dossier / nom, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        with os.fdopen(fd, "w") as f:
            json.dump({"cle": cle, "acteur": acteur, "champs": champs}, f)
        return True
    except OSError:
        return False


def relayer_audits(dossier: Path, auditer) -> int:
    """Orchestrateur : chaque demande valide → auditer("sas_banc_botnet_reglage", clé, raison), puis consommée."""
    n = 0
    try:
        noms = sorted(p.name for p in dossier.iterdir() if p.name.endswith(".json"))[:AUDITS_MAX]
    except OSError:
        return 0
    for nom in noms:
        p = dossier / nom
        try:
            d = json.loads(_lire(p, 4096) or b"")
        except ValueError:
            d = None
        if isinstance(d, dict) and re.fullmatch(r"b-[0-9a-f]{12}", str(d.get("cle"))) and _ACTEUR.fullmatch(str(d.get("acteur"))):
            ch = d.get("champs") if isinstance(d.get("champs"), dict) else {}
            ok = lambda k, v: (k == "force" and (v in ETATS or v in ("", None))) or (k != "force" and type(v) is bool)  # noqa: E731
            raison = d["acteur"] + ":" + ",".join(f"{k}={ch[k]}" for k in sorted(ch) if k in REGLAGE_DEFAUT and ok(k, ch[k]))[:200]
            auditer("sas_banc_botnet_reglage", d["cle"], raison)
            n += 1
        try:
            p.unlink()
        except OSError:
            pass
    return n
