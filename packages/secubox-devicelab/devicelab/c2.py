#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Réglage `c2.json` du puits et mesure des octets sortis du laboratoire DeviceLab (#4650).

`c2.json` est un RÉGLAGE écrit par le service non privilégié dans son propre répertoire d'exécution, jamais une
autorisation : `relais.actif = true` n'ouvre RIEN à lui seul. La vraie barrière de ce qui sort du laboratoire est
double et hors de portée de ce module : l'ensemble nft `c2_canal` (rempli par le ctl root) ET le fichier
d'autorisation root `/run/secubox-devicelab-c2/c2-autorise-<ID>.json`. Le puits ne sort de toute façon que par le
SOCKS Tor local, jamais en clair.

Écriture atomique : temporaire dans le même répertoire (O_EXCL, O_NOFOLLOW), fsync, chmod 0640, os.replace ; un
lien à la cible est remplacé, jamais suivi. Mesure : un compteur illisible donne `None`, jamais 0.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path

from sas_banc.traces import _CONNECT4

from .clone import ErreurDevicelab, ctl as _ctl

REPONSES = ("rien", "echo", "ligne", "script")  # modes du puits (internal/puits/conversation.go, script.go)
FICHIER = "c2.json"
ECART_MAX = 0.10
BORNES = {"duree_max": 600, "octets_max": 1 << 20}  # RelaisDureeMax / RelaisOctetsMax du puits : au-delà il ramène au défaut
_DEST = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([1-9][0-9]{0,4})")
_SOCKS = re.compile(r"(127\.0\.0\.1):([1-9][0-9]{0,4})")  # boucle locale seulement
_REFUSEES = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/3")]
_SCRIPT = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")


# C2 émulé (mode 3) : seules cibles qu'un administrateur peut donner à une commande émulée. L'effet atterrit de toute
# façon au puits ; le rapport ne doit jamais montrer une cible réelle choisie par nous.
CIBLES_EMULEES = tuple(ipaddress.IPv4Network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.102.0.0/24"))


def cible_autorisee(arg: str) -> bool:
    """Vrai seulement pour une adresse IPv4 littérale (forme canonique, sans zéro de tête ni espace) dans les plages
    de documentation (RFC 5737) ou dans le pont br-devlab 10.102.0.0/24. Nom, IPv6, réseau, autre : faux."""
    if not isinstance(arg, str) or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", arg):
        return False
    try:
        ip = ipaddress.IPv4Address(arg)
    except ValueError:
        return False
    return str(ip) == arg and any(ip in n for n in CIBLES_EMULEES)


def _relais_ok(r: object) -> dict:
    if not isinstance(r, dict):
        raise ErreurDevicelab("relais_invalide")
    out = {"actif": r.get("actif") is True}
    if not out["actif"]:
        return out
    dest, socks = r.get("destination"), r.get("socks")
    md = _DEST.fullmatch(dest) if isinstance(dest, str) else None
    ms = _SOCKS.fullmatch(socks) if isinstance(socks, str) else None
    if not md or not ms or int(md.group(2)) > 65535 or int(ms.group(2)) > 65535:
        raise ErreurDevicelab("relais_invalide")
    try:
        ip = ipaddress.IPv4Address(md.group(1))
    except ValueError:
        raise ErreurDevicelab("relais_invalide") from None
    if any(ip in r for r in _REFUSEES):  # mêmes refus que dest_ok du ctl (qui reste la barrière)
        raise ErreurDevicelab("relais_invalide")
    out.update(destination=dest, socks=socks)
    for cle in ("duree_max", "octets_max"):
        v = r.get(cle)
        if v is not None:
            if not isinstance(v, int) or isinstance(v, bool) or not 0 < v <= BORNES[cle]:
                raise ErreurDevicelab("relais_invalide")
            out[cle] = v
    v = r.get("connexions")  # 2 = LA reconnexion d'après redémarrage (#4650, capture vivante) ; jamais plus
    if v is not None:
        if type(v) is not int or v not in (1, 2):
            raise ErreurDevicelab("relais_invalide")
        out["connexions"] = v
    return out


def ecrire_reglage(run: Path, reponse: str, script: str | None = None, relais: dict | None = None,
                   canal_tenu: bool = False) -> None:
    """Écrit `<run>/c2.json` (0640, atomique). `script` : chemin relatif d'un scénario sous l'état du puits.
    `canal_tenu` (mode 3, C2 émulé) : le puits tient la connexion du canal (borne de vie du clone) et relève
    l'injection émulée — seulement avec une autorisation root du passage, jamais avec un relais."""
    if reponse not in REPONSES:
        raise ErreurDevicelab("reponse_invalide")
    reglage: dict = {"reponse": reponse}
    if reponse == "script":
        if not script or not _SCRIPT.fullmatch(script) or any(p in ("", ".", "..") for p in script.split("/")):
            raise ErreurDevicelab("script_invalide")
        reglage["script"] = script
    elif script is not None:
        raise ErreurDevicelab("script_invalide")
    if relais is not None:
        reglage["relais"] = _relais_ok(relais)
    if canal_tenu is True:
        if relais is not None:
            raise ErreurDevicelab("canal_tenu_avec_relais")
        reglage["canal_tenu"] = True
    run = Path(run)
    cible = run / FICHIER
    tmp = run / f".{FICHIER}.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(reglage) + "\n")
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), 0o640)
        os.replace(tmp, cible)  # remplace un éventuel lien, ne le suit pas
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _octets(d: dict, nom: str, cle: str = "octets") -> int | None:
    v = d.get(nom)
    v = v.get(cle) if isinstance(v, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def mesurer_octets(ctl=_ctl, octets_puits: int | None = None) -> dict:
    """Octets sortis du laboratoire d'après les compteurs nft (verbe ctl `compteurs`).

    octets_sortis = devlab_forward_sortant + devlab_hors_pont : la FUITE, attendue 0. `fuite` (bool) est une ALARME :
    vrai dès que octets_sortis > 0. `octets_tor_c2` (Tor, relais autorisé) est séparé et jamais additionné.
    Compteur illisible : None (jamais 0), donc `fuite` False (inconnu, pas « sain » : lire octets_sortis).
    `ecart` : l'échange relayé compté par le puits (`octets_puits`) s'écarte de plus de 10 % de `octets_tor_c2`
    (|puits - tor| > 10 % de max(puits, tor)) ; faux si l'une des deux valeurs est inconnue."""
    try:
        p = ctl("compteurs", delai=15)
        d = json.loads(p.stdout) if p.returncode == 0 else None
    except (ErreurDevicelab, OSError, ValueError, TypeError, AttributeError):
        d = None
    if not isinstance(d, dict):
        return {"octets_sortis": None, "octets_tor_c2": None, "ecart": False, "fuite": False}
    fwd, hors = _octets(d, "devlab_forward_sortant"), _octets(d, "devlab_hors_pont")
    sortis = fwd + hors if fwd is not None and hors is not None else None
    tor = _octets(d, "devlab_tor_c2")
    ecart = False
    if tor is not None and octets_puits is not None:
        ecart = abs(octets_puits - tor) > ECART_MAX * max(octets_puits, tor)
    return {"octets_sortis": sortis, "octets_tor_c2": tor, "ecart": ecart, "fuite": sortis is not None and sortis > 0}


# --- Corrélation `ordre_attaque` (tâche 6) ---------------------------------------------------------------------------
# Horloges : strace -ttt (strace-hote.txt, ctl `tracer` sur l'HÔTE) = CLOCK_REALTIME de l'hôte, secondes epoch ;
# echange.json : `debut` = time.Now() de l'hôte (puits, RFC 3339 UTC) + `t_ms` (écoulé monotone depuis debut) ;
# flux.jsonl : `t` = time.Now() de l'hôte (RFC 3339 UTC) à la FIN du flux — le puits n'écrit ni début ni durée
# (internal/puits/puits.go, Ligne) : la preuve 3 se fait donc sur la fin. Même horloge murale (le LXC partage le
# noyau de l'hôte) : tout est ramené en secondes epoch. Contrôle : `debut` et dernier segment ⬇️ hors de
# [trace - ALIGNEMENT_MAX, trace + ALIGNEMENT_MAX] = deux horloges (ou deux passages) différentes : None.
# Ordre : `noter("envoye")` est appelé APRÈS l'écriture vers la victime ; un effet peut donc précéder l'horodatage du
# segment de quelques ms (horodatage au ms, pris juste après l'écriture) : tolérance TOLERANCE_ORDRE (0,05 s), pas plus.
# Précision avant rappel : dans le doute, aucun ordre.
COMPORTEMENTS = ("balayage", "propagation", "attaque", "telechargement")
TOLERANCE_ORDRE = 0.05
ALIGNEMENT_MAX = 300.0
PORTS_PROPAGATION = (22, 23, 2323)
PROTOS_TELECHARGEMENT = ("http", "https", "ftp", "tftp")  # proto L7 posé par le puits (relais.go, ftp.go, tftp.go)
_T_HOTE = re.compile(r"^\s*(\d+)\s+(\d{1,12}\.\d{6})\s+(.*)$")
_APPEL = re.compile(r"^([a-z_0-9]+)\((.*)$")
_REPRIS = re.compile(r"^<\.\.\. ([a-z_0-9]+) resumed>(.*)$")
_INACHEVE = "<unfinished ...>"
_RESULTAT = re.compile(r"\)\s*=\s*(-?\d+)")
_FORKS = {"fork", "vfork", "clone", "clone3"}
_NOM_ECHANGE = re.compile(r"(?:^|/)\d+-([0-9.]+)_(\d+)\.echange\.json$")
_MOINS_INFINI = float("-inf")
TRACE_MAX = 16 << 20  # = passage.MAX_STRACE (plafond du drainer de strace-hote.txt)
ORIGINES = ("relais", "script", "emule", "puits")  # Segment.Origine du puits (internal/puits/conversation.go)
ORIGINES_C2 = ("relais", "script", "emule")  # seules origines qui peuvent porter un ordre


def _ts_iso(v: object) -> float | None:
    if not isinstance(v, str) or not v:
        return None
    from datetime import datetime
    s = v.strip().replace("Z", "+00:00")
    m = re.fullmatch(r"(.*T\d\d:\d\d:\d\d)(\.\d+)?([+-]\d\d:\d\d)", s)
    if not m:
        return None
    try:  # Go RFC3339Nano : jusqu'à 9 décimales, Python n'en lit que 6
        base = datetime.fromisoformat(m.group(1) + m.group(3)).timestamp()
    except ValueError:
        return None
    return base + (float("0" + m.group(2)) if m.group(2) else 0.0)


class _Trace:
    """Appels horodatés, naissances (fork → enfant, datées : réutilisation de pid) et fins (exit_group)."""

    def __init__(self, texte: str):
        self.appels: list[dict] = []
        self.naissances: dict[int, list[tuple[float, int]]] = {}  # pid -> [(ts, parent)] triés
        self.fins: dict[int, list[float]] = {}
        attente: dict[int, tuple[int, float, str]] = {}
        for n, brute in enumerate(texte.splitlines(), 1):
            m = _T_HOTE.match(brute)
            if not m:
                continue
            pid, ts, corps = int(m.group(1)), float(m.group(2)), m.group(3).rstrip()
            r = _REPRIS.match(corps)
            if r:
                if pid not in attente:
                    continue
                n0, ts0, debut = attente.pop(pid)
                corps, n, ts = debut + r.group(2), n0, ts0  # l'appel date de son entrée
            elif corps.endswith(_INACHEVE):
                attente[pid] = (n, ts, corps[:-len(_INACHEVE)].rstrip())
                continue
            a = _APPEL.match(corps)
            if not a:
                continue
            appel, reste = a.group(1), a.group(2)
            res = _RESULTAT.search(reste)
            rv = int(res.group(1)) if res else None
            if appel in _FORKS and rv is not None and rv > 0:
                self.naissances.setdefault(rv, []).append((ts, pid))
            elif appel == "exit_group":
                self.fins.setdefault(pid, []).append(ts)
            self.appels.append({"ligne": n, "pid": pid, "ts": ts, "appel": appel, "reste": reste})
        for v in self.naissances.values():
            v.sort()

    def naissance(self, pid: int, t: float) -> tuple[float, int | None]:
        """Incarnation de `pid` à l'instant t : (date de naissance, parent) ; (-inf, None) si née hors trace."""
        dern = (_MOINS_INFINI, None)
        for ts, par in self.naissances.get(pid, ()):
            if ts <= t:
                dern = (ts, par)
        return dern

    def descend(self, pid: int, t: float, ancetre: int, nais_ancetre: float) -> bool:
        """`pid` (vivant à t) est l'incarnation `nais_ancetre` d'`ancetre` ou l'un de ses descendants."""
        for _ in range(4096):
            nais, par = self.naissance(pid, t)
            if pid == ancetre:
                return nais == nais_ancetre
            if par is None:
                return False
            pid, t = par, nais
        return False

    def mort_avant(self, pid: int, nais: float, t: float) -> bool:
        return any(nais <= f < t for f in self.fins.get(pid, ()))


def _cible(a: dict) -> tuple[str, int] | None:
    if a["appel"] not in ("connect", "sendto"):
        return None
    m = _CONNECT4.search(a["reste"])
    return (m.group(2), int(m.group(1))) if m else None


def _classer(effets: list[dict], seuil_balayage: int) -> str:
    par_port: dict[int, set] = {}
    for e in effets:
        par_port.setdefault(e["port"], set()).add(e["dest"])
    if any(len(d) >= seuil_balayage for d in par_port.values()):
        return "balayage"
    if any(str(e["flux"].get("proto")) in PROTOS_TELECHARGEMENT for e in effets):
        return "telechargement"
    if any(e["port"] in PORTS_PROPAGATION and (e["flux"].get("octets") or 0) > 0 for e in effets):
        return "propagation"  # session ouverte sur 22/23 ET octets envoyés (tentative d'authentification)
    return "attaque"


class _Indecidable(Exception):
    pass


def _porteur(tr: _Trace, c2dest: tuple, ts_seg: float) -> tuple[int, float, int] | None:
    """(pid, naissance, ligne) du processus qui tient la socket C2 au segment : dernier `connect` vers le C2 avant le
    segment dont l'incarnation n'est pas terminée. _Indecidable si ce porteur est l'init tracé (né hors trace) ou un
    ancêtre de tous les autres processus nés dans la trace (shell d'amorçage) : la descendance ne prouverait rien."""
    for a in reversed([a for a in tr.appels if a["appel"] == "connect" and _cible(a) == c2dest
                       and a["ts"] <= ts_seg]):
        nais, _ = tr.naissance(a["pid"], a["ts"])
        if tr.mort_avant(a["pid"], nais, ts_seg):
            continue
        if nais == _MOINS_INFINI:
            raise _Indecidable
        autres = [(p, v[-1][0]) for p, v in tr.naissances.items() if p != a["pid"]]
        if autres and all(tr.descend(p, t, a["pid"], nais) for p, t in autres):
            raise _Indecidable
        return a["pid"], nais, a["ligne"]
    return None


def trace_tronquee(strace: str | bytes | None) -> bool:
    """Vrai si la trace a atteint le plafond d'écriture du drainer (passage.MAX_STRACE = TRACE_MAX) : la suite est
    perdue. Le drainer n'écrit pas de marque ; seule la taille le dit."""
    if isinstance(strace, str):
        strace = strace.encode("utf-8", "replace")
    return isinstance(strace, bytes) and len(strace) >= TRACE_MAX


def ordre_attaque(echanges: list | None, strace: str | None, flux: list | None, fenetre: float = 60,
                  seuil_balayage: int = 8, tronquee: bool = False) -> list | None:
    """Ordres d'attaque prouvés : segment ⬇️ venu d'un VRAI C2 (`origine` relais, script ou emule ; jamais une réponse
    toute faite du puits) → connect/sendto d'un pid descendant du porteur de la socket C2 (ou lui-même), dans
    `fenetre` s et avant le segment ⬇️ suivant (tous échanges, toutes origines), vers un couple (destination, port)
    jamais vu avant l'instant du segment (ni tracé ni dans le flux), sans activité de même forme de la même branche
    avant le segment → ligne flux.jsonl correspondante (même dest, port), non déjà utilisée. Chaque ligne strace et
    chaque ligne flux ne nourrit qu'un ordre. Un élément par segment ayant au moins un effet prouvé.
    `echanges` : dicts .echange.json avec la clé `fichier` (chemin relatif au passage, = `echange` de flux.jsonl)
    posée par l'appelant ; sans elle la destination du canal est tirée du nom, sinon l'échange est ignoré.
    `tronquee` (ou trace au plafond TRACE_MAX) : un segment après la dernière ligne tracée n'est pas attribuable ; le
    rapport écrit `trace_tronquee` à côté de `ordre_attaque` (voir trace_tronquee()).
    None (jamais [] ni deviné) : strace absent ou sans horodatage, flux illisible, horloges non alignées, porteur
    racine/shell ancêtre de tout, socket C2 introuvable alors que des segments ⬇️ existent, segment ⬇️ sans
    `origine` (capture antérieure : attribution inconnaissable), ou segment crédité non jugé (règle de branche, après
    la fin de la trace) sans aucun ordre prouvé."""
    if not isinstance(strace, str) or not isinstance(flux, list):
        return None
    tronquee = tronquee or trace_tronquee(strace)
    tr = _Trace(strace)
    if not tr.appels:
        return None
    t_min, t_max = min(a["ts"] for a in tr.appels), max(a["ts"] for a in tr.appels)
    lignes_flux = []
    for i, f in enumerate(flux):
        if isinstance(f, dict):
            t = _ts_iso(f.get("t"))
            port = f.get("port")
            if t is not None and isinstance(f.get("dest"), str) and type(port) is int:
                lignes_flux.append((i, t, f))
    # tous les segments ⬇️ de tous les échanges, avec la destination d'origine de leur canal
    segments = []
    for ech in echanges if isinstance(echanges, list) else []:
        if not isinstance(ech, dict):
            continue
        fichier = str(ech.get("fichier") or "")
        segs = ech.get("segments") if isinstance(ech.get("segments"), list) else []
        bas = [(k, s) for k, s in enumerate(segs) if isinstance(s, dict) and s.get("sens") == "envoye"
               and type(s.get("t_ms")) is int and s["t_ms"] >= 0]
        if not bas:
            continue
        debut = _ts_iso(ech.get("debut"))
        if debut is None or any(s.get("origine") not in ORIGINES for _, s in bas):
            return None
        c2dest = next(((f["dest"], f["port"]) for _, _, f in lignes_flux if fichier and f.get("echange") == fichier),
                      None)
        if c2dest is None:
            m = _NOM_ECHANGE.search(fichier)
            c2dest = (m.group(1), int(m.group(2))) if m else None
        for k, s in bas:
            ts = debut + s["t_ms"] / 1000.0
            # alignement jugé sur les segments de la portée de la trace ; après sa fin, une troncature l'explique
            if ts < t_min - ALIGNEMENT_MAX or (ts > t_max + ALIGNEMENT_MAX and not tronquee):
                return None
            segments.append({"ts": ts, "fichier": fichier, "index": k, "t_ms": s["t_ms"], "c2dest": c2dest,
                             "credite": s["origine"] in ORIGINES_C2})
    if not segments:
        return []
    segments.sort(key=lambda x: x["ts"])
    c2dests = {s["c2dest"] for s in segments if s["c2dest"]}
    out: list[dict] = []
    porteur_vu = indecis = False
    lignes_prises: set[int] = set()
    flux_pris: set[int] = set()
    for j, seg in enumerate(segments):
        if seg["c2dest"] is None or not seg["credite"]:
            continue
        ts_seg = seg["ts"]
        if ts_seg > t_max:  # après la dernière ligne tracée : rien n'est observable
            indecis = True
            continue
        try:
            porteur = _porteur(tr, seg["c2dest"], ts_seg)
        except _Indecidable:
            return None
        if porteur is None:
            continue
        porteur_vu = True
        ppid, pnais, pligne = porteur
        # intervalle semi-ouvert [ts - tol, suivant - tol) : un effet n'appartient qu'au dernier segment ⬇️ le précédant
        fin = ts_seg + fenetre
        if j + 1 < len(segments):
            fin = min(fin, segments[j + 1]["ts"] - TOLERANCE_ORDRE)
        avant = ts_seg - TOLERANCE_ORDRE
        # « vu » : tout ce qui précède l'instant du segment lui-même (la tolérance ne sert qu'à rattacher l'effet)
        vus: dict[tuple, set] = {}
        ports_branche: dict[int, set] = {}
        dests_branche: set = set()
        for a in tr.appels:
            c = _cible(a)
            if a["ts"] >= ts_seg or c is None:
                continue
            vus.setdefault(c, set()).add(a["ligne"])
            if c not in c2dests and tr.descend(a["pid"], a["ts"], ppid, pnais):
                ports_branche.setdefault(c[1], set()).add(a["ligne"])
                dests_branche.add(c[0])
        vus_flux = {(f["dest"], f["port"]) for _, t, f in lignes_flux if t < ts_seg}
        if len(dests_branche) > seuil_balayage / 2:
            indecis = True
            continue
        effets = []
        ecarte = False
        for a in tr.appels:
            if a["ligne"] in lignes_prises or not avant <= a["ts"] < fin:
                continue
            cible = _cible(a)
            if cible is None or cible in c2dests or not tr.descend(a["pid"], a["ts"], ppid, pnais):
                continue
            moi = {a["ligne"]}
            if cible in vus_flux or vus.get(cible, set()) - moi:
                continue
            if ports_branche.get(cible[1], set()) - moi:
                ecarte = True  # même forme qu'une activité d'avant : non attribuable
                continue
            trouve = next(((i, f) for i, t, f in lignes_flux if i not in flux_pris and (f["dest"], f["port"]) == cible
                           and a["ts"] - TOLERANCE_ORDRE <= t <= a["ts"] + fenetre), None)
            if trouve is None:
                continue
            flux_pris.add(trouve[0])
            lignes_prises.add(a["ligne"])
            effets.append({"ligne": a["ligne"], "dest": cible[0], "port": cible[1], "flux": trouve[1],
                           "i_flux": trouve[0]})
        indecis = indecis or ecarte or (tronquee and not effets and fin > t_max)  # fenêtre coupée par la troncature
        if effets:
            out.append({"segment": {"echange": seg["fichier"], "index": seg["index"], "t_ms": seg["t_ms"]},
                        "ts": ts_seg, "comportement": _classer(effets, seuil_balayage),
                        "preuves": {"pid_c2": ppid, "ligne_c2": pligne, "strace": [e["ligne"] for e in effets],
                                    "flux": sorted(e["i_flux"] for e in effets)}})
    if out:
        return out
    if indecis or (not porteur_vu and any(s["credite"] and s["c2dest"] for s in segments)):
        return None
    return out
