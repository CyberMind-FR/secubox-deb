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
    return out


def ecrire_reglage(run: Path, reponse: str, script: str | None = None, relais: dict | None = None) -> None:
    """Écrit `<run>/c2.json` (0640, atomique). `script` : chemin relatif d'un scénario sous l'état du puits."""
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
# flux.jsonl : `t` = time.Now() de l'hôte (RFC 3339 UTC) à la FIN du flux. Même horloge murale (le LXC partage le
# noyau de l'hôte) : tout est ramené en secondes epoch. Contrôle : un `debut` hors de [trace - 1 h, trace + 1 h] veut
# dire deux horloges (ou deux passages) différentes : None, jamais deviné.
# Ordre : `noter("envoye")` est appelé APRÈS l'écriture vers la victime ; un effet peut donc précéder l'horodatage du
# segment de quelques ms : tolérance TOLERANCE_ORDRE (0,25 s), pas plus.
COMPORTEMENTS = ("balayage", "propagation", "attaque", "telechargement")
TOLERANCE_ORDRE = 0.25
ALIGNEMENT_MAX = 3600.0
PORTS_PROPAGATION = (22, 23, 2323)
PROTOS_TELECHARGEMENT = ("http", "https", "ftp", "tftp")  # proto L7 posé par le puits (relais.go, ftp.go, tftp.go)
_T_HOTE = re.compile(r"^\s*(\d+)\s+(\d{1,12}\.\d{6})\s+(.*)$")
_APPEL = re.compile(r"^([a-z_0-9]+)\((.*)$")
_REPRIS = re.compile(r"^<\.\.\. ([a-z_0-9]+) resumed>(.*)$")
_INACHEVE = "<unfinished ...>"
_RESULTAT = re.compile(r"\)\s*=\s*(-?\d+)")
_INET4 = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([0-9.]+)"\)')  # = sas_banc.traces._CONNECT4
_FORKS = {"fork", "vfork", "clone", "clone3"}
_NOM_ECHANGE = re.compile(r"(?:^|/)\d+-([0-9.]+)_(\d+)\.echange\.json$")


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


def _lire_strace(texte: str) -> tuple[list[dict], dict[int, int]] | None:
    """Appels horodatés (n° de ligne 1-based, pid, ts, appel, reste) et arbre parent ; None si aucune ligne -ttt."""
    appels: list[dict] = []
    parent: dict[int, int] = {}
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
            corps = debut + r.group(2)
            n, ts = n0, ts0  # l'appel date de son entrée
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
            parent[rv] = pid
        appels.append({"ligne": n, "pid": pid, "ts": ts, "appel": appel, "reste": reste})
    return (appels, parent) if appels else None


def _descend(pid: int, ancetre: int, parent: dict[int, int]) -> bool:
    vus = set()
    while pid not in vus:
        if pid == ancetre:
            return True
        vus.add(pid)
        if pid not in parent:
            return False
        pid = parent[pid]
    return False


def _cible(a: dict) -> tuple[str, int] | None:
    if a["appel"] not in ("connect", "sendto"):
        return None
    m = _INET4.search(a["reste"])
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


def ordre_attaque(echanges: list | None, strace: str | None, flux: list | None, fenetre: float = 60,
                  seuil_balayage: int = 8) -> list | None:
    """Ordres d'attaque prouvés : segment ⬇️ du canal C2 → connect/sendto d'un pid descendant du porteur de la socket C2
    (ou lui-même), dans `fenetre` s, vers une destination ou un port jamais vus dans le flux avant le segment → ligne
    flux.jsonl correspondante (même dest, port). Un élément par segment ayant au moins un effet prouvé.
    None (jamais [] ni deviné) : strace absent ou sans horodatage, flux illisible, horloges non alignées, ou socket C2
    introuvable dans la trace alors que des segments ⬇️ existent."""
    if not isinstance(strace, str) or not isinstance(flux, list):
        return None
    lu = _lire_strace(strace)
    if lu is None:
        return None
    appels, parent = lu
    t_min, t_max = min(a["ts"] for a in appels), max(a["ts"] for a in appels)
    lignes_flux = []
    for i, f in enumerate(flux):
        if isinstance(f, dict):
            t = _ts_iso(f.get("t"))
            port = f.get("port")
            if t is not None and isinstance(f.get("dest"), str) and isinstance(port, int) and not isinstance(port, bool):
                lignes_flux.append((i, t, f))
    out: list[dict] = []
    porteur_vu = False
    a_segments = False
    for ech in echanges if isinstance(echanges, list) else []:
        if not isinstance(ech, dict):
            continue
        fichier = str(ech.get("fichier") or "")
        debut = _ts_iso(ech.get("debut"))
        segs = ech.get("segments") if isinstance(ech.get("segments"), list) else []
        descendants = [(k, s) for k, s in enumerate(segs) if isinstance(s, dict) and s.get("sens") == "envoye"
                       and isinstance(s.get("t_ms"), int) and not isinstance(s.get("t_ms"), bool)]
        if not descendants:
            continue
        a_segments = True
        if debut is None or not t_min - ALIGNEMENT_MAX <= debut <= t_max + ALIGNEMENT_MAX:
            return None
        # destination d'origine du canal : ligne flux qui cite cet échange, sinon le nom du fichier
        c2dest = next(((f["dest"], f["port"]) for _, _, f in lignes_flux if fichier and f.get("echange") == fichier),
                      None)
        if c2dest is None:
            m = _NOM_ECHANGE.search(fichier)
            c2dest = (m.group(1), int(m.group(2))) if m else None
        if c2dest is None:
            continue
        for j, (k, seg) in enumerate(descendants):
            ts_seg = debut + seg["t_ms"] / 1000.0
            # un effet appartient au DERNIER segment ⬇️ qui le précède, jamais à deux
            fin = ts_seg + fenetre
            if j + 1 < len(descendants):
                fin = min(fin, debut + descendants[j + 1][1]["t_ms"] / 1000.0 - TOLERANCE_ORDRE)
            porteurs = [a for a in appels if a["appel"] == "connect" and _cible(a) == c2dest
                        and a["ts"] <= ts_seg]
            if not porteurs:
                continue
            porteur_vu = True
            porteur = porteurs[-1]
            vus_d = {f["dest"] for _, t, f in lignes_flux if t < ts_seg}
            vus_p = {f["port"] for _, t, f in lignes_flux if t < ts_seg}
            effets, utilises = [], set()
            for a in appels:
                cible = _cible(a)
                if cible is None or cible == c2dest or not ts_seg - TOLERANCE_ORDRE <= a["ts"] <= fin:
                    continue
                if not _descend(a["pid"], porteur["pid"], parent):
                    continue
                if cible[0] in vus_d and cible[1] in vus_p:
                    continue
                trouve = next(((i, f) for i, t, f in lignes_flux if (f["dest"], f["port"]) == cible
                               and a["ts"] - TOLERANCE_ORDRE <= t <= a["ts"] + fenetre), None)
                if trouve is None:
                    continue
                effets.append({"ligne": a["ligne"], "dest": cible[0], "port": cible[1], "flux": trouve[1],
                               "i_flux": trouve[0]})
                utilises.add(trouve[0])
            if effets:
                out.append({"segment": {"echange": fichier, "index": k, "t_ms": seg["t_ms"]}, "ts": ts_seg,
                            "comportement": _classer(effets, seuil_balayage),
                            "preuves": {"pid_c2": porteur["pid"], "ligne_c2": porteur["ligne"],
                                        "strace": [e["ligne"] for e in effets], "flux": sorted(utilises)}})
    if a_segments and not porteur_vu:
        return None
    return out
