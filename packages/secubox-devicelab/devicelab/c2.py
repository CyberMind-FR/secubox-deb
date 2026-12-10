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
