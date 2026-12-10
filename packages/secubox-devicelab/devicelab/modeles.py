# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Modèles de victimes (TOML) : chargement et validation par liste blanche (ref #4637)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable

TYPES = ("camera", "routeur", "nas", "box", "tv")
SOCLES = ("lxc-firmware", "kvm", "imite")
ARCHS = ("arm", "aarch64", "mips", "mipsel")
RACINE_IMAGES = PurePosixPath("/data/devicelab/images")
RE_NOM = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
RE_IMAGE = re.compile(r"[A-Za-z0-9._/-]+")
RE_MEMOIRE = re.compile(r"([1-9][0-9]*)([MG])")
MEMOIRE_PLAFOND_MO = 1024  # 1 Go par victime (gk6 : 8 Go dont 5 occupés, 3 victimes au plus)
DUREE_PLAFOND = 300  # aligné sur RuntimeMaxSec du clone
PRIORITE_MAX = 100
RE_SERVICE = re.compile(r"[a-z][a-z0-9-]{0,15}")
# Front multi-service (#4650) : liste BLANCHE des ports IoT captables (RTSP, TR-069/CWMP). Miroir exact de la constante
# `PORTS_IOT` de secubox-sas-telnet.nft (test d'égalité) ; tout autre port (22/23 du sas, 80/443 HAProxy,
# 25, 53…) ne peut jamais être armé.
PORTS_FRONT_IOT = frozenset({554, 7547})
PONT_DEVLAB = "br-devlab"
AUDIT = "/var/log/secubox/audit.log"


@dataclass(frozen=True)
class Modele:
    nom: str
    type: str
    socle: str
    arch: str
    image: str
    services: list[int]
    emoji: str = ""
    versions: list[str] = field(default_factory=list)
    memoire_max: str = "256M"
    duree: int = 300
    identifiants: list[str] = field(default_factory=list)  # « utilisateur:mot_de_passe » par défaut du matériel (public)
    priorite: int = 0  # front multi-service : un port réclamé par plusieurs modèles va au plus prioritaire


@dataclass(frozen=True)
class PortExpose:
    port: int
    service: str
    modele: str
    direct: bool = False  # False = OBSERVATION : rien n'est routé en direct, la session est rejouée hors ligne


def _liste_blanche(d: dict, cle: str, permis: tuple[str, ...]) -> str:
    v = d.get(cle)
    if v not in permis:
        raise ValueError(f"{cle} invalide : {v!r} (permis : {', '.join(permis)})")
    return v


def _verifier_image(chemin: object) -> str:
    if not isinstance(chemin, str) or not RE_IMAGE.fullmatch(chemin) or not chemin.startswith("/"):
        raise ValueError(f"image invalide : {chemin!r}")
    p = PurePosixPath(chemin)
    if ".." in chemin.split("/") or RACINE_IMAGES not in p.parents:
        raise ValueError(f"image hors de {RACINE_IMAGES} : {chemin!r}")
    return chemin


def _verifier_memoire(v: object) -> str:
    m = RE_MEMOIRE.fullmatch(v) if isinstance(v, str) else None
    if not m or int(m[1]) * (1024 if m[2] == "G" else 1) > MEMOIRE_PLAFOND_MO:
        raise ValueError(f"memoire_max invalide : {v!r} (format 256M, plafond 1G)")
    return v


def verifier_modele(d: dict) -> Modele:
    """Valide un dictionnaire (une table TOML) et rend un Modele ; ValueError sinon."""
    nom = d.get("nom")
    if not isinstance(nom, str) or not RE_NOM.fullmatch(nom):
        raise ValueError(f"nom invalide : {nom!r}")
    services = d.get("services")
    if (not isinstance(services, list) or not services
            or any(type(p) is not int or not 1 <= p <= 65535 for p in services)):
        raise ValueError(f"services invalides : {services!r}")
    versions = d.get("versions", [])
    if not isinstance(versions, list) or any(not isinstance(v, str) for v in versions):
        raise ValueError(f"versions invalides : {versions!r}")
    duree = d.get("duree", 300)
    if type(duree) is not int or not 1 <= duree <= DUREE_PLAFOND:
        raise ValueError(f"duree invalide : {duree!r}")
    ident = d.get("identifiants", [])
    if (not isinstance(ident, list) or len(ident) > 32
            or any(not isinstance(i, str) or ":" not in i or len(i) > 128 or not i.isprintable() for i in ident)):
        raise ValueError(f"identifiants invalides : {ident!r}")
    priorite = d.get("priorite", 0)
    if type(priorite) is not int or not 0 <= priorite <= PRIORITE_MAX:
        raise ValueError(f"priorite invalide : {priorite!r} (0 à {PRIORITE_MAX})")
    return Modele(
        nom=nom,
        type=_liste_blanche(d, "type", TYPES),
        socle=_liste_blanche(d, "socle", SOCLES),
        arch=_liste_blanche(d, "arch", ARCHS),
        image=_verifier_image(d.get("image")),
        services=list(services),
        emoji=str(d.get("emoji", "")),
        versions=list(versions),
        memoire_max=_verifier_memoire(d.get("memoire_max", "256M")),
        duree=duree,
        identifiants=list(ident),
        priorite=priorite,
    )


def charger(repertoire: Path) -> dict[str, Modele]:
    """Lit tous les *.toml du répertoire ; le nom du modèle doit être celui du fichier."""
    out: dict[str, Modele] = {}
    for f in sorted(Path(repertoire).glob("*.toml")):
        with f.open("rb") as fh:
            m = verifier_modele(tomllib.load(fh))
        if m.nom != f.stem:
            raise ValueError(f"{f.name} : nom {m.nom!r} différent du fichier")
        out[m.nom] = m
    return out


def modele_pour_port(modeles: dict, port: int) -> Modele | None:
    """Modèle d'émulateur qui sert le port attaqué (champ `services`) ; plusieurs ⇒ plus haute `priorite`, égalité
    tranchée par l'ordre des noms ; aucun ⇒ None (le sas garde son comportement de leurre)."""
    candidats = [m for m in modeles.values() if port in m.services]
    if not candidats:
        return None
    return min(candidats, key=lambda m: (-m.priorite, m.nom))


def charger_exposition(fichier: Path, modeles: dict) -> dict[int, PortExpose]:
    """Lit exposition.toml (`[ports.<n>]` : service, modele, direct). `direct` absent = False (OBSERVATION) ; le
    passage au direct est un geste audité, port par port, jamais une valeur livrée. ValueError sinon."""
    with Path(fichier).open("rb") as fh:
        d = tomllib.load(fh)
    ports = d.get("ports", {})
    if not isinstance(ports, dict):
        raise ValueError("ports invalide")
    out: dict[int, PortExpose] = {}
    for cle, e in ports.items():
        if not cle.isdigit() or not 1 <= int(cle) <= 65535 or not isinstance(e, dict):
            raise ValueError(f"port invalide : {cle!r}")
        port = int(cle)
        if port not in PORTS_FRONT_IOT:
            raise ValueError(f"port {port} hors de la liste blanche IoT {sorted(PORTS_FRONT_IOT)}")
        service, nom, direct = e.get("service"), e.get("modele"), e.get("direct", False)
        if not isinstance(service, str) or not RE_SERVICE.fullmatch(service):
            raise ValueError(f"service invalide : {service!r}")
        if type(direct) is not bool:
            raise ValueError(f"direct invalide : {direct!r}")
        m = modeles.get(nom) if isinstance(nom, str) else None
        if m is None or port not in m.services:
            raise ValueError(f"modele {nom!r} absent ou ne déclarant pas le port {port}")
        out[port] = PortExpose(port=port, service=service, modele=nom, direct=direct)
    return out


def _executer(argv: list[str]) -> int:
    return subprocess.run(argv, capture_output=True, timeout=30,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).returncode


def garde_front_meme_boite(audit: Path | str = AUDIT, executer: Callable[[list[str]], int] = _executer) -> bool:
    """Préalable OBLIGATOIRE à tout remplissage de `ports_devlab` (sas) ou `entree_emulateurs` (DeviceLab) : le pont
    br-devlab ET la table `inet secubox_devicelab` existent sur CETTE box (la DNAT du sas ne joint pas une autre
    box). Sinon une ligne d'audit `devicelab_refus front_hors_boite` et False."""
    pont = executer(["ip", "link", "show", "dev", PONT_DEVLAB]) == 0
    table = executer(["nft", "list", "table", "inet", "secubox_devicelab"]) == 0
    if pont and table:
        return True
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "module": "devicelab", "event": "devicelab_refus",
          "raison": "front_hors_boite", "pont": pont, "table": table}
    os.makedirs(os.path.dirname(str(audit)) or ".", exist_ok=True)
    with open(audit, "a") as f:
        f.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")
    return False
