# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Modèles de victimes (TOML) : chargement et validation par liste blanche (ref #4637)."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

TYPES = ("camera", "routeur", "nas", "box", "tv")
SOCLES = ("lxc-firmware", "kvm", "imite")
ARCHS = ("arm", "aarch64", "mips", "mipsel")
RACINE_IMAGES = PurePosixPath("/data/devicelab/images")
RE_NOM = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
RE_IMAGE = re.compile(r"[A-Za-z0-9._/-]+")
RE_MEMOIRE = re.compile(r"([1-9][0-9]*)([MG])")
MEMOIRE_PLAFOND_MO = 1024  # 1 Go par victime (gk6 : 8 Go dont 5 occupés, 3 victimes au plus)
DUREE_PLAFOND = 300  # aligné sur RuntimeMaxSec du clone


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
