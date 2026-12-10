# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Modèles de victimes (TOML) : chargement et validation par liste blanche (ref #4637)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

TYPES = ("camera", "routeur", "nas", "box", "tv")
SOCLES = ("lxc-firmware", "kvm", "imite")
ARCHS = ("arm", "aarch64", "mips", "mipsel")
RACINE_IMAGES = PurePosixPath("/data/devicelab/images")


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


def _liste_blanche(d: dict, cle: str, permis: tuple[str, ...]) -> str:
    v = d.get(cle)
    if v not in permis:
        raise ValueError(f"{cle} invalide : {v!r} (permis : {', '.join(permis)})")
    return v


def _verifier_image(chemin: object) -> str:
    if not isinstance(chemin, str) or not chemin.startswith("/"):
        raise ValueError(f"image invalide : {chemin!r}")
    p = PurePosixPath(chemin)
    if ".." in chemin.split("/") or RACINE_IMAGES not in p.parents:
        raise ValueError(f"image hors de {RACINE_IMAGES} : {chemin!r}")
    return chemin


def verifier_modele(d: dict) -> Modele:
    """Valide un dictionnaire (une table TOML) et rend un Modele ; ValueError sinon."""
    nom = d.get("nom")
    if not isinstance(nom, str) or not nom or "/" in nom or ".." in nom:
        raise ValueError(f"nom invalide : {nom!r}")
    services = d.get("services")
    if (not isinstance(services, list) or not services
            or any(type(p) is not int or not 1 <= p <= 65535 for p in services)):
        raise ValueError(f"services invalides : {services!r}")
    versions = d.get("versions", [])
    if not isinstance(versions, list) or any(not isinstance(v, str) for v in versions):
        raise ValueError(f"versions invalides : {versions!r}")
    duree = d.get("duree", 300)
    if type(duree) is not int or duree <= 0:
        raise ValueError(f"duree invalide : {duree!r}")
    return Modele(
        nom=nom,
        type=_liste_blanche(d, "type", TYPES),
        socle=_liste_blanche(d, "socle", SOCLES),
        arch=_liste_blanche(d, "arch", ARCHS),
        image=_verifier_image(d.get("image")),
        services=list(services),
        emoji=str(d.get("emoji", "")),
        versions=list(versions),
        memoire_max=str(d.get("memoire_max", "256M")),
        duree=duree,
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
