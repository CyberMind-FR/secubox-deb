# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rapport figé d'un passage DeviceLab (`rapport.json`) et zip AES « infected » des textes (ref #4637).

- Les niveaux (`niveaux.classer`) et les compteurs sont calculés ICI, sur les données reçues, avant masquage.
- Aucune adresse IP en clair : toute chaîne qui en contient une passe par `sas_banc.analyste.masquer` (R6, réutilisé).
- `octets_sortis` : la valeur donnée par l'appelant (0, un entier, ou None = non mesuré) est gardée telle quelle ;
  absente, elle s'écrit 0 (clé du format) MAIS les niveaux sont calculés sur ce qui a été fourni : une clé absente
  ne produit jamais L0.
- Les textes (couche haute, tmpfs) ne vont jamais en clair sur disque : `sas_banc.passage._garder_textes` (zip AES).
"""
from __future__ import annotations

import json
from pathlib import Path

from sas_banc import analyste
from sas_banc.passage import _garder_textes

from . import niveaux

FORMAT = "secubox-devicelab/rapport/1"
# Clés toujours présentes (valeur par défaut = « rien observé »), dans l'ordre du rapport.
DEFAUTS = (("id", None), ("modele", None), ("version", None), ("arch", None), ("debut", None), ("fin", None),
           ("duree", None), ("erreur", None), ("clone_detruit", None), ("scenario", None), ("fichiers", list),
           ("persistance", list), ("contacts_groupes", list), ("c2", list), ("c2_groupes", list),
           ("executions", list), ("extraits", list), ("textes", list))


def _masquer(v):
    """Récursif : chaîne contenant une adresse IPv4/IPv6 → `analyste.masquer` ; le reste est inchangé."""
    if isinstance(v, str):
        return analyste.masquer(v) if analyste._IPV4.search(v) or analyste._IPV6.search(v) else v
    if isinstance(v, list):
        return [_masquer(x) for x in v]
    if isinstance(v, dict):
        return {k: _masquer(x) for k, x in v.items()}
    return v


def figer(rapport: dict) -> dict:
    """Rapport au format figé : niveaux et compteurs calculés, adresses masquées."""
    r = dict(rapport) if isinstance(rapport, dict) else {}
    evenements = niveaux.classer(r)  # sur les données fournies : octets_sortis absent ⇒ jamais L0
    out: dict = {"format": FORMAT}
    for cle, defaut in DEFAUTS:
        out[cle] = r[cle] if cle in r else (defaut() if defaut else None)
    out["niveaux"] = evenements
    out["compteurs"] = niveaux.compteurs(evenements)
    out["octets_sortis"] = r["octets_sortis"] if "octets_sortis" in r else 0
    for cle, v in r.items():  # champs propres au passage (pcap, services_lies, persistance_statut, …)
        out.setdefault(cle, v)
    return _masquer(out)


def ecrire(dossier: Path, rapport: dict) -> None:
    """Écrit `rapport.json` atomiquement (patron de passage._ecrire_atomique)."""
    from .passage import _ecrire_atomique  # import tardif : passage importe ce module au même endroit
    _ecrire_atomique(Path(dossier) / "rapport.json",
                     json.dumps(figer(rapport), ensure_ascii=False, indent=1) + "\n")


def textes_chiffres(dossier: Path, textes: list[tuple[str, dict]]) -> list[dict]:
    """Petits fichiers texte [(zone, {chemin, contenu: bytes})] chiffrés dans `textes.zip` (mot de passe « infected »,
    sas_banc.zipae) ; renvoie la liste (zone, chemin, taille, sha256, entrée) pour le rapport. Jamais de clair."""
    return _garder_textes(Path(dossier), textes)
