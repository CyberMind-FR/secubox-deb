# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium → DeviceLab (Lot B) — pont PUR, sans effet de bord.

Depuis le rapport d'un passage ARMÉ en pensionnaire (#4674), construit la demande que l'orchestrateur DeviceLab
(`secubox-devicelab-demande`) attend pour dérouler l'attaque dans un clone contenu (gk6 seulement). Deux fonctions,
sans la moindre écriture ni lecture de fichier :

- `demande_pour(rapport, modeles_presents, table, session)` → dict `{acteur, modele, session, mode, passage,
  catalogue}` prêt à sérialiser dans la `demande-file`, ou `None` si rien à détoner. Le MODÈLE de device est choisi
  par `devices.modele_pour` (Lot A : fidèle de la famille s'il est RÉELLEMENT présent, sinon générique). On ne détone
  QUE si une seconde charge a été COLLECTÉE (`secondes_charges` avec statut « tiree », #4657) : pas de charge ⇒ None.
  La demande-file ne porte JAMAIS l'URL réelle du loader (elle reste masquée partout où elle est lisible).

- `loader_reel(rapport)` → l'URL de loader RÉELLE (hôte NON masqué), reconstruite depuis `relais_autorise` (#4657,
  champ déjà extrait des commandes de la session : `{schema, hote, port, nom, chemin}`). Rendue pour le SEUL chemin
  gk6 (fichier root-only : session exportée du vivarium) : jamais journalisée, jamais remise dans un fichier lisible
  par tous. `None` si aucune entrée exploitable ou si elle est malformée.
"""
from __future__ import annotations

import re

from . import devices

# Identifiant de passage = IDENT du banc (= session DeviceLab, même grammaire).
IDENT = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
# Jeton famille/empreinte d'un catalogue DeviceLab (= grammaire._NOM / devicelab-demande NOM).
NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
ACTEUR = "vivarium"
MODE = "emule"
# Famille des catalogues C2 tirés par le vivarium (grammaires/<famille>/<empreinte>.jsonl sur gk6) ; l'empreinte est
# l'exploit nommé (ou « generique » quand aucune famille n'est reconnue). Les deux jetons respectent NOM.
CATALOGUE_FAMILLE = "vivarium"
SCHEMAS = ("http", "https", "ftp", "tftp")


def _exploit_id(rapport: dict) -> str | None:
    """Identifiant de l'exploit le mieux établi du passage, tel que NOMMÉ par signature dans rapport.json["analyse"]
    (restitution d'un libellé déjà posé, jamais recalculé ici). None si aucune signature connue."""
    a = rapport.get("analyse")
    if not isinstance(a, dict):
        return None
    for e in a.get("exploits") or []:
        if isinstance(e, dict) and isinstance(e.get("id"), str):
            return e["id"]
    return None


def _charge_collectee(rapport: dict) -> bool:
    """Au moins une seconde charge a été COLLECTÉE (statut « tiree » : sha256 + taille, #4657). Une charge seulement
    demandée (échec/vide/trop grande) ne détone pas."""
    for s in rapport.get("secondes_charges") or []:
        if isinstance(s, dict) and s.get("statut") == "tiree":
            return True
    return False


def demande_pour(rapport: dict, modeles_presents=(), table: dict | None = None,
                 session: str = "") -> dict | None:
    """Demande DeviceLab pour le passage armé, ou None s'il n'y a rien à détoner. Pur : aucune I/O."""
    if not isinstance(rapport, dict):
        return None
    passage = rapport.get("id")
    if not (isinstance(passage, str) and IDENT.fullmatch(passage)):
        return None
    if not _charge_collectee(rapport):
        return None
    exploit = _exploit_id(rapport)
    modele = devices.modele_pour(exploit, modeles_presents, table)
    empreinte = exploit if (isinstance(exploit, str) and NOM.fullmatch(exploit)) else devices.GENERIQUE
    return {"acteur": ACTEUR, "modele": modele, "session": session, "mode": MODE,
            "passage": passage, "catalogue": f"{CATALOGUE_FAMILLE}/{empreinte}"}


def loader_reel(rapport: dict) -> str | None:
    """URL de loader RÉELLE (hôte non masqué) pour le seul chemin gk6. None si absente ou malformée."""
    if not isinstance(rapport, dict):
        return None
    for e in rapport.get("relais_autorise") or []:
        if not isinstance(e, dict):
            continue
        schema, hote, port, chemin = e.get("schema"), e.get("hote"), e.get("port"), e.get("chemin")
        if schema not in SCHEMAS:
            continue
        if not (isinstance(hote, str) and hote and not re.search(r"\s", hote)):
            continue
        if not (isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
            continue
        if not (isinstance(chemin, str) and chemin.startswith("/")):
            continue
        return f"{schema}://{hote}:{port}{chemin}"
    return None
