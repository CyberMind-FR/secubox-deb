# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium → DeviceLab (Lot B) — pont PUR, sans effet de bord.

Depuis le rapport d'un passage ARMÉ en pensionnaire (#4674), prépare un passage DeviceLab ORDINAIRE (lot 1, celui du
bouton « Demander un passage ») : la session sas-telnet du passage est rejouée contre un clone contenu (gk6
seulement) ; DeviceLab y pose la charge que le banc a déjà relayée (catalogue #4655) et l'observe (#4657). Le C2 reste
au puits : la sortie réelle par Tor reste un geste administrateur séparé (« Relais C2 »), jamais déclenché ici.

- `session_rejouable(rapport)` → lignes JSONL au format sas-telnet (`debut` / `commande` / `fin`), reconstruites depuis
  `rapport["rejeu"]` (session, décor, commandes, ruptures de chaîne `debuts`), ou None si rien de rejouable. Lisible
  par `rejeu.lire_session` comme une session capturée.
- `demande_pour(rapport, modeles_presents, table, session)` → `{acteur, modele, session}` (forme lot 1 attendue par
  `secubox-devicelab-demande`), ou None. Modèle choisi par `devices.modele_pour` (fidèle de la famille s'il est
  RÉELLEMENT présent, sinon le défaut de la table). On ne lance QUE si une seconde charge a été COLLECTÉE par le banc
  (`secondes_charges` statut « tiree ») et que la session est rejouable.
"""
from __future__ import annotations

import re

from . import devices

# Identifiant de passage = IDENT du banc.
IDENT = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
# Identifiant de session sas-telnet (ex. 20261211T110844Z-b5d620e25890) ; = motif SESSION de devicelab-demande.
SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
DECOR = re.compile(r"[a-z0-9_-]{1,32}")
ACTEUR = "vivarium"
COMMANDES_MAX = 200
COMMANDE_MAX = 4096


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
    """Au moins une seconde charge a été COLLECTÉE (statut « tiree » : sha256 + taille, #4657) PAR LA SESSION : une
    charge collectée hors session par Tor (#4666, origine « hors_session_tor ») ne rend pas la session rejouable."""
    for s in rapport.get("secondes_charges") or []:
        if isinstance(s, dict) and s.get("statut") == "tiree" and s.get("origine") != "hors_session_tor":
            return True
    return False


def session_rejouable(rapport: dict) -> list[dict] | None:
    """Session sas-telnet reconstruite depuis `rejeu` (pur). None si absente, malformée ou sans commande."""
    rj = rapport.get("rejeu") if isinstance(rapport, dict) else None
    if not isinstance(rj, dict):
        return None
    sid = rj.get("session")
    if not (isinstance(sid, str) and SESSION.fullmatch(sid)):
        return None
    cmds = [c for c in (rj.get("commandes") or []) if isinstance(c, str) and c.strip()][:COMMANDES_MAX]
    if not cmds:
        return None
    chaine = [s for s in (rj.get("chaine") or [sid]) if isinstance(s, str) and SESSION.fullmatch(s)] or [sid]
    debuts = sorted({d for d in (rj.get("debuts") or []) if isinstance(d, int) and not isinstance(d, bool)
                     and 0 < d < len(cmds)})
    decor = rj.get("decor") if isinstance(rj.get("decor"), str) and DECOR.fullmatch(rj["decor"]) else None
    lignes: list[dict] = []
    rang = 0

    def debut(s: str) -> None:
        e = {"type": "debut", "session": s, "origine": "vivarium"}
        if decor:
            e["decor"] = decor
        lignes.append(e)

    debut(chaine[0])
    for i, c in enumerate(cmds):
        if i in debuts and rang + 1 < len(chaine):
            rang += 1
            debut(chaine[rang])
        lignes.append({"type": "commande", "session": chaine[rang], "commande": c[:COMMANDE_MAX]})
    lignes.append({"type": "fin", "session": chaine[rang], "motif": "vivarium"})
    return lignes


def demande_pour(rapport: dict, modeles_presents=(), table: dict | None = None,
                 session: str = "") -> dict | None:
    """Demande DeviceLab (forme lot 1) pour le passage armé, ou None s'il n'y a rien à rejouer. Pur : aucune I/O."""
    if not isinstance(rapport, dict):
        return None
    passage = rapport.get("id")
    if not (isinstance(passage, str) and IDENT.fullmatch(passage)):
        return None
    if not _charge_collectee(rapport) or session_rejouable(rapport) is None:
        return None
    modele = devices.modele_pour(_exploit_id(rapport), modeles_presents, table)
    return {"acteur": ACTEUR, "modele": modele, "session": session}
