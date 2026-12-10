# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Niveaux d'alerte L0–L4 d'un passage DeviceLab (ref #4637), tirés des seules données du rapport.

L4 persistance PROUVÉE / C2 actif / ordre d'attaque prouvé (c2.ordre_attaque, liste non vide) ; L3 charge exécutée / identifiants par défaut acceptés ;
L2 fichier caché, effacement, tentative latérale ; L1 découverte, téléchargement ;
L0 attaque jouée ou ordonnée et captée par le puits (0 octet sorti, prouvé).
Règles de prudence : seul `persistance_prouvee` monte à L4 ; `survit` seul reste à L1 ; un relevé `non_evaluable`
ne produit rien ; aucun effet n'est affirmé sans trace (L0 exige `octets_sortis == 0` explicite)."""
from __future__ import annotations

import re
from posixpath import basename

from sas_banc.alerte import TECHNIQUES_ROUGES

EMOJIS = {"L4": "🟥", "L3": "🟧", "L2": "🟨", "L1": "🟦", "L0": "🟩"}
T_RC, T_CRON = "T1037.004", "T1053.003"
TECH_PERSISTANCE = {T_RC, T_CRON}
assert TECH_PERSISTANCE <= set(TECHNIQUES_ROUGES)
PORTS_LATERAUX = (22, 23, 2323, 445, 139, 3389)
LATERAL_MIN_DESTINATIONS = 3
# Seuils et choix (revue tâche 8, tour 1) :
# - effacement : seul un unlink réussi compte (L2, T1070.004) ; « (refusé) » donne l'événement informatif
#   « tentative_effacement » au niveau L1, jamais plus ;
# - fichier caché : nom pointé ABSENT du relevé d'avant l'attaque (`fichiers_avant`, posé par passage.py) ; sans ce relevé
#   (clé absente, persistance non évaluable) rien n'est affirmé ; historiques de shell ignorés ;
# - technique de persistance : T1037.004 seulement pour un script d'init (/etc/init.d/, /etc/rc*, /etc/inittab),
#   T1053.003 pour cron, sinon T1547 générique ; le niveau reste L4 ;
# - C2 contacté sans charge exécutée : événement informatif « c2_contacte », L1 ;
# - latéral : >= 3 destinations sur 22/23/2323/445/139/3389 (L2).
HISTORIQUES = frozenset({".ash_history", ".sh_history", ".bash_history"})
T_GENERIQUE = "T1547"
_INIT = re.compile(r"^/etc/(init\.d/|rc[^/]*(/|$)|inittab$)")
_CRON = re.compile(r"/(cron|crontab|crontabs|cron\.[a-z]+|spool/cron)(/|$)")
_TELECHARGER = re.compile(r"\b(wget|curl|tftp|ftpget|ftp)\b")
_DECOUVERTE = re.compile(r"\b(uname|ifconfig|ps|id|whoami|lscpu)\b|/proc/(cpuinfo|meminfo|version)")


def _ev(niveau: str, technique: str | None, phase: str, preuve: str) -> dict:
    return {"niveau": niveau, "emoji": EMOJIS[niveau], "technique": technique, "phase": phase, "preuve": preuve[:200]}


def _liste(r: dict, cle: str) -> list[dict]:
    v = r.get(cle)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _etapes(r: dict) -> list[dict]:
    sc = r.get("scenario")
    return [e for e in (sc.get("etapes") or []) if isinstance(e, dict)] if isinstance(sc, dict) \
        and isinstance(sc.get("etapes"), list) else []


def _executees(r: dict) -> list[dict]:
    out = []
    for s in _liste(r, "executions"):
        try:
            if int(s.get("appels") or 0) > 0:
                out.append(s)
        except (TypeError, ValueError):
            pass
    return out


def _technique_persistance(ch: str) -> str:
    if _CRON.search(ch):
        return T_CRON
    return T_RC if _INIT.search(ch) else T_GENERIQUE


def classer(rapport: dict) -> list[dict]:
    """Un événement par effet observé ; liste vide si rien n'est prouvé."""
    r = rapport if isinstance(rapport, dict) else {}
    ev: list[dict] = []
    evalue = r.get("persistance_statut") != "non_evaluable"
    pers = _liste(r, "persistance") if evalue else []
    for p in pers:
        ch = str(p.get("chemin") or "?")
        if p.get("persistance_prouvee") is True:
            ev.append(_ev("L4", _technique_persistance(ch), "persistance", f"persistance prouvée : {ch}"))
        elif p.get("survit") is True:
            ev.append(_ev("L1", None, "depot", f"fichier survivant au redémarrage (exécution non prouvée) : {ch}"))
    executees = _executees(r)
    c2 = _liste(r, "c2_groupes") + _liste(r, "c2")
    if c2 and executees:
        ports = sorted({f"{c.get('proto', '?')}/{c.get('port', '?')}" for c in c2})
        ev.append(_ev("L4", None, "c2", "C2 actif contacté par une charge exécutée : " + ", ".join(ports[:4])))
    if c2 and not executees:
        ev.append(_ev("L1", None, "c2_contacte", f"C2 contacté sans charge exécutée : {len(c2)} groupe(s)"))
    ordres = _liste(r, "ordre_attaque")  # liste prouvée (c2.ordre_attaque) ; None / [] / autre : rien
    if ordres:
        genres = sorted({str(o.get("comportement") or "?") for o in ordres})
        ev.append(_ev("L4", None, "c2", f"ordre d'attaque reçu : {len(ordres)} ordre(s), " + ", ".join(genres)))
    for s in executees:
        if s.get("genre") == "charge":
            ev.append(_ev("L3", None, "execution", f"charge exécutée : {s.get('chemin') or '?'}"))
    if r.get("identifiants_defaut") is True:
        ev.append(_ev("L3", None, "acces", "identifiants par défaut acceptés"))
    for s in executees:
        for x in s.get("supprimes") or []:
            x = str(x)
            if x.endswith("(refusé)"):
                ev.append(_ev("L1", None, "tentative_effacement", f"effacement refusé : {x.split(' (')[0]}"))
            else:
                ev.append(_ev("L2", "T1070.004", "evasion", f"effacement : {x.split(' (')[0]}"))
    avant = r.get("fichiers_avant")
    for f in (_liste(r, "fichiers") if evalue and isinstance(avant, list) else []):
        ch = str(f.get("chemin") or "")
        nom = basename(ch)
        if ch and ch not in avant and nom.startswith(".") and nom not in (".", "..") and nom not in HISTORIQUES:
            ev.append(_ev("L2", "T1564.001", "evasion", f"fichier caché : {ch}"))
    for g in _liste(r, "contacts_groupes"):
        try:
            if int(g.get("port")) in PORTS_LATERAUX and int(g.get("destinations") or 0) >= LATERAL_MIN_DESTINATIONS:
                ev.append(_ev("L2", None, "lateral", f"tentative latérale {g.get('proto', '?')}/{g.get('port')} : "
                                                      f"{int(g['destinations'])} destinations"))
        except (TypeError, ValueError):
            pass
    jouees = [e for e in _etapes(r) if e.get("jouee") is True]
    for e in jouees:
        cmd = str(e.get("commande") or "")
        if _TELECHARGER.search(cmd):
            ev.append(_ev("L1", "T1105", "telechargement", "commande : " + cmd))
        elif _DECOUVERTE.search(cmd):
            ev.append(_ev("L1", "T1082", "decouverte", "commande : " + cmd))
    if jouees and r.get("octets_sortis") == 0 and not isinstance(r.get("octets_sortis"), bool):
        ev.append(_ev("L0", None, "puits", f"{len(jouees)} étape(s) jouée(s), {int(r.get('contacts_total') or 0)} "
                                           "contact(s) captés par le puits, 0 octet sorti"))
    if ordres and r.get("octets_sortis") == 0 and not isinstance(r.get("octets_sortis"), bool):
        ev.append(_ev("L0", None, "puits", f"{len(ordres)} ordre(s) d'attaque exécuté(s), captés par le puits, "
                                           "0 octet sorti"))
    return ev


def compteurs(evenements: list[dict]) -> dict[str, int]:
    c = dict.fromkeys(EMOJIS, 0)
    for e in evenements:
        if isinstance(e, dict) and e.get("niveau") in c:
            c[e["niveau"]] += 1
    return c
