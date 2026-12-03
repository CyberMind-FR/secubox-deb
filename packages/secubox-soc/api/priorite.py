# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Priorité d'une campagne par le RISQUE pour les services protégés, pas par le volume (#4279, étude validée le 03/12).

Fonctions pures, sans E/S. Entrée : un objet normalisé (population de surveillance ou campagne d'attaque) :

    {"id": str, "type": "population" | "campagne", "titre": str,
     "perimetre": [{"cible": str, "genre": "vhost" | "module", "criticite": "critique"|…|None,
                    "exposition": "publique" | "interne" | "non_servie" | None, "source": str}],
     "compteurs": {"sondes", "adresses", "actives_24h", "reseaux": int | None, "serie_jours": [int | None] | None},
     "danger": {"haute_valeur": int | None, "famille": str | None, "outil": str | None, "cves": [str], "rotation": bool},
     "preuves": {"succes": True | False | None, "cves_vulnerables": [str] | None},
     "confiance": {"origine": "profileur" | "rotation" | "famille" | "autre", "membres": int | None}}

Sortie : chaque critère (`points`, `max`, `source`, ou `abs: True` quand la mesure manque — jamais compté 0), total sur
le maximum CONNU (ex. 44/70) et pourcentage normalisé, niveau P0..P3, état Observé / Suspect / Confirmé, raisons
d'escalade. La priorité ne déclenche AUCUN blocage : la décision de SADE reste séparée.
"""
from typing import Any, Dict, List, Optional, Tuple

CRITERES: Tuple[Tuple[str, str, int], ...] = (
    ("exposition", "Exposition", 15),
    ("dangerosite", "Dangerosité", 20),
    ("impact", "Impact", 20),
    ("intensite", "Intensité", 10),
    ("recurrence", "Récurrence", 10),
    ("confiance", "Confiance", 10),
    ("vulnerabilite", "Vulnérabilité", 10),
    ("propagation", "Propagation", 5),
)
NIVEAUX: Tuple[Tuple[int, str], ...] = ((85, "P0"), (65, "P1"), (40, "P2"), (0, "P3"))
RANG = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
CRITICITES = ("critique", "haute", "normale", "faible", "leurre")
POINTS_IMPACT = {"critique": 20, "haute": 15, "normale": 10, "faible": 5, "leurre": 1}
POINTS_EXPOSITION = {"publique": 15, "interne": 6, "non_servie": 3}
DANGER_FAMILLE = {"messagerie": 14, "acces_distant": 12, "balayage_web": 10, "collecte": 6, "autre": 5}
CONNU_MIN = 60          # sous ce maximum connu, le pourcentage repose sur trop peu : niveau plafonné à P1 (sauf escalade)
HAUTE_VALEUR_PART = 50  # « sondes de haute valeur ≥ 50 % »


def _entier(v: Any) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _paliers(v: int, paliers: Tuple[Tuple[int, int], ...]) -> int:
    for seuil, pts in paliers:
        if v >= seuil:
            return pts
    return 0


def _abs(motif: str) -> Dict[str, Any]:
    return {"abs": True, "points": None, "source": motif}


def _note(points: int, source: str) -> Dict[str, Any]:
    return {"abs": False, "points": points, "source": source}


def _cibles(o: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [c for c in (o.get("perimetre") or []) if isinstance(c, dict) and isinstance(c.get("cible"), str) and c["cible"]]


def leurre_seul(o: Dict[str, Any]) -> bool:
    """Toutes les cibles connues sont des leurres (et il y en a au moins une)."""
    c = _cibles(o)
    return bool(c) and all(x.get("criticite") == "leurre" for x in c)


def cible_reelle(o: Dict[str, Any]) -> bool:
    """Au moins une cible connue qui n'est pas un leurre."""
    return any(x.get("criticite") != "leurre" for x in _cibles(o))


def part_haute_valeur(o: Dict[str, Any]) -> Optional[int]:
    """Part (%) des sondes de haute valeur (secrets, exécution, administration), ou None si non mesurée."""
    hv, n = _entier(_dict(o.get("danger")).get("haute_valeur")), _entier(_dict(o.get("compteurs")).get("sondes"))
    if hv is None or not n:
        return None
    return min(100, 100 * hv // n)


# ── critères ────────────────────────────────────────────────────────────────────────────────────────────────────────

def exposition(o: Dict[str, Any]) -> Dict[str, Any]:
    c = _cibles(o)
    if not c:
        return _abs("cible inconnue")
    if leurre_seul(o):
        return _note(2, "leurre seulement")
    vues = [x.get("exposition") for x in c if x.get("criticite") != "leurre" and x.get("exposition") in POINTS_EXPOSITION]
    if not vues:
        return _abs("exposition de la cible inconnue")
    meilleure = max(vues, key=lambda e: POINTS_EXPOSITION[e])
    return _note(POINTS_EXPOSITION[meilleure], {"publique": "site public servi par le WAF", "interne": "nom servi, non public",
                                                 "non_servie": "nom non servi"}[meilleure])


def dangerosite(o: Dict[str, Any]) -> Dict[str, Any]:
    d = _dict(o.get("danger"))
    part = part_haute_valeur(o)
    fam = d.get("famille") if isinstance(d.get("famille"), str) else None
    if part is not None:
        pts = 20 if part >= HAUTE_VALEUR_PART else 14 if part >= 20 else 8 if part > 0 else 3
        src = f"{part} % de sondes de haute valeur"
    elif fam in DANGER_FAMILLE:
        pts, src = DANGER_FAMILLE[fam], f"famille {fam}"
    else:
        return _abs("ni sondes qualifiées ni famille")
    cves = [x for x in (d.get("cves") or []) if isinstance(x, str)]
    if cves:
        pts, src = min(20, pts + 4), src + f", {len(cves)} CVE visée(s)"
    return _note(pts, src)


def impact(o: Dict[str, Any]) -> Dict[str, Any]:
    c = [x for x in _cibles(o) if x.get("criticite") in POINTS_IMPACT]
    if not c:
        return _abs("cible inconnue")
    m = max(c, key=lambda x: POINTS_IMPACT[x["criticite"]])
    return _note(POINTS_IMPACT[m["criticite"]], f"criticité {m['criticite']} ({m.get('source') or 'référentiel'})")


def intensite(o: Dict[str, Any]) -> Dict[str, Any]:
    k = _dict(o.get("compteurs"))
    act, sondes = _entier(k.get("actives_24h")), _entier(k.get("sondes"))
    if act is not None:
        return _note(_paliers(act, ((200, 10), (50, 8), (10, 6), (3, 4), (1, 2))), f"{act} adresse(s) active(s) en 24 h")
    if sondes is not None:
        return _note(_paliers(sondes, ((1000, 10), (300, 8), (100, 6), (30, 4), (1, 2))), f"{sondes} sonde(s) au journal courant")
    return _abs("volume non mesuré")


def recurrence(o: Dict[str, Any]) -> Dict[str, Any]:
    s = _dict(o.get("compteurs")).get("serie_jours")
    if not isinstance(s, list) or not s:
        return _abs("pas de dates")
    mesures = [_entier(v) for v in s]
    if all(v is None for v in mesures):
        return _abs("jours non mesurés")
    j = sum(1 for v in mesures if v)
    return _note(_paliers(j, ((7, 10), (5, 8), (3, 6), (2, 4), (1, 2))), f"{j} jour(s) actif(s) sur {len(s)}")


def confiance(o: Dict[str, Any]) -> Dict[str, Any]:
    c = _dict(o.get("confiance"))
    origine, membres = c.get("origine"), _entier(c.get("membres"))
    base = {"profileur": 8, "rotation": 8, "famille": 5, "autre": 4}.get(origine) if isinstance(origine, str) else None
    if base is None:
        return _abs("origine inconnue")
    if origine == "profileur" and membres is not None:
        base = 8 if membres >= 5 else 6 if membres >= 2 else 3
    if _dict(o.get("danger")).get("outil"):
        base += 2
    return _note(min(10, base), f"{origine}" + (f", {membres} membre(s)" if membres is not None else "")
                 + (", outil reconnu" if _dict(o.get("danger")).get("outil") else ""))


def vulnerabilite(o: Dict[str, Any]) -> Dict[str, Any]:
    p = _dict(o.get("preuves"))
    vuln = p.get("cves_vulnerables")
    cves = [x for x in (_dict(o.get("danger")).get("cves") or []) if isinstance(x, str)]
    if not isinstance(vuln, list) or not cves:
        return _abs("aucun lien cible → paquet → CVE")
    touche = sorted(set(cves) & {x for x in vuln if isinstance(x, str)})
    if touche:
        return _note(10, f"CVE visée présente sur la box : {', '.join(touche[:3])}")
    return _note(2, "CVE visées absentes des paquets installés")


def propagation(o: Dict[str, Any]) -> Dict[str, Any]:
    k = _dict(o.get("compteurs"))
    r = _entier(k.get("reseaux"))
    if r is not None and r > 0:
        return _note(_paliers(r, ((20, 5), (5, 3), (2, 2), (1, 1))), f"{r} réseau(x)")
    a = _entier(k.get("adresses"))
    if a:
        return _note(_paliers(a, ((50, 5), (10, 3), (2, 2), (1, 1))), f"{a} adresse(s), réseaux inconnus")
    return _abs("étendue non mesurée")


_FONCTIONS = {"exposition": exposition, "dangerosite": dangerosite, "impact": impact, "intensite": intensite,
              "recurrence": recurrence, "confiance": confiance, "vulnerabilite": vulnerabilite, "propagation": propagation}


# ── agrégat ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def niveau(pourcent: int) -> str:
    for borne, nom in NIVEAUX:
        if pourcent >= borne:
            return nom
    return "P3"


def _au_moins(n: str, plancher: str) -> str:
    return n if RANG[n] <= RANG[plancher] else plancher


def _au_plus(n: str, plafond: str) -> str:
    return n if RANG[n] >= RANG[plafond] else plafond


def evaluer(o: Dict[str, Any]) -> Dict[str, Any]:
    """Score, niveau, état et raisons d'escalade d'un objet normalisé. Ne lève jamais sur une entrée mal formée."""
    o = _dict(o)
    criteres: List[Dict[str, Any]] = []
    total = connu = 0
    for cle, nom, mx in CRITERES:
        r = dict(_FONCTIONS[cle](o), cle=cle, nom=nom, max=mx)
        if not r["abs"]:
            r["points"] = max(0, min(mx, r["points"]))
            total += r["points"]
            connu += mx
        criteres.append(r)
    pourcent = round(100 * total / connu) if connu else 0
    par = {c["cle"]: c for c in criteres}
    base = niveau(pourcent)
    n, raisons = base, []
    if connu < CONNU_MIN and RANG[n] < RANG["P1"]:
        n = "P1"
        raisons.append(f"score sur {connu} points seulement : plafonné à P1")

    part = part_haute_valeur(o)
    succes = _dict(o.get("preuves")).get("succes") is True
    if part is not None and part >= HAUTE_VALEUR_PART:
        if cible_reelle(o):
            if RANG[n] > RANG["P1"]:
                raisons.append(f"{part} % de sondes de haute valeur sur une cible réelle : au moins P1")
            n = _au_moins(n, "P1")
        elif not _cibles(o):
            if RANG[n] > RANG["P2"]:
                raisons.append(f"{part} % de sondes de haute valeur, cible à établir : au moins P2")
            n = _au_moins(n, "P2")
    if par["vulnerabilite"].get("points") == 10 and not leurre_seul(o):
        if RANG[n] > RANG["P1"]:
            raisons.append("CVE visée présente sur la box : au moins P1")
        n = _au_moins(n, "P1")
    if par["impact"].get("points") == POINTS_IMPACT["critique"] and (par["dangerosite"].get("points") or 0) >= 14:
        if RANG[n] > RANG["P1"]:
            raisons.append("service critique visé par une activité dangereuse : au moins P1")
        n = _au_moins(n, "P1")
    if leurre_seul(o) and not succes:
        if RANG[n] < RANG["P3"]:
            raisons.append("leurre seulement : au plus P3")
        n = _au_plus(n, "P3")
    if succes:
        if n != "P0":
            raisons.append("succès confirmé : P0")
        n = "P0"

    if succes:
        etat = "confirme"
    elif RANG[n] <= RANG["P1"] or (par["dangerosite"].get("points") or 0) >= 14 or (part or 0) >= HAUTE_VALEUR_PART \
            or par["vulnerabilite"].get("points") == 10:
        etat = "suspect"
    else:
        etat = "observe"
    if leurre_seul(o) and not succes:
        etat = "observe"
    return {"criteres": criteres, "total": total, "max_connu": connu, "pourcent": pourcent, "niveau_score": base,
            "niveau": n, "etat": etat, "escalade": raisons, "absents": [c["cle"] for c in criteres if c["abs"]]}
