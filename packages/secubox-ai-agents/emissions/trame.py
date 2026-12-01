# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Trame factuelle du dialogue (#4074) : le code écrit les répliques depuis le dossier gk2, Gemma ne fait que les
reformuler.

Chaque réplique de la trame reprend un champ du dossier (chiffres, phases, vagues, profil, opérateurs, constats) :
elle est juste par construction. La reformulation est acceptée seulement si elle garde exactement les mêmes nombres
et les mêmes noms, n'introduit aucun mot interdit et reste courte ; sinon la phrase d'origine est dite.
"""
from __future__ import annotations

import re
from typing import Any, Awaitable, Callable, Dict, List, Optional

INTERDITS = ("réussi", "succès", "victime", "piraté", "compromis", "intrusion", "dossier", "base de données",
             "validation", "état", "gouvernement", "financé", "coordonné")
_NOMBRE = re.compile(r"\d(?:[\d   .,]*\d)?")
_NOM = re.compile(r"\b[\w-]+(?:\.[\w-]+)+\b|\b[A-Z][\w&'-]*(?:\s+[A-Z][\w&'.,-]*)*")


def nb(v: Any) -> str:
    """22230 → « 22 230 » (espace simple, comme les constats de gk2)."""
    try:
        return f"{int(v):,}".replace(",", " ")
    except (TypeError, ValueError):
        return str(v)


def _date(s: Any) -> str:
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(s or ""))
    mois = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
            "novembre", "décembre")
    return f"{int(m.group(3))} {mois[int(m.group(2)) - 1]}" if m else str(s or "")


_CATEGORIES = {"aspirateur_ua": "aspiration de pages par un robot", "recon_crawler": "exploration automatique",
               "waf_fingerprint": "prise d'empreinte du pare-feu applicatif", "leurre:unrouted": "touche d'un leurre"}


def _cat(n: str) -> Optional[str]:
    return _CATEGORIES.get(n)


def construire(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Répliques V1/V2 tirées d'un dossier ; V1 mène, V2 précise ou met en garde."""
    s = d.get("sujet") or {}
    ch = d.get("chiffres") or {}
    pop = d.get("population") or {}
    prof = d.get("profil") or {}
    per = d.get("periode") or {}
    cible = pop.get("nom_cible")
    nom = cible or s.get("id") or "ce sujet"
    genre = "cette campagne" if s.get("genre") == "campagne" else "cet acteur"
    t: List[tuple] = []

    def dit(v: int, texte: str) -> None:
        t.append((v, texte))

    # 1. ouverture
    dit(1, f"Aujourd'hui, nous regardons {genre} : une activité tournée vers {nom}.")
    if per.get("jours"):
        dit(2, f"Sur les {per['jours']} derniers jours, du {_date(per.get('debut'))} au {_date(per.get('fin'))}, "
               "qu'est-ce que le pare-feu a vu ?")
    # 2. chiffres
    if ch.get("bans_90j"):
        dit(1, f"Il a prononcé {nb(ch['bans_90j'])} bannissements, contre {nb(ch.get('adresses_90j'))} adresses "
               f"différentes, réparties sur {nb(ch.get('blocs24_90j'))} réseaux /24.")
        dit(2, "Un bannissement, c'est une adresse bloquée par le pare-feu. Ce n'est ni une attaque qui a abouti, "
               "ni un incident.")
    if ch.get("jours_actifs"):
        dit(1, f"Cette activité ne s'est montrée que {ch['jours_actifs']} jours sur la période.")
    # 3. déroulé
    phases = [p for p in d.get("phases") or [] if isinstance(p, dict)]
    for i, p in enumerate(phases):
        cats = [c for c in (_cat(x) for x in p.get("categories") or []) if c]
        quoi = f", surtout : {cats[0]}" if cats else ""
        dit(2 if i % 2 else 1, f"Phase de {p.get('phase')}, du {_date(p.get('debut'))} au {_date(p.get('fin'))} : "
                               f"{nb(p.get('bans'))} bannissements{quoi}.")
    if d.get("enchainement_type") and len(phases) > 1:
        dit(2, "C'est un enchaînement classique : on repère d'abord, en petit nombre, puis on collecte en masse.")
    for v in (d.get("vagues") or [])[:2]:
        if isinstance(v, dict):
            dit(1, f"La vague principale court du {_date(v.get('debut'))} au {_date(v.get('fin'))}, avec "
                   f"{nb(v.get('bans'))} bannissements en {v.get('jours_actifs')} jours actifs.")
    # 4. mode opératoire
    if prof.get("requetes"):
        dit(2, f"Côté requêtes, on en compte {nb(prof['requetes'])}, avec {nb(prof.get('ua_distincts'))} "
               "signatures de navigateur différentes.")
    for x in d.get("lecture") or []:
        if isinstance(x, dict) and x.get("texte"):
            dit(1 if len(t) % 2 else 2, str(x["texte"]))
    # 5. infrastructure
    ops = [o for o in d.get("operateurs") or [] if isinstance(o, dict) and o.get("nom")][:3]
    if ops:
        dit(1, "Les adresses viennent surtout de chez " + ", ".join(f"{o['nom']} ({o.get('part')} %)" for o in ops)
            + ".")
        dit(2, "Attention : ces hébergeurs louent des adresses. Ils n'agissent pas eux-mêmes, on ne peut rien leur "
               "attribuer.")
    cl = pop.get("classes") or {}
    if cl.get("proxy_loue"):
        dit(1, f"{cl['proxy_loue']} % de ces adresses ressemblent à des proxys loués, {cl.get('hebergeur', 0)} % à "
               "des hébergeurs.")
    ret = pop.get("retours") or {}
    if ret.get("relachees"):
        dit(2, f"Une fois relâchées, {nb(ret.get('retours'))} adresses sur {nb(ret['relachees'])} sont revenues.")
    # 6. tendances
    deja = {x for _, x in t}
    for x in (d.get("tendances") or [])[:2]:
        if str(x) not in deja:
            dit(1, str(x))
    # 7. conclusion
    cats = {c.get("nom") for c in d.get("categories") or [] if isinstance(c, dict)}
    codes = {x.get("code") for x in d.get("lecture") or [] if isinstance(x, dict)}
    if "aspirateur_ua" in cats:
        dit(2, "Peut-être un robot de collecte de contenu ; rien ne dit qui le pilote.")
    quoi = "une activité de lecture seule" if "lecture_seule" in codes else "une activité"
    dit(1, f"Ce qu'on retient : {quoi}, bloquée par le pare-feu, tournée vers {nom}.")
    return [{"rang": i, "voix": v, "texte": x} for i, (v, x) in enumerate(t)]


def _nombres(s: str) -> List[str]:
    return sorted(re.sub(r"[\s  ]", "", m) for m in _NOMBRE.findall(s))


def _noms(s: str) -> set:
    """Noms propres et noms de domaine, hors premier mot de chaque phrase."""
    out = set()
    for phrase in re.split(r"(?<=[.!?:])\s+", s):
        mots = phrase.split()
        for i, w in enumerate(mots):
            w = w.strip(".,;:()«»\"'")
            if len(w) > 2 and ("." in w or (i and w[0].isupper())):
                out.add(w)
    return out


# Mots qui ajoutent un fait (comparaison dans le temps, ancienneté) : jamais introduits par une reformulation (#4079)
AJOUTS_INTERDITS = ("année", "dernier", "dernière", "même", "déjà", "encore", "toujours", "jamais", "habituel",
                    "nouveau", "nouvelle", "retour", "récidive", "célèbre", "connu", "grave", "dangereu")
NOUVEAUX_MAX = 4


def _racines(s: str) -> set:
    return {m[:5] for m in re.findall(r"[a-zà-ÿ]{5,}", s.lower().replace("'", " "))}


def reformulation_valide(origine: str, prop: str) -> bool:
    """Mêmes nombres, mêmes noms, aucun mot interdit nouveau, au plus quelques mots pleins nouveaux, longueur
    bornée, une seule ligne : une reformulation change la forme, jamais le fond."""
    prop = (prop or "").strip()
    if not prop or len(prop) > 1.6 * len(origine) + 20 or "\n" in prop:
        return False
    if _nombres(prop) != _nombres(origine) or _noms(prop) != _noms(origine):
        return False
    bas, orig = prop.lower(), origine.lower()
    if any(m in bas and m not in orig for m in INTERDITS + AJOUTS_INTERDITS):
        return False
    return len(_racines(prop) - _racines(origine)) <= NOUVEAUX_MAX


CONSIGNE = ("Reformule cette réplique d'une émission de radio à deux voix pour qu'elle sonne naturelle à l'oral, "
            "en une ou deux phrases. Garde EXACTEMENT les mêmes nombres et les mêmes noms, n'ajoute aucun fait, "
            "aucune interprétation. Réponds par la seule réplique, sans guillemets.\nRéplique précédente : « {avant} »"
            "\nRéplique à reformuler : « {texte} »")


async def reformuler(reps: List[Dict[str, Any]], ecrire: Callable[[str], Awaitable[str]]) -> List[Dict[str, Any]]:
    """Gemma reformule chaque réplique ; une reformulation non valide (ou une erreur) garde le texte d'origine."""
    out, avant = [], ""
    for r in reps:
        texte = r["texte"]
        try:
            prop = (await ecrire(CONSIGNE.format(avant=avant, texte=texte))).strip().strip("«»\"").strip()
        except Exception:  # noqa: BLE001 — le moteur absent ne bloque pas l'émission
            prop = ""
        garde = reformulation_valide(texte, prop)
        out.append({**r, "texte": prop if garde else texte, "origine": texte, "reformulee": garde})
        avant = out[-1]["texte"]
    return out


def rendu(reps: List[Dict[str, Any]]) -> str:
    return "\n".join(f"V{r['voix']}: {r['texte']}" for r in reps)
