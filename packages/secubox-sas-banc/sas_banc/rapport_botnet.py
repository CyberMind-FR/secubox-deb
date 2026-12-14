# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Détail et rapport PDF d'un botnet (#4713).

Statistiques agrégées À LA DEMANDE depuis les rapports des passages liés (jamais stockées dans le registre) : pairs,
charges utilisées, aperçus des scripts, échanges C2, particularités de la famille. Tout texte passe par `masquer`
(aucune adresse IP), au plus PASSAGES_LUS passages lus, sans suivre de lien.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import botnets as bt
from .rapport_pdf import masquer

PASSAGES_LUS = 50
RAPPORT_MAX = 8 << 20
SCRIPTS_MAX = 5
LIGNES_SCRIPT = 20
_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")


def _rapports(passages: Path, b: dict) -> list[dict]:
    ids = [p.get("passage") for p in b.get("preuves", []) if isinstance(p, dict)]
    out = []
    for i in [x for x in ids if isinstance(x, str) and _ID.fullmatch(x)][-PASSAGES_LUS:]:
        brut = bt._lire(passages / i / "rapport.json", RAPPORT_MAX)
        try:
            r = json.loads(brut) if brut else None
        except ValueError:
            r = None
        if isinstance(r, dict):
            out.append(r)
    return out


def _liste(r: dict, cle: str) -> list[dict]:
    v = r.get(cle)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def statistiques(passages: Path, b: dict) -> dict:
    rs = _rapports(passages, b)
    charges: Counter = Counter()
    arch: dict[str, str] = {}
    scripts, vus = [], set()
    conv = recus = envoyes = dot = agents = 0
    tailles: Counter = Counter()
    for r in rs:
        for c in _liste(r, "catalogue"):
            nom = masquer(c.get("nom"))[:128]
            charges[nom] += 1
            arch.setdefault(nom, str(r.get("arch", ""))[:16])
        for a in _liste(r, "apercus"):
            ch = masquer(a.get("chemin"))[:256]
            if a.get("genre") == "script" and ch not in vus and len(scripts) < SCRIPTS_MAX:
                vus.add(ch)
                lignes = a.get("lignes") if isinstance(a.get("lignes"), list) else []
                scripts.append({"chemin": ch, "lignes": [masquer(x)[:300] for x in lignes[:LIGNES_SCRIPT]]})
        for c in _liste(r, "c2_conversations"):
            conv += 1
            recus += c["recus"] if type(c.get("recus")) is int else 0
            envoyes += c["envoyes"] if type(c.get("envoyes")) is int else 0
            tailles.update(s["octets"] for s in _liste(c, "segments") if s.get("sens") == "envoye" and type(s.get("octets")) is int)
        dot += sum(1 for c in _liste(r, "c2") if str(c.get("raison", "")).startswith("c2_dot_intercepte"))
        agents += len(_liste(r, "agents_c2"))
    part = []
    if b.get("noms"):
        part.append("Noms résolus par Tor : " + ", ".join(masquer(n) for n in b["noms"][:5]))
    if dot:
        part.append(f"DNS chiffré (DoT) intercepté : {dot}")
    if agents:
        part.append(f"Agents C2 (iothunt / DHT) relevés : {agents}")
    if b.get("orphelin"):
        part.append("Pairs P2P sans maître (orphelin)")
    ports = sorted({int(k.rsplit(":", 1)[1]) for k in b.get("c2", {}) if re.fullmatch(r".+:\d{1,5}", k)})
    if ports:
        part.append("Ports des C2 : " + ", ".join(map(str, ports[:8])))
    battement = tailles.most_common(1)[0][0] if tailles and tailles.most_common(1)[0][1] >= 3 else None
    return {"passages": len(rs), "pairs": int(b.get("pairs", 0)),
            "charges": [{"nom": n, "arch": arch.get(n, ""), "passages": k} for n, k in charges.most_common(20)],
            "scripts": scripts,
            "echanges": {"conversations": conv, "messages_recus": recus, "messages_c2": envoyes, "battement": battement,
                         "ordres": len(b.get("ordres", []))},
            "particularites": part}


def detail(cle: str, b: dict, passages: Path, maintenant: datetime, reglage: dict | None) -> dict:
    """Détail complet MASQUÉ (C2, essais, preuves, ordres, statistiques, réglage)."""
    return {"cle": cle, "etat": bt.etat(b, maintenant, reglage), "reglage": reglage or dict(bt.REGLAGE_DEFAUT),
            "c2": [{"c2": masquer(k), **{x: v.get(x) for x in ("premier_essai", "dernier_essai", "derniere_reponse", "essais")}}
                   for k, v in sorted(b.get("c2", {}).items())],
            "noms": [masquer(n) for n in b.get("noms", [])], "cree": b.get("cree"), "vu": b.get("vu"),
            "preuves": b.get("preuves", [])[-50:], "echantillons": b.get("echantillons", [])[-50:],
            "ordres": [{"t": o.get("t"), "c2": masquer(o.get("c2")), "octets": o.get("octets")} for o in b.get("ordres", [])],
            "statistiques": statistiques(passages, b)}


ETIQUETTE = {"mort": ("mort", "g"), "vivant": ("vivant", "c"), "attaquant": ("vivant · attaquant", "r"),
             "orphelin": ("orphelin", "a"), "inconnu": ("inconnu", "g")}


def pdf(cle: str, b: dict, passages: Path, maintenant: datetime, reglage: dict | None) -> bytes:
    """Rapport PDF du botnet (2 pages A4 claires, même charte que le PDF de passage)."""
    from . import rapport_pdf as rp
    d = detail(cle, b, passages, maintenant, reglage)
    s = d["statistiques"]
    doc = rp._doc(f"Botnet {cle}")
    doc.add_page()
    y = 16
    rp._t(doc, rp.G, y, rp.L, 9, "Registre des botnets — " + cle, 16, "B")
    y += 11
    lib, genre = ETIQUETTE.get(d["etat"], ("inconnu", "g"))
    x = rp._tag(doc, rp.G, y, lib, genre, 8)
    rp._t(doc, x + 2, y, 150, 5, "Noms : " + (", ".join(d["noms"]) or rp.VIDE), 8.5, couleur=rp.DOUX)
    y += 9
    tuiles = [("Passages liés", s["passages"]), ("Pairs", s["pairs"]), ("Charges", len(s["charges"])),
              ("Ordres captés", s["echanges"]["ordres"])]
    for i, (t, v) in enumerate(tuiles):
        tx = rp.G + i * (rp.L / 4)
        rp._t(doc, tx, y, rp.L / 4 - 2, 4, t, 7.6, couleur=rp.DOUX)
        rp._t(doc, tx, y + 4, rp.L / 4 - 2, 7, str(v), 14, "B")
    y += 16
    y = rp._h3(doc, y, "C2 et preuves")
    y = rp._tableau(doc, y, [("C2", 60, True), ("Premier essai", 36, False), ("Dernier essai", 36, False),
                             ("Dernière réponse", 36, False), ("Essais", 14, False)],
                    [[c["c2"], c["premier_essai"] or "", c["dernier_essai"] or "", c["derniere_reponse"] or "—",
                      str(c["essais"])] for c in d["c2"]], y_max=150)
    y = rp._h3(doc, y, "Échanges C2")
    e = s["echanges"]
    y = rp._para(doc, rp.G, y, rp.L, f"{e['conversations']} conversation(s) relayée(s) ; {e['messages_c2']} message(s) "
                 f"du C2, {e['messages_recus']} du robot ; battement : {e['battement'] or 'non établi'} o ; "
                 f"ordres hors rythme : {e['ordres']}.", 8.6) + 3
    y = rp._h3(doc, y, "Charges utilisées")
    y = rp._barres(doc, rp.G, y, rp.L, [(c["nom"], c["passages"], False) for c in s["charges"][:10]]) + 3
    y = rp._h3(doc, y, "Particularités")
    for p in s["particularites"] or [rp.VIDE]:
        y = rp._para(doc, rp.G, y, rp.L, "• " + p, 8.6)
    rp._pied(doc, f"SecuBox — botnet {cle} — {maintenant:%Y-%m-%d %H:%M} UTC", 1)
    doc.add_page()
    y = rp._h3(doc, 16, "Aperçu des scripts (adresses masquées)")
    if not s["scripts"]:
        y = rp._para(doc, rp.G, y, rp.L, rp.VIDE, 8.6)
    for sc in s["scripts"]:
        rp._t(doc, rp.G, y, rp.L, 5, sc["chemin"], 8.4, "B")
        y = rp._para(doc, rp.G, y + 5, rp.L, "\n".join(sc["lignes"]), 7.4, mono=True, h=3.6, lignes_max=20) + 3
    y = rp._h3(doc, y + 2, "Passages liés")
    rp._tableau(doc, y, [("Date", 40, False), ("Passage", 60, True), ("C2", 20, False), ("Réponses", 30, False),
                         ("Ordres", 32, False)],
                [[p.get("t", ""), str(p.get("passage", "")), str(p.get("c2", "")), str(p.get("reponses", "")),
                  str(p.get("ordres", ""))] for p in d["preuves"][-30:]])
    rp._pied(doc, f"SecuBox — botnet {cle} — état calculé, preuves du banc gk6", 2)
    return bytes(doc.output())
