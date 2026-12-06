# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Statut de famille d'un échantillon (#4468) : « confirmee » seulement avec au moins 2 indices TECHNIQUES
distincts ET au moins 1 source EXTERNE nommant la même famille ; sinon « a_confirmer ». Indices rendus tels quels."""
from __future__ import annotations

FAMILLES = ("Mozi", "Mirai", "Gafgyt")


def _nom(texte) -> str | None:
    t = str(texte or "").lower()
    for f in FAMILLES:
        if f.lower() in t:
            return f
    return None


def _yara(bloc: dict, ou: str) -> list[dict]:
    y = (bloc or {}).get("yara") if isinstance((bloc or {}).get("yara"), dict) else {}
    out = []
    for m in y.get("regles") or []:
        if isinstance(m, dict) and (f := _nom(m.get("famille"))):
            out.append({"type": "yara", "valeur": f"{m.get('regle')} ({ou})", "famille": f})
    return out


def indices(r: dict, fiche: dict | None = None) -> tuple[list[dict], list[dict]]:
    """(techniques, externes)."""
    loc = r.get("local") if isinstance(r.get("local"), dict) else {}
    tech = _yara(loc, "fichier")
    dec = loc.get("decompresse") if isinstance(loc.get("decompresse"), dict) else {}
    tech += _yara(dec, "décompressé")
    for bloc, ou in ((loc, "fichier"), (dec, "décompressé")):
        c = bloc.get("clamav") if isinstance(bloc.get("clamav"), dict) else {}
        if c.get("etat") == "detecte" and (f := _nom(c.get("signature"))):
            tech.append({"type": "clamav", "valeur": f"{c.get('signature')} ({ou})", "famille": f})
    upx = loc.get("upx") if isinstance(loc.get("upx"), dict) else {}
    if upx.get("pinfo_nul"):
        tech.append({"type": "upx", "valeur": "p_info mis à zéro (astuce anti-décompression)", "famille": "Mozi"})
    for x in (fiche or {}).get("famille") or []:
        if (f := _nom(x)):
            tech.append({"type": "session", "valeur": str(x)[:80], "famille": f})
    ext = []
    rep = r.get("reputation") if isinstance(r.get("reputation"), dict) else {}
    vt = rep.get("virustotal") if isinstance(rep.get("virustotal"), dict) else {}
    if vt.get("etat") == "connu" and (f := _nom(vt.get("famille"))):
        ext.append({"type": "virustotal", "valeur": str(vt.get("famille"))[:80], "famille": f})
    mb = rep.get("malwarebazaar") if isinstance(rep.get("malwarebazaar"), dict) else {}
    if mb.get("etat") == "connu":
        for x in [mb.get("signature")] + list(mb.get("tags") or []):
            if (f := _nom(x)):
                ext.append({"type": "malwarebazaar", "valeur": str(x)[:80], "famille": f})
                break
    return tech, ext


def statut(r: dict, fiche: dict | None = None) -> dict | None:
    tech, ext = indices(r, fiche)
    if not tech and not ext:
        return None
    noms = {i["famille"] for i in tech + ext}
    def poids(f):
        return (len({(i["type"], i["valeur"]) for i in tech if i["famille"] == f}),
                sum(1 for i in ext if i["famille"] == f))
    nom = max(sorted(noms), key=poids)
    nt, ne = poids(nom)
    return {"nom": nom, "statut": "confirmee" if nt >= 2 and ne >= 1 else "a_confirmer",
            "indices_techniques": [i for i in tech if i["famille"] == nom],
            "sources_externes": [i for i in ext if i["famille"] == nom],
            "regle": "confirmee = au moins 2 indices techniques et 1 source externe"}
