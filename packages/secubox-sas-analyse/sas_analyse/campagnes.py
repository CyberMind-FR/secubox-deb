# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Chaîne de preuve et suivi des campagnes (#4463), côté Observatory.

Maillons : 1. ligne du Honeypot (h1, calculée par l'hôte : Session.evid_empreinte) ; 2. ligne d'historique du
Collector {evid, precedent: h1} (h2 = sha256 de la ligne brute) ; 3. preuve de l'Observatory {evid, precedent: h2,
sha256, t} (h3 = sha256 du JSON canonique). Un précédent introuvable est rendu « incomplete », jamais réparé.

États de campagne : 🔎 observee · 🧪 analysee · ✅ confirmee · 🛡️ protegee (ban total planifié, #4466) ·
💤 dormante (aucune session depuis 30 j) · 📦 archivee (90 j)."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}")
EVID = re.compile(r"EVID-[0-9]{8}-[0-9a-f]{12}")  # EVID-TEST jamais dans les campagnes
MAX_LIGNES = 20000


def h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonique(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def lignes_brutes(chemin: Path) -> list[tuple[bytes, dict]]:
    out = []
    try:
        with chemin.open("rb") as f:
            for i, brut in enumerate(f):
                if i >= MAX_LIGNES:
                    break
                brut = brut.rstrip(b"\n")
                try:
                    d = json.loads(brut)
                except ValueError:
                    continue
                if isinstance(d, dict):
                    out.append((brut, d))
    except OSError:
        pass
    return out


def _t(x) -> datetime | None:
    try:
        return datetime.fromisoformat(str(x).replace("Z", "+00:00"))
    except ValueError:
        return None


def preuves(historique: list[tuple[bytes, dict]], hote: dict) -> dict[str, list[dict]]:
    """sha256 → maillons 3 (un par EVID), avec l'état de la chaîne."""
    h1 = {s.get("evid"): s.get("evid_empreinte") for s in (hote.get("sessions") or [])
          if isinstance(s, dict) and isinstance(s.get("evid"), str)}
    out: dict[str, list[dict]] = {}
    for brut, d in historique:
        sha, evid = d.get("sha256"), d.get("evid")
        if not (isinstance(sha, str) and SHA.fullmatch(sha) and isinstance(evid, str) and EVID.fullmatch(evid)):
            continue
        if any(p["evid"] == evid for p in out.get(sha, [])):
            continue
        m = {"evid": evid, "precedent": h(brut), "sha256": sha, "t": d.get("t")}
        prec1 = d.get("precedent")
        complete = isinstance(prec1, str) and h1.get(evid) == prec1
        out.setdefault(sha, []).append(m | {"h3": h(canonique(m)), "chaine": "complete" if complete else "incomplete"})
    return out


def etat(c: dict, maintenant: datetime) -> str:
    der = _t(c.get("derniere"))
    if der and (maintenant - der).days >= 90:
        return "archivee"
    if der and (maintenant - der).days >= 30:
        return "dormante"
    if c.get("protegee"):
        return "protegee"
    if c.get("famille_statut") == "confirmee":
        return "confirmee"
    if c.get("analysee"):
        return "analysee"
    return "observee"


def campagnes(hote: dict, historique: list[tuple[bytes, dict]], resultats: dict[str, dict], bans: list[dict],
              maintenant: datetime | None = None) -> list[dict]:
    maintenant = maintenant or datetime.now(timezone.utc)
    par_session: dict[str, dict] = {}
    for s in hote.get("sessions") or []:
        if isinstance(s, dict) and not s.get("test") and isinstance(s.get("campagne"), str):
            par_session[s.get("id")] = s
    shas_ban = {b.get("sha256") for b in bans if isinstance(b, dict)}
    out = []
    for c in hote.get("campagnes") or []:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str):
            continue
        sess = [s for s in par_session.values() if s.get("campagne") == c["id"]]
        ids = {s.get("id") for s in sess}
        evids = sorted({s["evid"] for s in sess if isinstance(s.get("evid"), str) and EVID.fullmatch(s["evid"])})[:64]
        shas = sorted({d["sha256"] for _, d in historique if d.get("session") in ids and isinstance(d.get("sha256"), str)
                       and SHA.fullmatch(d["sha256"])})[:32]
        fams = [resultats.get(x, {}).get("famille") for x in shas]
        fams = [f for f in fams if isinstance(f, dict)]
        fam = next((f for f in fams if f.get("statut") == "confirmee"), fams[0] if fams else None)
        e = {"id": c["id"], "sessions": c.get("sessions"), "sources": c.get("sources"), "premiere": c.get("premiere"),
             "derniere": c.get("derniere"), "famille": (fam or {}).get("nom") or (c.get("famille") or [None])[0],
             "famille_statut": (fam or {}).get("statut"), "indices": len((fam or {}).get("indices_techniques") or []),
             "sha256": shas, "evids": evids, "analysee": any("local" in resultats.get(x, {}) for x in shas),
             "protegee": any(x in shas_ban for x in shas)}
        e["etat"] = etat(e, maintenant)
        out.append(e)
    rang = {"protegee": 0, "confirmee": 1, "analysee": 2, "observee": 3, "dormante": 4, "archivee": 5}
    out.sort(key=lambda x: (rang.get(x["etat"], 9), -(x.get("sessions") or 0)))
    return out[:500]
