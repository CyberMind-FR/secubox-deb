# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Accès L4 des redirections dnat de la DMZ (#4642).

Les compteurs vivent dans nftables (table inet secubox_dmz) : l'API, non root, ne lance JAMAIS nft. Elle lit le
relevé que secubox-dmzctl (root, minuteur de 5 min) écrit déjà en compteurs seuls. Liste blanche des champs : même
si le relevé portait une adresse, elle ne serait pas servie.
"""

import json
from pathlib import Path

RELEVE = Path("/var/cache/secubox-dmz/acces-l4.json")
MAXI = 256 * 1024
CHAMPS = ("connexions", "sources", "sources_locales", "fenetre_sources_h")


def lire() -> dict:
    try:
        if RELEVE.stat().st_size > MAXI:
            return {"present": False, "redirections": []}
        d = json.loads(RELEVE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"present": False, "redirections": []}
    if not isinstance(d, dict) or not isinstance(d.get("redirections"), dict):
        return {"present": False, "redirections": []}
    out = []
    for rid, r in sorted(d["redirections"].items()):
        if not isinstance(r, dict):
            continue
        e = {"id": str(rid)[:40]}
        for c in CHAMPS:
            v = r.get(c)
            e[c] = int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        e["ports"] = [int(p) for p in r.get("ports", []) if isinstance(p, int) and 0 < p < 65536][:32]
        e["description"] = str(r.get("description", ""))[:120]
        out.append(e)
    return {"present": True, "ts": str(d.get("ts", ""))[:40], "redirections": out}
