# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX C2 Catcher V3 (#4661) : chronologie par agent, bâtie sur les lignes de flux.jsonl du puits.

Agent = agent_id iothunt (lignes `c2_iothunt_<verbe>` de l'adaptateur) ou node id DHT (lignes `krpc` de l'acceptant
UDP, Mozi). Par agent : premier/dernier contact, durée et intervalle médian entre contacts, appels par verbe,
destinations. Tout est revalidé (les champs viennent des robots) et borné."""
from __future__ import annotations

import re
from datetime import datetime
from statistics import median

AGENTS_MAX = 100
DESTINATIONS_MAX = 16
HACHES_MAX = 16

_HEX = re.compile(r"[0-9a-f]{1,64}")
_HEX40 = re.compile(r"[0-9a-f]{40}")
_VERBE_IOT = re.compile(r"c2_iothunt_(checkin|poll|result)")
_KRPC = re.compile(r"q_(ping|find_node|get_peers|announce_peer|autre)|r|e")
_MOT = re.compile(r"[a-z0-9_]{1,32}")
_DEST = re.compile(r"[A-Za-z0-9.:/_\[\]-]{1,256}")


def _t(s) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _cle(x: dict) -> tuple[str, str, str] | None:
    """(famille, agent, verbe) d'une ligne, ou None."""
    m = _VERBE_IOT.fullmatch(str(x.get("raison") or ""))
    if m and isinstance(x.get("agent_id"), str) and _HEX.fullmatch(x["agent_id"]):
        return "iothunt", x["agent_id"], m.group(1)
    k, n = x.get("krpc"), x.get("node_id")
    if isinstance(k, str) and _KRPC.fullmatch(k) and isinstance(n, str) and _HEX40.fullmatch(n):
        return "dht", n, k
    return None


def agreger(flux) -> list[dict]:
    """Agents vus dans les lignes de flux (au plus AGENTS_MAX, les plus actifs d'abord)."""
    acc: dict[tuple[str, str], dict] = {}
    for x in flux if isinstance(flux, list) else []:
        if not isinstance(x, dict):
            continue
        cle, t = _cle(x), _t(x.get("t"))
        if cle is None or t is None:
            continue
        fam, agent, verbe = cle
        a = acc.get((fam, agent))
        if a is None:
            if len(acc) >= AGENTS_MAX:
                continue
            a = acc[(fam, agent)] = {"famille": fam, "agent": agent, "temps": [], "appels": {}, "destinations": [],
                                     "info_hash": [], "arch": None}
        a["temps"].append(t)
        a["appels"][verbe] = a["appels"].get(verbe, 0) + 1
        d = x.get("dest")
        if isinstance(d, str) and _DEST.fullmatch(d) and d not in a["destinations"] \
                and len(a["destinations"]) < DESTINATIONS_MAX:
            a["destinations"].append(d)
        h = x.get("info_hash")
        if isinstance(h, str) and _HEX40.fullmatch(h) and h not in a["info_hash"] and len(a["info_hash"]) < HACHES_MAX:
            a["info_hash"].append(h)
        if a["arch"] is None and isinstance(x.get("arch"), str) and _MOT.fullmatch(x["arch"]):
            a["arch"] = x["arch"]
    out = []
    for a in acc.values():
        ts = sorted(a.pop("temps"))
        ecarts = [(b - c).total_seconds() for c, b in zip(ts, ts[1:])]
        a.update(premier=ts[0].strftime("%Y-%m-%dT%H:%M:%SZ"), dernier=ts[-1].strftime("%Y-%m-%dT%H:%M:%SZ"),
                 duree_s=int((ts[-1] - ts[0]).total_seconds()), total=len(ts),
                 intervalle_s=round(median(ecarts)) if ecarts else None)
        if a["famille"] != "dht":
            del a["info_hash"]
        if a["arch"] is None:
            del a["arch"]
        out.append(a)
    out.sort(key=lambda a: (-a["total"], a["famille"], a["agent"]))
    return out
