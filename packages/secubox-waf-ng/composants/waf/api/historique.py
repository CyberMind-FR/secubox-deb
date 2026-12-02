# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: WAF :: historique des menaces (#1062)
CyberMind — https://cybermind.fr

Agrège les threat logs TOURNÉS (waf-threats.log + .1 + .N.gz) en tendances par
jour : de quoi bâtir un rapport bien plus complet que le seul jour courant que
lit /stats (top attaquants persistants, catégories dans le temps, pics).

COÛT : les .gz font des Mo et le tout dépasse 200 k lignes. Cette fonction fait
un SCAN COMPLET — elle n'est JAMAIS appelée sur le chemin d'une requête : un
agrégat de fond horaire écrit son résultat dans un JSON que la webui/le PDF
relisent instantanément (même patron que le double-cache de /stats).
"""
from __future__ import annotations

import gzip
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime
from typing import Iterable, Optional

# #4179 : tranches de 24 h GLISSANTES se terminant au relevé (le jour calendaire en cours, entamé, plongeait vers 0).
FENETRE_S = 86400
NB_FENETRES = 14


def epoque(ts) -> Optional[float]:
    """Horodatage ISO 8601 (Z ou décalage) → secondes epoch ; None si illisible."""
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def bucket_ip(ip: str) -> str:
    """Regroupe le trafic INTERNE sous « local ».

    Loopback (127.0.0.0/8, ::1), privé (10/8, 172.16/12, 192.168/16, fc00::/7)
    et link-local (169.254/16, fe80::/10) ne sont PAS des attaquants : c'est du
    trafic de la box vers elle-même (sondes host-anomaly, health-checks…). On le
    fond sous une seule étiquette « local » — même décision que sbxwaf côté Go
    (#1163) — pour qu'il ne trône pas en tête des « attaquants persistants ».
    Une valeur non parsable est laissée telle quelle (on ne masque pas l'inconnu).
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.is_private or a.is_loopback or a.is_link_local:
        return "local"
    return ip


def _ouvrir(chemin):
    """Ouvre en texte, gzip si l'extension le dit."""
    s = str(chemin)
    return gzip.open(s, "rt", errors="replace") if s.endswith(".gz") else open(
        s, "r", errors="replace")


def agreger_historique(chemins: Iterable, top_n: int = 50, fin: Optional[float] = None) -> dict:
    """Agrège une liste de journaux de menaces (courant + tournés, gzip compris).

    Retourne ``{jours: {AAAA-MM-JJ: {total, categories, severites}}, top_ips,
    total}``. Une ligne illisible est ignorée (un journal ne s'arrête pas à un
    octet corrompu). Un fichier absent/illisible est sauté.
    """
    jours: dict = defaultdict(
        lambda: {"total": 0, "categories": Counter(), "severites": Counter()})
    top_ips: Counter = Counter()
    total = 0
    import time as _t
    fin = float(fin if fin is not None else _t.time())
    fen = [{"total": 0, "severites": Counter()} for _ in range(NB_FENETRES)]

    for chemin in chemins:
        try:
            f = _ouvrir(chemin)
        except OSError:
            continue
        try:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne:
                    continue
                try:
                    e = json.loads(ligne)
                except (ValueError, TypeError):
                    continue
                jour = str(e.get("timestamp", ""))[:10]
                if len(jour) != 10:
                    continue
                d = jours[jour]
                d["total"] += 1
                t = epoque(e.get("timestamp"))
                k = int((fin - t) // FENETRE_S) if t is not None and t <= fin else -1
                if 0 <= k < NB_FENETRES:
                    fen[k]["total"] += 1
                    if e.get("severity"):
                        fen[k]["severites"][e["severity"]] += 1
                total += 1
                cat = e.get("category")
                if cat:
                    d["categories"][cat] += 1
                sev = e.get("severity")
                if sev:
                    d["severites"][sev] += 1
                ip = e.get("client_ip") or e.get("ip")
                if ip:
                    top_ips[bucket_ip(ip)] += 1
        finally:
            f.close()

    return {
        "jours": {
            j: {
                "total": d["total"],
                "categories": dict(d["categories"]),
                "severites": dict(d["severites"]),
            }
            for j, d in sorted(jours.items())
        },
        # Plus ancienne d'abord ; la dernière finit au relevé.
        "fenetres": [
            {"debut": fin - (k + 1) * FENETRE_S, "fin": fin - k * FENETRE_S,
             "total": fen[k]["total"], "severites": dict(fen[k]["severites"])}
            for k in reversed(range(NB_FENETRES))
        ],
        "fenetre_s": FENETRE_S,
        "top_ips": dict(top_ips.most_common(top_n)),
        "total": total,
    }
