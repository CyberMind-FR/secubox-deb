# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Vue des sessions d'administration ouvertes (#4547).

Le registre (`secubox_core.sessions`) existe déjà : ce module n'en fait qu'une VUE sans secret.
Le jeton n'y figure jamais ; l'identifiant de session (jti) n'est rendu que tronqué (`ref`, 8 caractères)
et la révocation le retrouve par ce préfixe, refusé s'il est ambigu."""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

REF_LONGUEUR = 8


def ref(sid: str) -> str:
    return str(sid or "")[:REF_LONGUEUR]


def appareil(ua: str) -> str:
    """User-Agent abrégé : « Firefox 133 · Linux ». Jamais plus de 40 caractères."""
    ua = str(ua or "")
    if not ua:
        return ""
    if ua.startswith("console locale"):
        return "console locale"
    nav = ""
    for motif, nom in ((r"Edg/(\d+)", "Edge"), (r"OPR/(\d+)", "Opera"), (r"Firefox/(\d+)", "Firefox"),
                       (r"Chrome/(\d+)", "Chrome"), (r"Version/(\d+).*Safari", "Safari"),
                       (r"curl/([\d.]+)", "curl"), (r"python-requests/([\d.]+)", "python-requests")):
        m = re.search(motif, ua)
        if m:
            nav = f"{nom} {m.group(1)}"
            break
    sys_ = ""
    for motif, nom in (("Android", "Android"), ("iPhone|iPad", "iOS"), ("Windows", "Windows"),
                       ("Mac OS X|Macintosh", "macOS"), ("Linux|X11", "Linux")):
        if re.search(motif, ua):
            sys_ = nom
            break
    court = " · ".join(x for x in (nav, sys_) if x) or ua
    return court[:40]


def otp_actif(rangee: Dict[str, Any]) -> Optional[bool]:
    """True : second facteur exigé à l'ouverture ; False : non exigé ; None : inconnu (session antérieure à #4547)."""
    v = rangee.get("otp")
    if not isinstance(v, str) or not v:
        return None
    return v.startswith("exigé")


def vue(rangees: List[Dict[str, Any]], courante: Optional[str], maintenant: Optional[float] = None) -> List[Dict[str, Any]]:
    """Sessions non échues, sans identifiant complet ni jeton."""
    now = int(maintenant if maintenant is not None else time.time())
    sortie = []
    for s in rangees:
        if not isinstance(s, dict):
            continue
        exp = int(s.get("expires", 0) or 0)
        if exp <= now:
            continue
        sid = str(s.get("id", ""))
        ua = str(s.get("user_agent", ""))
        sortie.append({
            "ref": ref(sid),
            "username": s.get("username", ""),
            "type": s.get("type", ""),
            "ip": s.get("ip") or s.get("client_ip", ""),
            "appareil": appareil(ua),
            "user_agent": ua[:120],
            "created": s.get("created", ""),
            "expires": exp,
            "remaining_seconds": exp - now,
            "otp": otp_actif(s),
            # Code de bon : seul le premier segment, jamais le code entier.
            "voucher_code": (str(s["voucher_code"]).split("-")[0] + "-••••") if s.get("voucher_code") else "",
            "courante": bool(courante) and sid == courante,
        })
    sortie.sort(key=lambda x: x["expires"], reverse=True)
    return sortie


def trouver(rangees: List[Dict[str, Any]], prefixe: str) -> List[Dict[str, Any]]:
    """Sessions dont l'identifiant commence par `prefixe` (au moins REF_LONGUEUR caractères hexadécimaux)."""
    if not re.fullmatch(r"[0-9a-f]{%d,64}" % REF_LONGUEUR, prefixe or ""):
        return []
    return [s for s in rangees if isinstance(s, dict) and str(s.get("id", "")).startswith(prefixe)]
