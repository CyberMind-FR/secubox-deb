# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: Security Posture — low-level data sources
CyberMind — https://cybermind.fr

Thin, side-effecting helpers that fetch raw signal from the board with the
minimal-privilege rule (sibling public sockets > unprivileged /proc reads).
Every helper degrades gracefully: it returns
``None`` / ``(False, None)`` instead of raising, so collectors can mark the
indicator UNKNOWN rather than crashing the whole refresh.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional, Tuple

import httpx

RUN_DIR = "/run/secubox"
DEFAULT_TIMEOUT = 3.0
# #4183 : les routes de lecture des voisins sont gardées. La posture signe chaque GET avec le compte de service
# `posture-lecture` (Ed25519, jeton lié à GET + chemin exact, 30 s, usage unique). Clé privée : root:secubox-security-posture
# 0640, lue par le seul utilisateur dédié du service. Absente ou illisible : appel sans jeton (la sonde dira « inconnu »).
CLE_PRIVEE = Path(os.environ.get("SECUBOX_POSTURE_CLE",
                                 "/etc/secubox-comptes-service-prive/posture-lecture/posture-lecture.pem"))
COMPTE = "posture-lecture"


_cle_cache: dict = {}
_signale = set()


def _cle() -> bytes:
    """Clé lue une fois (relue si le fichier change) ; l'échec est journalisé une seule fois, jamais avalé en silence."""
    st = CLE_PRIVEE.stat()
    sig = (st.st_ino, st.st_mtime_ns)
    if _cle_cache.get("sig") != sig:
        _cle_cache.update(sig=sig, cle=CLE_PRIVEE.read_bytes())
    return _cle_cache["cle"]


def _entetes(chemin: str) -> dict:
    try:
        cle = _cle()
        from secubox_core.auth import nom_box_locale
        from secubox_core.compte_service import frapper_jeton
        import time
        jeton = frapper_jeton(cle, COMPTE, aud=nom_box_locale(), corps=b"", maintenant=time.time(),
                              methode="GET", chemin=chemin)
    except Exception as e:  # noqa: BLE001 — sans clé ni nom de box : lecture anonyme, refusée et marquée inconnue
        motif = type(e).__name__
        if motif not in _signale:
            _signale.add(motif)
            import logging
            logging.getLogger("security-posture").warning("compte posture-lecture inutilisable (%s) : sondes sans jeton", motif)
        return {}
    return {"Authorization": f"Bearer {jeton}"}


async def _uds_get(sock: str, host: str, path: str,
                   timeout: float) -> Tuple[bool, Optional[dict]]:
    try:
        transport = httpx.AsyncHTTPTransport(uds=sock)
        async with httpx.AsyncClient(transport=transport, timeout=timeout) as client:
            # Le chemin signé est celui que voit l'application cible (sans chaîne de requête).
            resp = await client.get(f"http://{host}{path}", headers=_entetes(path.split("?")[0]))
            if resp.status_code != 200:
                return False, None
            return True, resp.json()
    except Exception:
        return False, None


async def socket_get(name: str, path: str,
                     timeout: float = DEFAULT_TIMEOUT) -> Tuple[bool, Optional[dict]]:
    """GET a JSON document from a sibling module's PUBLIC route.

    Most SecuBox modules are not standalone services — they are mounted
    in-process by secubox-aggregator and reachable only via the aggregator
    socket under ``/api/v1/<name>/``. A few (e.g. waf) also expose their own
    ``/run/secubox/<name>.sock`` serving raw paths. We try the direct socket
    first (fast, survives an aggregator restart) then fall back to the
    aggregator. ``ok`` is False on any failure so the caller records UNKNOWN.
    """
    direct = f"{RUN_DIR}/{name}.sock"
    if os.path.exists(direct):
        ok, data = await _uds_get(direct, name, path, timeout)
        if ok:
            return ok, data

    agg = f"{RUN_DIR}/aggregator.sock"
    if os.path.exists(agg):
        return await _uds_get(agg, "agg", f"/api/v1/{name}{path}", timeout)

    return False, None


async def http_get_text(url: str, timeout: float = DEFAULT_TIMEOUT) -> Optional[str]:
    """GET a plain-text body (e.g. Prometheus exposition). None on failure."""
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return None
            return resp.text
    except Exception:
        return None


def prom_value(text: str, metric: str) -> Optional[float]:
    """Sum all samples of a Prometheus metric (ignoring labels). None if absent."""
    if not text:
        return None
    total = None
    pat = re.compile(r"^" + re.escape(metric) + r"(?:\{[^}]*\})?\s+([0-9.eE+-]+)\s*$")
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        m = pat.match(line.strip())
        if m:
            try:
                total = (total or 0.0) + float(m.group(1))
            except ValueError:
                continue
    return total


# ---- unprivileged /proc fallbacks -----------------------------------------

def read_loadavg() -> Optional[float]:
    """1-minute load average from /proc/loadavg. None on failure."""
    try:
        return float(Path("/proc/loadavg").read_text().split()[0])
    except Exception:
        return None


def read_mem_available_ratio() -> Optional[float]:
    """MemAvailable / MemTotal from /proc/meminfo (0..1). None on failure."""
    try:
        fields = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, rest = line.partition(":")
            fields[k.strip()] = float(rest.strip().split()[0])
        total = fields.get("MemTotal")
        avail = fields.get("MemAvailable")
        if total and avail is not None and total > 0:
            return avail / total
    except Exception:
        return None
    return None


def cpu_count() -> int:
    """Online CPU count (>=1)."""
    try:
        return max(1, os.cpu_count() or 1)
    except Exception:
        return 1
