# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox SOC API - Security Operations Center - Production Ready

Features:
- Ticket management with priorities
- Threat intelligence database
- P2P peer management
- Alert system with acknowledgment
- World clock for SOC analysts
- Threat map visualization
- Stats caching with TTL
- Webhook notifications
- Background monitoring
"""

import asyncio
import subprocess
import json
import hashlib
import hmac
import logging
import os
import time
import threading
import socket
import http.client
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query
from pydantic import BaseModel, Field
from secubox_core.auth import require_jwt
from secubox_core.config import get_config

# P2P API socket path
P2P_SOCKET = "/run/secubox/p2p.sock"

log = logging.getLogger("secubox.soc")

app = FastAPI(title="SecuBox SOC", version="2.0.0")

# Phase 2b/2c (#488/#490) : ingest mitm SOC events + score aggregation
from secubox_core.mitm_ingest import mount_ingest_routes  # noqa: E402
from secubox_core.auth import require_lecture
from . import defense  # noqa: E402  (façade SADE lecture seule, #3839)

app.include_router(defense.router, prefix="/defense")

from . import situations  # noqa: E402  (première vue de la Vigie, lecture seule, #3963)

app.include_router(situations.router)

from . import siem  # noqa: E402  (SBX-SIEM v1 : sources, angles morts, couverture, incidents, #4116)

app.include_router(siem.router)

from . import mesures  # noqa: E402  (dictionnaire des mesures de la Vigie, lecture seule, #4204)

app.include_router(mesures.router)

from . import priorites  # noqa: E402  (priorité des campagnes par le risque, lecture seule pour le score, #4279)

app.include_router(priorites.router)

from . import defense_etat  # noqa: E402  (publication du mode pour gk2, #3723)

#: Battement de la publication du mode SADE (`/run/secubox/sade-mode.json`) : gk2 tient pour `observe` un fichier
#: daté de plus de 15 min ; 60 s laissent une large marge et rattrapent une publication manquée (sade-auto, dont le
#: bac à sable n'écrit pas /run/secubox, change le mode sans pouvoir publier).
BATTEMENT_SADE_S = 60
_taches_sade: set = set()


async def _battement_sade(une_fois: bool = False) -> None:
    """Publie le mode au démarrage, puis toutes les `BATTEMENT_SADE_S` (dans un fil : SQLite et fsync)."""
    while True:
        await asyncio.to_thread(defense_etat.publier_mode)
        if une_fois:
            return
        await asyncio.sleep(BATTEMENT_SADE_S)


@app.on_event("startup")
async def _demarrer_situations() -> None:
    """#4257 : les situations sont calculées en fond dès le démarrage, la route ne fait que lire le dernier relevé."""
    situations.demarrer()
    priorites.demarrer()      # #4279 : même patron, relevé /var/lib/secubox/soc/priorites.json


@app.on_event("startup")
async def _demarrer_battement_sade() -> None:
    tache = asyncio.create_task(_battement_sade())
    _taches_sade.add(tache)  # référence gardée : une tâche sans référence peut être ramassée
    tache.add_done_callback(_taches_sade.discard)


def _soc_enrich(event: dict) -> dict:
    """Phase 2c enrichment : sum indicator weights -> score band.

    Future Phase 3 : query threat-intel feeds (ThreatFox/etc.)
    locally instead of just summing static weights.
    """
    indicators = event.get("indicators") or []
    if not indicators:
        return event
    total_weight = sum((i.get("weight") or 0) for i in indicators if isinstance(i, dict))
    band = "low"
    if total_weight >= 50:
        band = "high"
    elif total_weight >= 20:
        band = "medium"
    kinds = sorted({i.get("kind", "?") for i in indicators if isinstance(i, dict)})
    event["enriched"] = {
        "total_weight": total_weight,
        "band": band,
        "indicator_kinds": kinds,
        "indicator_count": len(indicators),
        "source": "secubox-soc/scoring",
    }
    return event


# Dossier d'état : posé par le postinst (secubox, 0750). Rien n'est créé à l'import (#3946) : les tests le déplacent
# par SECUBOX_SOC_DATA (sauf defense.db : SECUBOX_SOC_DEFENSE_DB), la première écriture le recrée s'il manque (_save_json, _init_db de mitm_ingest).
DATA_DIR = Path(os.environ.get("SECUBOX_SOC_DATA", "/var/lib/secubox/soc"))
MITM_DB = DATA_DIR / "mitm-ingest.db"

mount_ingest_routes(
    app,
    endpoint_path="/event",
    db_path=MITM_DB,
    kind="soc",
    enrich_hook=_soc_enrich,
)

TICKETS_FILE = DATA_DIR / "tickets.json"
INTEL_FILE = DATA_DIR / "intel.json"
PEERS_FILE = DATA_DIR / "peers.json"
ALERTS_FILE = DATA_DIR / "alerts.json"
WEBHOOKS_FILE = DATA_DIR / "webhooks.json"
STATS_FILE = DATA_DIR / "stats_history.json"

# WebSocket connections for real-time updates
active_connections: List[WebSocket] = []


class StatsCache:
    """Thread-safe stats cache with TTL."""
    def __init__(self, ttl_seconds: int = 30):
        self.ttl = ttl_seconds
        self._cache: Dict[str, Any] = {}
        self._timestamps: Dict[str, float] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            if key in self._cache:
                if time.time() - self._timestamps[key] < self.ttl:
                    return self._cache[key]
        return None

    def set(self, key: str, value: Any):
        with self._lock:
            self._cache[key] = value
            self._timestamps[key] = time.time()

    def invalidate(self, key: str = None):
        with self._lock:
            if key:
                self._cache.pop(key, None)
                self._timestamps.pop(key, None)
            else:
                self._cache.clear()
                self._timestamps.clear()


# Global cache
stats_cache = StatsCache(ttl_seconds=30)


class Ticket(BaseModel):
    title: str
    description: str
    severity: str = "medium"
    assignee: Optional[str] = None
    status: str = "open"


class ThreatIntel(BaseModel):
    indicator: str
    type: str
    threat_type: str
    source: str
    confidence: int = Field(default=50, ge=0, le=100)


class Peer(BaseModel):
    name: str
    endpoint: str
    public_key: Optional[str] = None


class Alert(BaseModel):
    source: str
    message: str
    severity: str = "info"
    data: Optional[dict] = None


class WebhookConfig(BaseModel):
    url: str
    secret: Optional[str] = None
    events: List[str] = ["all"]
    enabled: bool = True


def _load_json(path: Path) -> list:
    if path.exists():
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except:
            pass
    return []


def _save_json(path: Path, data):
    try:
        path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        with open(path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    except (OSError, TypeError, ValueError):
        log.exception("état SOC non écrit : %s", path.name)


def _generate_id() -> str:
    return hashlib.sha256(f"{time.time()}".encode()).hexdigest()[:12]


def load_webhooks() -> List[Dict]:
    return _load_json(WEBHOOKS_FILE)


def save_webhooks(webhooks: List[Dict]):
    _save_json(WEBHOOKS_FILE, webhooks)


async def trigger_webhooks(event_type: str, data: Dict):
    webhooks = load_webhooks()
    for wh in webhooks:
        if not wh.get("enabled", True):
            continue
        events = wh.get("events", ["all"])
        if "all" not in events and event_type not in events:
            continue

        try:
            payload = json.dumps({"type": event_type, "data": data, "timestamp": datetime.now(timezone.utc).isoformat()})
            headers = {"Content-Type": "application/json"}

            if wh.get("secret"):
                sig = hmac.new(wh["secret"].encode(), payload.encode(), hashlib.sha256).hexdigest()
                headers["X-Webhook-Signature"] = f"sha256={sig}"

            import httpx
            async with httpx.AsyncClient(timeout=10.0) as client:
                await client.post(wh["url"], content=payload, headers=headers)
        except:
            pass


async def broadcast_update(event_type: str, data: dict):
    message = json.dumps({"type": event_type, "data": data, "timestamp": datetime.now(timezone.utc).isoformat()})
    for connection in active_connections:
        try:
            await connection.send_text(message)
        except:
            pass
    # Also trigger webhooks
    await trigger_webhooks(event_type, data)


@app.get("/status", dependencies=[Depends(require_lecture)])
async def status():
    tickets = _load_json(TICKETS_FILE)
    alerts = _load_json(ALERTS_FILE)
    peers = _load_json(PEERS_FILE)
    open_tickets = sum(1 for t in tickets if t.get('status') in ['open', 'investigating'])
    critical_alerts = sum(1 for a in alerts if a.get('severity') == 'critical' and not a.get('acknowledged'))
    return {
        "module": "soc",
        "status": "ok",
        "version": "2.0.0",
        "open_tickets": open_tickets,
        "critical_alerts": critical_alerts,
        "connected_peers": len(peers)
    }


@app.get("/health")
async def health():
    return {"status": "ok", "module": "soc"}


# ══════════════════════════════════════════════════════════════
# SUMMARY
# ══════════════════════════════════════════════════════════════

@app.get("/summary", dependencies=[Depends(require_lecture)])
async def get_summary():
    """Get comprehensive SOC summary."""
    cached = stats_cache.get("summary")
    if cached:
        return {**cached, "cached": True}

    tickets = _load_json(TICKETS_FILE)
    intel = _load_json(INTEL_FILE)
    alerts = _load_json(ALERTS_FILE)
    peers = _load_json(PEERS_FILE)

    # Ticket stats
    open_tickets = sum(1 for t in tickets if t.get('status') == 'open')
    investigating = sum(1 for t in tickets if t.get('status') == 'investigating')
    critical_tickets = sum(1 for t in tickets if t.get('severity') == 'critical' and t.get('status') in ['open', 'investigating'])

    # Alert stats
    unacked_alerts = sum(1 for a in alerts if not a.get('acknowledged'))
    critical_alerts = sum(1 for a in alerts if a.get('severity') == 'critical' and not a.get('acknowledged'))

    # Intel stats by type
    intel_by_type = {}
    for i in intel:
        t = i.get('type', 'unknown')
        intel_by_type[t] = intel_by_type.get(t, 0) + 1

    # Peer stats
    connected_peers = sum(1 for p in peers if p.get('status') == 'connected')

    # Recent activity (24h)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    recent_tickets = sum(1 for t in tickets if t.get('created_at', '') > cutoff)
    recent_alerts = sum(1 for a in alerts if a.get('timestamp', '') > cutoff)

    summary = {
        "tickets": {
            "total": len(tickets),
            "open": open_tickets,
            "investigating": investigating,
            "critical": critical_tickets
        },
        "alerts": {
            "total": len(alerts),
            "unacknowledged": unacked_alerts,
            "critical": critical_alerts,
            "recent_24h": recent_alerts
        },
        "intel": {
            "total": len(intel),
            "by_type": intel_by_type
        },
        "peers": {
            "total": len(peers),
            "connected": connected_peers
        },
        "activity_24h": {
            "new_tickets": recent_tickets,
            "new_alerts": recent_alerts
        },
        "webhooks_configured": len(load_webhooks()),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    stats_cache.set("summary", summary)
    return summary


# ══════════════════════════════════════════════════════════════
# WORLD CLOCK
# ══════════════════════════════════════════════════════════════

TIMEZONES = [
    {"id": "UTC", "name": "UTC", "offset": 0, "city": "UTC"},
    {"id": "America/New_York", "name": "EST", "offset": -5, "city": "New York"},
    {"id": "America/Los_Angeles", "name": "PST", "offset": -8, "city": "Los Angeles"},
    {"id": "Europe/London", "name": "GMT", "offset": 0, "city": "London"},
    {"id": "Europe/Paris", "name": "CET", "offset": 1, "city": "Paris"},
    {"id": "Europe/Moscow", "name": "MSK", "offset": 3, "city": "Moscow"},
    {"id": "Asia/Dubai", "name": "GST", "offset": 4, "city": "Dubai"},
    {"id": "Asia/Singapore", "name": "SGT", "offset": 8, "city": "Singapore"},
    {"id": "Asia/Tokyo", "name": "JST", "offset": 9, "city": "Tokyo"},
    {"id": "Australia/Sydney", "name": "AEST", "offset": 10, "city": "Sydney"},
]


@app.get("/clock", dependencies=[Depends(require_jwt)])
async def get_clock():
    now = datetime.now(timezone.utc)
    clocks = []
    for tz in TIMEZONES:
        offset_hours = tz["offset"]
        local_time = now.timestamp() + (offset_hours * 3600)
        local_dt = datetime.fromtimestamp(local_time, tz=timezone.utc)
        clocks.append({
            "id": tz["id"],
            "name": tz["name"],
            "city": tz["city"],
            "time": local_dt.strftime("%H:%M:%S"),
            "date": local_dt.strftime("%Y-%m-%d"),
            "day": local_dt.strftime("%a"),
            "offset": f"UTC{'+' if offset_hours >= 0 else ''}{offset_hours}"
        })
    return {"utc": now.isoformat(), "timestamp": int(now.timestamp()), "clocks": clocks}


# ══════════════════════════════════════════════════════════════
# THREAT MAP
# ══════════════════════════════════════════════════════════════

@app.get("/map/threats", dependencies=[Depends(require_jwt)])
async def get_map_threats(continent: Optional[str] = None, country: Optional[str] = None):
    """Get threat map data with optional filtering by continent or country.

    Query params:
        continent: eu, na, sa, as, af, oc
        country: ISO country code (US, FR, DE, etc.)
    """
    intel = _load_json(INTEL_FILE)
    alerts = _load_json(ALERTS_FILE)

    # Country to continent mapping
    country_continents = {
        "US": "na", "CA": "na", "MX": "na", "GL": "na",
        "BR": "sa", "AR": "sa", "CO": "sa",
        "GB": "eu", "FR": "eu", "DE": "eu", "ES": "eu", "IT": "eu", "PL": "eu", "UA": "eu", "RU": "eu",
        "ZA": "af", "NG": "af", "EG": "af", "KE": "af", "MA": "af",
        "IR": "as", "SA": "as", "AE": "as", "IN": "as", "PK": "as", "CN": "as", "JP": "as", "KR": "as", "TH": "as", "VN": "as", "SG": "as", "ID": "as",
        "AU": "oc", "NZ": "oc"
    }
    regions = list(country_continents.keys())

    threat_regions = {}

    # Process intel items
    for item in intel[-200:]:
        region = regions[hash(item.get('indicator', '')) % len(regions)]

        # Apply filters
        if continent and country_continents.get(region) != continent:
            continue
        if country and region != country.upper():
            continue

        if region not in threat_regions:
            threat_regions[region] = {"count": 0, "threats": [], "continent": country_continents.get(region, "unknown")}

        threat_regions[region]["count"] += 1
        threat_type = item.get('threat_type', 'unknown')

        # Aggregate threats by type
        existing = next((t for t in threat_regions[region]["threats"] if t["type"] == threat_type), None)
        if existing:
            existing["count"] += 1
            existing["last_seen"] = item.get('added_at', '')
        else:
            threat_regions[region]["threats"].append({
                "type": threat_type,
                "count": 1,
                "confidence": item.get('confidence', 50),
                "last_seen": item.get('added_at', '')
            })

    # Add recent alerts to map
    for alert in alerts[-50:]:
        if alert.get('severity') in ['critical', 'high']:
            # Distribute alerts across regions based on hash
            region = regions[hash(alert.get('id', '')) % len(regions)]
            if continent and country_continents.get(region) != continent:
                continue
            if country and region != country.upper():
                continue
            if region not in threat_regions:
                threat_regions[region] = {"count": 0, "threats": [], "continent": country_continents.get(region, "unknown")}
            threat_regions[region]["count"] += 1
            threat_regions[region]["threats"].append({
                "type": f"Alert: {alert.get('source', 'unknown')}",
                "count": 1,
                "severity": alert.get('severity', 'medium'),
                "last_seen": alert.get('timestamp', '')
            })

    # Calculate totals
    total_threats = sum(r["count"] for r in threat_regions.values())
    total_countries = len(threat_regions)
    critical_count = sum(1 for r in threat_regions.values() if r["count"] >= 20)

    return {
        "regions": threat_regions,
        "total_threats": total_threats,
        "total_countries": total_countries,
        "critical_regions": critical_count,
        "filter": {"continent": continent, "country": country},
        "last_updated": datetime.now(timezone.utc).isoformat()
    }


@app.get("/map/attacks", dependencies=[Depends(require_jwt)])
def get_live_attacks():
    # Live-attack decision feed retired; return an empty feed neutrally.
    attacks: List[Dict[str, Any]] = []
    return {"attacks": attacks, "timestamp": datetime.now(timezone.utc).isoformat()}


# ══════════════════════════════════════════════════════════════
# TICKETS
# ══════════════════════════════════════════════════════════════

@app.get("/tickets", dependencies=[Depends(require_jwt)])
async def list_tickets(status: Optional[str] = None, severity: Optional[str] = None, limit: int = Query(100, ge=1, le=500)):
    tickets = _load_json(TICKETS_FILE)
    if status:
        tickets = [t for t in tickets if t.get('status') == status]
    if severity:
        tickets = [t for t in tickets if t.get('severity') == severity]
    tickets.sort(key=lambda x: x.get('created_at', ''), reverse=True)
    return {"tickets": tickets[:limit], "total": len(tickets)}


@app.post("/tickets", dependencies=[Depends(require_jwt)])
async def create_ticket(ticket: Ticket):
    tickets = _load_json(TICKETS_FILE)
    new_ticket = {
        "id": _generate_id(),
        "title": ticket.title,
        "description": ticket.description,
        "severity": ticket.severity,
        "assignee": ticket.assignee,
        "status": ticket.status,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat()
    }
    tickets.append(new_ticket)
    _save_json(TICKETS_FILE, tickets)
    stats_cache.invalidate()
    await broadcast_update("ticket_created", new_ticket)
    return {"success": True, "ticket": new_ticket}


@app.put("/tickets/{ticket_id}", dependencies=[Depends(require_jwt)])
async def update_ticket(ticket_id: str, ticket: Ticket):
    tickets = _load_json(TICKETS_FILE)
    for i, t in enumerate(tickets):
        if t.get('id') == ticket_id:
            tickets[i].update({
                "title": ticket.title,
                "description": ticket.description,
                "severity": ticket.severity,
                "assignee": ticket.assignee,
                "status": ticket.status,
                "updated_at": datetime.now(timezone.utc).isoformat()
            })
            _save_json(TICKETS_FILE, tickets)
            stats_cache.invalidate()
            await broadcast_update("ticket_updated", tickets[i])
            return {"success": True, "ticket": tickets[i]}
    raise HTTPException(status_code=404, detail="Ticket not found")


@app.delete("/tickets/{ticket_id}", dependencies=[Depends(require_jwt)])
async def delete_ticket(ticket_id: str):
    tickets = _load_json(TICKETS_FILE)
    original_len = len(tickets)
    tickets = [t for t in tickets if t.get('id') != ticket_id]
    if len(tickets) == original_len:
        raise HTTPException(status_code=404, detail="Ticket not found")
    _save_json(TICKETS_FILE, tickets)
    stats_cache.invalidate()
    return {"success": True}


# ══════════════════════════════════════════════════════════════
# THREAT INTEL
# ══════════════════════════════════════════════════════════════

@app.get("/intel", dependencies=[Depends(require_jwt)])
async def list_intel(type: Optional[str] = None, threat_type: Optional[str] = None, limit: int = Query(100, ge=1, le=500)):
    intel = _load_json(INTEL_FILE)
    if type:
        intel = [i for i in intel if i.get('type') == type]
    if threat_type:
        intel = [i for i in intel if i.get('threat_type') == threat_type]
    intel.sort(key=lambda x: x.get('added_at', ''), reverse=True)
    return {"intel": intel[:limit], "total": len(intel)}


@app.post("/intel", dependencies=[Depends(require_jwt)])
async def add_intel(item: ThreatIntel):
    intel = _load_json(INTEL_FILE)
    existing = [i for i in intel if i.get('indicator') == item.indicator]
    if existing:
        raise HTTPException(status_code=409, detail="Indicator already exists")
    new_intel = {
        "id": _generate_id(),
        "indicator": item.indicator,
        "type": item.type,
        "threat_type": item.threat_type,
        "source": item.source,
        "confidence": item.confidence,
        "added_at": datetime.now(timezone.utc).isoformat()
    }
    intel.append(new_intel)
    _save_json(INTEL_FILE, intel)
    stats_cache.invalidate()
    await broadcast_update("intel_added", new_intel)
    return {"success": True, "intel": new_intel}


@app.delete("/intel/{intel_id}", dependencies=[Depends(require_jwt)])
async def delete_intel(intel_id: str):
    intel = _load_json(INTEL_FILE)
    original_len = len(intel)
    intel = [i for i in intel if i.get('id') != intel_id]
    if len(intel) == original_len:
        raise HTTPException(status_code=404, detail="Intel not found")
    _save_json(INTEL_FILE, intel)
    stats_cache.invalidate()
    return {"success": True}


# ══════════════════════════════════════════════════════════════
# P2P PEERS
# ══════════════════════════════════════════════════════════════

@app.get("/peers", dependencies=[Depends(require_jwt)])
async def list_peers():
    peers = _load_json(PEERS_FILE)
    return {"peers": peers, "total": len(peers)}


@app.post("/peers", dependencies=[Depends(require_jwt)])
async def add_peer(peer: Peer):
    peers = _load_json(PEERS_FILE)
    existing = [p for p in peers if p.get('endpoint') == peer.endpoint]
    if existing:
        raise HTTPException(status_code=409, detail="Peer already exists")
    new_peer = {
        "id": _generate_id(),
        "name": peer.name,
        "endpoint": peer.endpoint,
        "public_key": peer.public_key,
        "status": "pending",
        "added_at": datetime.now(timezone.utc).isoformat(),
        "last_seen": None
    }
    peers.append(new_peer)
    _save_json(PEERS_FILE, peers)
    stats_cache.invalidate()
    return {"success": True, "peer": new_peer}


@app.delete("/peers/{peer_id}", dependencies=[Depends(require_jwt)])
async def delete_peer(peer_id: str):
    peers = _load_json(PEERS_FILE)
    original_len = len(peers)
    peers = [p for p in peers if p.get('id') != peer_id]
    if len(peers) == original_len:
        raise HTTPException(status_code=404, detail="Peer not found")
    _save_json(PEERS_FILE, peers)
    stats_cache.invalidate()
    return {"success": True}


@app.post("/peers/{peer_id}/sync", dependencies=[Depends(require_jwt)])
async def sync_peer(peer_id: str):
    peers = _load_json(PEERS_FILE)
    for i, p in enumerate(peers):
        if p.get('id') == peer_id:
            peers[i]["last_seen"] = datetime.now(timezone.utc).isoformat()
            peers[i]["status"] = "connected"
            _save_json(PEERS_FILE, peers)
            return {"success": True, "peer": peers[i]}
    raise HTTPException(status_code=404, detail="Peer not found")


# ══════════════════════════════════════════════════════════════
# P2P MESH INTEGRATION
# ══════════════════════════════════════════════════════════════

def _fetch_p2p_api(endpoint: str) -> Dict[str, Any]:
    """Fetch data from P2P API via Unix socket."""
    try:
        class UnixHTTPConnection(http.client.HTTPConnection):
            def __init__(self, socket_path):
                super().__init__("localhost")
                self.socket_path = socket_path

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(self.socket_path)

        if Path(P2P_SOCKET).exists():
            conn = UnixHTTPConnection(P2P_SOCKET)
            conn.request("GET", endpoint)
            response = conn.getresponse()
            if response.status == 200:
                return json.loads(response.read().decode())
            conn.close()
    except Exception as e:
        return {"error": str(e)}
    return {}


@app.get("/mesh/peers", dependencies=[Depends(require_lecture)])
async def get_mesh_peers():
    """Get P2P mesh peers from the mesh network.

    Returns real-time data from the P2P API including:
    - All enrolled mesh peers
    - Master-link tree structure
    - Connection status
    """
    peers_data = _fetch_p2p_api("/peers")
    tree_data = _fetch_p2p_api("/master-link/tree")

    peers = peers_data.get("peers", [])

    # Enrich with online/offline status
    enriched_peers = []
    for peer in peers:
        enriched_peers.append({
            "id": peer.get("id", ""),
            "name": peer.get("name", "Unknown"),
            "fingerprint": peer.get("fingerprint", ""),
            "address": peer.get("address", "unknown"),
            "wan_address": peer.get("wan_address", ""),
            "status": peer.get("status", "unknown"),
            "role": peer.get("role", "peer"),
            "depth": peer.get("depth", 0),
            "is_local": peer.get("is_local", False),
            "joined_via": peer.get("joined_via", ""),
            "added": peer.get("added", "")
        })

    return {
        "peers": enriched_peers,
        "count": len(enriched_peers),
        "online": sum(1 for p in enriched_peers if p["status"] == "online"),
        "tree": tree_data.get("tree", {}),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/mesh/status", dependencies=[Depends(require_lecture)])
async def get_mesh_status():
    """Get P2P mesh network status."""
    status_data = _fetch_p2p_api("/status")
    peers_data = _fetch_p2p_api("/peers")

    peers = peers_data.get("peers", [])
    online_peers = sum(1 for p in peers if p.get("status") == "online")

    return {
        "online": status_data.get("online", False),
        "node_id": status_data.get("node_id", ""),
        "hostname": status_data.get("hostname", ""),
        "lan_ip": status_data.get("lan_ip", ""),
        "wan_ip": status_data.get("wan_ip", ""),
        "role": status_data.get("master_link", {}).get("role", "unknown"),
        "peer_count": len(peers),
        "online_peers": online_peers,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/mesh/tree", dependencies=[Depends(require_lecture)])
async def get_mesh_tree():
    """Get master-link mesh tree structure."""
    tree_data = _fetch_p2p_api("/master-link/tree")
    return {
        "tree": tree_data.get("tree", {}),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


# ══════════════════════════════════════════════════════════════
# ALERTS
# ══════════════════════════════════════════════════════════════

@app.get("/alerts", dependencies=[Depends(require_jwt)])
async def list_alerts(severity: Optional[str] = None, acknowledged: Optional[bool] = None, limit: int = Query(50, ge=1, le=500)):
    alerts = _load_json(ALERTS_FILE)
    if severity:
        alerts = [a for a in alerts if a.get('severity') == severity]
    if acknowledged is not None:
        alerts = [a for a in alerts if a.get('acknowledged') == acknowledged]
    alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    return {"alerts": alerts[:limit], "total": len(alerts)}


@app.post("/alerts", dependencies=[Depends(require_jwt)])
async def create_alert(alert: Alert):
    alerts = _load_json(ALERTS_FILE)
    new_alert = {
        "id": _generate_id(),
        "source": alert.source,
        "message": alert.message,
        "severity": alert.severity,
        "data": alert.data,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "acknowledged": False
    }
    alerts.append(new_alert)
    if len(alerts) > 1000:
        alerts = alerts[-1000:]
    _save_json(ALERTS_FILE, alerts)
    stats_cache.invalidate()
    await broadcast_update("alert", new_alert)
    return {"success": True, "alert": new_alert}


@app.post("/alerts/{alert_id}/ack", dependencies=[Depends(require_jwt)])
async def acknowledge_alert(alert_id: str):
    alerts = _load_json(ALERTS_FILE)
    for i, a in enumerate(alerts):
        if a.get('id') == alert_id:
            alerts[i]["acknowledged"] = True
            alerts[i]["ack_at"] = datetime.now(timezone.utc).isoformat()
            _save_json(ALERTS_FILE, alerts)
            stats_cache.invalidate()
            return {"success": True}
    raise HTTPException(status_code=404, detail="Alert not found")


@app.post("/alerts/ack-all", dependencies=[Depends(require_jwt)])
async def acknowledge_all_alerts():
    alerts = _load_json(ALERTS_FILE)
    now = datetime.now(timezone.utc).isoformat()
    count = 0
    for i, a in enumerate(alerts):
        if not a.get('acknowledged'):
            alerts[i]["acknowledged"] = True
            alerts[i]["ack_at"] = now
            count += 1
    _save_json(ALERTS_FILE, alerts)
    stats_cache.invalidate()
    return {"success": True, "acknowledged": count}


# ══════════════════════════════════════════════════════════════
# STATS
# ══════════════════════════════════════════════════════════════

@app.get("/stats", dependencies=[Depends(require_jwt)])
async def get_stats():
    return await get_summary()


# ══════════════════════════════════════════════════════════════
# WEBHOOKS
# ══════════════════════════════════════════════════════════════

@app.get("/webhooks", dependencies=[Depends(require_jwt)])
async def list_webhooks():
    return {"webhooks": load_webhooks()}


@app.post("/webhooks", dependencies=[Depends(require_jwt)])
async def add_webhook(webhook: WebhookConfig):
    webhooks = load_webhooks()
    wh = {
        "id": _generate_id(),
        "url": webhook.url,
        "secret": webhook.secret,
        "events": webhook.events,
        "enabled": webhook.enabled,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    webhooks.append(wh)
    save_webhooks(webhooks)
    return {"success": True, "webhook": wh}


@app.delete("/webhooks/{webhook_id}", dependencies=[Depends(require_jwt)])
async def delete_webhook(webhook_id: str):
    webhooks = load_webhooks()
    webhooks = [w for w in webhooks if w.get("id") != webhook_id]
    save_webhooks(webhooks)
    return {"success": True}


# ══════════════════════════════════════════════════════════════
# WEBSOCKET
# ══════════════════════════════════════════════════════════════

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)
