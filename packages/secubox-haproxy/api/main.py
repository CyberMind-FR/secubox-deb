# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""secubox-haproxy — HAProxy Dashboard API with WAF Integration

Provides HAProxy management with integrated WAF inspection via sbxwaf.
Traffic flow: Client → HAProxy → WAF (sbxwaf) → Backend

Features:
- HAProxy status and stats monitoring
- VHost and backend management
- WAF integration with sbxwaf
- Certificate management with expiry monitoring
- Traffic history and request statistics
- Configuration backup/versioning
- Webhook alerts for health changes
"""
import os
import shutil
import re
import subprocess
import socket
import json
import ssl
import hashlib
import hmac
import threading
import time
import asyncio
import httpx
import tomllib
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
from enum import Enum

from fastapi import FastAPI, APIRouter, Depends, HTTPException, Query, BackgroundTasks, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from secubox_core.auth import router as auth_router, require_jwt
from secubox_core.config import get_config
from secubox_core.logger import get_logger
from api import webui_identity as _webui_identity
from secubox_core.auth import require_lecture
from secubox_core.garde_exposition import exiger_mot_de_passe_change  # #3401

app = FastAPI(title="secubox-haproxy", version="2.0.0", root_path="/api/v1/haproxy")

# ══════════════════════════════════════════════════════════════════
# Health Check Endpoint (public, no auth)
# ══════════════════════════════════════════════════════════════════

@app.get("/health")
async def health_check():
    """Public health check endpoint for sidebar status."""
    return {"status": "ok", "module": "deb"}

app.include_router(auth_router, prefix="/auth")
router = APIRouter()
log = get_logger("haproxy")

STATS_SOCKET = "/run/haproxy/admin.sock"
CONFIG_DIR = "/etc/haproxy"
WAF_SOCKET = "/run/secubox/waf.sock"
HAPROXY_CFG = "/etc/haproxy/haproxy.cfg"
VHOST_ROUTES_FILE = "/var/lib/secubox/haproxy/vhost-routes.json"
CTL = "/usr/sbin/haproxyctl"
CERTS_DIR = "/srv/haproxy/certs"
DATA_DIR = Path("/var/lib/secubox/haproxy")
CONFIG_BACKUP_DIR = DATA_DIR / "config_backups"
STATS_HISTORY_FILE = DATA_DIR / "stats_history.json"
WEBHOOKS_FILE = DATA_DIR / "webhooks.json"
HEALTH_HISTORY_FILE = DATA_DIR / "health_history.json"
HAPROXY_TOML = "/etc/secubox/haproxy.toml"


def _get_haproxy_config() -> dict:
    """Load HAProxy config directly from TOML file.

    Bypasses secubox_core.config.get_config() which doesn't load module-specific TOMLs.
    """
    try:
        with open(HAPROXY_TOML, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        log.warning("HAProxy config not found: %s", HAPROXY_TOML)
        return {}
    except Exception as e:
        log.error("Failed to load HAProxy config: %s", e)
        return {}


def _ensure_dirs():
    """Ensure data directories exist. Called at startup, not import time."""
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        CONFIG_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        log.warning("Cannot create data directories - running with limited functionality")


# ═══════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════

class HealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class CertificateInfo(BaseModel):
    name: str
    path: str
    domains: List[str] = []
    issuer: Optional[str] = None
    expires_at: Optional[str] = None
    days_until_expiry: Optional[int] = None
    expired: bool = False


class BackendHealth(BaseModel):
    name: str
    status: HealthStatus
    active_servers: int = 0
    total_servers: int = 0
    sessions: int = 0
    bytes_in: int = 0
    bytes_out: int = 0


class WebhookConfig(BaseModel):
    id: str
    url: str
    events: List[str] = ["backend_down", "backend_up", "cert_expiring"]
    secret: Optional[str] = None
    enabled: bool = True
    created_at: str
    last_triggered: Optional[str] = None
    failure_count: int = 0


# ═══════════════════════════════════════════════════════════════════════
# Stats Cache
# ═══════════════════════════════════════════════════════════════════════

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
                del self._cache[key]
                del self._timestamps[key]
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


stats_cache = StatsCache(ttl_seconds=30)

# Status pre-cache for instant responses
STATUS_CACHE_FILE = DATA_DIR / "status_cache.json"
_status_cache: Dict[str, Any] = {}
_status_cache_lock = threading.Lock()


def _compute_status_sync() -> Dict[str, Any]:
    """Compute HAProxy status (synchronous, for background refresh)."""
    cfg = _get_haproxy_config() or {}
    main_cfg = cfg.get("main", {})

    # Check if running
    running = subprocess.run(
        ["pgrep", "haproxy"], capture_output=True, timeout=2
    ).returncode == 0

    # Plus de sonde de runtime de conteneurs : LXC uniquement (#1751).

    # WAF availability (fast path check)
    waf_available = Path(WAF_SOCKET).exists()

    # Load vhosts and backends from config (fast)
    vhost_cfg = cfg.get("vhosts", {})
    backend_cfg = cfg.get("backends", {})

    return {
        "running": running,
        "http_port": main_cfg.get("http_port", 80),
        "https_port": main_cfg.get("https_port", 443),
        "stats_port": main_cfg.get("stats_port", 8404),
        "waf_enabled": main_cfg.get("waf_enabled", False),
        "waf_available": waf_available,
        "vhost_count": len(vhost_cfg),
        "backend_count": len(backend_cfg),
        "cached_at": time.time(),
    }


def _refresh_status_cache():
    """Refresh status cache (called from background task)."""
    global _status_cache
    try:
        status_data = _compute_status_sync()
        with _status_cache_lock:
            _status_cache = status_data
        # Persist to file for fast startup
        try:
            STATUS_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
            STATUS_CACHE_FILE.write_text(json.dumps(status_data))
        except Exception:
            pass
    except Exception as e:
        log.debug("Status cache refresh failed: %s", e)


def _load_status_cache():
    """Load status cache from file for fast startup."""
    global _status_cache
    if STATUS_CACHE_FILE.exists():
        try:
            _status_cache = json.loads(STATUS_CACHE_FILE.read_text())
            log.info("Loaded status cache from file")
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
# Background Tasks
# ═══════════════════════════════════════════════════════════════════════

_health_monitor_task: Optional[asyncio.Task] = None
_stats_collector_task: Optional[asyncio.Task] = None
_status_refresh_task: Optional[asyncio.Task] = None


async def _periodic_status_refresh():
    """Refresh status cache every 30 seconds."""
    while True:
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, _refresh_status_cache)
            log.debug("HAProxy status cache refreshed")
        except Exception as e:
            log.error("Status refresh failed: %s", e)
        await asyncio.sleep(30)


def _load_json(path: Path, default=None) -> Any:
    """Load JSON from file with default fallback."""
    if default is None:
        default = {}
    try:
        if path.exists():
            return json.loads(path.read_text())
    except (json.JSONDecodeError, IOError):
        pass
    return default


def _save_json(path: Path, data: Any):
    """Save JSON to file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


async def _trigger_webhooks(event: str, payload: dict):
    """Trigger webhooks for an event."""
    webhooks = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    for hook in webhooks.get("webhooks", []):
        if not hook.get("enabled", True):
            continue
        if event not in hook.get("events", []):
            continue

        try:
            data = {
                "event": event,
                "timestamp": datetime.now().isoformat(),
                "payload": payload
            }

            headers = {"Content-Type": "application/json"}
            if hook.get("secret"):
                sig = hmac.new(
                    hook["secret"].encode(),
                    json.dumps(data).encode(),
                    hashlib.sha256
                ).hexdigest()
                headers["X-SecuBox-Signature"] = f"sha256={sig}"

            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(hook["url"], json=data, headers=headers)

            hook["last_triggered"] = datetime.now().isoformat()
            hook["failure_count"] = 0
        except Exception:
            hook["failure_count"] = hook.get("failure_count", 0) + 1

    _save_json(WEBHOOKS_FILE, webhooks)


async def _periodic_health_monitor():
    """Monitor backend health and trigger webhooks on changes."""
    previous_status: Dict[str, str] = {}

    while True:
        try:
            await asyncio.sleep(30)  # Check every 30 seconds

            data = _send_stats_command("show stat")
            if not data:
                continue

            stats = _parse_stats_csv(data)
            history = _load_json(HEALTH_HISTORY_FILE, {"records": []})

            for stat in stats:
                name = stat.get("pxname", "")
                svname = stat.get("svname", "")
                status = stat.get("status", "")

                if svname in ["FRONTEND", "BACKEND"]:
                    key = f"{name}_{svname}"
                    prev = previous_status.get(key, "")

                    # Record in history
                    if status != prev:
                        history["records"].append({
                            "name": name,
                            "type": svname.lower(),
                            "status": status,
                            "timestamp": datetime.now().isoformat()
                        })

                        # Trigger webhooks
                        if status == "UP" and prev in ["DOWN", "MAINT", ""]:
                            await _trigger_webhooks("backend_up", {
                                "name": name,
                                "type": svname.lower(),
                                "status": status
                            })
                        elif status in ["DOWN", "MAINT"] and prev == "UP":
                            await _trigger_webhooks("backend_down", {
                                "name": name,
                                "type": svname.lower(),
                                "status": status
                            })

                    previous_status[key] = status

            # Keep last 1000 records
            history["records"] = history["records"][-1000:]
            _save_json(HEALTH_HISTORY_FILE, history)

        except asyncio.CancelledError:
            break
        except Exception:
            pass


async def _periodic_stats_collector():
    """Collect stats periodically for history."""
    while True:
        try:
            await asyncio.sleep(60)  # Collect every minute

            data = _send_stats_command("show stat")
            if not data:
                continue

            stats = _parse_stats_csv(data)
            history = _load_json(STATS_HISTORY_FILE, {"records": []})

            # Aggregate stats
            total_sessions = 0
            total_bytes_in = 0
            total_bytes_out = 0
            total_req = 0

            for stat in stats:
                if stat.get("svname") == "FRONTEND":
                    total_sessions += int(stat.get("scur", 0) or 0)
                    total_req += int(stat.get("req_tot", 0) or 0)
                    total_bytes_in += int(stat.get("bin", 0) or 0)
                    total_bytes_out += int(stat.get("bout", 0) or 0)

            history["records"].append({
                "timestamp": datetime.now().isoformat(),
                "sessions": total_sessions,
                "requests": total_req,
                "bytes_in": total_bytes_in,
                "bytes_out": total_bytes_out
            })

            # Keep last 1440 records (24 hours at 1-minute intervals)
            history["records"] = history["records"][-1440:]
            _save_json(STATS_HISTORY_FILE, history)

        except asyncio.CancelledError:
            break
        except Exception:
            pass


@app.on_event("startup")
async def startup_event():
    """Start background tasks."""
    global _health_monitor_task, _stats_collector_task, _status_refresh_task
    _ensure_dirs()
    _load_status_cache()  # Load from file for instant availability
    _health_monitor_task = asyncio.create_task(_periodic_health_monitor())
    _stats_collector_task = asyncio.create_task(_periodic_stats_collector())
    _status_refresh_task = asyncio.create_task(_periodic_status_refresh())


@app.on_event("shutdown")
async def shutdown_event():
    """Stop background tasks."""
    global _health_monitor_task, _stats_collector_task, _status_refresh_task
    if _health_monitor_task:
        _health_monitor_task.cancel()
    if _stats_collector_task:
        _stats_collector_task.cancel()
    if _status_refresh_task:
        _status_refresh_task.cancel()


def _cfg():
    cfg = _get_haproxy_config() or {}
    main_cfg = cfg.get("main", {})
    return {
        "stats_socket": main_cfg.get("stats_socket", STATS_SOCKET),
        "config_dir": main_cfg.get("config_dir", CONFIG_DIR),
        "http_port": main_cfg.get("http_port", 80),
        "https_port": main_cfg.get("https_port", 443),
        "stats_port": main_cfg.get("stats_port", 8404),
        "waf_enabled": main_cfg.get("waf_enabled", True),
        "waf_backend_port": main_cfg.get("waf_backend_port", 8890),
    }


# Onions (#3112, #3123) : Tor livre au frontal HAProxy onion-in, jamais à nginx :9080 ni à http-in :80. Adresse
# marqueur NON LAN « client onion » : 192.0.2.80 (TEST-NET-1, RFC 5737, jamais routée). Mêmes valeurs que
# haproxyctl generate (qui fait foi).
ONION_IN_PORT_DEFAUT = 9180
ONION_CLIENT_MARQUEUR = "192.0.2.80"

# En-têtes de VERDICT effacés en tête de http-in et https-in (#3258, audit R10) : posés par un composant interne en
# aval de l'entrée, lus comme une affirmation (LAN, onion, console, statut amont, lot netboot, pair et marque du
# maillage posés par nginx sur wg-mesh, relais et second facteur posés par l'agrégateur, tunnel et relais local
# du pilotage #3126). Même liste, dans le même ordre, que ENTETES_VERDICT de haproxyctl generate (qui fait foi
# et porte l'inventaire complet). Jamais d'effacement en bloc : les en-têtes de protocole (X-SecuBox-Signature…)
# doivent passer.
ENTETES_VERDICT = (
    "X-SecuBox-LAN",
    "X-SecuBox-Onion",
    "X-SecuBox-Console",
    "X-SecuBox-Console-Hote",
    "X-SecuBox-Console-Paire",
    "X-SecuBox-Origin-Status",
    "X-SecuBox-Netboot-Lot",
    "X-SecuBox-Adresse-Serveur",
    "X-SecuBox-Pair",
    "X-SecuBox-Maillage",
    "X-SecuBox-Relais",
    "X-SecuBox-Second-Facteur",
    "X-SecuBox-Pilotage-Tunnel",
    "X-SecuBox-Pilotage-Relais",
)


def lignes_effacer_verdicts() -> list:
    """Lignes `http-request del-header` des verdicts, à placer en tête d'un frontal public."""
    return [f"    http-request del-header {nom}" for nom in ENTETES_VERDICT]


def frontal_onion_in(backend: str, port: Optional[int] = None) -> list:
    """Lignes du frontal `onion-in` : refuse tout Host non .onion, efface ce que le client dit de son adresse,
    pose le marqueur, inspecte."""
    if port is None:
        port = int(((_get_haproxy_config() or {}).get("main", {}) or {}).get(
            "onion_in_port", ONION_IN_PORT_DEFAUT))
    return [
        "frontend onion-in",
        f"    bind 127.0.0.1:{port}",
        "    mode http",
        "    http-request deny deny_status 404 unless { req.hdr(host),field(1,:) -m end -i .onion }",
        "    http-request del-header X-Forwarded-For",
        "    http-request del-header Forwarded",
        "    http-request del-header X-Real-IP",
        "    http-request del-header X-Client-IP",
        "    http-request del-header X-Forwarded-Host",
        "    http-request del-header X-SecuBox- -m beg",
        f"    http-request set-src ipv4({ONION_CLIENT_MARQUEUR})",
        f"    http-request set-header X-Forwarded-For {ONION_CLIENT_MARQUEUR}",
        "    http-request set-header X-Forwarded-Proto http",
        "    http-request set-header X-SecuBox-Onion 1",
        f"    default_backend {backend}",
        "",
    ]


def _haproxy_running() -> bool:
    """Check if HAProxy is running."""
    result = subprocess.run(["pgrep", "haproxy"], capture_output=True)
    return result.returncode == 0


def _waf_available() -> bool:
    """Check if WAF socket is available."""
    return Path(WAF_SOCKET).exists()


async def _call_waf(path: str, method: str = "GET", data: dict = None) -> dict:
    """Call WAF API via Unix socket."""
    if not _waf_available():
        return {"error": "WAF not available"}

    try:
        transport = httpx.HTTPTransport(uds=WAF_SOCKET)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            if method == "GET":
                resp = await client.get(path, timeout=5)
            else:
                resp = await client.post(path, json=data or {}, timeout=10)
            return resp.json()
    except Exception as e:
        return {"error": str(e)}


def _send_stats_command(cmd: str) -> str:
    """Send command to HAProxy stats socket."""
    sock_path = _cfg()["stats_socket"]
    if not Path(sock_path).exists():
        return ""

    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(sock_path)
        sock.sendall(f"{cmd}\n".encode())
        response = b""
        while True:
            data = sock.recv(4096)
            if not data:
                break
            response += data
        sock.close()
        return response.decode()
    except Exception as e:
        log.warning("Stats socket error: %s", e)
        return ""


def _parse_stats_csv(data: str) -> List[dict]:
    """Parse HAProxy stats CSV output."""
    lines = data.strip().split("\n")
    if len(lines) < 2:
        return []

    headers = lines[0].lstrip("# ").split(",")
    result = []
    for line in lines[1:]:
        if not line.strip():
            continue
        values = line.split(",")
        result.append(dict(zip(headers, values)))
    return result


def _load_vhosts() -> List[dict]:
    """Load vhosts from HAProxy config."""
    vhosts = []
    cfg = _get_haproxy_config() or {}
    vhost_cfg = cfg.get("vhosts", {})

    for name, v in vhost_cfg.items():
        if isinstance(v, dict):
            vhosts.append({
                "name": name,
                "domain": v.get("domain", name),
                "backend": v.get("backend", ""),
                "ssl": v.get("ssl", False),
                "ssl_redirect": v.get("ssl_redirect", False),
                "acme": v.get("acme", False),
                "waf_bypass": v.get("waf_bypass", False),
                "enabled": v.get("enabled", True),
            })

    return vhosts


def _load_backends() -> List[dict]:
    """Load backends from config."""
    backends = []
    cfg = _get_haproxy_config() or {}
    backend_cfg = cfg.get("backends", {})

    for name, b in backend_cfg.items():
        if isinstance(b, dict):
            backends.append({
                "name": name,
                "servers": b.get("servers", []),
                "mode": b.get("mode", "http"),
                "balance": b.get("balance", "roundrobin"),
            })

    return backends


def _save_vhost_routes(routes: Dict[str, str]):
    """Save vhost→backend routing table for WAF."""
    route_dir = Path(VHOST_ROUTES_FILE).parent
    route_dir.mkdir(parents=True, exist_ok=True)
    Path(VHOST_ROUTES_FILE).write_text(json.dumps(routes, indent=2))


def _load_vhost_routes() -> Dict[str, str]:
    """Load vhost→backend routing table."""
    route_file = Path(VHOST_ROUTES_FILE)
    if route_file.exists():
        return json.loads(route_file.read_text())
    return {}


# ═══════════════════════════════════════════════════════════════════════
# THREE-FOLD ARCHITECTURE
# ═══════════════════════════════════════════════════════════════════════

# ── COMPONENTS ─────────────────────────────────────────────────────────

@router.get("/components", dependencies=[Depends(require_lecture)])
async def components():
    """List system components (public)."""
    cfg = _cfg()

    return {
        "components": [
            {
                "name": "HAProxy Service",
                "type": "service",
                "description": "Load balancer and reverse proxy",
                "running": _haproxy_running(),
                "config_path": HAPROXY_CFG
            },
            {
                "name": "WAF Inspector",
                "type": "service",
                "description": "Web Application Firewall (sbxwaf)",
                "enabled": cfg["waf_enabled"],
                "available": _waf_available(),
                "port": cfg["waf_backend_port"]
            },
            {
                "name": "haproxyctl",
                "type": "cli",
                "description": "Control script for HAProxy management",
                "path": CTL,
                "installed": Path(CTL).exists()
            },
            {
                "name": "Certificate Store",
                "type": "storage",
                "description": "TLS certificates directory",
                "path": CERTS_DIR,
                "exists": Path(CERTS_DIR).exists()
            }
        ]
    }


# ── ACCESS ─────────────────────────────────────────────────────────────

@router.get("/access", dependencies=[Depends(require_lecture)])
async def access():
    """Get access information for HAProxy services (public)."""
    cfg = _cfg()
    vhosts = _load_vhosts()

    access_points = [
        {
            "name": "HTTP Frontend",
            "type": "frontend",
            "port": cfg["http_port"],
            "url": f"http://{{{{hostname}}}}:{cfg['http_port']}",
            "protocol": "http"
        },
        {
            "name": "HTTPS Frontend",
            "type": "frontend",
            "port": cfg["https_port"],
            "url": f"https://{{{{hostname}}}}:{cfg['https_port']}",
            "protocol": "https"
        },
        {
            "name": "Stats Dashboard",
            "type": "admin",
            "port": cfg["stats_port"],
            "url": f"http://{{{{hostname}}}}:{cfg['stats_port']}/stats",
            "protocol": "http"
        }
    ]

    # Add vhost access points
    for vh in vhosts:
        if vh.get("enabled"):
            proto = "https" if vh.get("ssl") else "http"
            access_points.append({
                "name": vh["domain"],
                "type": "vhost",
                "domain": vh["domain"],
                "backend": vh["backend"],
                "url": f"{proto}://{vh['domain']}",
                "waf_protected": not vh.get("waf_bypass", False)
            })

    return {"access": access_points}


# ── STATUS ─────────────────────────────────────────────────────────────

@router.get("/status", dependencies=[Depends(require_lecture)])
async def status():
    """HAProxy status with WAF integration (public). Returns cached data instantly."""
    # Return from cache (instant)
    if _status_cache:
        return _status_cache

    # Fallback: file cache
    if STATUS_CACHE_FILE.exists():
        try:
            return json.loads(STATUS_CACHE_FILE.read_text())
        except Exception:
            pass

    # Last resort: compute synchronously (only first request)
    log.warning("Status cache miss - computing synchronously")
    return _compute_status_sync()


@router.get("/stats", dependencies=[Depends(require_lecture)])
async def get_stats():
    """Get HAProxy stats (public)."""
    data = _send_stats_command("show stat")
    if not data:
        return {"stats": [], "error": "Stats not available"}

    stats = _parse_stats_csv(data)
    return {"stats": stats}


@router.get("/info", dependencies=[Depends(require_lecture)])
async def get_info():
    """Get HAProxy info (public)."""
    data = _send_stats_command("show info")
    if not data:
        return {"info": {}}

    info = {}
    for line in data.strip().split("\n"):
        if ":" in line:
            key, val = line.split(":", 1)
            info[key.strip()] = val.strip()

    return {"info": info}


# ── WAF Integration ──────────────────────────────────────────────

@router.get("/waf/status", dependencies=[Depends(require_jwt)])
async def waf_status():
    """Get WAF status from HAProxy perspective."""
    cfg = _cfg()
    waf_status = await _call_waf("/status")

    return {
        "haproxy_waf_enabled": cfg["waf_enabled"],
        "waf_socket_available": _waf_available(),
        "waf_backend_port": cfg["waf_backend_port"],
        "waf_status": waf_status,
    }


class WAFToggleRequest(BaseModel):
    enabled: bool


@router.post("/waf/toggle", dependencies=[Depends(require_jwt)])
async def toggle_waf(req: WAFToggleRequest):
    """Enable or disable WAF for all traffic."""
    # Update config (would persist to TOML in production)
    log.info("WAF toggle: %s", "enabled" if req.enabled else "disabled")

    # If enabling, regenerate config with WAF backend
    if req.enabled:
        await sync_waf_routes()

    return {"success": True, "waf_enabled": req.enabled}


@router.post("/waf/sync-routes", dependencies=[Depends(require_jwt)])
async def sync_waf_routes():
    """Sync vhost routes to WAF for backend resolution."""
    vhosts = _load_vhosts()
    routes = {}

    for vh in vhosts:
        if not vh.get("waf_bypass", False) and vh.get("enabled", True):
            routes[vh["domain"]] = vh["backend"]

    _save_vhost_routes(routes)
    log.info("Synced %d vhost routes to WAF", len(routes))

    return {"success": True, "routes": len(routes)}


@router.get("/waf/routes", dependencies=[Depends(require_jwt)])
async def get_waf_routes():
    """Get current WAF routing table."""
    return {"routes": _load_vhost_routes()}

@router.get("/waf/targets", dependencies=[Depends(require_lecture)])
async def get_waf_targets():
    """Get actual WAF target backends from sbxwaf routes."""
    try:
        routes_file = Path("/etc/secubox/waf/haproxy-routes.json")
        if routes_file.exists():
            data = json.loads(routes_file.read_text())
            # Convert [ip, port] to "ip:port" string
            return {"targets": {k: f"{v[0]}:{v[1]}" for k, v in data.items()}}
    except Exception as e:
        log.warning(f"Failed to load sbxwaf routes: {e}")
    return {"targets": {}}



# ── VHosts ────────────────────────────────────────────────────────

# RECONNAISSANCE, PAS « STATUT » (#1261). Ces trois routes rendent
# l'inventaire complet du frontal : tous les vhosts servis, tous les backends
# et leurs adresses, tous les certificats avec leurs dates d'expiration. C'est
# la carte de la boite. Elles etaient documentees « public » comme le reste du
# motif three-fold, mais elles ne rendent pas un etat de service : elles
# rendent la topologie. Le tableau de bord qui les consomme vit sur la webui
# admin, ou l'operateur est connecte — require_jwt accepte le cookie de
# session, la carte continue de s'afficher.
@router.get("/vhosts", dependencies=[Depends(require_jwt)])
async def list_vhosts():
    """List vhosts (public)."""
    return {"vhosts": _load_vhosts()}


# ── Écriture des vhosts : REFUSÉE EXPLICITEMENT (#1257) ──────────────────
# Ces quatre routes renvoyaient {"success": true} sans jamais toucher haproxy.toml : l'administrateur croyait un
# vhost ajouté, retiré ou sorti du WAF alors que rien n'avait changé. L'API n'a aucun chemin d'écriture sûr vers
# haproxy.toml : `haproxyctl vhost add|remove` ne porte ni ssl_redirect, ni acme, ni waf_bypass, ni mise à jour,
# n'a pas de double tampon et n'est pas accordé à l'API par sudoers. Plutôt qu'un faux succès : 501 + motif, et
# chaque tentative écrite dans audit.log (refus = décision de sécurité). Le contournement du WAF reste uniquement
# déclaratif (`waf_bypass = true` dans /etc/secubox/haproxy.toml, honoré par haproxyctl), jamais posé par l'API.
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")

MOTIF_VHOST_501 = (
    "Écriture des vhosts non prévue par l'API (#1257) : rien n'a été modifié. "
    "Déclarer le vhost dans /etc/secubox/haproxy.toml (ou `haproxyctl vhost add|remove` en root), "
    "puis `haproxyctl generate`. Le contournement du WAF se déclare uniquement par `waf_bypass = true` "
    "dans haproxy.toml."
)


def _acteur(user: Any) -> str:
    if isinstance(user, dict):
        return str(user.get("sub") or user.get("username") or "?")[:64]
    return "?"


def _auditer_refus_vhost(action: str, nom: str, acteur: str, **champs: Any) -> None:
    """Une ligne JSON en ajout seul dans audit.log ; un échec d'écriture reste au journal du service."""
    entree = {"ts": datetime.utcnow().isoformat() + "Z", "type": "haproxy_vhost", "evenement": "ecriture_refusee",
              "action": action, "vhost": str(nom)[:253], "acteur": acteur, "code": 501, **champs}
    ligne = json.dumps(entree, ensure_ascii=True)
    try:
        fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, (ligne + "\n").encode())
        finally:
            os.close(fd)
    except OSError as e:
        log.warning("audit.log non écrit (%s) : %s", e.__class__.__name__, ligne)


def _refuser_ecriture_vhost(action: str, nom: str, user: Any, **champs: Any):
    _auditer_refus_vhost(action, nom, _acteur(user), **champs)
    log.warning("Écriture vhost refusée (501, #1257) : %s %s", action, nom)
    raise HTTPException(status_code=501, detail=MOTIF_VHOST_501)


class VHostCreate(BaseModel):
    name: str
    domain: str
    backend: str
    ssl: bool = False
    ssl_redirect: bool = False
    acme: bool = False
    waf_bypass: bool = False
    enabled: bool = True


@router.post("/vhost")
async def add_vhost(req: VHostCreate, user: dict = Depends(require_jwt)):
    """Refusé (501, #1257) : l'API n'écrit pas haproxy.toml."""
    _refuser_ecriture_vhost("ajout", req.name, user, waf_bypass=req.waf_bypass)


@router.put("/vhost/{name}")
async def update_vhost(name: str, req: VHostCreate, user: dict = Depends(require_jwt)):
    """Refusé (501, #1257) : l'API n'écrit pas haproxy.toml."""
    _refuser_ecriture_vhost("modification", name, user, waf_bypass=req.waf_bypass)


@router.delete("/vhost/{name}")
async def delete_vhost(name: str, user: dict = Depends(require_jwt)):
    """Refusé (501, #1257) : l'API n'écrit pas haproxy.toml."""
    _refuser_ecriture_vhost("suppression", name, user)


class WAFBypassRequest(BaseModel):
    bypass: bool


@router.post("/vhost/{name}/waf-bypass")
async def set_vhost_waf_bypass(name: str, req: WAFBypassRequest, user: dict = Depends(require_jwt)):
    """Refusé (501, #1257) : le contournement du WAF est uniquement déclaratif dans haproxy.toml."""
    _refuser_ecriture_vhost("waf_bypass", name, user, waf_bypass=req.bypass)


# ── Backends ──────────────────────────────────────────────────────

@router.get("/backends", dependencies=[Depends(require_jwt)])
async def list_backends():
    """List backends including WAF inspector (public)."""
    backends = _load_backends()
    cfg = _cfg()

    # Add WAF inspector backend info
    if cfg["waf_enabled"]:
        backends.append({
            "name": "waf_inspector",
            "type": "waf",
            "mode": "http",
            "port": cfg["waf_backend_port"],
            "description": "WAF inspection backend (sbxwaf)",
        })

    return {"backends": backends}


class BackendCreate(BaseModel):
    name: str
    servers: List[str]
    mode: str = "http"
    balance: str = "roundrobin"


@router.post("/backend", dependencies=[Depends(require_jwt)])
async def add_backend(req: BackendCreate):
    """Add a backend."""
    log.info("Add backend: %s", req.name)
    return {"success": True, "name": req.name}


@router.delete("/backend/{name}", dependencies=[Depends(require_jwt)])
async def delete_backend(name: str):
    """Delete a backend."""
    if name == "waf_inspector":
        raise HTTPException(400, "Cannot delete WAF inspector backend")
    log.info("Delete backend: %s", name)
    return {"success": True, "name": name}


# ── Certificates ──────────────────────────────────────────────────

def _parse_certificate(cert_path: Path) -> CertificateInfo:
    """Parse certificate file and extract info."""
    info = CertificateInfo(name=cert_path.stem, path=str(cert_path))

    try:
        result = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-noout",
             "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            output = result.stdout

            # Parse subject for CN
            for line in output.split('\n'):
                if 'subject=' in line.lower():
                    if 'CN=' in line or 'CN =' in line:
                        cn = line.split('CN')[-1].split('=')[-1].split(',')[0].strip()
                        if cn:
                            info.domains.append(cn)
                elif 'issuer=' in line.lower():
                    info.issuer = line.split('=', 1)[-1].strip()
                elif 'notAfter=' in line:
                    date_str = line.split('=')[1].strip()
                    try:
                        exp_date = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
                        info.expires_at = exp_date.isoformat()
                        info.days_until_expiry = (exp_date - datetime.now()).days
                        info.expired = info.days_until_expiry < 0
                    except ValueError:
                        pass
                elif 'DNS:' in line:
                    # Parse SAN domains
                    for part in line.split(','):
                        if 'DNS:' in part:
                            domain = part.split('DNS:')[-1].strip()
                            if domain and domain not in info.domains:
                                info.domains.append(domain)
    except Exception:
        pass

    return info


@router.get("/certificates", dependencies=[Depends(require_jwt)])
async def list_certificates():
    """List certificates with expiry info (public)."""
    certs = []
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")

    if cert_dir.exists():
        for f in cert_dir.glob("*.pem"):
            info = _parse_certificate(f)
            certs.append(info.model_dump())

    # Sort by expiry (soonest first)
    certs.sort(key=lambda x: x.get("days_until_expiry") or 999)

    return {
        "certificates": certs,
        "total": len(certs),
        "expiring_soon": sum(1 for c in certs if c.get("days_until_expiry", 999) <= 30 and not c.get("expired")),
        "expired": sum(1 for c in certs if c.get("expired"))
    }


@router.get("/certificates/{name}")
async def get_certificate(name: str, user=Depends(require_jwt)):
    """Get certificate details."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")

    cert_path = cert_dir / f"{name}.pem"
    if not cert_path.exists():
        raise HTTPException(status_code=404, detail="Certificate not found")

    return _parse_certificate(cert_path).model_dump()


@router.get("/certificates/expiring")
async def get_expiring_certificates(days: int = Query(default=30, le=365), user=Depends(require_jwt)):
    """Get certificates expiring within specified days."""
    result = await list_certificates()
    certs = result["certificates"]

    expiring = [c for c in certs if c.get("days_until_expiry") is not None and 0 <= c.get("days_until_expiry", 999) <= days]

    return {
        "certificates": expiring,
        "count": len(expiring),
        "threshold_days": days
    }


# ── Certificate Bundle Workflow ───────────────────────────────────

class CertBundleRequest(BaseModel):
    """Create HAProxy PEM bundle from parts."""
    name: str  # Output filename (without .pem)
    cert: str  # Server certificate PEM
    key: str   # Private key PEM
    chain: str = ""  # Intermediate CA chain PEM (optional)


@router.post("/certificates/bundle", dependencies=[Depends(require_jwt)])
def create_cert_bundle(req: CertBundleRequest):
    """Create HAProxy certificate bundle (cert + key + chain → single PEM)."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)

    # Validate certificate
    try:
        result = subprocess.run(
            ["openssl", "x509", "-noout", "-text"],
            input=req.cert, capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            raise HTTPException(400, f"Invalid certificate: {result.stderr}")
    except subprocess.TimeoutExpired:
        raise HTTPException(400, "Certificate validation timeout")

    # Validate key
    try:
        result = subprocess.run(
            ["openssl", "rsa", "-check", "-noout"],
            input=req.key, capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            # Try EC key
            result = subprocess.run(
                ["openssl", "ec", "-check", "-noout"],
                input=req.key, capture_output=True, text=True, timeout=5
            )
            if result.returncode != 0:
                raise HTTPException(400, "Invalid private key")
    except subprocess.TimeoutExpired:
        raise HTTPException(400, "Key validation timeout")

    # Build bundle: cert + key + chain (HAProxy order)
    bundle = req.cert.strip() + "\n" + req.key.strip() + "\n"
    if req.chain:
        bundle += req.chain.strip() + "\n"

    # Write bundle
    bundle_path = cert_dir / f"{req.name}.pem"
    bundle_path.write_text(bundle)
    bundle_path.chmod(0o600)

    log.info("Created certificate bundle: %s", req.name)

    # Parse and return info
    info = _parse_certificate(bundle_path)
    return {
        "success": True,
        "name": req.name,
        "path": str(bundle_path),
        "certificate": info.model_dump()
    }


class CertUploadRequest(BaseModel):
    """Upload pre-made PEM bundle."""
    name: str
    pem: str  # Full PEM bundle (cert + key + chain)


@router.post("/certificates/upload", dependencies=[Depends(require_jwt)])
async def upload_certificate(req: CertUploadRequest):
    """Upload a pre-made PEM certificate bundle."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)

    # Basic validation - check it contains a certificate
    if "-----BEGIN CERTIFICATE-----" not in req.pem:
        raise HTTPException(400, "PEM must contain a certificate")
    if "-----BEGIN" not in req.pem or "PRIVATE KEY-----" not in req.pem:
        raise HTTPException(400, "PEM must contain a private key")

    bundle_path = cert_dir / f"{req.name}.pem"
    bundle_path.write_text(req.pem)
    bundle_path.chmod(0o600)

    log.info("Uploaded certificate: %s", req.name)

    info = _parse_certificate(bundle_path)
    return {
        "success": True,
        "name": req.name,
        "path": str(bundle_path),
        "certificate": info.model_dump()
    }


@router.delete("/certificates/{name}", dependencies=[Depends(require_jwt)])
async def delete_certificate(name: str):
    """Delete a certificate bundle."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")

    # Nom de fichier, pas chemin : le contrôleur revalide, mais on ne lui passe rien de douteux.
    if not re.fullmatch(r"[A-Za-z0-9*][A-Za-z0-9._*-]{0,250}", name):
        raise HTTPException(400, "nom de certificat refusé")
    cert_path = cert_dir / f"{name}.pem"
    if not cert_path.exists():
        raise HTTPException(404, "Certificate not found")

    # #3012 : l'API tourne en `secubox` et $CERTS_DIR appartient à root (0755) — mkdir + rename
    # ici faisaient PermissionError → 500. La mise de côté (certs/backup/) est l'affaire du
    # contrôleur, en root par sudoers à argv exact (postinst). Hors boucle : c'est un sous-processus.
    def _retirer():
        return subprocess.run(["sudo", "-n", CTL, "cert", "delete", name],
                              capture_output=True, text=True, timeout=30, check=False)
    try:
        result = await asyncio.to_thread(_retirer)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("cert delete %s : contrôleur injoignable : %s", name, exc)
        raise HTTPException(502, f"contrôleur injoignable : {exc}")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip() or f"haproxyctl rc={result.returncode}"
        log.warning("cert delete %s refusé par le contrôleur : %s", name, detail)
        raise HTTPException(404 if result.returncode == 2 else 502, detail)
    backup = result.stdout.strip().split(" : ", 1)[-1] if result.stdout.strip() else ""
    log.info("Deleted certificate: %s (backed up to %s)", name, backup)
    return {"success": True, "name": name, "backup": backup}


class AcmeRequest(BaseModel):
    """ACME certificate request."""
    domain: str
    email: str = ""
    staging: bool = False  # Use staging server for testing


@router.post("/certificates/acme", dependencies=[Depends(require_jwt), Depends(exiger_mot_de_passe_change)])
def request_acme_certificate(req: AcmeRequest):
    """Request certificate via ACME (Let's Encrypt)."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)

    # Build certbot command
    cmd = [
        "certbot", "certonly",
        "--standalone",
        "--non-interactive",
        "--agree-tos",
        "-d", req.domain,
        "--cert-name", req.domain.replace(".", "_"),
    ]
    if req.email:
        cmd.extend(["--email", req.email])
    else:
        cmd.append("--register-unsafely-without-email")
    if req.staging:
        cmd.append("--staging")

    log.info("Requesting ACME certificate for: %s", req.domain)

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            return {"success": False, "error": result.stderr, "stdout": result.stdout}

        # Bundle the certificate for HAProxy
        cert_name = req.domain.replace(".", "_")
        le_dir = Path(f"/etc/letsencrypt/live/{cert_name}")

        if le_dir.exists():
            cert = (le_dir / "cert.pem").read_text()
            key = (le_dir / "privkey.pem").read_text()
            chain = (le_dir / "chain.pem").read_text()

            bundle = cert + key + chain
            bundle_path = cert_dir / f"{cert_name}.pem"
            bundle_path.write_text(bundle)
            bundle_path.chmod(0o600)

            info = _parse_certificate(bundle_path)
            return {
                "success": True,
                "domain": req.domain,
                "path": str(bundle_path),
                "certificate": info.model_dump()
            }

        return {"success": False, "error": "Certificate files not found after certbot"}

    except subprocess.TimeoutExpired:
        return {"success": False, "error": "ACME request timeout (120s)"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/certificates/{name}/renew", dependencies=[Depends(require_jwt)])
def renew_certificate(name: str):
    """Renew an existing ACME certificate."""
    try:
        result = subprocess.run(
            ["certbot", "renew", "--cert-name", name, "--force-renewal"],
            capture_output=True, text=True, timeout=120
        )

        if result.returncode == 0:
            # Re-bundle for HAProxy
            le_dir = Path(f"/etc/letsencrypt/live/{name}")
            cert_dir = Path(CERTS_DIR)
            if not cert_dir.exists():
                cert_dir = Path("/etc/haproxy/certs")

            if le_dir.exists():
                cert = (le_dir / "cert.pem").read_text()
                key = (le_dir / "privkey.pem").read_text()
                chain = (le_dir / "chain.pem").read_text()

                bundle = cert + key + chain
                bundle_path = cert_dir / f"{name}.pem"
                bundle_path.write_text(bundle)
                bundle_path.chmod(0o600)

                log.info("Renewed and bundled certificate: %s", name)
                return {"success": True, "name": name, "renewed": True}

        return {"success": False, "error": result.stderr}

    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Renewal timeout"}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── Auto-Repair ───────────────────────────────────────────────────

@router.post("/repair", dependencies=[Depends(require_jwt)])
def repair_haproxy():
    """Auto-repair HAProxy: check config, fix vhosts, reload."""
    repairs = []

    # 1. Validate HAProxy config
    try:
        result = subprocess.run(
            ["haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            repairs.append({"action": "config_check", "status": "error", "message": result.stderr})
            # Try to restore backup
            backup = Path("/etc/haproxy/haproxy.cfg.bak")
            if backup.exists():
                shutil.copy(backup, "/etc/haproxy/haproxy.cfg")
                repairs.append({"action": "restore_backup", "status": "ok"})
        else:
            repairs.append({"action": "config_check", "status": "ok"})
    except Exception as e:
        repairs.append({"action": "config_check", "status": "error", "message": str(e)})

    # 2. Ensure certs directory exists
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir.mkdir(parents=True, exist_ok=True)
        repairs.append({"action": "create_certs_dir", "status": "ok"})

    # 3. Reload HAProxy
    try:
        result = subprocess.run(
            ["systemctl", "reload", "haproxy"],
            capture_output=True, text=True, timeout=10
        )
        repairs.append({
            "action": "reload",
            "status": "ok" if result.returncode == 0 else "error",
            "message": result.stderr if result.returncode != 0 else None
        })
    except Exception as e:
        repairs.append({"action": "reload", "status": "error", "message": str(e)})

    return {"success": all(r["status"] == "ok" for r in repairs), "repairs": repairs}


@router.post("/certificates/repair", dependencies=[Depends(require_jwt)])
def repair_certificates():
    """Auto-repair: renew expiring certificates."""
    cert_dir = Path(CERTS_DIR)
    if not cert_dir.exists():
        cert_dir = Path("/etc/haproxy/certs")

    repaired = []
    failed = []

    # Find expiring certs
    for f in cert_dir.glob("*.pem"):
        info = _parse_certificate(f)
        days = info.days_until_expiry

        # Renew if expired or expiring within 7 days
        if days is not None and days <= 7:
            cert_name = f.stem

            # Try ACME renewal
            try:
                result = subprocess.run(
                    ["certbot", "renew", "--cert-name", cert_name, "--force-renewal"],
                    capture_output=True, text=True, timeout=120
                )

                if result.returncode == 0:
                    # Re-bundle
                    le_dir = Path(f"/etc/letsencrypt/live/{cert_name}")
                    if le_dir.exists():
                        cert = (le_dir / "cert.pem").read_text()
                        key = (le_dir / "privkey.pem").read_text()
                        chain = (le_dir / "chain.pem").read_text()
                        f.write_text(cert + key + chain)
                        repaired.append({"name": cert_name, "days_was": days, "renewed": True})
                    else:
                        failed.append({"name": cert_name, "error": "No Let's Encrypt cert found"})
                else:
                    failed.append({"name": cert_name, "error": result.stderr[:200]})
            except Exception as e:
                failed.append({"name": cert_name, "error": str(e)})

    # Reload HAProxy if any renewed
    if repaired:
        subprocess.run(["systemctl", "reload", "haproxy"], timeout=10)

    return {
        "success": len(failed) == 0,
        "repaired": repaired,
        "failed": failed,
        "checked": len(list(cert_dir.glob("*.pem")))
    }


@router.post("/vhosts/repair", dependencies=[Depends(require_jwt)])
async def repair_vhosts():
    """Auto-repair: sync vhosts, fix backends, regenerate config."""
    repairs = []

    # 1. Ensure vhosts directory
    vhosts_dir = Path("/etc/haproxy/vhosts.d")
    vhosts_dir.mkdir(parents=True, exist_ok=True)

    # 2. Check all vhosts have certs
    vhosts = await list_vhosts()
    missing_certs = []
    for v in vhosts.get("vhosts", []):
        if v.get("ssl"):
            cert_path = Path(CERTS_DIR) / f"{v['name']}.pem"
            if not cert_path.exists():
                missing_certs.append(v["domain"])

    if missing_certs:
        repairs.append({
            "action": "check_certs",
            "status": "warning",
            "missing": missing_certs[:10]
        })
    else:
        repairs.append({"action": "check_certs", "status": "ok"})

    # 3. Regenerate HAProxy config
    try:
        result = subprocess.run(
            ["haproxyctl", "generate"],
            capture_output=True, text=True, timeout=30
        )
        repairs.append({
            "action": "regenerate_config",
            "status": "ok" if result.returncode == 0 else "warning"
        })
    except FileNotFoundError:
        repairs.append({"action": "regenerate_config", "status": "skipped", "message": "haproxyctl not found"})
    except Exception as e:
        repairs.append({"action": "regenerate_config", "status": "error", "message": str(e)})

    # 4. Reload
    try:
        subprocess.run(["systemctl", "reload", "haproxy"], timeout=10)
        repairs.append({"action": "reload", "status": "ok"})
    except Exception:
        repairs.append({"action": "reload", "status": "error"})

    return {"success": True, "repairs": repairs}


# ── ACLs ──────────────────────────────────────────────────────────

@router.get("/acls", dependencies=[Depends(require_jwt)])
async def list_acls():
    """List HAProxy ACLs."""
    cfg = _get_haproxy_config() or {}
    acls = cfg.get("acls", {})
    return {"acls": list(acls.values()) if isinstance(acls, dict) else []}


class ACLCreate(BaseModel):
    name: str
    type: str  # path_beg, hdr_host, src, etc.
    pattern: str
    action: str = "use_backend"
    target: str = ""


@router.post("/acl", dependencies=[Depends(require_jwt)])
async def add_acl(req: ACLCreate):
    """Add an ACL rule."""
    log.info("Add ACL: %s (%s %s)", req.name, req.type, req.pattern)
    return {"success": True, "name": req.name}


# ── Actions ───────────────────────────────────────────────────────

@router.post("/reload", dependencies=[Depends(require_jwt)])
def reload_haproxy():
    """Reload HAProxy."""
    result = subprocess.run(
        ["systemctl", "reload", "haproxy"],
        capture_output=True, text=True, timeout=10
    )
    log.info("HAProxy reload: %s", "ok" if result.returncode == 0 else "fail")
    return {"success": result.returncode == 0}


@router.post("/restart", dependencies=[Depends(require_jwt)])
def restart_haproxy():
    """Restart HAProxy."""
    result = subprocess.run(
        ["systemctl", "restart", "haproxy"],
        capture_output=True, text=True, timeout=30
    )
    log.info("HAProxy restart: %s", "ok" if result.returncode == 0 else "fail")
    return {"success": result.returncode == 0}


@router.post("/generate", dependencies=[Depends(require_jwt)])
async def generate_config():
    """Generate HAProxy config with WAF integration."""
    cfg = _cfg()
    vhosts = _load_vhosts()
    backends = _load_backends()

    # Build HAProxy config
    config_lines = [
        "# SecuBox HAProxy Configuration (Auto-generated)",
        "# WAF Integration: %s" % ("enabled" if cfg["waf_enabled"] else "disabled"),
        "",
        "global",
        "    daemon",
        "    maxconn 4096",
        "    stats socket /run/haproxy/admin.sock mode 660 level admin",
        "    log /dev/log local0",
        "",
        "defaults",
        "    mode http",
        "    timeout connect 5s",
        "    timeout client 30s",
        "    timeout server 30s",
        "    log global",  # #4123 : sans elle, aucun journal d'accès
        "    option httplog",
        "    option dontlognull",
        "    option dontlog-normal",
        "    option forwardfor",
        "",
    ]

    # Stats frontend
    config_lines.extend([
        "frontend stats",
        f"    bind *:{cfg['stats_port']}",
        "    stats enable",
        "    stats uri /stats",
        "    stats refresh 10s",
        "",
    ])

    # HTTP frontend
    config_lines.extend([
        "frontend http-in",
        f"    bind *:{cfg['http_port']}",
        "    mode http",
        *lignes_effacer_verdicts(),
    ])

    # WebUI Obfuscation (issue #44) — strict regex ACL at top of frontend
    try:
        _ident = _webui_identity.get_identity()
        config_lines.extend([
            "    # WebUI Obfuscation (issue #44)",
            f"    acl is_webui_admin hdr(host) -m reg {_ident['regex']}",
            "    use_backend webui_direct if is_webui_admin",
        ])
    except ValueError:
        # SECUBOX_HOSTNAME not set — skip the strict ACL (legacy behaviour)
        _ident = None

    # ACLs for vhosts
    for vh in vhosts:
        if vh.get("enabled"):
            try:
                _admin = _webui_identity.get_identity()["admin_domain"]
                if vh.get("domain") == _admin:
                    continue
            except ValueError:
                pass
            config_lines.append(f"    acl host_{vh['name']} hdr(host) -i {vh['domain']}")

    # Use backend rules (through WAF if enabled)
    for vh in vhosts:
        if vh.get("enabled"):
            try:
                _admin = _webui_identity.get_identity()["admin_domain"]
                if vh.get("domain") == _admin:
                    continue
            except ValueError:
                pass
            if cfg["waf_enabled"] and not vh.get("waf_bypass"):
                config_lines.append(f"    use_backend sbxwaf_inspector if host_{vh['name']}")
            else:
                config_lines.append(f"    use_backend {vh['backend']} if host_{vh['name']}")

    config_lines.extend([
        "    default_backend fallback",
        "",
    ])

    # HTTPS frontend (similar structure)
    config_lines.extend([
        "frontend https-in",
        f"    bind *:{cfg['https_port']} ssl crt /etc/haproxy/certs/",
        "    mode http",
        *lignes_effacer_verdicts(),
    ])

    # WebUI Obfuscation (issue #44) — strict regex ACL at top of frontend
    try:
        _ident = _webui_identity.get_identity()
        config_lines.extend([
            "    # WebUI Obfuscation (issue #44)",
            f"    acl is_webui_admin hdr(host) -m reg {_ident['regex']}",
            "    use_backend webui_direct if is_webui_admin",
        ])
    except ValueError:
        _ident = None

    for vh in vhosts:
        if vh.get("enabled") and vh.get("ssl"):
            try:
                _admin = _webui_identity.get_identity()["admin_domain"]
                if vh.get("domain") == _admin:
                    continue
            except ValueError:
                pass
            config_lines.append(f"    acl host_{vh['name']} hdr(host) -i {vh['domain']}")

    for vh in vhosts:
        if vh.get("enabled") and vh.get("ssl"):
            try:
                _admin = _webui_identity.get_identity()["admin_domain"]
                if vh.get("domain") == _admin:
                    continue
            except ValueError:
                pass
            if cfg["waf_enabled"] and not vh.get("waf_bypass"):
                config_lines.append(f"    use_backend sbxwaf_inspector if host_{vh['name']}")
            else:
                config_lines.append(f"    use_backend {vh['backend']} if host_{vh['name']}")

    config_lines.extend([
        "    default_backend fallback",
        "",
    ])

    # Onions (#3112, #3123) : même frontal que haproxyctl generate (qui fait foi). Jamais webui_direct :
    # WAF désactivé ⇒ fallback (503), l'onion se ferme plutôt que de contourner l'inspection.
    config_lines.extend(frontal_onion_in(
        "waf_inspector" if cfg["waf_enabled"] else "fallback"))

    # WAF inspector backend (sbxwaf)
    if cfg["waf_enabled"]:
        config_lines.extend([
            "# WAF Inspector Backend (routes to sbxwaf for inspection)",
            "backend waf_inspector",
            "    mode http",
            "    option forwardfor",
            "    http-request set-header X-Real-IP %[src]",
            "    http-request set-header X-Forwarded-Proto %[ssl_fc,iif(https,http)]",
            f"    server waf 127.0.0.1:{cfg['waf_backend_port']} check",
            "",
        ])

    # WebUI direct backend (issue #44 — only emitted when strict ACL is in use)
    try:
        _webui_identity.get_identity()
        config_lines.extend([
            "",
            "backend webui_direct",
            "    mode http",
            "    server srv0 127.0.0.1:9080 check",
        ])
    except ValueError:
        pass

    # User backends
    for be in backends:
        config_lines.extend([
            f"backend {be['name']}",
            f"    mode {be.get('mode', 'http')}",
            f"    balance {be.get('balance', 'roundrobin')}",
        ])
        for i, srv in enumerate(be.get("servers", [])):
            config_lines.append(f"    server srv{i} {srv} check")
        config_lines.append("")

    # Fallback backend
    config_lines.extend([
        "backend fallback",
        "    mode http",
        "    http-request deny deny_status 503",
        "",
    ])

    config_text = "\n".join(config_lines)

    # Write config
    Path(HAPROXY_CFG).parent.mkdir(parents=True, exist_ok=True)
    Path(HAPROXY_CFG).write_text(config_text)

    # Validate config
    result = subprocess.run(
        ["haproxy", "-c", "-f", HAPROXY_CFG],
        capture_output=True, text=True, timeout=10
    )

    # Sync WAF routes
    await sync_waf_routes()

    return {
        "success": result.returncode == 0,
        "config_path": HAPROXY_CFG,
        "validation": result.stderr or result.stdout,
        "vhosts": len(vhosts),
        "backends": len(backends),
        "waf_enabled": cfg["waf_enabled"],
    }


@router.get("/config", dependencies=[Depends(require_jwt)])
async def get_config_file():
    """Get current HAProxy config file."""
    cfg_path = Path(HAPROXY_CFG)
    if not cfg_path.exists():
        return {"config": "", "exists": False}
    return {"config": cfg_path.read_text(), "exists": True}


@router.get("/health")
async def health():
    """Health check endpoint (public)."""
    checks = {
        "api": "ok",
        "haproxyctl": "ok" if Path(CTL).exists() else "missing",
        "haproxy": "running" if _haproxy_running() else "stopped",
        "config": "ok" if Path(HAPROXY_CFG).exists() else "missing"
    }

    if _cfg()["waf_enabled"]:
        checks["waf"] = "available" if _waf_available() else "unavailable"

    overall = "healthy" if checks["haproxy"] == "running" else "degraded"

    return {
        "status": overall,
        "module": "haproxy",
        "checks": checks
    }


# ═══════════════════════════════════════════════════════════════════════
# STATS HISTORY
# ═══════════════════════════════════════════════════════════════════════

@router.get("/stats/history")
async def get_stats_history(
    hours: int = Query(default=24, le=168),
    user=Depends(require_jwt)
):
    """Get HAProxy stats history."""
    history = _load_json(STATS_HISTORY_FILE, {"records": []})
    records = history.get("records", [])

    # Filter by time
    cutoff = datetime.now() - timedelta(hours=hours)
    cutoff_str = cutoff.isoformat()
    records = [r for r in records if r.get("timestamp", "") >= cutoff_str]

    return {
        "records": records,
        "period_hours": hours,
        "count": len(records)
    }


@router.get("/stats/summary")
async def get_stats_summary(user=Depends(require_jwt)):
    """Get aggregated stats summary."""
    cached = stats_cache.get("stats_summary")
    if cached:
        return cached

    data = _send_stats_command("show stat")
    if not data:
        return {"error": "Stats not available"}

    stats = _parse_stats_csv(data)

    summary = {
        "frontends": [],
        "backends": [],
        "totals": {
            "current_sessions": 0,
            "total_requests": 0,
            "bytes_in": 0,
            "bytes_out": 0
        }
    }

    for stat in stats:
        pxname = stat.get("pxname", "")
        svname = stat.get("svname", "")
        status = stat.get("status", "")

        if svname == "FRONTEND":
            sessions = int(stat.get("scur", 0) or 0)
            requests = int(stat.get("req_tot", 0) or 0)
            bytes_in = int(stat.get("bin", 0) or 0)
            bytes_out = int(stat.get("bout", 0) or 0)

            summary["frontends"].append({
                "name": pxname,
                "status": status,
                "sessions": sessions,
                "requests": requests,
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "bytes_in_human": _human_bytes(bytes_in),
                "bytes_out_human": _human_bytes(bytes_out)
            })

            summary["totals"]["current_sessions"] += sessions
            summary["totals"]["total_requests"] += requests
            summary["totals"]["bytes_in"] += bytes_in
            summary["totals"]["bytes_out"] += bytes_out

        elif svname == "BACKEND":
            summary["backends"].append({
                "name": pxname,
                "status": status,
                "active_servers": int(stat.get("act", 0) or 0),
                "backup_servers": int(stat.get("bck", 0) or 0),
                "sessions": int(stat.get("scur", 0) or 0),
                "bytes_in": int(stat.get("bin", 0) or 0),
                "bytes_out": int(stat.get("bout", 0) or 0),
                "response_time_avg": int(stat.get("ttime", 0) or 0)
            })

    summary["totals"]["bytes_in_human"] = _human_bytes(summary["totals"]["bytes_in"])
    summary["totals"]["bytes_out_human"] = _human_bytes(summary["totals"]["bytes_out"])
    summary["timestamp"] = datetime.now().isoformat()

    stats_cache.set("stats_summary", summary)
    return summary


def _human_bytes(b: int) -> str:
    """Convert bytes to human-readable format."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"


# ═══════════════════════════════════════════════════════════════════════
# HEALTH HISTORY
# ═══════════════════════════════════════════════════════════════════════

@router.get("/health/history")
async def get_health_history(
    name: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    user=Depends(require_jwt)
):
    """Get backend health history."""
    history = _load_json(HEALTH_HISTORY_FILE, {"records": []})
    records = history.get("records", [])

    if name:
        records = [r for r in records if r.get("name") == name]

    records = sorted(records, key=lambda x: x.get("timestamp", ""), reverse=True)

    return {
        "records": records[:limit],
        "total": len(records)
    }


@router.get("/health/backends")
async def get_backends_health(user=Depends(require_jwt)):
    """Get current health status of all backends."""
    data = _send_stats_command("show stat")
    if not data:
        return {"backends": [], "error": "Stats not available"}

    stats = _parse_stats_csv(data)
    backends = []

    for stat in stats:
        if stat.get("svname") == "BACKEND":
            status = stat.get("status", "UNKNOWN")
            health = HealthStatus.HEALTHY if status == "UP" else (
                HealthStatus.DEGRADED if status in ["NOLB", "DRAIN"] else HealthStatus.UNHEALTHY
            )

            backends.append({
                "name": stat.get("pxname", ""),
                "status": health.value,
                "haproxy_status": status,
                "active_servers": int(stat.get("act", 0) or 0),
                "backup_servers": int(stat.get("bck", 0) or 0),
                "sessions": int(stat.get("scur", 0) or 0),
                "session_max": int(stat.get("smax", 0) or 0),
                "bytes_in": int(stat.get("bin", 0) or 0),
                "bytes_out": int(stat.get("bout", 0) or 0),
                "response_time_avg": int(stat.get("ttime", 0) or 0)
            })

    healthy = sum(1 for b in backends if b["status"] == "healthy")

    return {
        "backends": backends,
        "healthy": healthy,
        "unhealthy": len(backends) - healthy,
        "total": len(backends)
    }


# ═══════════════════════════════════════════════════════════════════════
# CONFIG BACKUP / VERSIONING
# ═══════════════════════════════════════════════════════════════════════

@router.get("/config/backups")
async def list_config_backups(user=Depends(require_jwt)):
    """List configuration backups."""
    backups = []

    for f in sorted(CONFIG_BACKUP_DIR.glob("*.cfg"), reverse=True):
        stat = f.stat()
        backups.append({
            "name": f.name,
            "path": str(f),
            "size": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat()
        })

    return {
        "backups": backups[:50],  # Last 50 backups
        "count": len(backups)
    }


@router.post("/config/backup")
async def create_config_backup(user=Depends(require_jwt)):
    """Create a backup of current configuration."""
    cfg_path = Path(HAPROXY_CFG)
    if not cfg_path.exists():
        raise HTTPException(status_code=404, detail="Config file not found")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"haproxy_{timestamp}.cfg"
    backup_path = CONFIG_BACKUP_DIR / backup_name

    # Copy config
    backup_path.write_text(cfg_path.read_text())

    log.info("Created config backup: %s", backup_name)

    return {
        "status": "success",
        "backup": {
            "name": backup_name,
            "path": str(backup_path),
            "size": backup_path.stat().st_size,
            "created_at": datetime.now().isoformat()
        }
    }


@router.get("/config/backups/{name}")
async def get_config_backup(name: str, user=Depends(require_jwt)):
    """Get content of a specific backup."""
    backup_path = CONFIG_BACKUP_DIR / name
    if not backup_path.exists():
        raise HTTPException(status_code=404, detail="Backup not found")

    return {
        "name": name,
        "content": backup_path.read_text(),
        "size": backup_path.stat().st_size,
        "created_at": datetime.fromtimestamp(backup_path.stat().st_mtime).isoformat()
    }


@router.post("/config/restore/{name}")
def restore_config_backup(name: str, user=Depends(require_jwt)):
    """Restore configuration from backup."""
    backup_path = CONFIG_BACKUP_DIR / name
    if not backup_path.exists():
        raise HTTPException(status_code=404, detail="Backup not found")

    cfg_path = Path(HAPROXY_CFG)

    # Backup current config first
    if cfg_path.exists():
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        pre_restore_name = f"haproxy_pre_restore_{timestamp}.cfg"
        (CONFIG_BACKUP_DIR / pre_restore_name).write_text(cfg_path.read_text())

    # Restore from backup
    cfg_path.write_text(backup_path.read_text())

    # Validate config
    result = subprocess.run(
        ["haproxy", "-c", "-f", str(cfg_path)],
        capture_output=True, text=True, timeout=10
    )

    log.info("Restored config from backup: %s", name)

    return {
        "status": "success",
        "backup": name,
        "validation": {
            "valid": result.returncode == 0,
            "message": result.stderr or result.stdout
        }
    }


@router.delete("/config/backups/{name}")
async def delete_config_backup(name: str, user=Depends(require_jwt)):
    """Delete a configuration backup."""
    backup_path = CONFIG_BACKUP_DIR / name
    if not backup_path.exists():
        raise HTTPException(status_code=404, detail="Backup not found")

    backup_path.unlink()
    log.info("Deleted config backup: %s", name)

    return {"status": "success", "deleted": name}


@router.post("/config/diff")
def diff_config(backup_name: str = Query(...), user=Depends(require_jwt)):
    """Compare current config with a backup."""
    backup_path = CONFIG_BACKUP_DIR / backup_name
    if not backup_path.exists():
        raise HTTPException(status_code=404, detail="Backup not found")

    cfg_path = Path(HAPROXY_CFG)
    if not cfg_path.exists():
        raise HTTPException(status_code=404, detail="Current config not found")

    try:
        result = subprocess.run(
            ["diff", "-u", str(backup_path), str(cfg_path)],
            capture_output=True, text=True, timeout=10
        )

        return {
            "has_changes": result.returncode != 0,
            "diff": result.stdout,
            "backup": backup_name,
            "current": str(cfg_path)
        }
    except Exception as e:
        return {"error": str(e)}


# ═══════════════════════════════════════════════════════════════════════
# WEBHOOKS
# ═══════════════════════════════════════════════════════════════════════

@router.get("/webhooks")
async def list_webhooks(user=Depends(require_jwt)):
    """List configured webhooks."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})
    return {
        "webhooks": data.get("webhooks", []),
        "available_events": [
            "backend_up", "backend_down", "cert_expiring",
            "config_changed", "reload_success", "reload_failed"
        ]
    }


class WebhookCreate(BaseModel):
    url: str
    events: List[str] = ["backend_down", "cert_expiring"]
    secret: Optional[str] = None
    enabled: bool = True


@router.post("/webhooks")
async def add_webhook(config: WebhookCreate, user=Depends(require_jwt)):
    """Add a webhook."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    webhook_id = hashlib.sha256(f"{config.url}{time.time()}".encode()).hexdigest()[:12]

    webhook = {
        "id": webhook_id,
        "url": config.url,
        "events": config.events,
        "secret": config.secret,
        "enabled": config.enabled,
        "created_at": datetime.now().isoformat(),
        "last_triggered": None,
        "failure_count": 0
    }

    data["webhooks"].append(webhook)
    _save_json(WEBHOOKS_FILE, data)

    return {"status": "success", "webhook": webhook}


@router.delete("/webhooks/{webhook_id}")
async def delete_webhook(webhook_id: str, user=Depends(require_jwt)):
    """Delete a webhook."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    original_len = len(data["webhooks"])
    data["webhooks"] = [w for w in data["webhooks"] if w.get("id") != webhook_id]

    if len(data["webhooks"]) == original_len:
        raise HTTPException(status_code=404, detail="Webhook not found")

    _save_json(WEBHOOKS_FILE, data)
    return {"status": "success"}


@router.post("/webhooks/{webhook_id}/test")
async def test_webhook(webhook_id: str, user=Depends(require_jwt)):
    """Test a webhook with a sample payload."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    webhook = next((w for w in data["webhooks"] if w.get("id") == webhook_id), None)
    if not webhook:
        raise HTTPException(status_code=404, detail="Webhook not found")

    test_payload = {
        "event": "test",
        "timestamp": datetime.now().isoformat(),
        "payload": {"message": "This is a test webhook from SecuBox HAProxy"}
    }

    try:
        headers = {"Content-Type": "application/json"}
        if webhook.get("secret"):
            sig = hmac.new(
                webhook["secret"].encode(),
                json.dumps(test_payload).encode(),
                hashlib.sha256
            ).hexdigest()
            headers["X-SecuBox-Signature"] = f"sha256={sig}"

        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(webhook["url"], json=test_payload, headers=headers)
            return {
                "status": "success",
                "response_code": resp.status_code,
                "response_body": resp.text[:500]
            }
    except Exception as e:
        return {"status": "error", "error": str(e)}


# ═══════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════

@router.get("/summary")
async def get_haproxy_summary(user=Depends(require_jwt)):
    """Get comprehensive HAProxy summary."""
    cfg = _cfg()
    running = _haproxy_running()
    vhosts = _load_vhosts()
    backends = _load_backends()

    # Get stats summary
    data = _send_stats_command("show stat")
    stats = _parse_stats_csv(data) if data else []

    total_sessions = 0
    total_requests = 0
    backends_up = 0
    backends_total = 0

    for stat in stats:
        if stat.get("svname") == "FRONTEND":
            total_sessions += int(stat.get("scur", 0) or 0)
            total_requests += int(stat.get("req_tot", 0) or 0)
        elif stat.get("svname") == "BACKEND":
            backends_total += 1
            if stat.get("status") == "UP":
                backends_up += 1

    # Get certificate summary
    certs_result = await list_certificates()

    return {
        "service": {
            "running": running,
            "http_port": cfg["http_port"],
            "https_port": cfg["https_port"],
            "waf_enabled": cfg["waf_enabled"],
            "waf_available": _waf_available()
        },
        "traffic": {
            "current_sessions": total_sessions,
            "total_requests": total_requests
        },
        "vhosts": {
            "total": len(vhosts),
            "enabled": sum(1 for v in vhosts if v.get("enabled", True)),
            "waf_protected": sum(1 for v in vhosts if not v.get("waf_bypass", False))
        },
        "backends": {
            "total": backends_total,
            "healthy": backends_up,
            "unhealthy": backends_total - backends_up
        },
        "certificates": {
            "total": certs_result["total"],
            "expiring_soon": certs_result["expiring_soon"],
            "expired": certs_result["expired"]
        },
        "timestamp": datetime.now().isoformat()
    }


# ═══════════════════════════════════════════════════════════════════════
# MIGRATION
# ═══════════════════════════════════════════════════════════════════════

class MigrateRequest(BaseModel):
    source: str = "192.168.255.1"


@router.post("/migrate", dependencies=[Depends(require_jwt)])
async def migrate(req: MigrateRequest):
    """Migrate HAProxy config from OpenWrt SecuBox."""
    import asyncio

    def do_migrate():
        return subprocess.run(
            [CTL, "migrate", req.source],
            capture_output=True, text=True, timeout=300
        )

    result = await asyncio.get_event_loop().run_in_executor(None, do_migrate)

    if result.returncode == 0:
        log.info("Migration completed from %s", req.source)
        # Try to parse JSON output
        try:
            data = json.loads(result.stdout)
            return {"success": True, **data}
        except json.JSONDecodeError:
            return {"success": True, "message": "Migration completed"}
    else:
        log.error("Migration failed: %s", result.stderr)
        return {"success": False, "error": result.stderr or "Migration failed"}


# ══════════════════════════════════════════════════════════════════
# WebUI Identity Endpoints (issue #44 — admin.<HOSTNAME>.<SUFFIX> only)
# ══════════════════════════════════════════════════════════════════

# CE NOM D'HOTE EST UNE CLE, PAS UNE INFORMATION ANODINE (#1261).
#
# La docstring disait « No auth required (info is not secret) ». C'etait vrai
# tant que l'obfuscation du domaine admin (#44) n'etait pas porteuse. Elle
# l'est : c'est la SEULE barriere devant les centaines de routes d'admin encore
# sans garde (#1256), et le vhost admin est route par le backend `webui_direct`,
# qui court-circuite l'inspection sbxwaf (#861).
#
# ET LA SOCKET N'EST PAS LA PROTECTION QU'ON CROYAIT. Le test justifiait le
# libre acces par « the unix socket is root-only at the filesystem level » :
# nginx proxifie `/api/v1/haproxy/` vers cette socket SANS auth_request, depuis
# un bloc `server` attrape-tout, et l'unite tourne en `UMask=0000`. Rendre le
# domaine admin a un anonyme, c'est lui donner l'adresse de la porte qu'on
# esperait qu'il ne trouve pas.
@app.get("/webui/admin-domain", dependencies=[Depends(require_jwt)])
async def webui_admin_domain():
    """Return the canonical admin URL identity for this board.

    Reads /etc/default/secubox. GARDE (#1261) : ce nom d'hote est la seule
    barriere devant les routes d'admin encore sans garde — voir la note
    au-dessus du decorateur.
    """
    try:
        return _webui_identity.get_identity()
    except ValueError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e


def _render_nginx_vhost(ident: dict) -> str:
    """Render the secubox-local nginx vhost with strict regex server_name."""
    host_esc = ident["hostname"].replace(".", r"\.")
    suffix_esc = ident["domain_suffix"].replace(".", r"\.")
    regex = rf"~^admin\.{host_esc}\.{suffix_esc}$"
    return (
        "# SecuBox WebUI — strict-regex obfuscation (issue #44)\n"
        "# Generated by /api/v1/haproxy/webui/nginx-config — do not edit by hand.\n"
        "server {\n"
        "    listen 0.0.0.0:9080;\n"
        f"    server_name {regex};\n"
        "    root /usr/share/secubox/www;\n"
        "    index index.html;\n"
        "    location / { try_files $uri $uri/ /index.html; }\n"
        "    include /etc/nginx/secubox.d/*.conf;\n"
        "    include /etc/nginx/snippets/api-error.conf;\n"
        "    location /health {\n"
        "        return 200 '{\"status\":\"ok\"}';\n"
        "        add_header Content-Type application/json;\n"
        "    }\n"
        "}\n"
    )


# Garde avec /webui/admin-domain, et pas separement : ce rendu CONTIENT la
# regex du domaine admin, plus la topologie interne (port 9080, racine servie,
# includes). Fermer l'un en laissant l'autre ne fermerait rien.
@app.get("/webui/nginx-config", response_class=PlainTextResponse, dependencies=[Depends(require_jwt)])
async def webui_nginx_config():
    """Return the rendered nginx vhost for the WebUI (text/plain).

    Garde comme /webui/admin-domain, dont le contenu est derivable (#1261).
    Unix socket access is root-only (postinst trigger context).
    """
    try:
        ident = _webui_identity.get_identity()
    except ValueError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    return _render_nginx_vhost(ident)


@app.post("/webui/refresh", status_code=204,
          dependencies=[Depends(require_jwt)])
async def webui_refresh():
    """Invalidate the cached identity. Call after editing /etc/default/secubox."""
    _webui_identity.invalidate_cache()
    return Response(status_code=204)


app.include_router(router)
