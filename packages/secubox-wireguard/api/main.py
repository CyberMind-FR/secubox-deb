# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
secubox-wireguard - FastAPI application
Port de luci-app-wireguard-dashboard vers Debian

Three-fold architecture:
  - /components : what is this module made of
  - /status     : health and runtime state
  - /access     : how to connect

Enhanced features (v2.0.0):
  - Connection stats and traffic monitoring
  - Peer activity history
  - Handshake monitoring
  - Bandwidth tracking per peer
  - Webhook notifications
  - Background health monitoring
  - Config backup/restore
"""
import asyncio
import json
import subprocess
import base64
import os
import time
import threading
import hashlib
import hmac
import httpx
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
from enum import Enum

from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks, Query
from pydantic import BaseModel, Field
from secubox_core.auth import router as auth_router, require_jwt
from secubox_core.logger import get_logger
from secubox_core.auth import require_lecture

log = get_logger("wireguard")

# Data paths
DATA_DIR = Path("/var/lib/secubox/wireguard")
STATS_HISTORY_FILE = DATA_DIR / "stats_history.json"
PEER_HISTORY_FILE = DATA_DIR / "peer_history.json"
WEBHOOKS_FILE = DATA_DIR / "webhooks.json"
CONFIG_BACKUP_DIR = DATA_DIR / "config_backups"

DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_BACKUP_DIR.mkdir(parents=True, exist_ok=True)


# ═══════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════

class PeerStatus(str, Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class PeerStats(BaseModel):
    name: str
    public_key: str
    status: PeerStatus
    last_handshake: Optional[str] = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    endpoint: Optional[str] = None
    allowed_ips: List[str] = []


class TrafficSnapshot(BaseModel):
    timestamp: str
    interface: str
    total_rx_bytes: int = 0
    total_tx_bytes: int = 0
    peer_count: int = 0
    online_peers: int = 0


class WebhookConfig(BaseModel):
    id: str
    url: str
    events: List[str] = ["peer_connected", "peer_disconnected", "handshake_timeout"]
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


stats_cache = StatsCache(ttl_seconds=30)


# ═══════════════════════════════════════════════════════════════════════
# Helper Functions
# ═══════════════════════════════════════════════════════════════════════

def _load_json(path: Path, default=None) -> Any:
    if default is None:
        default = {}
    try:
        if path.exists():
            return json.loads(path.read_text())
    except (json.JSONDecodeError, IOError):
        pass
    return default


def _save_json(path: Path, data: Any):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def _human_bytes(b: int) -> str:
    """Convert bytes to human-readable format."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"


class WgDumpError(Exception):
    """`wgctl dump` en échec (code, délai, exception) : ce n'est pas « aucun pair » (#3190)."""


def _parse_wg_show() -> Dict[str, Any]:
    """Parse `wg show all dump` for all interfaces.

    With the `all` prefix, every line begins with the interface name:
      interface line (5 fields): iface, private-key, public-key, listen-port, fwmark
      peer line      (9 fields): iface, public-key, preshared-key, endpoint,
                                 allowed-ips, latest-handshake, rx, tx, keepalive
    The interface private key (field 2 of the interface line) is deliberately
    never read into the result — this runs as root, so the dump contains the
    real key and any of it in a response would be a disclosure.

    Lève WgDumpError si `wgctl dump` échoue : une panne ne doit jamais se lire
    comme une liste vide (#3190).
    """
    result = {"interfaces": {}}
    try:
        proc = subprocess.run(
            # wgctl dump : le même format, clés privée et partagée masquées
            # (#1785) — plus de `sudo wg show *`, qui livrait la clé privée.
            ["sudo", "-n", "/usr/sbin/wgctl", "dump"],
            capture_output=True, text=True, timeout=5
        )
        if proc.returncode != 0:
            raison = (proc.stderr or "").strip()[:200] or f"code {proc.returncode}"
            raise WgDumpError(raison)

        for line in proc.stdout.strip().split("\n"):
            if not line:
                continue
            parts = line.split("\t")
            iface = parts[0]

            if len(parts) == 5:
                # Interface line — private key (parts[1]) intentionally dropped.
                result["interfaces"][iface] = {
                    "public_key": parts[2],
                    "listen_port": int(parts[3]) if parts[3] not in ("(none)", "off") else None,
                    "peers": []
                }
            elif len(parts) == 9:
                entry = result["interfaces"].setdefault(
                    iface, {"public_key": "", "listen_port": None, "peers": []}
                )
                entry["peers"].append({
                    "public_key": parts[1],
                    "preshared_key": parts[2] != "(none)",
                    "endpoint": parts[3] if parts[3] != "(none)" else None,
                    "allowed_ips": parts[4].split(",") if parts[4] != "(none)" else [],
                    "last_handshake": int(parts[5]) if parts[5] != "0" else None,
                    "rx_bytes": int(parts[6]),
                    "tx_bytes": int(parts[7]),
                    "persistent_keepalive": int(parts[8]) if parts[8] != "off" else None,
                })
    except WgDumpError:
        raise
    except subprocess.TimeoutExpired as e:
        raise WgDumpError("délai dépassé (5 s)") from e
    except Exception as e:
        log.error("Error parsing wg show: %s", e)
        raise WgDumpError(f"{type(e).__name__}: {e}") from e

    return result


def _wg_data_ou_503() -> Dict[str, Any]:
    """Relevé wgctl pour une route : 503 explicite si le dump est en échec."""
    try:
        return _parse_wg_show()
    except WgDumpError as e:
        log.error("wgctl dump en échec : %s", e)
        raise HTTPException(status_code=503, detail=f"wgctl dump en échec : {e}")


async def _trigger_webhooks(event: str, payload: dict):
    """Trigger webhooks for events."""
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
                "payload": payload,
                "source": "secubox-wireguard"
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


# ═══════════════════════════════════════════════════════════════════════
# Background Tasks
# ═══════════════════════════════════════════════════════════════════════

_stats_collector_task: Optional[asyncio.Task] = None
_previous_peer_status: Dict[str, bool] = {}


async def _periodic_stats_collector():
    """Collect WireGuard stats periodically."""
    global _previous_peer_status

    while True:
        try:
            await asyncio.sleep(60)  # Collect every minute

            try:
                wg_data = _parse_wg_show()
            except WgDumpError as e:
                log.warning("collecte de stats ignorée, wgctl dump en échec : %s", e)
                continue
            history = _load_json(STATS_HISTORY_FILE, {"records": []})

            for iface, iface_data in wg_data.get("interfaces", {}).items():
                total_rx = sum(p.get("rx_bytes", 0) for p in iface_data.get("peers", []))
                total_tx = sum(p.get("tx_bytes", 0) for p in iface_data.get("peers", []))

                # Count online peers (handshake within 3 minutes)
                now = time.time()
                online = 0
                for peer in iface_data.get("peers", []):
                    last_hs = peer.get("last_handshake")
                    is_online = last_hs and (now - last_hs) < 180

                    # Track status changes for webhooks
                    peer_key = peer.get("public_key", "")[:16]
                    was_online = _previous_peer_status.get(peer_key, False)

                    if is_online and not was_online:
                        await _trigger_webhooks("peer_connected", {
                            "interface": iface,
                            "public_key": peer_key,
                            "endpoint": peer.get("endpoint")
                        })
                    elif not is_online and was_online:
                        await _trigger_webhooks("peer_disconnected", {
                            "interface": iface,
                            "public_key": peer_key
                        })

                    _previous_peer_status[peer_key] = is_online
                    if is_online:
                        online += 1

                history["records"].append({
                    "timestamp": datetime.now().isoformat(),
                    "interface": iface,
                    "total_rx_bytes": total_rx,
                    "total_tx_bytes": total_tx,
                    "peer_count": len(iface_data.get("peers", [])),
                    "online_peers": online
                })

            # Keep last 1440 records (24h)
            history["records"] = history["records"][-1440:]
            _save_json(STATS_HISTORY_FILE, history)

        except asyncio.CancelledError:
            break
        except Exception as e:
            log.error("Stats collector error: %s", e)


app = FastAPI(
    title="secubox-wireguard",
    version="2.0.0",
    root_path="/api/v1/wireguard",
)

app.include_router(auth_router, prefix="/auth")


@app.on_event("startup")
async def startup_event():
    """Start background tasks."""
    global _stats_collector_task
    _stats_collector_task = asyncio.create_task(_periodic_stats_collector())


@app.on_event("shutdown")
async def shutdown_event():
    """Stop background tasks."""
    global _stats_collector_task
    if _stats_collector_task:
        _stats_collector_task.cancel()


# === Helper: run wgctl ===
async def _run_ctl(*args, timeout: int = 30) -> dict:
    """Run wgctl and return JSON output."""
    cmd = ["sudo", "-n", "/usr/sbin/wgctl"] + list(args)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            # asyncio.wait_for only cancels the await — the wgctl child keeps
            # running (and on a 500+ peer tunnel churns CPU for minutes). Kill
            # it, or timed-out calls pile up into a load-average avalanche that
            # starves the whole board.
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
            raise
        output = stdout.decode().strip()
        if proc.returncode == 0 and output:
            try:
                return json.loads(output)
            except json.JSONDecodeError:
                return {"output": output, "success": True}
        return {"success": proc.returncode == 0, "output": output, "error": stderr.decode().strip()}
    except asyncio.TimeoutError:
        return {"success": False, "error": "Command timeout"}
    except Exception as e:
        log.error("wgctl error: %s", e)
        return {"success": False, "error": str(e)}


# Single-flight + short-TTL cache for read-only wgctl calls. Dashboards poll
# /status (and friends) concurrently, and each wgctl run spawns ~15 `wg show`
# processes; without this the low-power board serializes under CPU contention
# (30s+, WAF 504) once the transparent-proxy tunnel has hundreds of peers.
# Concurrent callers within the TTL share one result, and at most one wgctl per
# key runs at a time.
_CTL_CACHE: Dict[tuple, tuple] = {}          # key -> (expires_at_monotonic, value)
_CTL_LOCKS: Dict[tuple, asyncio.Lock] = {}


async def _run_ctl_cached(*args, ttl: float = 8.0, timeout: int = 30) -> dict:
    key = tuple(args)
    cached = _CTL_CACHE.get(key)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    lock = _CTL_LOCKS.setdefault(key, asyncio.Lock())
    async with lock:
        # Another caller may have refreshed the entry while we waited.
        cached = _CTL_CACHE.get(key)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        value = await _run_ctl(*args, timeout=timeout)
        # Cache successful reads only; let errors/timeouts retry next call.
        if not (isinstance(value, dict) and value.get("success") is False):
            _CTL_CACHE[key] = (time.monotonic() + ttl, value)
        return value


def _invalidate_ctl_cache() -> None:
    """Drop all cached wgctl reads. Called after a mutation (interface up/down,
    peer add/remove) so the next /status /interfaces /peers reflects it
    immediately instead of serving the pre-mutation snapshot for up to the TTL."""
    _CTL_CACHE.clear()


# === Three-Fold Architecture Endpoints ===

@app.get("/components", dependencies=[Depends(require_lecture)])
async def components():
    """List system components (public, three-fold: what)."""
    return await _run_ctl_cached("components", ttl=60.0)


@app.get("/status", dependencies=[Depends(require_lecture)])
async def status():
    """Show health status (public, three-fold: health)."""
    return await _run_ctl_cached("status", ttl=8.0)


@app.get("/access", dependencies=[Depends(require_lecture)])
async def access():
    """Show connection endpoints (public, three-fold: how)."""
    # wgctl access queries an external IP service (curl, 5s), so cache longer.
    return await _run_ctl_cached("access", ttl=60.0)


# === Interface Management ===

# LA LISTE DES PAIRS D'UN VPN N'EST PAS UNE DONNEE DE TABLEAU DE BORD (#1261).
# /peers rend les cles publiques, les adresses autorisees et les derniers
# handshakes ; /interfaces rend les ports d'ecoute. Ensemble, c'est la carte du
# mesh et de qui s'y connecte. L'appelant est
# www/luci-static/.../wireguard-dashboard/api.js, servi par la webui admin :
# l'operateur y est connecte, et require_jwt accepte le cookie de session.
@app.get("/interfaces", dependencies=[Depends(require_jwt)])
async def list_interfaces():
    """List all WireGuard interfaces (public)."""
    return await _run_ctl_cached("interfaces", ttl=8.0)


@app.post("/interface/{name}/up")
async def interface_up(name: str, user=Depends(require_jwt)):
    """Bring interface up."""
    log.info("Bringing up interface: %s", name)
    result = await _run_ctl("interface", "up", name)
    _invalidate_ctl_cache()
    return result


@app.post("/interface/{name}/down")
async def interface_down(name: str, user=Depends(require_jwt)):
    """Bring interface down."""
    log.info("Bringing down interface: %s", name)
    result = await _run_ctl("interface", "down", name)
    _invalidate_ctl_cache()
    return result


# === Création de tunnels depuis la webui (#4771) ===
# Validation stricte ici ET dans wgctl (root) ; l'ouverture du port et la création sont auditées par wgctl.
from pydantic import Field  # noqa: E402

_RE_CIDR4 = r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$"


class AccesCreerRequest(BaseModel):
    port: int = Field(51820, ge=1, le=65535)
    endpoint: Optional[str] = Field(None, max_length=260, pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}:\d{1,5}$")


class TunnelCreerRequest(BaseModel):
    nom: str = Field(..., pattern=r"^wg-[a-z0-9][a-z0-9-]{0,11}$")
    adresse: str = Field(..., pattern=_RE_CIDR4)
    port: int = Field(..., ge=51840, le=51899)
    pair_cle: str = Field(..., pattern=r"^[A-Za-z0-9+/]{43}=$")
    pair_point: Optional[str] = Field(None, max_length=260, pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}:\d{1,5}$")
    pair_reseaux: Optional[str] = Field(None, max_length=400, pattern=r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}(,(\d{1,3}\.){3}\d{1,3}/\d{1,2}){0,15}$")
    maintien: Optional[int] = Field(None, ge=0, le=300)


def _resultat_ctl(r: dict) -> dict:
    if not isinstance(r, dict) or r.get("success") is not True:
        msg = (r or {}).get("error") if isinstance(r, dict) else None
        out = (r or {}).get("output") if isinstance(r, dict) else None
        if not msg and out:
            try:
                msg = json.loads(out.splitlines()[-1]).get("error")
            except (ValueError, AttributeError, IndexError):
                msg = None
        raise HTTPException(status_code=400, detail=msg or "création refusée")
    return r


@app.post("/acces")
async def creer_acces(req: AccesCreerRequest, user=Depends(require_jwt)):
    """Tunnel d'accès des appareils (wg-clients) : créé s'il manque, port UDP ouvert."""
    args = ["acces", "creer", "--port", str(req.port)]
    if req.endpoint:
        args += ["--endpoint", req.endpoint]
    r = await _run_ctl(*args, timeout=60)
    _invalidate_ctl_cache()
    return _resultat_ctl(r)


@app.post("/tunnel")
async def creer_tunnel(req: TunnelCreerRequest, user=Depends(require_jwt)):
    """Tunnel vers un site distant : clé de la box générée, pair déclaré, port UDP ouvert, démarré."""
    args = ["tunnel", "creer", req.nom, "--adresse", req.adresse, "--port", str(req.port), "--pair-cle", req.pair_cle]
    if req.pair_point:
        args += ["--pair-point", req.pair_point]
    if req.pair_reseaux:
        args += ["--pair-reseaux", req.pair_reseaux]
    if req.maintien is not None:
        args += ["--maintien", str(req.maintien)]
    r = await _run_ctl(*args, timeout=60)
    _invalidate_ctl_cache()
    return _resultat_ctl(r)


@app.delete("/tunnel/{nom}")
async def supprimer_tunnel(nom: str, user=Depends(require_jwt)):
    """Supprime un tunnel créé depuis la webui (jamais wg-mesh, wg-admin, wg-toolbox ni une interface manuelle)."""
    import re as _re
    if not _re.fullmatch(r"wg-[a-z0-9][a-z0-9-]{0,11}", nom):
        raise HTTPException(status_code=422, detail="nom refusé")
    r = await _run_ctl("tunnel", "supprimer", nom, timeout=60)
    _invalidate_ctl_cache()
    return _resultat_ctl(r)


# === Peer Management ===

from secubox_core.compte_service import require_jwt_ou_compte, require_lecture_ou_compte  # noqa: E402  #4183
_posture_jwt = require_jwt_ou_compte("posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@app.get("/peers", dependencies=[Depends(_posture_jwt)])
async def list_peers(interface: Optional[str] = None):
    """List all peers (public)."""
    if interface:
        return await _run_ctl_cached("peers", interface, ttl=8.0)
    return await _run_ctl_cached("peers", ttl=8.0)


class PeerAddRequest(BaseModel):
    name: str
    interface: str = "wg0"


@app.post("/peer")
async def add_peer(req: PeerAddRequest, user=Depends(require_jwt)):
    """Add new peer with auto-generated config."""
    log.info("Adding peer: %s to %s", req.name, req.interface)
    result = await _run_ctl("peer", "add", req.name, req.interface)
    _invalidate_ctl_cache()
    return result


class PeerRemoveRequest(BaseModel):
    identifier: str
    interface: Optional[str] = None


@app.delete("/peer")
async def remove_peer(req: PeerRemoveRequest, user=Depends(require_jwt)):
    """Remove peer by name or public key."""
    log.info("Removing peer: %s", req.identifier)
    if req.interface:
        result = await _run_ctl("peer", "remove", req.identifier, req.interface)
    else:
        result = await _run_ctl("peer", "remove", req.identifier)
    _invalidate_ctl_cache()
    return result


@app.get("/peer/{name}/config")
async def peer_config(name: str, user=Depends(require_jwt)):
    """Get peer config file content."""
    result = await _run_ctl("peer", "config", name)
    if "output" in result:
        return {"config": result["output"]}
    return result


@app.get("/peer/{name}/qr")
async def peer_qr(name: str, user=Depends(require_jwt)):
    """Get peer QR code as base64 PNG."""
    import os
    qr_path = f"/var/lib/secubox/wireguard/peers/{name}.png"
    if os.path.exists(qr_path):
        with open(qr_path, "rb") as f:
            qr_data = base64.b64encode(f.read()).decode()
        return {"qr_base64": qr_data, "name": name}
    return {"error": "QR code not found", "name": name}


# === Key Generation ===

@app.post("/genkey")
async def generate_keypair(user=Depends(require_jwt)):
    """Generate new WireGuard key pair."""
    return await _run_ctl("genkey")


@app.post("/genpsk")
async def generate_psk(user=Depends(require_jwt)):
    """Generate new preshared key."""
    return await _run_ctl("genpsk")


# === Migration ===

class MigrateRequest(BaseModel):
    source: str = "192.168.255.1"
    dry_run: bool = False


@app.post("/migrate")
async def migrate(req: MigrateRequest, user=Depends(require_jwt)):
    """Migrate WireGuard configuration from OpenWrt."""
    log.info("Migration requested from %s (dry_run=%s)", req.source, req.dry_run)
    args = ["migrate", req.source]
    if req.dry_run:
        args.append("--dry-run")
    return await _run_ctl(*args, timeout=120)


# === Health Check ===

@app.get("/health")
def health():
    """Health check endpoint."""
    try:
        # Sans sudo (#1785) : lister les interfaces ne demande aucun privilège.
        result = subprocess.run(["wg", "show", "interfaces"], capture_output=True, timeout=2)
        interfaces = result.stdout.decode().strip().split() if result.returncode == 0 else []
        return {
            "status": "ok",
            "module": "wireguard",
            "version": "2.0.0",
            "interfaces": len(interfaces),
        }
    except Exception as e:
        return {"status": "error", "module": "wireguard", "error": str(e)}


# ═══════════════════════════════════════════════════════════════════════
# TRAFFIC STATISTICS
# ═══════════════════════════════════════════════════════════════════════

@app.get("/stats")
def get_stats(user=Depends(require_jwt)):
    """Get current traffic statistics for all interfaces."""
    cached = stats_cache.get("traffic_stats")
    if cached:
        return cached

    wg_data = _wg_data_ou_503()
    stats = {"interfaces": {}, "totals": {"rx_bytes": 0, "tx_bytes": 0, "peers": 0, "online": 0}}

    now = time.time()
    for iface, iface_data in wg_data.get("interfaces", {}).items():
        iface_stats = {
            "listen_port": iface_data.get("listen_port"),
            "peers": [],
            "totals": {"rx_bytes": 0, "tx_bytes": 0}
        }

        for peer in iface_data.get("peers", []):
            last_hs = peer.get("last_handshake")
            is_online = last_hs and (now - last_hs) < 180

            peer_stats = {
                "public_key": peer.get("public_key", "")[:16] + "...",
                "status": "online" if is_online else "offline",
                "endpoint": peer.get("endpoint"),
                "last_handshake": datetime.fromtimestamp(last_hs).isoformat() if last_hs else None,
                "rx_bytes": peer.get("rx_bytes", 0),
                "tx_bytes": peer.get("tx_bytes", 0),
                "rx_human": _human_bytes(peer.get("rx_bytes", 0)),
                "tx_human": _human_bytes(peer.get("tx_bytes", 0)),
                "allowed_ips": peer.get("allowed_ips", [])
            }
            iface_stats["peers"].append(peer_stats)
            iface_stats["totals"]["rx_bytes"] += peer.get("rx_bytes", 0)
            iface_stats["totals"]["tx_bytes"] += peer.get("tx_bytes", 0)

            stats["totals"]["peers"] += 1
            if is_online:
                stats["totals"]["online"] += 1

        iface_stats["totals"]["rx_human"] = _human_bytes(iface_stats["totals"]["rx_bytes"])
        iface_stats["totals"]["tx_human"] = _human_bytes(iface_stats["totals"]["tx_bytes"])

        stats["totals"]["rx_bytes"] += iface_stats["totals"]["rx_bytes"]
        stats["totals"]["tx_bytes"] += iface_stats["totals"]["tx_bytes"]

        stats["interfaces"][iface] = iface_stats

    stats["totals"]["rx_human"] = _human_bytes(stats["totals"]["rx_bytes"])
    stats["totals"]["tx_human"] = _human_bytes(stats["totals"]["tx_bytes"])
    stats["timestamp"] = datetime.now().isoformat()

    stats_cache.set("traffic_stats", stats)
    return stats


@app.get("/stats/history")
async def get_stats_history(
    interface: Optional[str] = None,
    hours: int = Query(default=24, le=168),
    user=Depends(require_jwt)
):
    """Get traffic statistics history."""
    history = _load_json(STATS_HISTORY_FILE, {"records": []})
    records = history.get("records", [])

    # Filter by time
    cutoff = datetime.now() - timedelta(hours=hours)
    cutoff_str = cutoff.isoformat()
    records = [r for r in records if r.get("timestamp", "") >= cutoff_str]

    # Filter by interface
    if interface:
        records = [r for r in records if r.get("interface") == interface]

    return {
        "records": records,
        "period_hours": hours,
        "interface": interface
    }


# ═══════════════════════════════════════════════════════════════════════
# PEER MONITORING
# ═══════════════════════════════════════════════════════════════════════

@app.get("/peers/status")
def get_peers_status(user=Depends(require_jwt)):
    """Get detailed status of all peers."""
    wg_data = _wg_data_ou_503()
    peers = []
    now = time.time()

    for iface, iface_data in wg_data.get("interfaces", {}).items():
        for peer in iface_data.get("peers", []):
            last_hs = peer.get("last_handshake")
            is_online = last_hs and (now - last_hs) < 180
            time_since_hs = int(now - last_hs) if last_hs else None

            peers.append({
                "interface": iface,
                "public_key": peer.get("public_key", "")[:16] + "...",
                "full_key": peer.get("public_key"),
                "status": "online" if is_online else "offline",
                "endpoint": peer.get("endpoint"),
                "allowed_ips": peer.get("allowed_ips", []),
                "last_handshake": datetime.fromtimestamp(last_hs).isoformat() if last_hs else None,
                "seconds_since_handshake": time_since_hs,
                "rx_bytes": peer.get("rx_bytes", 0),
                "tx_bytes": peer.get("tx_bytes", 0),
                "persistent_keepalive": peer.get("persistent_keepalive")
            })

    online = sum(1 for p in peers if p["status"] == "online")

    return {
        "peers": peers,
        "total": len(peers),
        "online": online,
        "offline": len(peers) - online
    }


@app.get("/peers/history")
async def get_peers_history(
    limit: int = Query(default=100, le=1000),
    user=Depends(require_jwt)
):
    """Get peer activity history."""
    history = _load_json(PEER_HISTORY_FILE, {"records": []})
    records = history.get("records", [])

    records = sorted(records, key=lambda x: x.get("timestamp", ""), reverse=True)

    return {
        "records": records[:limit],
        "total": len(records)
    }


# ═══════════════════════════════════════════════════════════════════════
# CONFIG BACKUP
# ═══════════════════════════════════════════════════════════════════════

@app.get("/config/backups")
async def list_config_backups(user=Depends(require_jwt)):
    """List configuration backups."""
    backups = []

    for f in sorted(CONFIG_BACKUP_DIR.glob("*.conf"), reverse=True):
        stat = f.stat()
        backups.append({
            "name": f.name,
            "interface": f.stem.split("_")[0] if "_" in f.stem else f.stem,
            "size": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat()
        })

    return {
        "backups": backups[:50],
        "count": len(backups)
    }


@app.post("/config/backup/{interface}")
async def create_config_backup(interface: str, user=Depends(require_jwt)):
    """Create a backup of interface configuration."""
    conf_path = Path(f"/etc/wireguard/{interface}.conf")
    if not conf_path.exists():
        raise HTTPException(404, f"Interface {interface} config not found")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"{interface}_{timestamp}.conf"
    backup_path = CONFIG_BACKUP_DIR / backup_name

    backup_path.write_text(conf_path.read_text())

    log.info("Created config backup: %s", backup_name)

    return {
        "status": "success",
        "backup": {
            "name": backup_name,
            "interface": interface,
            "path": str(backup_path),
            "created_at": datetime.now().isoformat()
        }
    }


@app.post("/config/restore/{backup_name}")
async def restore_config_backup(backup_name: str, user=Depends(require_jwt)):
    """Restore configuration from backup."""
    backup_path = CONFIG_BACKUP_DIR / backup_name
    if not backup_path.exists():
        raise HTTPException(404, "Backup not found")

    # Extract interface name
    interface = backup_name.split("_")[0]
    conf_path = Path(f"/etc/wireguard/{interface}.conf")

    # Backup current config first
    if conf_path.exists():
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        pre_restore = CONFIG_BACKUP_DIR / f"{interface}_pre_restore_{timestamp}.conf"
        pre_restore.write_text(conf_path.read_text())

    # Restore
    conf_path.write_text(backup_path.read_text())

    log.info("Restored config from backup: %s", backup_name)

    return {
        "status": "success",
        "backup": backup_name,
        "interface": interface
    }


# ═══════════════════════════════════════════════════════════════════════
# WEBHOOKS
# ═══════════════════════════════════════════════════════════════════════

@app.get("/webhooks")
async def list_webhooks(user=Depends(require_jwt)):
    """List configured webhooks."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})
    return {
        "webhooks": data.get("webhooks", []),
        "available_events": [
            "peer_connected", "peer_disconnected", "handshake_timeout",
            "interface_up", "interface_down", "config_changed"
        ]
    }


class WebhookCreate(BaseModel):
    url: str
    events: List[str] = ["peer_connected", "peer_disconnected"]
    secret: Optional[str] = None
    enabled: bool = True


@app.post("/webhooks")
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


@app.delete("/webhooks/{webhook_id}")
async def delete_webhook(webhook_id: str, user=Depends(require_jwt)):
    """Delete a webhook."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    original_len = len(data["webhooks"])
    data["webhooks"] = [w for w in data["webhooks"] if w.get("id") != webhook_id]

    if len(data["webhooks"]) == original_len:
        raise HTTPException(status_code=404, detail="Webhook not found")

    _save_json(WEBHOOKS_FILE, data)
    return {"status": "success"}


@app.post("/webhooks/{webhook_id}/test")
async def test_webhook(webhook_id: str, user=Depends(require_jwt)):
    """Test a webhook with a sample payload."""
    data = _load_json(WEBHOOKS_FILE, {"webhooks": []})

    webhook = next((w for w in data["webhooks"] if w.get("id") == webhook_id), None)
    if not webhook:
        raise HTTPException(status_code=404, detail="Webhook not found")

    test_payload = {
        "event": "test",
        "timestamp": datetime.now().isoformat(),
        "payload": {"message": "This is a test webhook from SecuBox WireGuard"}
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

@app.get("/summary")
def get_wireguard_summary(user=Depends(require_jwt)):
    """Get comprehensive WireGuard summary."""
    wg_data = _wg_data_ou_503()
    now = time.time()

    interfaces = []
    total_peers = 0
    total_online = 0
    total_rx = 0
    total_tx = 0

    for iface, iface_data in wg_data.get("interfaces", {}).items():
        online = 0
        rx = 0
        tx = 0

        for peer in iface_data.get("peers", []):
            last_hs = peer.get("last_handshake")
            if last_hs and (now - last_hs) < 180:
                online += 1
            rx += peer.get("rx_bytes", 0)
            tx += peer.get("tx_bytes", 0)

        interfaces.append({
            "name": iface,
            "listen_port": iface_data.get("listen_port"),
            "peers": len(iface_data.get("peers", [])),
            "online": online,
            "rx_bytes": rx,
            "tx_bytes": tx
        })

        total_peers += len(iface_data.get("peers", []))
        total_online += online
        total_rx += rx
        total_tx += tx

    return {
        "interfaces": interfaces,
        "totals": {
            "interface_count": len(interfaces),
            "total_peers": total_peers,
            "online_peers": total_online,
            "offline_peers": total_peers - total_online,
            "rx_bytes": total_rx,
            "tx_bytes": total_tx,
            "rx_human": _human_bytes(total_rx),
            "tx_human": _human_bytes(total_tx)
        },
        "timestamp": datetime.now().isoformat()
    }


# ═══════════════════════════════════════════════════════════════════════
# EXPORT
# ═══════════════════════════════════════════════════════════════════════

@app.get("/export/peers")
async def export_peers(
    format: str = Query(default="json", enum=["json", "csv"]),
    user=Depends(require_jwt)
):
    """Export peer list."""
    peers_result = await get_peers_status(user)
    peers = peers_result.get("peers", [])

    if format == "csv":
        lines = ["interface,public_key,status,endpoint,allowed_ips,rx_bytes,tx_bytes"]
        for p in peers:
            lines.append(",".join([
                p.get("interface", ""),
                p.get("public_key", ""),
                p.get("status", ""),
                p.get("endpoint", "") or "",
                "|".join(p.get("allowed_ips", [])),
                str(p.get("rx_bytes", 0)),
                str(p.get("tx_bytes", 0))
            ]))
        return {"format": "csv", "data": "\n".join(lines)}

    return {
        "format": "json",
        "exported_at": datetime.now().isoformat(),
        "peers": peers
    }
