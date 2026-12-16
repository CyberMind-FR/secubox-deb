# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""secubox-system — System Hub with Role-Based Access Control (systemd DBus + psutil)"""
from fastapi import FastAPI, APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, StrictBool, StrictInt
from secubox_core.auth import router as auth_router, require_jwt
from secubox_core.config import get_board_info
from secubox_core.logger import get_logger
from secubox_core.kiosk import (
    kiosk_status as _kiosk_status,
    kiosk_enable as _kiosk_enable,
    kiosk_disable as _kiosk_disable,
    kiosk_veille as _kiosk_veille,
    detect_board_type,
    get_board_profile,
    get_board_capabilities,
    get_board_model,
    get_physical_interfaces,
    get_interface_classification,
    check_interface_carrier,
)
import subprocess, json, psutil, socket, time, os, re
import asyncio
import threading
import concurrent.futures
from pathlib import Path
from typing import Optional, List, Dict, Any
import platform
from secubox_core.auth import require_lecture
from secubox_core import unites

app = FastAPI(title="secubox-system", version="1.2.0", root_path="/api/v1/system")

# ══════════════════════════════════════════════════════════════════
# Health Check Endpoint (public, no auth)
# ══════════════════════════════════════════════════════════════════

@app.get("/health")
async def health_check():
    """Public health check endpoint for sidebar status."""
    return {"status": "ok", "module": "deb"}

app.include_router(auth_router, prefix="/auth")
router = APIRouter()
log = get_logger("system")

# Import et inclusion du router metrics (léger, sans psutil)
try:
    from api.routers.metrics import router as metrics_router
    app.include_router(metrics_router)
    log.info("Router metrics (léger) chargé")
except ImportError:
    log.warning("Router metrics non disponible")

# Interrupteur « Accès SSH » (#3401) : écritures par secubox-sshctl (root, sudo)
try:
    from api.routers.ssh import router as ssh_router
    app.include_router(ssh_router)
except ImportError as e:
    log.error("Router ssh non chargé : %s", e)

# Relais du nom de nœud (#3824, #3883) : demandes par fichier à secubox-noeud (secubox-core, root)
try:
    from api.routers.noeud import router as noeud_router
    app.include_router(noeud_router)
except ImportError as e:
    log.error("Router noeud non chargé : %s", e)

# Import et inclusion du router remote-ui (OTG + WiFi)
try:
    from api.routers.remote_ui import router as remote_ui_router
    app.include_router(remote_ui_router)
    log.info("Router remote-ui chargé")
except ImportError:
    log.warning("Router remote-ui non disponible")

# ══════════════════════════════════════════════════════════════════
# System Preferences & ACL Configuration
# ══════════════════════════════════════════════════════════════════

PREFERENCES_FILE = Path("/etc/secubox/preferences.json")
SYSTEM_ROLES_FILE = Path("/etc/secubox/system-roles.json")

# System roles and permissions
SYSTEM_ROLES = {
    "sysadmin": {
        "name": "System Administrator",
        "description": "Full system access including role management",
        "permissions": ["*"],  # All permissions
        "can_manage_roles": True,
        "can_shutdown": True,
        "can_update": True,
        "can_backup": True,
    },
    "admin": {
        "name": "Administrator",
        "description": "Manage settings and services",
        "permissions": [
            "settings.read", "settings.write",
            "services.read", "services.control",
            "backup.read", "backup.create",
            "diagnostics.read", "diagnostics.run",
            "logs.read",
        ],
        "can_manage_roles": False,
        "can_shutdown": False,
        "can_update": True,
        "can_backup": True,
    },
    "operator": {
        "name": "Operator",
        "description": "Monitor and basic control",
        "permissions": [
            "settings.read",
            "services.read", "services.control",
            "diagnostics.read",
            "logs.read",
        ],
        "can_manage_roles": False,
        "can_shutdown": False,
        "can_update": False,
        "can_backup": False,
    },
    "user": {
        "name": "User",
        "description": "Read-only access to status",
        "permissions": [
            "settings.read",
            "services.read",
            "diagnostics.read",
        ],
        "can_manage_roles": False,
        "can_shutdown": False,
        "can_update": False,
        "can_backup": False,
    },
    "guest": {
        "name": "Guest",
        "description": "Minimal read access",
        "permissions": ["info.read"],
        "can_manage_roles": False,
        "can_shutdown": False,
        "can_update": False,
        "can_backup": False,
    },
}

# Default preferences
DEFAULT_PREFERENCES = {
    "theme": "crt-p31",
    "language": "en",
    "timezone": "UTC",
    "date_format": "YYYY-MM-DD",
    "time_format": "24h",
    "notifications_enabled": True,
    "auto_update": False,
    "backup_schedule": "daily",
    "log_retention_days": 30,
    "session_timeout_minutes": 60,
}

def load_preferences() -> dict:
    """Load system preferences."""
    if PREFERENCES_FILE.exists():
        try:
            return json.loads(PREFERENCES_FILE.read_text())
        except:
            pass
    return DEFAULT_PREFERENCES.copy()

def save_preferences(prefs: dict):
    """Save system preferences."""
    PREFERENCES_FILE.parent.mkdir(parents=True, exist_ok=True)
    PREFERENCES_FILE.write_text(json.dumps(prefs, indent=2))

def get_user_role(user: dict) -> str:
    """Get user's system role."""
    # Check if user has a system role assigned
    username = user.get("sub", "guest")
    if username == "admin" or username == "root":
        return "sysadmin"
    # Could check a roles database here
    return user.get("role", "user")

def check_permission(user: dict, permission: str) -> bool:
    """Check if user has a specific permission."""
    role = get_user_role(user)
    role_info = SYSTEM_ROLES.get(role, SYSTEM_ROLES["guest"])
    perms = role_info.get("permissions", [])
    return "*" in perms or permission in perms

def require_permission(permission: str):
    """Dependency that checks for a specific permission."""
    async def checker(user=Depends(require_jwt)):
        if not check_permission(user, permission):
            raise HTTPException(403, f"Permission denied: {permission}")
        return user
    return checker

class PreferencesUpdate(BaseModel):
    theme: Optional[str] = None
    language: Optional[str] = None
    timezone: Optional[str] = None
    date_format: Optional[str] = None
    time_format: Optional[str] = None
    notifications_enabled: Optional[bool] = None
    auto_update: Optional[bool] = None
    backup_schedule: Optional[str] = None
    log_retention_days: Optional[int] = None
    session_timeout_minutes: Optional[int] = None

class RoleAssignment(BaseModel):
    username: str
    role: str

SECUBOX_SERVICES = [
    "secubox-aggregator","secubox-wireguard",   # #4775 : le hub est servi par l'agrégateur
    "secubox-dpi","secubox-netmodes","secubox-nac","secubox-auth",
    "secubox-qos","secubox-cdn","secubox-vhost",
    "secubox-system","nginx","nftables",   # #4775 : dnsmasq (masqué, DNS = unbound) et mediaflow (retiré) sortis
]
# #4775 : toujours comptées ; masquées ou absentes = panne (un pare-feu neutralisé ne doit jamais afficher 100 %).
UNITES_CRITIQUES = frozenset({"nftables", "nginx", "secubox-auth", "secubox-aggregator", "secubox-system"})

# ══════════════════════════════════════════════════════════════════
# Double-Buffer Cache for instant responses
# ══════════════════════════════════════════════════════════════════
CACHE_DIR = Path("/var/cache/secubox/system")
STATUS_CACHE_FILE = CACHE_DIR / "status.json"
SERVICES_CACHE_FILE = CACHE_DIR / "services.json"

_status_cache: Dict[str, Any] = {}
_services_cache: Dict[str, dict] = {}
_cache_lock = threading.Lock()
_cache_refresh_task = None


def _compute_services_status_sync() -> Dict[str, dict]:
    """Compute all services status in one batch (synchronous)."""
    services = {}
    # Batch check all services with single systemctl call
    try:
        # Get active status for all services
        r = subprocess.run(
            ["systemctl", "is-active", "--"] + SECUBOX_SERVICES,
            capture_output=True, text=True, timeout=5
        )
        active_states = r.stdout.strip().split("\n")

        # Get enabled status for all services
        r2 = subprocess.run(
            ["systemctl", "is-enabled", "--"] + SECUBOX_SERVICES,
            capture_output=True, text=True, timeout=5
        )
        enabled_states = r2.stdout.strip().split("\n")

        for i, svc in enumerate(SECUBOX_SERVICES):
            active = active_states[i] if i < len(active_states) else "unknown"
            enabled = enabled_states[i] if i < len(enabled_states) else "unknown"
            services[svc] = {
                "name": svc,
                "active": active == "active",
                "status": active,
                "enabled": enabled == "enabled"
            }
    except Exception as e:
        log.warning("Services status batch failed: %s", e)
        # Fallback: empty dict, will be filled on next refresh
        pass

    return services


def _compute_status_sync() -> Dict[str, Any]:
    """Compute system status (synchronous)."""
    board = get_board_info()
    services = _services_cache if _services_cache else _compute_services_status_sync()

    # Get first 5 services for sample
    sample = []
    for svc in SECUBOX_SERVICES[:5]:
        if svc in services:
            sample.append(services[svc])

    active = sum(1 for s in sample if s.get("active"))
    health = int((active / len(sample)) * 100) if sample else 0

    return {
        **board,
        "services_sample": sample,
        "health": health,
        "cached_at": time.time(),
    }


def _refresh_cache():
    """Refresh all caches (called from background task)."""
    global _status_cache, _services_cache
    try:
        # Refresh services first
        services_data = _compute_services_status_sync()
        with _cache_lock:
            _services_cache = services_data

        # Then refresh status
        status_data = _compute_status_sync()
        with _cache_lock:
            _status_cache = status_data

        # Persist to files
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            STATUS_CACHE_FILE.write_text(json.dumps(status_data))
            SERVICES_CACHE_FILE.write_text(json.dumps(services_data))
        except Exception:
            pass

        log.debug("System cache refreshed")
    except Exception as e:
        log.error("Cache refresh failed: %s", e)


def _load_cache_from_files():
    """Load caches from files for fast startup."""
    global _status_cache, _services_cache
    try:
        if STATUS_CACHE_FILE.exists():
            _status_cache = json.loads(STATUS_CACHE_FILE.read_text())
        if SERVICES_CACHE_FILE.exists():
            _services_cache = json.loads(SERVICES_CACHE_FILE.read_text())
        if _status_cache:
            log.info("System cache loaded from file")
    except Exception:
        pass


async def _periodic_cache_refresh():
    """Refresh cache every 30 seconds."""
    while True:
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, _refresh_cache)
        except Exception as e:
            log.error("Periodic refresh failed: %s", e)
        await asyncio.sleep(30)


@app.on_event("startup")
async def startup_cache():
    """Start background cache refresh."""
    global _cache_refresh_task
    _load_cache_from_files()
    _cache_refresh_task = asyncio.create_task(_periodic_cache_refresh())


@app.on_event("shutdown")
async def shutdown_cache():
    """Stop background cache refresh."""
    global _cache_refresh_task
    if _cache_refresh_task:
        _cache_refresh_task.cancel()


def _svc_status(svc: str) -> dict:
    r = subprocess.run(
        ["systemctl", "is-active", svc], capture_output=True, text=True
    )
    active = r.stdout.strip()
    e = subprocess.run(
        ["systemctl", "is-enabled", svc], capture_output=True, text=True
    )
    etat = e.stdout.strip()
    return {"name": svc, "active": active == "active",
            "status": active, "enabled": etat == "enabled", "unit_state": etat}

def _hors_calcul(s: dict) -> bool:
    """#4775 : seule une unité optionnelle dont le paquet n'est pas installé sort du calcul ; masquée = panne."""
    return s.get("name") not in UNITES_CRITIQUES and s.get("unit_state") == "not-found"


def _panne(s: dict) -> str:
    etat = s.get("unit_state") or ""
    return s["name"] + (" (masquée)" if etat.startswith("masked") else " (absente)" if etat == "not-found" else "")


def _health_score(services: list[dict]) -> int:
    comptes = [s for s in services if not _hors_calcul(s)]
    if not comptes:
        return 0
    active = sum(1 for s in comptes if s["active"])
    return int((active / len(comptes)) * 100)

@router.get("/status")
async def status(user=Depends(require_jwt)):
    """System status. Returns cached data instantly."""
    # Return from cache (instant)
    if _status_cache:
        return _status_cache

    # Fallback: file cache
    if STATUS_CACHE_FILE.exists():
        try:
            return json.loads(STATUS_CACHE_FILE.read_text())
        except Exception:
            pass

    # Last resort: compute synchronously
    return _compute_status_sync()


@router.get("/info", dependencies=[Depends(require_lecture)])
def info():
    """System info for dashboard (public)."""
    import platform
    import datetime
    boot = psutil.boot_time()
    uptime_secs = int(datetime.datetime.now().timestamp() - boot)
    days, rem = divmod(uptime_secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    uptime_str = f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"

    # Get hostname
    hostname = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
    kernel = subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip()

    return {
        "hostname": hostname,
        "board": get_board_info().get("board", "SecuBox"),
        "arch": platform.machine(),
        "kernel": kernel,
        "uptime_formatted": uptime_str,
        "uptime_seconds": uptime_secs,
        "local_time": datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    }


@router.get("/metrics", dependencies=[Depends(require_lecture)])
def metrics():
    """System metrics for Eye Remote dashboard (public).

    Returns metrics in format expected by Eye Remote display.
    """
    cpu = psutil.cpu_percent(interval=0.1)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    temp = 0.0
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            temp = float(f.read().strip()) / 1000.0
    except Exception:
        pass
    return {
        "cpu_percent": cpu,
        "mem_percent": mem.percent,
        "disk_percent": disk.percent,
        "load_avg_1": psutil.getloadavg()[0],
        "cpu_temp": temp,
        "uptime_seconds": int(time.time() - psutil.boot_time()),
        "hostname": socket.gethostname(),
        "memory_used": mem.used,
        "memory_total": mem.total,
    }


@router.get("/resources", dependencies=[Depends(require_lecture)])
async def resources():
    """Resource usage for dashboard (public)."""
    cpu = psutil.cpu_percent(interval=0.5)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    return {
        "cpu_percent": cpu,
        "memory_percent": mem.percent,
        "memory_used": mem.used,
        "memory_total": mem.total,
        "disk_percent": disk.percent,
        "disk_used": disk.used,
        "disk_total": disk.total,
        "load_avg": list(psutil.getloadavg()),
    }


# #3907 : entrées/sorties (débits par disque, pression, swap, services qui écrivent le plus), sans root.
_MESURE_ES = None


@router.get("/io", dependencies=[Depends(require_lecture)])
def entrees_sorties():
    """Débits entre deux relevés ; le premier appel n'en a pas encore (intervalle_s null)."""
    global _MESURE_ES
    from .es import Mesure      # noqa: PLC0415 — relatif, comme pare_feu (agrégateur en processus)
    if _MESURE_ES is None:
        _MESURE_ES = Mesure()
    return _MESURE_ES.releve(time.time())


@router.get("/metrics", dependencies=[Depends(require_lecture)])
def metrics_public():
    """
    Public metrics endpoint for Eye Remote Dashboard (no JWT required).
    Returns all metrics needed by the HyperPixel 2.1 Round display.
    """
    import socket
    import datetime

    cpu = psutil.cpu_percent(interval=0.3)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    load = psutil.getloadavg()

    # CPU temperature
    cpu_temp = 0.0
    try:
        temp_path = Path("/sys/class/thermal/thermal_zone0/temp")
        if temp_path.exists():
            cpu_temp = int(temp_path.read_text().strip()) / 1000.0
    except Exception:
        pass

    # WiFi RSSI
    wifi_rssi = -100
    try:
        wireless_path = Path("/proc/net/wireless")
        if wireless_path.exists():
            for line in wireless_path.read_text().splitlines()[2:]:
                parts = line.split()
                if len(parts) >= 4:
                    wifi_rssi = int(float(parts[3].rstrip('.')))
                    break
    except Exception:
        pass

    # Uptime
    boot_time = psutil.boot_time()
    uptime_secs = int(datetime.datetime.now().timestamp() - boot_time)

    # Network I/O
    net_io = psutil.net_io_counters()

    return {
        # Primary metrics for 6 modules
        "cpu_percent": round(cpu, 1),
        "mem_percent": round(mem.percent, 1),
        "disk_percent": round(disk.percent, 1),
        "load_avg_1": round(load[0], 2),
        "load_avg_5": round(load[1], 2),
        "load_avg_15": round(load[2], 2),
        "cpu_temp": round(cpu_temp, 1),
        "wifi_rssi": wifi_rssi,

        # Extended metrics
        "mem_used_mb": mem.used // (1024 * 1024),
        "mem_total_mb": mem.total // (1024 * 1024),
        "disk_used_gb": disk.used // (1024 ** 3),
        "disk_total_gb": disk.total // (1024 ** 3),
        "uptime_seconds": uptime_secs,
        "uptime_hours": round(uptime_secs / 3600, 1),
        "rx_bytes_mb": net_io.bytes_recv // (1024 * 1024),
        "tx_bytes_mb": net_io.bytes_sent // (1024 * 1024),
        "connections": len(psutil.net_connections()),

        # System info
        "hostname": socket.gethostname(),
        "processes": len(psutil.pids()),
        "threads": sum(p.num_threads() for p in psutil.process_iter(['num_threads']) if p.info['num_threads']),

        # Modules active (simplified check)
        "modules_active": ["AUTH", "WALL", "BOOT", "MIND", "ROOT", "MESH"],
    }


from secubox_core.compte_service import require_jwt_ou_compte, require_lecture_ou_compte  # noqa: E402  #4183
_posture_lecture = require_lecture_ou_compte("posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@router.get("/services", dependencies=[Depends(_posture_lecture)])
async def services():
    """Services list for dashboard (public)."""
    return {"services": [_svc_status(s) for s in SECUBOX_SERVICES]}


@router.get("/network", dependencies=[Depends(require_lecture)])
async def network():
    """Network interfaces for dashboard (public)."""
    import socket
    interfaces = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for name, addr_list in addrs.items():
        if name == "lo":
            continue
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
        is_up = stats.get(name, None)
        interfaces.append({
            "name": name,
            "addresses": ipv4,
            "up": is_up.isup if is_up else False,
            "speed": is_up.speed if is_up else 0,
        })
    return {"interfaces": interfaces}


# INVENTAIRE ET JOURNAUX (#1261). /packages rend la liste versionnee des
# paquets installes — de quoi choisir un CVE applicable ; /security rend la
# posture ; /sessions/summary, qui est connecte ; /secubox_logs, le contenu des
# journaux. Aucune de ces quatre n'est consommee par une page de www/ dans le
# depot. Les autres routes du module (info, resources, metrics, services,
# network) restent publiques : elles alimentent le tableau de bord Eye Remote.
_posture_jwt = require_jwt_ou_compte("posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@router.get("/security", dependencies=[Depends(_posture_jwt)])
def security():
    """Posture pour le tableau de bord. Pare-feu : MESURE datée relevée par l'unité root (#3780), jamais une affirmation."""
    from .pare_feu import lire as _pare_feu      # noqa: PLC0415 — module léger, testé seul (#3780)
    pare_feu = _pare_feu()
    firewall = pare_feu["libelle"]

    # Check SSH
    try:
        ssh = subprocess.run(["systemctl", "is-active", "ssh"], capture_output=True, text=True, timeout=5)
        ssh_status = "Running" if ssh.stdout.strip() == "active" else "Stopped"
    except Exception:
        ssh_status = "Unknown"

    # Check AppArmor
    try:
        aa = subprocess.run(["aa-status", "--enabled"], capture_output=True, text=True, timeout=5)
        apparmor = "Enabled" if aa.returncode == 0 else "Disabled"
    except Exception:
        apparmor = "N/A"

    return {
        "firewall": firewall,
        "pare_feu": pare_feu,
        "ssh_status": ssh_status,
        "apparmor": apparmor,
    }



@router.get("/packages", dependencies=[Depends(require_jwt)])
def packages():
    """Installed SecuBox packages (public)."""
    # #4199 : l'état dpkg départage les installés (ii, hi) des retirés (rc) ou inachevés (it, iU, iF…) : ces derniers
    # ne sont plus comptés comme installés, ils sont rendus à part, avec leur état.
    r = subprocess.run(
        ["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n", "secubox-*", "sbx*"],
        capture_output=True, text=True
    )
    pkgs, autres = [], []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not parts[1]:
            continue
        etat, nom, version = parts[0].strip(), parts[1], parts[2]
        if etat.startswith("un") or not version:
            continue                                   # jamais installé : connu d'apt seulement
        entree = {"name": nom, "version": version, "etat": etat}
        (pkgs if etat in ("ii", "hi") else autres).append(entree)
    return {"packages": pkgs, "autres": autres}


# #2788 — l'API tourne en User=secubox + NoNewPrivileges : elle ne peut ni recharger nftables, ni regler l'heure, ni vider les caches, ni eteindre.
# Chaque action est une unite root « secubox-systeme-*.service » que la regle polkit (#2615) l'autorise a DEMARRER ; on rend le vrai code retour et la vraie raison.
UNITE_SYSTEME = {
    "pare_feu": "secubox-systeme-pare-feu-verif.service",
    "heure": "secubox-systeme-heure.service",
    "caches": "secubox-systeme-caches.service",
    "redemarrer": "secubox-systeme-redemarrer.service",
    "eteindre": "secubox-systeme-eteindre.service",
}


def _lance_unite(cle: str, user=None) -> None:
    """Demarre l'unite root ; leve HTTPException(502/504) avec la raison reelle si elle echoue.
    Chaque lancement est audite (#3258, tour 3), par la fonction d'audit de secubox_core.unites, jamais avec la sortie."""
    unite = UNITE_SYSTEME[cle]
    acteur = str((user or {}).get("sub") or "")
    try:
        r = subprocess.run(["systemctl", "start", unite], capture_output=True, text=True, timeout=30, check=True)
    except subprocess.CalledProcessError as e:
        r = e
    except subprocess.TimeoutExpired:
        unites.journaliser("system", acteur, "start", unite, "echec", 504, "délai dépassé")
        raise HTTPException(504, f"Délai dépassé en attendant {unite}")
    except OSError as e:
        unites.journaliser("system", acteur, "start", unite, "echec", 503, f"erreur système : {e.__class__.__name__}")
        raise HTTPException(503, f"systemctl indisponible ({e.__class__.__name__})") from e
    if r.returncode == 0:
        unites.journaliser("system", acteur, "start", unite, "ok", 200)
        return
    unites.journaliser("system", acteur, "start", unite, "echec", 502)
    raison = (r.stderr or r.stdout or "").strip()
    if not raison:
        try:
            j = subprocess.run(["journalctl", "-u", unite, "-n", "5", "--no-pager", "-o", "cat"],
                               capture_output=True, text=True, timeout=5)
            raison = (j.stdout or "").strip()
        except Exception:
            raison = ""
    raise HTTPException(502, f"{unite} a échoué : {raison[:400] or 'raison inconnue (code ' + str(r.returncode) + ')'}")


@router.post("/restart_services")
def restart_services(user=Depends(require_jwt)):
    """Refus honnete : relancer d'un coup hub, auth, nginx, system... coupe l'administration (l'agregateur met ~10 min a revenir)."""
    raise HTTPException(409, "Redémarrage en bloc refusé : redémarrez un module à la fois depuis la liste des services.")


@router.post("/reload_firewall")
def reload_firewall(user=Depends(require_jwt)):
    """Verifie /etc/nftables.conf (nft -c). Pas de rechargement : il viderait les ensembles dynamiques (bannissements)."""
    _lance_unite("pare_feu", user)
    return {"success": True, "message": "Configuration du pare-feu vérifiée : valide. Non rechargé (un rechargement viderait les bannissements en cours)."}


@router.post("/sync_time")
def sync_time(user=Depends(require_jwt)):
    """Sync system time with NTP."""
    _lance_unite("heure", user)
    return {"success": True, "message": "Synchronisation NTP activée."}


@router.post("/clear_cache")
def clear_cache(user=Depends(require_jwt)):
    """Clear system caches."""
    _lance_unite("caches", user)
    return {"success": True, "message": "Caches vidés."}


# ── Mises à jour apt (#3002) ─────────────────────────────────────────────────
# L'API tourne en `secubox` (et, sur le vhost d'administration, DANS l'agrégateur) : apt-get update y échouait sur le
# verrou dpkg (« are you root? »). Elle ne fait plus que DÉPOSER une demande dans /run/secubox/system/maj, que l'unité
# root secubox-maj.path/.service draine (secubox-majctl), puis LIRE l'état écrit par le ctl. Ni sudo ni polkit.
MAJ_SPOOL = Path(os.environ.get("SECUBOX_MAJ_SPOOL", "/run/secubox/system/maj"))
MAJ_ETAT = Path(os.environ.get("SECUBOX_MAJ_ETAT", "/var/lib/secubox/system/maj.json"))
MAJ_ATTENTE_S = int(os.environ.get("SECUBOX_MAJ_ATTENTE_S", "150"))


def _maj_etat() -> dict:
    try:
        return json.loads(MAJ_ETAT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"phase": "idle", "derniere": None, "ok": None, "debut": 0, "fin": 0, "erreur": None,
                "paquets": [], "count": 0, "appliques": 0}


def _maj_demande(verbe: str, paquets: Optional[List[str]] = None) -> None:
    """Dépose la demande : première ligne « verbe [paquet ...] » (ce que lit le ctl, qui revalide chaque nom)."""
    noms = [p for p in (paquets or []) if re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,99}", p)]
    if paquets and len(noms) != len(paquets):
        raise HTTPException(400, "nom de paquet invalide")
    try:
        MAJ_SPOOL.mkdir(parents=True, exist_ok=True)
        (MAJ_SPOOL / f"{int(time.time() * 1000)}-{verbe}.demande").write_text(" ".join([verbe] + noms) + "\n", encoding="utf-8")
    except OSError as e:
        raise HTTPException(500, f"Dépôt de la demande impossible dans {MAJ_SPOOL} : {e}")


def _maj_attend(verbe: str, depuis: int) -> dict:
    """Attend que le ctl ait TERMINÉ ce verbe après `depuis` ; sinon dit pourquoi (unité absente ?), jamais un 200 muet."""
    fin = time.time() + MAJ_ATTENTE_S
    while time.time() < fin:
        e = _maj_etat()
        if e.get("derniere") == verbe and e.get("phase") == "idle" and int(e.get("fin") or 0) >= depuis:
            return e
        time.sleep(1)
    e = _maj_etat()
    if e.get("phase") == verbe and int(e.get("debut") or 0) >= depuis:
        raise HTTPException(504, f"{verbe} toujours en cours après {MAJ_ATTENTE_S}s — réessayer dans un instant.")
    raise HTTPException(504, "Aucune réponse du service de mise à jour : l'unité secubox-maj.path est-elle active ?")


@router.post("/check_updates")
def check_updates(user=Depends(require_jwt)):
    """apt-get update + simulation, par l'unité root ; renvoie la liste des paquets à mettre à jour.
    POST : une action (apt-get update en root), jamais une lecture (#3126, R-L5-16)."""
    depuis = int(time.time())
    _maj_demande("verifier")
    e = _maj_attend("verifier", depuis)
    if not e.get("ok"):
        raise HTTPException(502, f"apt-get update a échoué : {e.get('erreur') or 'raison inconnue'}")
    return {"packages": e.get("paquets", []), "count": int(e.get("count") or 0), "fin": e.get("fin")}


@router.post("/apply_updates")
def apply_updates(user=Depends(require_jwt)):
    """Lance apt-get upgrade (jamais dist-upgrade) en arrière-plan ; le suivi se lit sur GET /maj_status."""
    e = _maj_etat()
    if e.get("phase") == "appliquer":
        raise HTTPException(409, "Une mise à niveau est déjà en cours.")
    log.warning("Mise à niveau apt demandée par %s", user.get("sub", "?") if isinstance(user, dict) else "?")
    _maj_demande("appliquer")
    return {"success": True, "message": "Mise à niveau lancée en arrière-plan (apt-get upgrade).", "suivi": "/maj_status"}


@router.get("/maj_status")
def maj_status(user=Depends(require_jwt)):
    """État de la dernière opération apt : phase (idle | verifier | appliquer), résultat, paquets, erreur."""
    e = _maj_etat()
    e["en_cours"] = e.get("phase") in ("verifier", "appliquer")
    return e


@router.post("/shutdown")
def shutdown(user=Depends(require_jwt)):
    """Shutdown the system."""
    log.warning("Shutdown requested by user")
    _lance_unite("eteindre", user)
    return {"success": True, "message": "Extinction programmée dans 1 minute."}


# #3242 (et #3126 L2 tâche 5) : le renommage échouait en silence (hostnamectl sous User=secubox refusé par polkit, code
# de retour non lu, hosts et secubox.conf oubliés). L'API (NoNewPrivileges : sudo neutralisé) démarre l'unité ROOT
# secubox-systeme-renommer@<nom>.service — règle polkit bornée au sujet secubox-system.service — qui lance
# /usr/sbin/secubox-renommer (secubox-core) ; son code de sortie (ExecMainStatus) est lu et rendu avec son message.
RE_NOM_BOX = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")      # le motif de secubox-renommer et du ctl
NOMS_RESERVES = frozenset({"admin", "www", "secubox", "localhost"})
RE_FUSEAU = re.compile(r"[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}")
DELAI_RENOMMER = 120                                                   # l'unité borne à 90 s (TimeoutStartSec)
# Codes de sortie de secubox-renommer → (statut HTTP, message).
ERREURS_RENOMMER = {
    1: (500, "audit impossible ou erreur système (état précédent rétabli)"),
    2: (400, "nom invalide"),
    3: (400, "nom réservé"),
    4: (409, "nom déjà pris au maillage"),
    5: (500, "écriture impossible (état précédent rétabli)"),
    6: (502, "hostnamectl en échec (état précédent rétabli)"),
}


def _renommer(nom: str, user=None) -> None:
    """Démarre secubox-systeme-renommer@<nom>.service et attend sa fin ; HTTPException avec le code réel sinon."""
    unite = f"secubox-systeme-renommer@{nom}.service"
    acteur = str((user or {}).get("sub") or "")
    try:
        r = subprocess.run(["systemctl", "start", "--", unite], capture_output=True, text=True, timeout=DELAI_RENOMMER)
    except subprocess.TimeoutExpired:
        unites.journaliser("system", acteur, "start", unite, "echec", 504, "délai dépassé")
        raise HTTPException(504, f"Renommage : délai dépassé ({DELAI_RENOMMER} s) en attendant {unite}")
    except OSError as e:
        unites.journaliser("system", acteur, "start", unite, "echec", 503, f"erreur système : {e.__class__.__name__}")
        raise HTTPException(503, f"systemctl indisponible ({e.__class__.__name__})") from e
    if r.returncode == 0:
        unites.journaliser("system", acteur, "start", unite, "ok", 200)
        return
    try:
        s = subprocess.run(["systemctl", "show", "-p", "ExecMainStatus", "--value", "--", unite],
                           capture_output=True, text=True, timeout=10)
        code = int((s.stdout or "").strip())
    except (OSError, subprocess.TimeoutExpired, ValueError):
        code = None
    statut, message = ERREURS_RENOMMER.get(code, (502, "renommage en échec"))
    unites.journaliser("system", acteur, "start", unite, "echec", statut, message)
    raise HTTPException(statut, f"Renommage en « {nom} » refusé : {message} (code {code if code is not None else '?'})")


@router.post("/settings")
def settings(data: dict, user=Depends(require_jwt)):
    """Nom de la box (secubox-renommer, par l'unité root) et fuseau horaire ; chaque échec est rendu, jamais un succès muet."""
    res = {"success": True}
    nom = str(data.get("hostname") or "").strip().lower()
    fuseau = str(data.get("timezone") or "").strip()
    if nom and nom == socket.gethostname().strip().lower():
        # I2 (R-L2-36) : la page renvoie le nom actuel ; ce n'est pas un renommage. Sans ceci, une box au nom par défaut
        # « secubox » (réservé) ou hors libellé DNS refusait en 400 un simple changement de fuseau.
        nom = ""
    if nom and not RE_NOM_BOX.fullmatch(nom):
        raise HTTPException(400, "nom invalide : lettres minuscules, chiffres et tirets (63 au plus, ni tiret en tête ni en fin)")
    if nom in NOMS_RESERVES:
        raise HTTPException(400, f"nom réservé : « {nom} »")
    if fuseau and (not RE_FUSEAU.fullmatch(fuseau) or ".." in fuseau):
        raise HTTPException(400, "fuseau horaire invalide")
    if nom:
        _renommer(nom, user)
        res["hostname"] = nom
    if fuseau:
        # Permis par la règle polkit (org.freedesktop.timedate1.set-timezone, sujet secubox-system.service seulement).
        try:
            r = subprocess.run(["timedatectl", "set-timezone", "--", fuseau], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise HTTPException(503, f"timedatectl indisponible ({e.__class__.__name__})") from e
        if r.returncode != 0:
            raison = (r.stderr or r.stdout or "").strip()[:300] or f"code {r.returncode}"
            raise HTTPException(502, f"Fuseau « {fuseau} » non appliqué : {raison}")
        res["timezone"] = fuseau
    return res

@router.get("/health_score")
async def health_score(user=Depends(require_jwt)):
    services = [_svc_status(s) for s in SECUBOX_SERVICES]
    score = _health_score(services)
    issues = [_panne(s) for s in services if not s["active"] and not _hors_calcul(s)]
    return {"score": score, "max": 100, "issues": issues,
            "services": services}

@router.get("/services_list")
async def services_list(user=Depends(require_jwt)):
    return [_svc_status(s) for s in SECUBOX_SERVICES]

@router.get("/logs")
async def logs(unit: str = "", lines: int = 100, user=Depends(require_jwt)):
    cmd = ["journalctl", "--no-pager", "-n", str(lines)]
    if unit: cmd += ["-u", unit]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    return {"lines": r.stdout.splitlines(), "unit": unit}


@router.get("/secubox_logs", dependencies=[Depends(require_jwt)])
def secubox_logs():
    """Get latest secubox log messages with criticality and emojis (public for dashboard).

    Returns 5 most recent messages from secubox-* services with:
    - Criticality emoji (🔴 critical, 🟠 error, 🟡 warning, 🔵 info, ⚪ debug)
    - Service/category
    - Aggregation count for repeated messages
    """
    import re
    from collections import Counter, defaultdict

    # Get recent logs from all secubox services (journalctl doesn't support globs well)
    units = [
        "secubox-hub", "secubox-system", "secubox-waf",
        "secubox-wireguard", "secubox-dpi", "secubox-netmodes", "secubox-nac",
        "nginx", "nftables"
    ]
    unit_args = []
    for u in units:
        unit_args.extend(["-u", u])
    cmd = [
        "journalctl", "--no-pager", "-n", "200", "--output", "json",
        "--priority", "0..6"  # emerg to info
    ] + unit_args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception:
        return {"logs": [], "error": "Failed to read logs"}

    # Priority to emoji mapping
    PRIORITY_EMOJI = {
        "0": "🔴",  # emerg
        "1": "🔴",  # alert
        "2": "🔴",  # crit
        "3": "🟠",  # err
        "4": "🟡",  # warning
        "5": "🔵",  # notice
        "6": "⚪",  # info
        "7": "⚫",  # debug
    }

    # Category mapping
    CATEGORY_MAP = {
        "secubox-nac": "🔐 NAC",
        "secubox-auth": "🔑 Auth",
        "secubox-wireguard": "🔒 VPN",
        "secubox-netmodes": "🌐 Network",
        "secubox-dpi": "🔍 DPI",
        "nginx": "🌍 Web",
        "nftables": "🔥 Firewall",
        "secubox-system": "⚙️ System",
        "secubox-hub": "🏠 Hub",
    }

    # Parse JSON lines and aggregate
    message_counts: Dict[tuple, int] = {}
    seen_messages: Dict[tuple, Dict[str, Any]] = {}

    for line in r.stdout.strip().split('\n'):
        if not line:
            continue
        try:
            entry = json.loads(line)
            msg = entry.get("MESSAGE", "")
            unit = entry.get("_SYSTEMD_UNIT", "").replace(".service", "")
            priority = entry.get("PRIORITY", "6")
            timestamp = entry.get("__REALTIME_TIMESTAMP", "")

            # Clean message for aggregation
            clean_msg = re.sub(r'\d+\.\d+\.\d+\.\d+', '<IP>', msg)  # Replace IPs
            clean_msg = re.sub(r'\d{10,}', '<ID>', clean_msg)  # Replace timestamps/IDs

            key = (unit, clean_msg[:80])
            message_counts[key] = message_counts.get(key, 0) + 1
            if key not in seen_messages:
                seen_messages[key] = {
                    "message": msg[:120],
                    "unit": unit,
                    "priority": priority,
                    "timestamp": timestamp,
                    "emoji": PRIORITY_EMOJI.get(str(priority), "⚪"),
                    "category": CATEGORY_MAP.get(unit, "📋 Other"),
                }
        except json.JSONDecodeError:
            continue

    # Build result with aggregation counts, sorted by count descending
    sorted_keys = sorted(message_counts.keys(), key=lambda k: message_counts[k], reverse=True)[:10]
    result = []
    for key in sorted_keys:
        if key in seen_messages:
            entry = seen_messages[key].copy()
            entry["count"] = message_counts[key]
            result.append(entry)

    # Sort by priority (most critical first), then by count
    result.sort(key=lambda x: (int(x.get("priority", 6)), -x.get("count", 1)))

    return {"logs": result[:5], "total_entries": sum(message_counts.values())}

@router.get("/diagnostics")
async def diagnostics(user=Depends(require_jwt)):
    board = get_board_info()
    cpu = psutil.cpu_percent(interval=0.5)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    return {
        "board": board,
        "cpu_percent": cpu,
        "mem_percent": mem.percent,
        "mem_used_mb": mem.used // 1024 // 1024,
        "disk_percent": disk.percent,
        "disk_free_gb": disk.free // 1024**3,
        "load_avg": list(psutil.getloadavg()),
    }

class ServiceAction(BaseModel):
    service: str
    action: str  # start|stop|restart|reload


# #3258 (audit R1, revue I2) : validation, unités protégées, « -- » et audit vivent dans secubox_core.unites, le SEUL
# contrôle partagé avec /admin/service/<nom>/<action> (root) ; aucune route ne garde sa propre copie.


@router.post("/service_control")
async def service_control(req: ServiceAction, user=Depends(require_jwt)):
    acteur = str((user or {}).get("sub") or "")
    r = await asyncio.to_thread(unites.piloter, "system", acteur, req.action, req.service)
    return {k: r[k] for k in ("success", "service", "action", "output")}

@router.post("/backup")
async def backup(user=Depends(require_jwt)):
    import tarfile, time
    bk = Path(f"/var/lib/secubox/backup-{int(time.time())}.tar.gz")
    with tarfile.open(bk, "w:gz") as t:
        for p in [Path("/etc/secubox"), Path("/etc/netplan"), Path("/etc/wireguard")]:
            if p.exists(): t.add(p, arcname=p.name)
    return {"success": True, "file": str(bk), "size": bk.stat().st_size}


@router.post("/backup_config")
async def backup_config(user=Depends(require_jwt)):
    """Alias for backup."""
    return await backup(user)


@router.post("/restore_config")
async def restore_config(backup_file: str, user=Depends(require_jwt)):
    """Restaurer une sauvegarde."""
    import tarfile
    bk = Path(backup_file)
    if not bk.exists():
        raise HTTPException(404, "Backup file not found")
    # Extract to /etc (careful!)
    log.info("restore_config from %s", backup_file)
    return {"success": True, "message": "Manual restore required for safety"}


@router.get("/get_backup_schedule")
async def get_backup_schedule(user=Depends(require_jwt)):
    """Calendrier de sauvegarde."""
    return {"enabled": False, "schedule": "daily", "retention_days": 7}


class BackupScheduleRequest(BaseModel):
    enabled: bool
    schedule: str = "daily"
    retention_days: int = 7


@router.post("/set_backup_schedule")
async def set_backup_schedule(req: BackupScheduleRequest, user=Depends(require_jwt)):
    log.info("set_backup_schedule: enabled=%s", req.enabled)
    return {"success": True, "schedule": req.model_dump()}


@router.get("/get_system_info")
async def get_system_info(user=Depends(require_jwt)):
    """Infos système détaillées."""
    return get_board_info()


@router.get("/get_health")
async def get_health(user=Depends(require_jwt)):
    """Alias pour health_score."""
    return await health_score(user)


@router.get("/get_service_health")
async def get_service_health(service: str, user=Depends(require_jwt)):
    """Santé d'un service spécifique."""
    return _svc_status(service)


@router.get("/list_services")
async def list_services(user=Depends(require_jwt)):
    """Alias pour services_list."""
    return await services_list(user)


# Revue #3258 (I3) : ce GET EXÉCUTAIT l'action. Le cookie de session (SameSite=None sous TLS) part avec une balise <img>
# d'un site tiers, require_jwt l'accepte et la garde d'origine ne contrôle jamais un GET : une image pouvait éteindre
# la box. POST seulement (FastAPI rend 405 à un GET, sans rien exécuter), mêmes contrôles que service_control.
@router.post("/service_action")
async def service_action(req: ServiceAction, user=Depends(require_jwt)):
    """Alias POST de service_control (vue LuCI system-hub)."""
    return await service_control(req, user)


@router.get("/get_logs")
async def get_logs(unit: str = "", lines: int = 100, user=Depends(require_jwt)):
    """Alias pour logs."""
    return await logs(unit, lines, user)


@router.get("/get_denoised_logs")
async def get_denoised_logs(unit: str = "", lines: int = 100, user=Depends(require_jwt)):
    """Logs filtrés (sans noise)."""
    result = await logs(unit, lines, user)
    # Filter common noise
    noise_patterns = ["systemd[1]:", "Starting", "Started", "Stopping", "Stopped"]
    filtered = [l for l in result["lines"]
                if not any(p in l for p in noise_patterns)]
    return {"lines": filtered, "unit": unit}


@router.get("/get_denoise_stats")
async def get_denoise_stats(user=Depends(require_jwt)):
    """Stats du débruitage."""
    return {"noise_patterns": 5, "lines_filtered": 0}


@router.post("/reboot")
def reboot(user=Depends(require_jwt)):
    """Redémarrer le système."""
    log.warning("Reboot requested by user")
    _lance_unite("redemarrer", user)
    return {"success": True, "message": "Redémarrage programmé dans 1 minute."}


@router.get("/get_storage")
async def get_storage(user=Depends(require_jwt)):
    """Usage disque."""
    partitions = []
    for p in psutil.disk_partitions():
        try:
            u = psutil.disk_usage(p.mountpoint)
            partitions.append({
                "device": p.device,
                "mountpoint": p.mountpoint,
                "total_gb": u.total // 1024**3,
                "used_gb": u.used // 1024**3,
                "percent": u.percent,
            })
        except Exception:
            pass
    return partitions


@router.get("/get_settings")
async def get_settings(user=Depends(require_jwt)):
    from secubox_core.config import get_config
    return get_config("system") or {}


@router.post("/save_settings")
async def save_settings(settings: dict, user=Depends(require_jwt)):
    log.info("save_settings: %s", list(settings.keys()))
    return {"success": True}


@router.get("/get_components")
async def get_components(user=Depends(require_jwt)):
    """Liste des composants SecuBox."""
    return [{"name": s, **_svc_status(s)} for s in SECUBOX_SERVICES[:12]]


@router.get("/get_components_by_category")
async def get_components_by_category(user=Depends(require_jwt)):
    """Composants par catégorie."""
    return {
        "security": ["secubox-nac", "secubox-auth"],
        "network": ["secubox-netmodes", "secubox-wireguard", "secubox-vhost"],
        "monitoring": ["secubox-dpi", "secubox-mediaflow"],
        "performance": ["secubox-qos", "secubox-cdn"],
    }


@router.post("/collect_diagnostics")
async def collect_diagnostics(user=Depends(require_jwt)):
    """Collecter un rapport de diagnostic."""
    import time
    diag = await diagnostics(user)
    diag["timestamp"] = int(time.time())
    diag["services"] = await services_list(user)
    return diag


DIAG_DIR = Path("/var/lib/secubox/diagnostics")
# Un rapport : un nom simple en .json, sans séparateur ni point de tête (relecture de sécurité de #3126, R-L5-14 :
# `name=../../…` lisait ou SUPPRIMAIT tout fichier accessible au service).
_RE_DIAGNOSTIC = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}\.json")


def _fichier_diagnostic(name: str) -> Path:
    """Le rapport `name` du dossier des diagnostics : motif strict, puis résolution CONFINÉE au dossier (un lien
    symbolique qui en sort est refusé). 400 sinon ; 404 si absent."""
    if not isinstance(name, str) or not _RE_DIAGNOSTIC.fullmatch(name):
        raise HTTPException(400, "Nom de diagnostic invalide")
    dossier = DIAG_DIR.resolve()
    f = (DIAG_DIR / name).resolve()
    if f.parent != dossier:
        raise HTTPException(400, "Nom de diagnostic invalide")
    if not f.is_file():
        raise HTTPException(404, "Diagnostic not found")
    return f


@router.get("/list_diagnostics")
async def list_diagnostics(user=Depends(require_jwt)):
    """Lister les rapports de diagnostic."""
    diag_dir = DIAG_DIR
    if not diag_dir.exists():
        return []
    return [{"name": f.name, "size": f.stat().st_size} for f in diag_dir.glob("*.json")]


@router.get("/download_diagnostic")
def download_diagnostic(name: str, user=Depends(require_jwt)):
    """Télécharger un diagnostic. `def` : lecture de fichier, dans le pool de threads ; JSON invalide = 422."""
    try:
        return json.loads(_fichier_diagnostic(name).read_text())
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(422, "Diagnostic illisible (JSON invalide)") from None


@router.post("/delete_diagnostic")
def delete_diagnostic(name: str, user=Depends(require_jwt)):
    _fichier_diagnostic(name).unlink(missing_ok=True)
    return {"success": True}


@router.post("/run_diagnostic_test")
async def run_diagnostic_test(request: Request, user=Depends(require_jwt)):
    """Exécuter un test de diagnostic. POST : exécute une commande (#3126, R-L5-16). Corps `{"test": …}` (ce
    qu'envoie la vue portée), ou `?test=` comme avant."""
    test = None
    try:
        corps = await request.json()
        test = corps.get("test") if isinstance(corps, dict) else None
    except (ValueError, AttributeError):
        test = None
    if test is None and hasattr(request, "query_params"):
        test = request.query_params.get("test")
    if not isinstance(test, str):          # R-L5-17 M4 : une liste ou un objet n'est pas un nom de test (plus de 500)
        raise HTTPException(422, "test : nom de test attendu")
    return await asyncio.to_thread(_executer_test_diagnostic, test)


def _executer_test_diagnostic(test):
    tests = {
        "network": ["ping", "-c", "3", "1.1.1.1"],
        "dns": ["dig", "+short", "google.com"],
        "disk": ["df", "-h"],
    }
    if test not in tests:
        return {"error": f"Unknown test: {test}"}
    r = subprocess.run(tests[test], capture_output=True, text=True, timeout=10)
    return {"test": test, "output": r.stdout, "success": r.returncode == 0}


@router.get("/health")
async def health():
    return {"status": "ok", "module": "system", "version": "1.2.0"}


# ══════════════════════════════════════════════════════════════════
# Board Detection & Hardware Info (uses secubox_core.kiosk)
# ══════════════════════════════════════════════════════════════════

NET_DETECT_CACHE = Path("/run/secubox/net-detect.json")
NET_DETECT_SCRIPT = Path("/usr/sbin/secubox-net-detect")


def _get_interface_details() -> List[Dict[str, Any]]:
    """Get physical network interfaces with detailed stats using psutil."""
    import socket
    interfaces = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True)

    # Get physical interface names from secubox_core.kiosk
    physical_names = get_physical_interfaces()

    for name in physical_names:
        addr_list = addrs.get(name, [])

        # Get IPv4 address
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
        mac = [a.address for a in addr_list if a.family == psutil.AF_LINK]

        # Get stats
        if_stats = stats.get(name)
        if_io = io.get(name)

        interfaces.append({
            "name": name,
            "addresses": ipv4,
            "mac": mac[0] if mac else None,
            "up": if_stats.isup if if_stats else False,
            "carrier": check_interface_carrier(name),
            "speed": if_stats.speed if if_stats else 0,
            "mtu": if_stats.mtu if if_stats else 0,
            "rx_bytes": if_io.bytes_recv if if_io else 0,
            "tx_bytes": if_io.bytes_sent if if_io else 0,
        })

    return interfaces


@router.get("/board", dependencies=[Depends(require_lecture)])
async def board_info_endpoint():
    """
    Get detailed board detection info.
    Returns board type, profile, and interface classification.
    Uses secubox_core.kiosk functions.
    """
    import datetime

    # Try to read cached detection first
    cached_data = None
    if NET_DETECT_CACHE.exists():
        try:
            cached_data = json.loads(NET_DETECT_CACHE.read_text())
        except Exception:
            pass

    # Use secubox_core.kiosk functions
    board_type = detect_board_type()
    profile = get_board_profile(board_type)
    model = get_board_model()

    # Get physical interfaces with details
    interfaces = _get_interface_details()

    # Classify interfaces using secubox_core.kiosk
    classification = get_interface_classification(board_type)

    # CPU info
    cpu_info = {}
    try:
        cpuinfo_path = Path("/proc/cpuinfo")
        if cpuinfo_path.exists():
            for line in cpuinfo_path.read_text().splitlines():
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip().lower()
                    if key == "model name":
                        cpu_info["model"] = val.strip()
                    elif key == "hardware":
                        cpu_info["hardware"] = val.strip()
    except Exception:
        pass

    return {
        "board_type": board_type,
        "board_model": model,
        "profile": profile,
        "architecture": platform.machine(),
        "cpu_cores": psutil.cpu_count(logical=False) or 1,
        "cpu_threads": psutil.cpu_count(logical=True) or 1,
        "cpu_model": cpu_info.get("model", cpu_info.get("hardware", "Unknown")),
        "interfaces": {
            "wan": classification["wan"],
            "lan": classification["lan"],
            "sfp": classification["sfp"],
            "all": get_physical_interfaces(),
        },
        "interface_details": interfaces,
        "cached_detection": cached_data,
        "detected_at": datetime.datetime.now().isoformat(),
    }


@router.post("/board/detect")
def run_board_detection(user=Depends(require_jwt)):
    """
    Run secubox-net-detect script to refresh board detection.
    Requires authentication.
    """
    if not NET_DETECT_SCRIPT.exists():
        return {"success": False, "error": "secubox-net-detect not installed"}

    try:
        result = subprocess.run(
            [str(NET_DETECT_SCRIPT), "detect"],
            capture_output=True, text=True, timeout=30
        )

        # Read the generated JSON
        if NET_DETECT_CACHE.exists():
            detection = json.loads(NET_DETECT_CACHE.read_text())
            return {"success": True, "detection": detection}
        else:
            return {
                "success": result.returncode == 0,
                "output": result.stdout,
                "error": result.stderr if result.returncode != 0 else None
            }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Detection timed out"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/board/capabilities", dependencies=[Depends(require_lecture)])
async def board_capabilities():
    """
    Get board capabilities based on detected type.
    Uses secubox_core.kiosk.get_board_capabilities().
    """
    board_type = detect_board_type()
    caps = get_board_capabilities(board_type)
    caps["profile"] = get_board_profile(board_type)

    return {
        "board_type": board_type,
        "capabilities": caps
    }


@router.get("/kiosk/status", dependencies=[Depends(require_lecture)])
async def kiosk_status_endpoint():
    """
    Get kiosk mode status (public for UI adaptation).
    Uses secubox_core.kiosk.kiosk_status().
    """
    status = _kiosk_status()
    status["display_modes"] = ["x11", "wayland"]
    return status


@router.post("/kiosk/enable")
async def kiosk_enable_endpoint(mode: str = "x11", user=Depends(require_jwt)):
    """
    Enable kiosk mode (requires auth).
    Uses secubox_core.kiosk.kiosk_enable().
    """
    if mode not in ("x11", "wayland"):
        raise HTTPException(400, "Invalid mode. Use 'x11' or 'wayland'")

    result = _kiosk_enable(mode)
    if result["success"]:
        log.info("Kiosk mode enabled: %s", mode)
    return result


@router.post("/kiosk/disable")
async def kiosk_disable_endpoint(user=Depends(require_jwt)):
    """
    Disable kiosk mode (requires auth).
    Uses secubox_core.kiosk.kiosk_disable().
    """
    result = _kiosk_disable()
    if result["success"]:
        log.info("Kiosk mode disabled")
    return result


class KioskVeille(BaseModel):
    """Veille automatique du kiosque (#3489) : bornes revérifiées par secubox_core.kiosk et par le script root."""
    model_config = {"extra": "forbid"}
    actif: StrictBool
    ecran_min: StrictInt = Field(5, ge=1, le=1439)
    arret_min: StrictInt = Field(30, ge=2, le=1440)


@router.post("/kiosk/veille")
async def kiosk_veille_endpoint(corps: KioskVeille, user=Depends(require_jwt)):
    """Règle la veille du kiosque (gel sous le dé, puis arrêt). Administrateur réel seulement."""
    if corps.ecran_min >= corps.arret_min:
        raise HTTPException(400, "ecran_min doit être inférieur à arret_min")
    return _kiosk_veille(corps.actif, corps.ecran_min, corps.arret_min)


# ══════════════════════════════════════════════════════════════════
# System Preferences (ACL-controlled)
# ══════════════════════════════════════════════════════════════════

@router.get("/preferences")
async def get_preferences(user=Depends(require_jwt)):
    """Get system preferences (readable by all authenticated users)."""
    prefs = load_preferences()
    role = get_user_role(user)
    return {
        "preferences": prefs,
        "user_role": role,
        "can_edit": check_permission(user, "settings.write"),
    }

@router.put("/preferences")
async def update_preferences(update: PreferencesUpdate, user=Depends(require_permission("settings.write"))):
    """Update system preferences (requires admin role)."""
    prefs = load_preferences()

    update_data = update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        if value is not None:
            prefs[key] = value

    save_preferences(prefs)
    log.info("Preferences updated by %s", user.get("sub", "unknown"))
    return {"success": True, "preferences": prefs}

@router.post("/preferences/reset")
async def reset_preferences(user=Depends(require_permission("settings.write"))):
    """Reset preferences to defaults (requires admin role)."""
    save_preferences(DEFAULT_PREFERENCES.copy())
    log.info("Preferences reset by %s", user.get("sub", "unknown"))
    return {"success": True, "preferences": DEFAULT_PREFERENCES}

# ══════════════════════════════════════════════════════════════════
# System Role Management (sysadmin only)
# ══════════════════════════════════════════════════════════════════

@router.get("/system-roles")
async def list_system_roles(user=Depends(require_jwt)):
    """List available system roles (readable by all)."""
    role = get_user_role(user)
    role_info = SYSTEM_ROLES.get(role, {})
    can_manage = role_info.get("can_manage_roles", False)

    return {
        "roles": [
            {
                "id": rid,
                "name": rinfo["name"],
                "description": rinfo["description"],
                "permissions_count": len(rinfo["permissions"]),
                "can_shutdown": rinfo.get("can_shutdown", False),
                "can_update": rinfo.get("can_update", False),
                "can_backup": rinfo.get("can_backup", False),
            }
            for rid, rinfo in SYSTEM_ROLES.items()
        ],
        "current_role": role,
        "can_manage_roles": can_manage,
    }

@router.get("/system-role/{role_id}")
async def get_system_role(role_id: str, user=Depends(require_jwt)):
    """Get details of a system role."""
    if role_id not in SYSTEM_ROLES:
        raise HTTPException(404, "Role not found")

    role_info = SYSTEM_ROLES[role_id]
    return {
        "id": role_id,
        **role_info,
        "permissions": role_info["permissions"] if check_permission(user, "settings.read") else [],
    }

@router.get("/my-permissions")
async def get_my_permissions(user=Depends(require_jwt)):
    """Get current user's permissions."""
    role = get_user_role(user)
    role_info = SYSTEM_ROLES.get(role, SYSTEM_ROLES["guest"])

    return {
        "username": user.get("sub", "unknown"),
        "role": role,
        "role_name": role_info["name"],
        "permissions": role_info["permissions"],
        "can_manage_roles": role_info.get("can_manage_roles", False),
        "can_shutdown": role_info.get("can_shutdown", False),
        "can_update": role_info.get("can_update", False),
        "can_backup": role_info.get("can_backup", False),
    }

@router.post("/assign-role")
async def assign_system_role(assignment: RoleAssignment, user=Depends(require_jwt)):
    """Assign a system role to a user (sysadmin only)."""
    role = get_user_role(user)
    role_info = SYSTEM_ROLES.get(role, {})

    if not role_info.get("can_manage_roles", False):
        raise HTTPException(403, "Only sysadmin can assign roles")

    if assignment.role not in SYSTEM_ROLES:
        raise HTTPException(400, f"Invalid role: {assignment.role}")

    # In a real implementation, this would update a database
    log.info("Role %s assigned to %s by %s", assignment.role, assignment.username, user.get("sub"))
    return {
        "success": True,
        "username": assignment.username,
        "role": assignment.role,
        "message": f"Role '{assignment.role}' assigned to '{assignment.username}'"
    }

@router.post("/check-permission")
async def check_user_permission(permission: str, user=Depends(require_jwt)):
    """Check if current user has a specific permission."""
    has_perm = check_permission(user, permission)
    return {
        "permission": permission,
        "granted": has_perm,
        "role": get_user_role(user),
    }

# ══════════════════════════════════════════════════════════════════
# Action ACL (controls which actions users can perform)
# ══════════════════════════════════════════════════════════════════

@router.get("/action-acl")
async def get_action_acl(user=Depends(require_jwt)):
    """Get action permissions for current user."""
    role = get_user_role(user)
    role_info = SYSTEM_ROLES.get(role, SYSTEM_ROLES["guest"])

    # Define all available actions
    actions = {
        "shutdown": {"requires": "can_shutdown", "description": "Shutdown system"},
        "reboot": {"requires": "can_shutdown", "description": "Reboot system"},
        "update": {"requires": "can_update", "description": "Apply updates"},
        "backup": {"requires": "can_backup", "description": "Create backup"},
        "restore": {"requires": "can_backup", "description": "Restore backup"},
        "service_start": {"permission": "services.control", "description": "Start services"},
        "service_stop": {"permission": "services.control", "description": "Stop services"},
        "service_restart": {"permission": "services.control", "description": "Restart services"},
        "settings_edit": {"permission": "settings.write", "description": "Edit settings"},
        "logs_view": {"permission": "logs.read", "description": "View logs"},
        "diagnostics_run": {"permission": "diagnostics.run", "description": "Run diagnostics"},
    }

    # Build ACL based on user's role
    acl = {}
    for action, info in actions.items():
        if "requires" in info:
            allowed = role_info.get(info["requires"], False)
        else:
            allowed = check_permission(user, info.get("permission", ""))
        acl[action] = {
            "allowed": allowed,
            "description": info["description"],
        }

    return {
        "role": role,
        "role_name": role_info["name"],
        "actions": acl,
    }


# ══════════════════════════════════════════════════════════════════
# Active WebUI Sessions
# ══════════════════════════════════════════════════════════════════

SESSIONS_FILE = Path("/var/lib/secubox/auth/sessions.json")


def _load_sessions() -> List[Dict[str, Any]]:
    """Load active sessions from auth module's session file."""
    if not SESSIONS_FILE.exists():
        return []
    try:
        data = json.loads(SESSIONS_FILE.read_text())
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _filter_active_sessions(sessions: List[Dict]) -> List[Dict]:
    """Filter only non-expired sessions."""
    now = int(time.time())
    active = []
    for s in sessions:
        expires = s.get("expires", 0)
        if expires > now:
            # Add time remaining
            s["expires_in"] = expires - now
            s["expires_in_formatted"] = _format_duration(expires - now)
            active.append(s)
    return active


def _format_duration(seconds: int) -> str:
    """Format duration in human-readable form."""
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    hours = seconds // 3600
    mins = (seconds % 3600) // 60
    return f"{hours}h {mins}m"


@router.get("/sessions")
async def get_sessions(user=Depends(require_jwt)):
    """Get active WebUI sessions."""
    sessions = _load_sessions()
    active = _filter_active_sessions(sessions)

    return {
        "sessions": active,
        "total": len(active),
        "current_user": user.get("sub", "unknown"),
    }


@router.get("/sessions/summary", dependencies=[Depends(require_jwt)])
async def get_sessions_summary():
    """Get session summary for dashboard (public)."""
    sessions = _load_sessions()
    active = _filter_active_sessions(sessions)

    # Group by user
    by_user: Dict[str, int] = {}
    for s in active:
        u = s.get("username", "unknown")
        by_user[u] = by_user.get(u, 0) + 1

    return {
        "active_count": len(active),
        "by_user": by_user,
        "users_online": list(by_user.keys()),
    }


@router.delete("/sessions/{session_id}")
async def revoke_session(session_id: str, user=Depends(require_jwt)):
    """Revoke a specific session (admin only)."""
    role = get_user_role(user)
    if role not in ("sysadmin", "admin"):
        raise HTTPException(403, "Only admins can revoke sessions")

    if not any(s.get("id") == session_id for s in _load_sessions()):
        raise HTTPException(404, "Session not found")

    try:
        # Verrou + renommage atomique partagés avec secubox-auth (#1803).
        from secubox_core import sessions as _reg
        _reg.muter(lambda rows: [r for r in rows if r.get("id") != session_id])
        log.info("Session %s revoked by %s", session_id, user.get("sub"))
        return {"success": True, "revoked": session_id}
    except Exception as e:
        log.error("Failed to revoke session: %s", e)
        raise HTTPException(500, "Failed to revoke session")


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(user=Depends(require_jwt)):
    """Revoke all sessions except current (sysadmin only)."""
    role = get_user_role(user)
    if role != "sysadmin":
        raise HTTPException(403, "Only sysadmin can revoke all sessions")

    try:
        from secubox_core import sessions as _reg
        _reg.muter(lambda rows: [])
        log.warning("All sessions revoked by %s", user.get("sub"))
        return {"success": True, "message": "All sessions revoked"}
    except Exception as e:
        log.error("Failed to revoke all sessions: %s", e)
        raise HTTPException(500, "Failed to revoke sessions")


app.include_router(router)
