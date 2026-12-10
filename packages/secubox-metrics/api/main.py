#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox Metrics Dashboard API - FastAPI Backend

Provides real-time system metrics with caching for instant response.
Ported from luci-app-metrics-dashboard RPCD backend.
"""

import asyncio
import ctypes
import json
import logging
import os
import re
import subprocess
import threading
import time
import tomllib
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from cryptography import x509
from cryptography.hazmat.backends import default_backend

log = logging.getLogger("secubox.metrics")

# Try to import auth, fallback to no-auth for development
try:
    from secubox_core.auth import require_jwt
    AUTH_ENABLED = True
except ImportError:
    AUTH_ENABLED = False
    async def require_jwt():
        pass

# Les modules voisins sont importes sans prefixe (`visitor_origin` et non
# `api.visitor_origin`). Or le demon demarre sur `api.main:app` depuis le
# repertoire parent : `api/` n'est alors PAS dans le chemin, et ces imports
# echouent. C'est ce qui faisait sortir le service en erreur et ce qui faisait
# ecarter metrics par l'agregateur. On ajoute donc le repertoire du fichier,
# ce qui vaut dans les trois modes : demon, agregateur et groupe.
import sys as _sys
from pathlib import Path as _Path
_ici = str(_Path(__file__).resolve().parent)
if _ici not in _sys.path:
    _sys.path.insert(0, _ici)

from visitor_origin import VisitorOriginAggregator
from waf_etat import sbxwaf_actif
from live_hosts import LiveHostsAggregator
from cert_status import CertStatusAggregator
from cookie_audit import CookieAuditAggregator
import memoire
from bans_actifs import bans_actifs

try:
    from secubox_core.config import (
        get_visitor_origin_config,
        get_live_hosts_config,
        get_cert_status_config,
        get_cookie_audit_config,
    )
except ImportError:  # dev fallback
    def get_visitor_origin_config(): return {"enabled": False, "window_minutes": 60, "min_count": 5, "top_n": 5, "asn_db_path": "/var/lib/GeoIP/GeoLite2-ASN.mmdb", "nft_table": "secubox_metrics", "nft_set": "seen_src", "nft_family": "inet"}
    def get_live_hosts_config():     return {"enabled": False, "window_minutes": 60, "top_n": 5, "haproxy_socket": "/run/haproxy/admin.sock", "frontend_filter": "*"}
    def get_cert_status_config():    return {"enabled": False, "letsencrypt_live_dir": "/etc/letsencrypt/live", "warn_days": 30, "critical_days": 7}
    def get_cookie_audit_config():   return {"enabled": False}

visitor_origin_agg = VisitorOriginAggregator(get_visitor_origin_config())
live_hosts_agg     = LiveHostsAggregator(get_live_hosts_config())
cert_status_agg    = CertStatusAggregator(get_cert_status_config())
# LE COLLECTEUR RGPD N'ETAIT INSTANCIE NULLE PART (#1311). Le module existait,
# avec 20 tests verts et une section de configuration active — mais rien ne le
# construisait, rien ne le demarrait, et aucune route ne l'exposait. 170 Mo de
# registre s'accumulaient sans jamais etre reconcilies, pendant qu'un cache
# fige au 17 aout donnait l'illusion d'un inventaire a jour.
cookie_audit_agg   = CookieAuditAggregator(get_cookie_audit_config())

from vhost_stats import VhostStatsAggregator, famille  # noqa: E402
from secubox_core.auth import require_lecture

vhost_stats_agg = VhostStatsAggregator()
from entree_sortie import EntreeSortie  # noqa: E402
entree_sortie_agg = EntreeSortie()
_collecte_es: Optional[asyncio.Task] = None

# Le lifespan ne se declenche pas quand metrics est monte dans l agregateur ;
# la collecte s amorce donc aussi a la premiere requete, faute de quoi la vue
# resterait vide sans que rien ne le signale.
_collecte: Optional[asyncio.Task] = None


_prechauffe = False


def _prechauffer_rapport() -> None:
    """Charge matplotlib en fond, une fois, pour que le premier PDF soit rapide.

    Sans cela le premier clic sur « Rapport » payait dix secondes d'import.
    On le fait dans un thread : c'est du calcul, pas de l'attente.
    """
    global _prechauffe
    if _prechauffe:
        return
    _prechauffe = True

    def _charger():
        try:
            import rapport  # noqa: F401
        except Exception:
            pass

    asyncio.get_running_loop().run_in_executor(None, _charger)


def amorcer_collecte() -> None:
    global _collecte
    if _collecte is None or _collecte.done():
        _collecte = asyncio.create_task(vhost_stats_agg.run_forever())
    global _collecte_es
    if _collecte_es is None or _collecte_es.done():      # #4011 : entrée / sortie, même amorçage
        _collecte_es = asyncio.create_task(entree_sortie_agg.run_forever())
    _amorcer_cache_leger()
    _prechauffer_rapport()


# #3295 — rafraichissement de fond de la partie LEGERE du cache (waf, connexions).
# Sans lui le cache n'etait reconstruit qu'a la requete suivante une fois perime
# (TTL 30 s) : le bandeau de sante lisait un fichier vieux de plusieurs minutes.
# L'`overview` (lxc-info, systemctl : lourd) est conserve tel quel. Module monte
# dans l'agregateur : le lifespan ne s'execute pas, la boucle s'amorce alors a la
# premiere requete qui appelle amorcer_collecte() (meme repli que la collecte).
_tache_cache_leger: Optional[asyncio.Task] = None


def _amorcer_cache_leger() -> None:
    global _tache_cache_leger
    if _tache_cache_leger is None or _tache_cache_leger.done():
        _tache_cache_leger = asyncio.create_task(_boucle_cache_leger())


# ── FUITE RSS NATIVE (glibc) — cause racine confirmee par tracemalloc ─────────
# Le diff tracemalloc a montre que les objets Python NE grossissent PAS (churn
# de parsing/serialisation transitoire) alors que la RSS grimpe : la croissance
# est dans le TAS NATIF glibc, pas dans le tas Python. Les 4 boucles ci-dessus
# parsent de gros logs nginx via des THREADS (asyncio.to_thread) ; glibc alloue
# une arene par thread (jusqu'a 8×cœurs) et ne rend jamais spontanement les
# pages liberees a l'OS -> la RSS creep sans « fuite » Python. On force la
# restitution avec malloc_trim(0) toutes les 2 min. (MALLOC_ARENA_MAX=2 dans
# l'unite borne en plus le nombre d'arenes creees.)
async def _rendre_memoire_glibc() -> None:
    try:
        _libc = ctypes.CDLL("libc.so.6", use_errno=False)
    except OSError:
        return  # pas de glibc (musl…) : rien a faire
    while True:
        await asyncio.sleep(120)
        try:
            _libc.malloc_trim(0)
        except Exception:  # noqa: BLE001
            pass


async def _prechauffer_cache() -> None:
    """Construit le cache systeme HORS de la boucle au demarrage (#740).

    Sans cela la premiere requete le batissait de facon synchrone (~10 s de
    sous-processus) : c'etait la fenetre de 502 sur /metrics/* et sur le
    bandeau de sante apres chaque redemarrage. Restaure apres la fusion
    7ebe27403a qui l'avait efface (#1777).
    """
    try:
        await asyncio.to_thread(build_cache)
    except Exception as e:  # noqa: BLE001
        log.warning("prechauffage du cache echoue : %s", e)


@asynccontextmanager
async def lifespan(_app):
    amorcer_collecte()
    tasks = [
        asyncio.create_task(_prechauffer_cache()),
        # PAS de second `_boucle_cache_leger` ici (#3813) : amorcer_collecte()
        # l'a deja lance. Il tournait deux fois, et chaque tour relisait
        # bans.jsonl en entier dans son propre fil.
        asyncio.create_task(visitor_origin_agg.run_forever()),
        asyncio.create_task(live_hosts_agg.run_forever()),
        asyncio.create_task(cert_status_agg.run_forever()),
        # `run_forever` se garde lui-meme : quand `enabled` est faux il ecrit un
        # payload vide et se rendort. Le demarrer inconditionnellement est donc
        # sans risque, et c'est preferable a un `if` ici — un demarrage
        # conditionnel se serait a nouveau desynchronise de la configuration,
        # qui est exactement le defaut qu'on repare.
        asyncio.create_task(cookie_audit_agg.run_forever()),
        asyncio.create_task(_rendre_memoire_glibc()),
    ]
    try:
        yield
    finally:
        toutes = tasks + [x for x in (_collecte, _collecte_es, _tache_cache_leger) if x is not None]
        for t in toutes:
            t.cancel()
        await asyncio.gather(*toutes, return_exceptions=True)


app = FastAPI(
    title="SecuBox Metrics Dashboard",
    description="Real-time system metrics with caching",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS : bandeau de sante (GET) et ingestion des instantanes de cookies (POST),
# tous deux appeles depuis les vhosts de l'exploitant, sans identifiants.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Health banner injected on any domain
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Cache configuration. Etait /tmp/secubox jusqu'a #149 — /tmp est vide au
# redemarrage, ce qui cassait l'espace de noms systemd (ReadWritePaths) et
# faisait boucler le service. /var/cache/secubox est persistant et tenu par
# `CacheDirectory=secubox` dans l'unite. La fusion 7ebe27403a avait remis
# /tmp/secubox (#1777).
CACHE_DIR = Path("/var/cache/secubox")
CACHE_FILE = CACHE_DIR / "metrics-cache.json"
CACHE_TTL = 30  # seconds

# Ensure cache directory exists. Hors du service (tests, poste de dev) le
# repertoire peut etre inaccessible : write_cache() avale deja l'echec, on ne
# fait pas tomber l'import pour autant.
try:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass

CGROUP_RACINE = Path("/sys/fs/cgroup")


def conteneurs_actifs(racine: Path = CGROUP_RACINE) -> int:
    """Nombre de conteneurs LXC actifs, d'après leurs cgroups v2 (lisibles sans root) (#4154)."""
    try:
        return sum(1 for d in racine.glob("lxc.payload.*") if d.is_dir())
    except OSError:
        return 0


def conteneur_actif(nom: str, racine: Path = CGROUP_RACINE) -> bool:
    """Vrai si le conteneur LXC « nom » tourne (cgroup v2 présent)."""
    return bool(nom) and "/" not in nom and (racine / f"lxc.payload.{nom}").is_dir()


def pid_vivant(pidfile: Path) -> bool:
    """Vrai si le premier PID du fichier désigne un processus existant (repli quand systemctl ne répond pas)."""
    try:
        pid = int(pidfile.read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return False
    return pid > 1 and Path(f"/proc/{pid}").is_dir()


def run_cmd(cmd: list, default: str = "") -> str:
    """Run a command and return output."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return result.stdout.strip() if result.returncode == 0 else default
    except Exception:
        return default

def get_cache_age() -> int:
    """Get cache age in seconds."""
    if not CACHE_FILE.exists():
        return 999
    try:
        mtime = CACHE_FILE.stat().st_mtime
        return int(time.time() - mtime)
    except Exception:
        return 999

def cache_is_fresh() -> bool:
    """Check if cache is fresh."""
    return get_cache_age() < CACHE_TTL

def read_cache() -> Optional[dict]:
    """Read cached data."""
    if not CACHE_FILE.exists():
        return None
    try:
        with open(CACHE_FILE) as f:
            return json.load(f)
    except Exception:
        return None

def write_cache(data: dict):
    """Write data to cache."""
    try:
        with open(CACHE_FILE, 'w') as f:
            json.dump(data, f)
    except Exception:
        pass


CONF = Path("/etc/secubox/metrics.toml")
INTERVALLE_LEGER_DEFAUT = 60
INTERVALLE_LEGER_MIN, INTERVALLE_LEGER_MAX = 15, 3600


def intervalle_cache_leger() -> float:
    """Periode (s) du rafraichissement leger : [cache] intervalle_leger, borne 15..3600."""
    try:
        with CONF.open("rb") as f:
            v = tomllib.load(f).get("cache", {}).get("intervalle_leger", INTERVALLE_LEGER_DEFAUT)
    except (OSError, ValueError):
        return INTERVALLE_LEGER_DEFAUT
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return INTERVALLE_LEGER_DEFAUT
    return max(INTERVALLE_LEGER_MIN, min(INTERVALLE_LEGER_MAX, v))


def rafraichir_cache_leger() -> None:
    """Remet a jour waf + connexions + horodatage ; garde l'overview du fichier.

    build_waf_stats lit deux petits fichiers (pgrep seulement si sbxwaf est
    arrete) et build_connections lance 4 `ss` : bon marche, d'ou leur place ici.
    Sans fichier existant on ne fabrique pas d'overview (build_cache s'en charge).
    Ecriture atomique : temporaire dans le meme repertoire, puis rename.
    """
    actuel = read_cache()
    if not isinstance(actuel, dict) or "overview" not in actuel:
        return
    actuel["waf"] = build_waf_stats()
    actuel["connections"] = build_connections()
    actuel["timestamp"] = datetime.now().isoformat()
    actuel["timestamp_epoch"] = int(time.time())
    tmp = CACHE_FILE.with_name(CACHE_FILE.name + f".{os.getpid()}.tmp")
    try:
        with open(tmp, "w") as f:
            json.dump(actuel, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, CACHE_FILE)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


async def _boucle_cache_leger() -> None:
    while True:
        try:
            await asyncio.to_thread(rafraichir_cache_leger)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            log.warning("rafraichissement leger du cache echoue : %s", e)
        await asyncio.sleep(intervalle_cache_leger())

def _cpu_pct() -> float:
    """Charge CPU depuis /proc/stat (ligne `cpu` : (total - idle) / total).

    Lecture seule de /proc, aucun sous-processus : utilisable depuis une route
    qui doit repondre vite. Restaure apres 7ebe27403a (939e80b02, #1777).
    """
    try:
        with open('/proc/stat') as f:
            cpu_line = f.readline()
        if not cpu_line.startswith('cpu '):
            return 0
        # user nice system idle iowait irq softirq steal guest guest_nice
        parts = cpu_line.split()
        if len(parts) < 5:
            return 0
        total = sum(int(x) for x in parts[1:])
        idle = int(parts[4])
        return ((total - idle) / total) * 100 if total > 0 else 0
    except Exception:
        return 0


def _resume_proc() -> dict:
    """cpu / mem / load lus dans /proc seul — jamais de sous-processus.

    Sert /api/v1/metrics/summary quand le cache est perime : le widget de la
    barre laterale ne doit pas attendre la reconstruction complete de
    l'apercu (lxc-info, systemctl…), qui peut depasser le delai d'inactivite
    de HAProxy.
    """
    try:
        with open('/proc/loadavg') as f:
            load = ' '.join(f.read().split()[:3])
    except Exception:
        load = "0 0 0"
    mem_pct = 0
    try:
        meminfo = {}
        with open('/proc/meminfo') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(':')] = int(parts[1])
        total = meminfo.get('MemTotal', 0)
        libre = meminfo.get('MemAvailable', meminfo.get('MemFree', 0))
        mem_pct = ((total - libre) * 100 // total) if total > 0 else 0
    except Exception:
        pass
    return {"cpu_pct": _cpu_pct(), "mem_pct": mem_pct, "load": load}


def build_overview() -> dict:
    """Build system overview metrics."""
    # CPU usage (939e80b02 — widget de la barre du haut)
    cpu_pct = _cpu_pct()

    # Uptime
    try:
        with open('/proc/uptime') as f:
            uptime = int(float(f.read().split()[0]))
    except Exception:
        uptime = 0

    # Load average
    try:
        with open('/proc/loadavg') as f:
            load = ' '.join(f.read().split()[:3])
    except Exception:
        load = "0 0 0"

    # Memory
    try:
        with open('/proc/meminfo') as f:
            meminfo = {}
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(':')] = int(parts[1])
        mem_total = meminfo.get('MemTotal', 0)
        mem_free = meminfo.get('MemAvailable', meminfo.get('MemFree', 0))
        mem_used = mem_total - mem_free
        mem_pct = (mem_used * 100 // mem_total) if mem_total > 0 else 0
    except Exception:
        mem_total = mem_used = mem_pct = 0

    # Service status checks
    def check_lxc_running(name: str) -> bool:
        # #4154 : lxc-info exige root (le service tourne sous « secubox ») ; le cgroup v2 d'un conteneur actif est lisible par tous.
        return conteneur_actif(name)

    def check_process(name: str) -> bool:
        result = run_cmd(['pgrep', '-x', name])
        return bool(result)

    def check_systemd_service(name: str) -> bool:
        result = run_cmd(['systemctl', 'is-active', name])
        return result == 'active'

    # #4154 : sous forte charge, systemctl dépasse le délai de run_cmd et HAProxy paraissait « en erreur » : repli sur son pidfile.
    haproxy_up = check_lxc_running('haproxy') or check_systemd_service('haproxy') or pid_vivant(Path('/run/haproxy.pid'))
    # sbxwaf d'abord ; le contrôle de l'ancien mitmproxy reste en repli pour une box qui ne l'a pas migré (#2391)
    mitmproxy_up = sbxwaf_actif() or check_lxc_running('mitmproxy-in') or check_process('mitmdump')

    # Counts - adapted for Debian (using config files instead of UCI)
    vhost_count = 0
    try:
        vhost_dir = Path('/etc/nginx/sites-enabled')
        if vhost_dir.exists():
            vhost_count = len(list(vhost_dir.glob('*')))
    except Exception:
        pass

    metablog_count = 0
    try:
        # Count actual site directories in /srv/metablogizer/sites/
        metablog_dir = Path('/srv/metablogizer/sites')
        if metablog_dir.exists():
            metablog_count = len([d for d in metablog_dir.iterdir() if d.is_dir() and not d.name.startswith('.')])
    except Exception:
        pass

    streamlit_count = 0
    try:
        # Count running streamlit instances via systemd
        result = run_cmd(['systemctl', 'list-units', '--type=service', '--state=running', '--plain', '--no-legend'])
        if result:
            streamlit_count = sum(1 for line in result.split('\n') if 'streamlit' in line.lower())
        # Fallback: count config entries
        if streamlit_count == 0:
            streamlit_conf = Path('/etc/secubox/streamlit.toml')
            if streamlit_conf.exists():
                content = streamlit_conf.read_text()
                streamlit_count = content.count('[instance.')
    except Exception:
        pass

    cert_count = 0
    try:
        # Count certificates in HAProxy certs directory and Let's Encrypt
        cert_dirs = [Path('/data/haproxy/certs'), Path('/srv/haproxy/certs'), Path('/etc/letsencrypt/live')]
        for cert_dir in cert_dirs:
            if cert_dir.exists():
                # Count .pem files and subdirectories (for Let's Encrypt)
                cert_count += len([f for f in cert_dir.glob('*.pem') if f.is_file()])
                cert_count += len([d for d in cert_dir.iterdir() if d.is_dir() and not d.name.startswith('.')])
    except Exception:
        pass

    # #4154 : « lxc-ls --running » exige root et rendait 0 sous « secubox » ; un conteneur actif = un cgroup lxc.payload.<nom>.
    lxc_running = conteneurs_actifs()

    return {
        "uptime": uptime,
        "load": load,
        "cpu_pct": cpu_pct,
        "mem_total_kb": mem_total,
        "mem_used_kb": mem_used,
        "mem_pct": mem_pct,
        "haproxy": haproxy_up,
        "mitmproxy": mitmproxy_up,
        "vhosts": vhost_count,
        "metablogs": metablog_count,
        "streamlits": streamlit_count,
        "certificates": cert_count,
        "lxc_containers": lxc_running
    }

def build_waf_stats() -> dict:
    """Build WAF statistics."""
    mitmproxy_running = sbxwaf_actif() or bool(run_cmd(['pgrep', '-f', 'mitmdump']))

    bans = alerts_today = waf_blocked = 0

    # #1070 : l'état PROPRE du WAF, désormais lisible (metrics est dans le groupe
    # secubox-waf). Les BANS NFT NATIFS du WAF ne sont visibles que dans
    # bans.jsonl ; les menaces du jour et cumulées, que dans waf-history.json.
    # Sans ça le panneau restait à 0.
    # #3813 : lecture INCREMENTALE (bans_actifs.py). Relire les 11 Mo du
    # journal a chaque appel, dans plusieurs fils a la fois, faisait monter la
    # RSS de pres de 1 Mo/s.
    try:
        bans = max(bans, bans_actifs())
    except OSError:
        pass
    try:
        hist = json.loads(Path("/var/lib/secubox/waf/waf-history.json").read_text())
        jours = hist.get("jours") or {}
        today = datetime.now().strftime("%Y-%m-%d")
        alerts_today = max(alerts_today, int((jours.get(today) or {}).get("total", 0)))
        waf_blocked = max(waf_blocked, int(hist.get("total", 0)))
    except (OSError, ValueError):
        pass

    return {
        "mitmproxy_running": mitmproxy_running,
        "active_bans": bans,
        "alerts_today": alerts_today,
        "waf_blocked": waf_blocked
    }

def build_connections() -> dict:
    """Build connection statistics."""
    def count_connections(port: int) -> int:
        try:
            result = run_cmd(['ss', '-tn', 'state', 'established', f'sport', f'= :{port}'])
            return max(0, len(result.strip().split('\n')) - 1)  # -1 for header
        except Exception:
            return 0

    http_conns = count_connections(80)
    https_conns = count_connections(443)
    ssh_conns = count_connections(22)

    # Total TCP established
    try:
        result = run_cmd(['ss', '-tn', 'state', 'established'])
        total_tcp = max(0, len(result.strip().split('\n')) - 1)
    except Exception:
        total_tcp = 0

    return {
        "http": http_conns,
        "https": https_conns,
        "ssh": ssh_conns,
        "total_tcp": total_tcp
    }

def build_cache() -> dict:
    """Build full metrics cache."""
    data = {
        "overview": build_overview(),
        "waf": build_waf_stats(),
        "connections": build_connections(),
        "timestamp": datetime.now().isoformat(),
        "timestamp_epoch": int(time.time())
    }
    write_cache(data)
    return data

# #3813 — UNE SEULE reconstruction a la fois. Cache perime sur une box chargee :
# chaque requete du bandeau de sante (et /overview, /all) relancait build_cache
# dans son propre fil, toutes ensemble — jusqu'a 20+ reconstructions
# simultanees. Celui qui arrive pendant une reconstruction sert le cache
# existant, meme perime ; sans cache du tout, il attend la reconstruction en cours.
_verrou_cache = threading.Lock()


def build_cache_unique() -> dict:
    if _verrou_cache.acquire(blocking=False):
        try:
            return build_cache()
        finally:
            _verrou_cache.release()
    cached = read_cache()
    if cached:
        return cached
    with _verrou_cache:
        cached = read_cache()
        return cached if cached else build_cache()


def get_freshness() -> dict:
    """Get cache freshness metadata."""
    age = get_cache_age()
    cached = read_cache()

    return {
        "age": age,
        "timestamp": cached.get("timestamp", "") if cached else "",
        "timestamp_epoch": cached.get("timestamp_epoch", 0) if cached else 0,
        "fresh": age < CACHE_TTL
    }

def get_cached_or_build() -> dict:
    """Get cached data or build new."""
    if cache_is_fresh():
        cached = read_cache()
        if cached:
            return cached
    return build_cache_unique()

# API Endpoints

@app.get("/api/v1/metrics/status", dependencies=[Depends(require_lecture)])
async def get_status():
    """Module status endpoint."""
    return {"status": "ok", "module": "metrics", "version": "1.0.0"}

@app.get("/health")
@app.get("/api/v1/metrics/health")
async def get_health():
    """Standard health check endpoint (navbar compliant)."""
    cache_ok = CACHE_FILE.exists() and cache_is_fresh()
    return {
        "status": "ok" if cache_ok else "degraded",
        "healthy": cache_ok,
        "module": "metrics",
        "version": "1.0.0",
        "dev_stage": "beta",
        "enabled": "enabled",
        "message": "Metrics cache active" if cache_ok else "Cache stale or missing",
        "checks": {
            "cache_exists": CACHE_FILE.exists(),
            "cache_fresh": cache_is_fresh(),
            "cache_age": get_cache_age()
        }
    }

# ─── Handlers synchrones, volontairement ──────────────────────────────────
# Ceux qui suivent lancent lxc-info, pgrep, systemctl ou openssl. Declares
# `async def`, ils tournaient sur la boucle et la bloquaient le temps de
# chaque sous-processus — sur une machine chargee, plusieurs dizaines de
# secondes, pendant lesquelles TOUTES les autres requetes du module
# attendaient. Declares `def`, FastAPI les execute dans son pool de threads
# et la boucle reste libre.
@app.get("/api/v1/metrics/overview")
def get_overview(auth: None = Depends(require_jwt)):
    """Get system overview metrics."""
    cached = read_cache()
    if cached and cache_is_fresh():
        # `cached.get(cle, batir())` evaluait TOUJOURS `batir()`, cache frais
        # ou non : Python calcule le defaut avant d'appeler `.get`. Ces
        # fonctions lancent lxc-info, pgrep, systemctl et nft — elles
        # repartaient donc a chaque requete, et le cache ne servait a rien.
        data = cached.get("overview")
        if data is None:
            data = build_overview()
    else:
        # Trigger async rebuild
        data = build_overview()

    data["_freshness"] = get_freshness()
    return data


@app.get("/api/v1/metrics/summary")
def get_metrics_summary(auth: None = Depends(require_jwt)):
    """Resume cpu / mem / load pour le widget de la barre laterale (sidebar.js,
    page /metrics/). Efface par la fusion 7ebe27403a, restaure (#1777).

    ADMIN (`require_jwt`), comme /overview dont il est l'extrait : le widget ne
    s'affiche que sur la page d'administration /metrics/, qui exige deja une
    session d'administrateur. `def` : lectures de fichiers, hors de la boucle.
    Le cache frais sert tel quel ; sinon on lit /proc seul (jamais les
    sous-processus de build_overview) pour repondre en quelques millisecondes.
    """
    data = None
    cached = read_cache()
    if cached and cache_is_fresh():
        data = cached.get("overview")
    if not data or "cpu_pct" not in data:
        data = _resume_proc()
    # sidebar.js attend : cpu, mem, load
    return {
        "cpu": data.get("cpu_pct", 0),
        "mem": data.get("mem_pct", 0),
        "load": data.get("load", "0 0 0"),
        "_freshness": get_freshness(),
    }

WAF_CAMPAIGNS = Path("/var/cache/secubox/waf/campaigns.json")


@app.get("/api/v1/metrics/waf/campaigns")
def get_waf_campaigns(auth: None = Depends(require_jwt)):
    """Campagnes d'attaque corrélées (#1070 phase D).

    Lit la synthèse produite par le timer secubox-waf-campaigns (le corrélateur
    Go de sbxwaf, qui seul peut lire le journal des menaces). Regroupe les
    attaquants au même workflow — même jeu de sondes, même outil — à travers le
    temps et les IP. Fichier absent/illisible → vue vide (pas d'attaque connue,
    ou timer pas encore passé), jamais une erreur pour le tableau de bord."""
    try:
        data = json.loads(WAF_CAMPAIGNS.read_text())
    except (OSError, ValueError):
        return {"attaquants": 0, "campagnes": [], "_indisponible": True}
    # borne l'affichage : top 20 campagnes, séquence-exemple tronquée.
    camps = data.get("campagnes", [])[:20]
    for c in camps:
        c["exemple_sequence"] = c.get("exemple_sequence", [])[:12]
        c["nb_attaquants"] = len(c.get("attaquants", []))
    return {"attaquants": data.get("attaquants", 0), "campagnes": camps}


@app.get("/api/v1/metrics/memory/history", dependencies=[Depends(require_lecture)])
def get_memory_history(heures: float = 24):
    """Historique de la memoire de la box (releve toutes les 5 min, 7 jours) : serie, alertes, croissance du noyau."""
    return memoire.vue(heures)


@app.get("/api/v1/metrics/waf_stats")
def get_waf_stats(auth: None = Depends(require_jwt)):
    """Get WAF statistics."""
    cached = read_cache()
    if cached and cache_is_fresh():
        data = cached.get("waf")
        if data is None:
            data = build_waf_stats()
    else:
        data = build_waf_stats()

    data["_freshness"] = get_freshness()
    return data

@app.get("/api/v1/metrics/connections")
def get_connections(auth: None = Depends(require_jwt)):
    """Get connection statistics."""
    cached = read_cache()
    if cached and cache_is_fresh():
        data = cached.get("connections")
        if data is None:
            data = build_connections()
    else:
        data = build_connections()

    data["_freshness"] = get_freshness()
    return data

@app.get("/api/v1/metrics/all")
async def get_all(auth: None = Depends(require_jwt)):
    """Get all metrics data."""
    return get_cached_or_build()

@app.post("/api/v1/metrics/refresh")
def refresh_cache(auth: None = Depends(require_jwt)):
    """Force cache refresh."""
    data = build_cache_unique()
    return {"status": "ok", "message": "Cache refreshed", "timestamp": data["timestamp"]}

@app.get("/api/v1/metrics/certs")
async def get_certs(auth: None = Depends(require_jwt)):
    """Get SSL certificate information."""
    certs = []
    cert_dirs = [Path('/etc/letsencrypt/live'), Path('/srv/haproxy/certs')]

    for cert_dir in cert_dirs:
        if not cert_dir.exists():
            continue

        for item in cert_dir.iterdir():
            if item.is_dir() or item.suffix == '.pem':
                name = item.stem if item.is_file() else item.name
                certs.append({
                    "name": name,
                    "expiry": "valid",
                    "days_left": 365,
                    "status": "valid"
                })
                if len(certs) >= 20:
                    break

    return {"certs": certs}

@app.get("/api/v1/metrics/vhosts")
async def get_vhosts(auth: None = Depends(require_jwt)):
    """Get virtual hosts list."""
    vhosts = []
    vhost_dir = Path('/etc/nginx/sites-enabled')

    if vhost_dir.exists():
        for item in vhost_dir.iterdir():
            if item.is_file() or item.is_symlink():
                vhosts.append({
                    "domain": item.name,
                    "enabled": True
                })
                if len(vhosts) >= 20:
                    break

    return {"vhosts": vhosts}

@app.get("/api/v1/metrics/firewall_stats")
def get_firewall_stats(auth: None = Depends(require_jwt)):
    """Get firewall statistics."""
    # Get nftables drop count
    nft_drops = 0
    try:
        result = run_cmd(['nft', 'list', 'counters'])
        # Parse drop counters if available
    except Exception:
        pass

    return {
        "iptables_drops": 0,
        "nft_drops": nft_drops,
        "bouncer_blocks": 0
    }


# ═══════════════════════════════════════════════════════════════════════════════
# HEALTH BANNER SUMMARY API
# For the global health banner with smart doctor advisor
# ═══════════════════════════════════════════════════════════════════════════════

def _count_waf_blocks(window_minutes: int = 60) -> int:
    """Compte les blocages de sbxwaf sur la fenetre, depuis son journal des
    menaces (/var/log/secubox/waf/waf-threats.log, JSONL horodate ISO).

    Lecture de queue bornee (3 Mo) : un gros journal ne peut pas bloquer le
    resume. Restaure apres 7ebe27403a (c15727290, #1777) — la fusion avait
    remis une estimation `wc -l // 10` sur TOUT le journal, sans fenetre.
    """
    from datetime import timedelta
    p = Path("/var/log/secubox/waf/waf-threats.log")
    try:
        size = p.stat().st_size
    except Exception:
        return 0
    if size == 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    n = 0
    try:
        with open(p, "rb") as fh:
            if size > 3_000_000:
                fh.seek(size - 3_000_000)
                fh.readline()
            for line in fh.read().decode("utf-8", errors="replace").splitlines():
                try:
                    e = json.loads(line)
                    ts = datetime.fromisoformat(e["timestamp"])
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    if ts >= cutoff:
                        n += 1
                except Exception:
                    continue
    except Exception:
        pass
    return n


def build_health_summary() -> dict:
    """Build aggregated health summary for the health banner."""

    # Get cached metrics or build fresh
    cached = read_cache()
    if not cached or not cache_is_fresh():
        cached = build_cache_unique()

    overview = cached.get("overview", {})
    waf_stats = cached.get("waf", {})

    # Calculate module statuses
    modules = {}

    # WAF status (sbxwaf)
    mitmproxy_up = overview.get("mitmproxy", False)
    modules["waf"] = {
        "status": "ok" if mitmproxy_up else "error",
        "running": mitmproxy_up
    }

    # HAProxy status
    haproxy_up = overview.get("haproxy", False)
    modules["haproxy"] = {
        "status": "ok" if haproxy_up else "error",
        "running": haproxy_up
    }

    # Nginx status
    nginx_up = run_cmd(['systemctl', 'is-active', 'nginx']) == 'active'
    modules["nginx"] = {
        "status": "ok" if nginx_up else "warn",
        "running": nginx_up
    }

    # System status (based on resources)
    mem_pct = overview.get("mem_pct", 0)
    system_status = "ok"
    if mem_pct > 90:
        system_status = "error"
    elif mem_pct > 75:
        system_status = "warn"
    modules["system"] = {
        "status": system_status,
        "mem_pct": mem_pct
    }

    # #3941 — conteneur ou service étouffé par sa limite mémoire depuis plus de dix minutes (nombre seulement :
    # ce résumé est servi au bandeau public ; les noms sont dans /memory/history).
    etouffes = memoire.etouffes_durables()
    if etouffes:
        modules["memoire"] = {"status": "warn", "etouffes": len(etouffes)}

    # Get CPU usage
    cpu_pct = 0
    try:
        with open('/proc/stat') as f:
            cpu_line = f.readline()
            parts = cpu_line.split()
            if len(parts) >= 5:
                idle = int(parts[4])
                total = sum(int(p) for p in parts[1:])
                # Rough estimate - proper would need delta
                cpu_pct = min(99, max(0, 100 - (idle * 100 // max(1, total))))
    except Exception:
        pass

    # Fallback: use load average as percentage
    if cpu_pct == 0:
        try:
            load_str = overview.get("load", "0 0 0")
            load_1m = float(load_str.split()[0])
            # Estimate based on 4 cores
            cpu_pct = min(100, int(load_1m * 25))
        except Exception:
            pass

    # Get disk usage
    disk_pct = 0
    try:
        result = run_cmd(['df', '-h', '/'])
        lines = result.split('\n')
        if len(lines) >= 2:
            parts = lines[1].split()
            if len(parts) >= 5:
                disk_pct = int(parts[4].rstrip('%'))
    except Exception:
        pass

    # Taux de blocage du WAF sur la derniere heure, rapporte au trafic total
    # (requetes nginx legitimes de live-hosts + blocages).
    blocked_pct = 0
    waf_blocks_1h = _count_waf_blocks(60)
    try:
        lh = live_hosts_agg.current()
        total_req = int(lh.get("total_requests", 0)) if isinstance(lh, dict) else 0
        denom = total_req + waf_blocks_1h
        if denom > 0:
            blocked_pct = round(waf_blocks_1h / denom * 100, 1)
    except Exception:
        pass

    # Count services down
    services_down = 0
    critical_services = ['haproxy', 'nginx']
    for svc in critical_services:
        if run_cmd(['systemctl', 'is-active', svc]) != 'active':
            services_down += 1

    # Calculate overall score (0-100)
    score = 100

    # Deduct for down modules
    for mod_name, mod_info in modules.items():
        if mod_info.get("status") == "error":
            score -= 15
        elif mod_info.get("status") == "warn":
            score -= 5

    # Deduct for high resource usage
    if cpu_pct > 85:
        score -= 10
    elif cpu_pct > 70:
        score -= 5

    if mem_pct > 90:
        score -= 10
    elif mem_pct > 80:
        score -= 5

    if disk_pct > 85:
        score -= 10
    elif disk_pct > 75:
        score -= 5

    # Deduct for high WAF blocking
    if blocked_pct > 25:
        score -= 5

    score = max(0, min(100, score))

    return {
        "score": score,
        "modules": modules,
        "waf": {
            "blocked_pct": blocked_pct,
            "blocks_1h": waf_blocks_1h,
            "active": waf_stats.get("mitmproxy_running", False),
            "active_bans": waf_stats.get("active_bans", 0),
            "alerts_today": waf_stats.get("alerts_today", 0)
        },
        "system": {
            "cpu": cpu_pct,
            "memory": mem_pct,
            "disk": disk_pct,
            "load": overview.get("load", "0 0 0"),
            "uptime": overview.get("uptime", 0)
        },
        "services": {
            "down": services_down,
            "total": len(critical_services),
            "lxc_running": overview.get("lxc_containers", 0)
        },
        "counts": {
            "vhosts": overview.get("vhosts", 0),
            "certificates": overview.get("certificates", 0),
            "metablogs": overview.get("metablogs", 0)
        },
        "_cache": {
            "age": get_cache_age(),
            "fresh": cache_is_fresh()
        },
        "timestamp": datetime.now().isoformat()
    }


# ═══════════════════════════════════════════════════════════════════════════════
# SSL CERTIFICATE STATUS
# ═══════════════════════════════════════════════════════════════════════════════

def get_ssl_status(domain: str) -> dict:
    """
    Get SSL certificate status for a domain.

    Thresholds (aggressive for Let's Encrypt 90-day certs):
    - ok: > 7 days remaining
    - warn: 3-7 days remaining
    - error: < 3 days remaining
    - expired: <= 0 days remaining
    """
    if not domain:
        return {"domain": None, "days_remaining": None, "status": "unknown", "expiry": None}

    parent_domain = '.'.join(domain.split('.')[1:]) if '.' in domain else domain
    cert_paths = [
        Path(f"/data/haproxy/certs/{domain}.pem"),  # HAProxy certs (primary)
        Path(f"/data/haproxy/certs/_wildcard_.{parent_domain}.pem"),  # Wildcard certs
        Path(f"/etc/letsencrypt/live/{domain}/cert.pem"),
        Path(f"/etc/letsencrypt/live/{parent_domain}/cert.pem"),
        Path(f"/etc/haproxy/certs/{domain}.pem"),
        Path(f"/etc/nginx/ssl/{domain}.crt"),
    ]

    cert_path = None
    for p in cert_paths:
        try:
            if p.exists():
                cert_path = p
                break
        except PermissionError:
            # Can't access this path, try next
            continue

    if not cert_path:
        return {"domain": domain, "days_remaining": None, "status": "unknown", "expiry": None}

    try:
        cert_data = cert_path.read_bytes()
        cert = x509.load_pem_x509_certificate(cert_data, default_backend())
        now = datetime.now(timezone.utc)
        expiry = cert.not_valid_after_utc
        days_remaining = (expiry - now).days

        if days_remaining <= 0:
            status = "expired"
        elif days_remaining < 3:
            status = "error"
        elif days_remaining <= 7:
            status = "warn"
        else:
            status = "ok"

        return {"domain": domain, "days_remaining": days_remaining, "status": status, "expiry": expiry.isoformat()}
    except Exception as e:
        return {"domain": domain, "days_remaining": None, "status": "unknown", "expiry": None, "error": str(e)}


# ── Memoire courte pour les sondes publiques ──────────────────────────────
# /health/summary est PUBLIC et sans authentification, et le bandeau de sante
# est injecte dans chaque page de chaque vhost : sur cette boite, 121 domaines.
# Chaque affichage relancait build_health_summary() — quatre commandes systeme
# — et une lecture de certificat. Le module s'etouffait sous ses propres
# sous-processus et cessait de repondre, ce qui faisait paraitre TOUTE
# l'interface en panne.
#
# Ces deux mesures bougent lentement : l'etat des services a l'echelle de la
# minute, un certificat a l'echelle du mois. Une memoire courte suffit, et
# elle transforme une tempete en une mesure par minute.
_memo: dict = {}
# #3813 — la memoire n'empechait pas la ruee : tant que le premier calcul
# n'avait pas fini, chaque requete le relancait aussi. Un verrou par cle (pris
# dans un jeu fixe : la cle `ssl:<domaine>` vient de l'en-tete Host, on ne cree
# rien par cle) ; qui trouve le calcul en cours sert la valeur precedente.
# Les entrees sont bornees pour la meme raison (domaines arbitraires).
_MEMO_MAX = 256
_memo_verrous = [threading.Lock() for _ in range(16)]


def _memoise(cle: str, duree: int, calcul):
    """Rend la valeur memorisee, ou la recalcule si elle a passe `duree`."""
    entree = _memo.get(cle)
    if entree and time.time() - entree[0] < duree:
        return entree[1]
    verrou = _memo_verrous[hash(cle) % len(_memo_verrous)]
    if entree is not None:
        if not verrou.acquire(blocking=False):
            return entree[1]
    else:
        verrou.acquire()
    try:
        entree = _memo.get(cle)
        if entree and time.time() - entree[0] < duree:
            return entree[1]
        valeur = calcul()
        _memo[cle] = (time.time(), valeur)
        if len(_memo) > _MEMO_MAX:
            for k, _ in sorted(_memo.items(), key=lambda kv: kv[1][0])[:len(_memo) - _MEMO_MAX]:
                _memo.pop(k, None)
        return valeur
    finally:
        verrou.release()


@app.get("/api/v1/metrics/health/summary", dependencies=[Depends(require_lecture)])
def get_health_summary(request: Request, domain: Optional[str] = None):
    """
    Health summary for the global health banner.
    Returns aggregated health score and module statuses.
    No auth required for banner display.

    Args:
        domain: Optional domain to check SSL certificate for. If not provided,
                falls back to the Host header.
    """
    # dict() : la valeur memorisee est partagee entre toutes les requetes, on
    # ne doit pas y greffer le certificat d'un domaine particulier.
    summary = dict(_memoise("sante", 60, build_health_summary))

    # Add SSL certificate status for the specified domain or Host header
    ssl_domain = domain or request.headers.get("host", "").split(":")[0]
    if ssl_domain:
        summary["ssl"] = _memoise(f"ssl:{ssl_domain}", 900,
                                  lambda: get_ssl_status(ssl_domain))
    else:
        summary["ssl"] = None

    return summary

@app.get("/api/v1/metrics/visitor-origin", dependencies=[Depends(require_lecture)])
async def visitor_origin_endpoint():
    return JSONResponse(
        content=visitor_origin_agg.current(),
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/api/v1/metrics/live-hosts", dependencies=[Depends(require_lecture)])
async def live_hosts_endpoint():
    return JSONResponse(
        content=live_hosts_agg.current(),
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/api/v1/metrics/live", dependencies=[Depends(require_lecture)])
async def metrics_en_direct():
    """Temps réel pour les cartes (#2763) : connexions par pays, débit, charge, mémoire. Sans cache, jamais d'adresse IP."""
    import en_direct
    from vhost_stats import _pays
    mesures = await asyncio.get_running_loop().run_in_executor(None, en_direct.instantane, _pays)
    return JSONResponse(content=mesures, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/metrics/series", dependencies=[Depends(require_lecture)])
def metrics_series(duree: float = 3600, points: int = 240, depuis: Optional[float] = None, jusqua: Optional[float] = None):
    """Courbes (#2765) : CPU, mémoire, charge, débit, connexions, disque. Fenêtre `duree` (s) ou [depuis, jusqua] ; `points` tranches (moyennes). 7 jours au plus."""
    from secubox_courbes import serie           # #2865 : la bibliotheque vit dans secubox-courbes
    return JSONResponse(content=serie.vue(duree, points, depuis=depuis, jusqua=jusqua), headers={"Cache-Control": "no-store"})


@app.get("/api/v1/metrics/systeme", dependencies=[Depends(require_lecture)])
async def metrics_systeme():
    """Instantané système rapide (#2767) : CPU par cœur, mémoire, disques, réseau, top des processus (sans ligne de commande). Sans cache."""
    from secubox_courbes import systeme
    mesures = await asyncio.get_running_loop().run_in_executor(None, systeme.instantane)
    return JSONResponse(content=mesures, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/metrics/cookie-audit", dependencies=[Depends(require_lecture)])
async def cookie_audit_metrics():
    """Inventaire RGPD des cookies deposes, par vhost (#1311).

    L'agregateur existait sans etre expose : le tableau de bord vie privee
    annonce dans le guide produit n'avait aucune route pour se remplir.
    """
    return cookie_audit_agg.current()


# ── Audit des cookies (RGPD / ePrivacy, #156 / #159) ─────────────────────────
# Les trois routes historiques du collecteur, effacees par la fusion
# 7ebe27403a (branche health-banner perimee) et restaurees ici (#1777, ref
# #1748). Elles vivent HORS de /api/v1/metrics/ : c'est le chemin qu'appellent
# le bandeau de sante (SECUBOX_COOKIE_AUDIT_SUMMARY, pose par sbxwaf), le
# portail et cookie-inventory.js. nginx les relaie par
# secubox-routes.d/metrics-cookie-audit.conf.
#
# GARDES, route par route :
#  * ingest  — require_lecture. C'est une ECRITURE sur disque : jamais anonyme
#    depuis Internet. Les navigateurs du LAN (mode tableau de bord) et toute
#    session valide l'alimentent encore — cookie-inventory.js poste sans
#    identifiants (credentials:'omit'), un require_jwt l'aurait rendue muette.
#  * report  — require_jwt (administrateur reel, #1581). Detail par vhost : quels
#    traceurs, quelles violations. Si des instantanes proviennent d'une
#    navigation relayee, la liste des hotes EST un historique de navigation.
#  * summary — require_lecture. Des compteurs seulement ; meme garde que les
#    autres sources du bandeau (visitor-origin, live-hosts, cert-status).
from fastapi import Body  # noqa: E402 — garde colle au bloc cookie-audit

INGEST_DIR_FALLBACK = "/var/lib/secubox/cookie-audit/ingest"
MAX_COOKIES_PER_SNAPSHOT = 200
MAX_NAME_LEN = 128
MAX_HASH_LEN = 128
MAX_UA_LEN = 512
MAX_REASON_LEN = 32
# Plafond par fichier d'hote : l'ingestion ajoute sans jamais tronquer, et un
# client insistant ne doit pas pouvoir remplir le disque de la box.
MAX_INGEST_FILE_BYTES = 5_000_000
# Un nom d'hote, rien d'autre : il devient un nom de fichier.
_HOTE_VALIDE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


@app.post("/api/v1/cookie-audit/ingest")
def cookie_audit_ingest(payload: dict = Body(...), _=Depends(require_lecture)):
    """Recoit un instantane navigateur de document.cookie.

    Empreintes seulement : les valeurs sont hachees (sha256) cote client, la
    valeur brute ne quitte jamais la page. `def` : ecriture disque, hors de la
    boucle.
    """
    host = (payload.get("host") or "").strip()
    cookies = payload.get("cookies")
    if not host or not isinstance(cookies, list):
        raise HTTPException(status_code=400, detail="host + cookies required")
    if ".." in host or not _HOTE_VALIDE.match(host):
        raise HTTPException(status_code=400, detail="invalid host")
    cfg = get_cookie_audit_config()
    if not cfg.get("enabled"):
        raise HTTPException(status_code=403, detail="cookie audit disabled")
    ingest_dir = Path(cfg.get("ingest_dir", INGEST_DIR_FALLBACK))
    ingest_dir.mkdir(parents=True, exist_ok=True)
    out_path = ingest_dir / f"{host}.jsonl"
    try:
        if out_path.stat().st_size >= MAX_INGEST_FILE_BYTES:
            raise HTTPException(status_code=429, detail="ingest quota reached for host")
    except FileNotFoundError:
        pass
    rec = {
        "ts": str(payload.get("ts") or datetime.now(timezone.utc).isoformat())[:64],
        "host": host,
        "path": str(payload.get("path") or "")[:256],
        "ua": str(payload.get("ua") or "")[:MAX_UA_LEN],
        "reason": str(payload.get("reason") or "")[:MAX_REASON_LEN],
        "cookies": [
            {
                "name": str(c.get("name", ""))[:MAX_NAME_LEN],
                "value_hash": str(c.get("value_hash") or "")[:MAX_HASH_LEN],
            }
            for c in cookies[:MAX_COOKIES_PER_SNAPSHOT]
            if isinstance(c, dict)
        ],
    }
    with out_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return {"ok": True, "stored": len(rec["cookies"])}


@app.get("/api/v1/cookie-audit/report")
def cookie_audit_report(host: Optional[str] = None, _=Depends(require_jwt)):
    """Inventaire detaille, tous vhosts ou un seul (`?host=`). ADMIN."""
    data = cookie_audit_agg.current()
    if not host:
        return JSONResponse(
            content=data,
            headers={"Cache-Control": "private, max-age=60"},
        )
    for h in data.get("hosts", []):
        if h.get("vhost") == host:
            return JSONResponse(
                content={
                    "enabled": data.get("enabled"),
                    "generated_at": data.get("generated_at"),
                    "host": h,
                },
                headers={"Cache-Control": "private, max-age=60"},
            )
    raise HTTPException(status_code=404, detail="no data for this host")


@app.get("/api/v1/cookie-audit/summary")
def cookie_audit_summary(_=Depends(require_lecture)):
    """Compteurs de l'audit (bandeau de sante, portail). Aucun nom d'hote."""
    data = cookie_audit_agg.current()
    return JSONResponse(
        content={
            "enabled": data.get("enabled"),
            "generated_at": data.get("generated_at"),
            "summary": data.get("summary", {}),
        },
        headers={"Cache-Control": "private, max-age=60"},
    )


@app.get("/api/v1/metrics/cert-status", dependencies=[Depends(require_lecture)])
async def cert_status_endpoint():
    return JSONResponse(
        content=cert_status_agg.current(),
        headers={"Cache-Control": "public, max-age=300"},
    )


# ─── Statistiques par vhost ───────────────────────────────────────────────
# Visites, visiteurs, navigateurs — et les sondes qui viennent avec.

@app.get("/api/v1/metrics/entree-sortie")
async def entree_sortie(_=Depends(require_jwt)):
    """Entrée / sortie par vhost (#4011) : servi depuis le tampon actif, rebâti en fond."""
    amorcer_collecte()
    return JSONResponse(content=entree_sortie_agg.rapport())


@app.get("/api/v1/metrics/acces-l4")
async def acces_l4(_=Depends(require_jwt)):
    """Accès L4 des redirections dnat de la DMZ (#4642) : compteurs seuls, relevé root lu en cache (jamais nft)."""
    from acces_l4 import lire  # noqa: PLC0415
    return JSONResponse(content=await asyncio.to_thread(lire))


@app.get("/api/v1/metrics/vhost-stats")
async def vhost_stats(periode: str = "jour", grouper: bool = False,
                      _=Depends(require_jwt)):
    """Vue d ensemble. `grouper` fond les domaines d une meme famille."""
    amorcer_collecte()
    # En thread, et en cache (#2993) : la fusion parcourt 30 jours de
    # compteurs (7-8s mesurees sur gk2). Sur la boucle partagee du groupe, ce
    # sont les 82 modules qui attendraient ; sans cache, la page qui
    # interroge toutes les 15s declenchait ce calcul en direct a chaque fois.
    vue = await asyncio.to_thread(vhost_stats_agg.vue, periode, grouper)
    return JSONResponse(content=vue)


@app.get("/api/v1/metrics/vhost-stats/liste")
async def vhost_stats_liste(_=Depends(require_jwt)):
    """Les vhosts journalises, groupes par famille — pour les selecteurs."""
    amorcer_collecte()
    connus = vhost_stats_agg.vhosts_connus()
    familles: dict[str, list[str]] = {}
    for v in connus:
        familles.setdefault(famille(v), []).append(v)
    return {"vhosts": connus, "familles": familles}


# Cette route doit rester APRES /liste : sinon « liste » serait avale comme
# un nom de vhost et le selecteur ne repondrait jamais.
@app.get("/api/v1/metrics/vhost-stats/{vhost}")
async def vhost_stats_detail(vhost: str, periode: str = "semaine",
                             _=Depends(require_jwt)):
    amorcer_collecte()
    try:
        d = await asyncio.to_thread(vhost_stats_agg.detail, vhost, periode)
        return JSONResponse(content=d)
    except KeyError:
        raise HTTPException(404, f"aucune donnee pour {vhost}")


@app.post("/api/v1/metrics/vhost-stats/{vhost}/refresh")
async def vhost_stats_refresh(vhost: str, _=Depends(require_jwt)):
    """Relit integralement les journaux d un vhost, rotations comprises.

    Couteux — d ou le thread : une relecture gzip sur la boucle bloquerait
    tout le module le temps qu elle dure.
    """
    try:
        return await asyncio.to_thread(vhost_stats_agg.rafraichir, vhost)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/v1/metrics/vhost-stats/rapport")
async def vhost_stats_rapport(periode: str = "semaine", vhost: str = "",
                              grouper: bool = False, destinataire: str = "",
                              envoyer: bool = False, _=Depends(require_jwt)):
    """Fabrique le PDF, et l expedie si on le demande.

    Rendu et SMTP partent en thread : matplotlib synchrone sur une boucle
    mono-worker fige le module, ce qui a deja produit des 504 ailleurs.
    """
    def _fabriquer():
        """Tout le travail, dans UN seul aller-retour vers un thread.

        L'import de `rapport` tire matplotlib : pres de dix secondes la
        premiere fois. Fait a l'interieur du handler asynchrone, il bloquait la
        boucle tout ce temps, et le navigateur abandonnait avant la reponse
        (499 cote nginx, 504 vu du client). Il se fait donc ici, hors boucle.
        """
        import rapport as rapport_mod
        vue = vhost_stats_agg.current(periode, grouper)
        det = vhost_stats_agg.detail(vhost, periode) if vhost else None
        return rapport_mod.construire_pdf(vue, det), rapport_mod

    try:
        pdf, rapport_mod = await asyncio.to_thread(_fabriquer)
    except KeyError:
        raise HTTPException(404, f"aucune donnee pour {vhost}")
    except ImportError as e:
        raise HTTPException(503, f"generation PDF indisponible : {e}")

    if not envoyer:
        horodatage = datetime.now().strftime("%Y%m%d")
        return Response(
            content=pdf, media_type="application/pdf",
            headers={"Content-Disposition":
                     f'attachment; filename="secubox-frequentation-{horodatage}.pdf"'})
    try:
        return await asyncio.to_thread(
            rapport_mod.envoyer, pdf, destinataire or None,
            vhost or "Tous les vhosts", periode)
    except Exception as e:
        raise HTTPException(502, f"expedition impossible : {e}")


# ─── Analyse des journaux (ex-module `metalogizer`) ───────────────────────
# Le nom precedent se confondait avec `metablogizer`. Fondu ici, sous prefixe.
try:
    from logs import router as logs_router, demarrer_cache

    # Passe en dependance du routeur : n importe quelle requete amorce la
    # boucle. C est ce qui rend le cache fiable quand metrics est monte dans
    # l agregateur, ou aucun evenement de demarrage ne lui parvient.
    app.include_router(
        logs_router,
        prefix="/api/v1/metrics/logs",
        dependencies=[Depends(demarrer_cache)],
    )
except ImportError as e:  # le module reste utilisable sans l analyse de logs
    print(f"[metrics] analyse des journaux indisponible : {e}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
