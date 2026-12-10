# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox WAF - Web Application Firewall

Threat detection with in-engine nft ban enforcement (sbxwaf).
300+ rules across 14+ categories (SQLi, XSS, RCE, VoIP, router botnets, etc.)
"""
import asyncio
import logging
import os
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any
from collections import defaultdict
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, Request, Query
from fastapi.responses import Response
from fastapi import Path as ParamChemin
from secubox_core.auth import require_lecture
from secubox_core.compte_service import require_lecture_ou_compte
from pydantic import BaseModel
from secubox_core.auth import require_jwt
from secubox_core.config import get_config
import geoip2.database
import geoip2.errors

# `_audit` s'en servait sans qu'il soit défini : un audit impossible levait NameError (#3716).
log = logging.getLogger("secubox.waf")

# Paths
RULES_PATH = "/usr/share/secubox/waf/waf-rules.json"
# Threat log — the WAF dashboard's sole data source. The Go engine (sbxwaf,
# #744) writes to the sandboxed leaf dir /var/log/secubox/waf/waf-threats.log;
# the legacy Python WAF used the shared-parent path. Prefer the Go
# engine's path, fall back to the legacy one, and honour SECUBOX_WAF_THREATS_LOG.
THREATS_LOG = os.environ.get("SECUBOX_WAF_THREATS_LOG") or next(
    (p for p in ("/var/log/secubox/waf/waf-threats.log",
                 "/var/log/secubox/waf-threats.log") if Path(p).exists()),
    "/var/log/secubox/waf/waf-threats.log",
)
STATS_CACHE = "/tmp/secubox/waf-stats.json"
# Registre RGPD des témoins posés par les services, écrit par sbxwaf. Les
# VALEURS n'y sont jamais : seulement une empreinte. C'est ce qui permet d'en
# faire un inventaire sans en faire un vol.
COOKIE_LEDGER = os.environ.get("SECUBOX_COOKIE_LEDGER") or next(
    (p for p in ("/var/log/secubox/cookie-audit/server.jsonl",) if Path(p).exists()),
    "/var/log/secubox/cookie-audit/server.jsonl",
)

# ── historique des menaces (#1062) : tendances multi-jours depuis les logs
# TOURNÉS (gzip compris), agrégat de fond servi par /history. Scan complet et
# coûteux → jamais sur le chemin requête : cache disque, TTL 1 h, recalcul en
# thread (comme /stats). L'import tolère les deux contextes de montage.
import glob as _glob
try:
    from api.historique import agreger_historique as _agreger_historique, bucket_ip
except ImportError:  # standalone (WorkingDirectory=…/waf)
    from historique import agreger_historique as _agreger_historique, bucket_ip
try:
    from api import debit as _debit
except ImportError:  # standalone
    import debit as _debit
try:
    from api import archive_jours as _archive_jours
except ImportError:  # standalone
    import archive_jours as _archive_jours
try:
    from api import tampon as _tampon
except ImportError:  # standalone
    import tampon as _tampon
try:
    from api import veille_lecture as _veille
except ImportError:  # standalone
    import veille_lecture as _veille
try:
    from api import php_signaux as _php_signaux
except ImportError:  # standalone
    import php_signaux as _php_signaux
try:
    from api import populations as _populations
except ImportError:  # standalone
    import populations as _populations
try:
    from api import rapports as _rapports
except ImportError:  # standalone
    import rapports as _rapports
try:
    from api import dossiers as _dossiers
except ImportError:  # standalone
    import dossiers as _dossiers
try:
    from api import activite as _activite
except ImportError:  # standalone
    import activite as _activite
try:
    from api.application import application as _application, lire_etat as _lire_etat_nft
except ImportError:  # standalone
    from application import application as _application, lire_etat as _lire_etat_nft

try:
    from api.enforcement import actions as _actions_def, decisions as _decisions_def, mode_global as _mode_global, reevaluations as _reevaluations_def, trouver as _trouver_action
except ImportError:  # standalone
    from enforcement import actions as _actions_def, decisions as _decisions_def, mode_global as _mode_global, reevaluations as _reevaluations_def, trouver as _trouver_action

# État publié par sbxwaf (--nft-etat) à chaque veille de 30 s (#1693).
NFT_ETAT = Path("/var/cache/secubox/waf/nft-etat.json")
# Dernière lecture nft : l'ensemble du WAF existait-il ? Écrit par _get_bans.
_nft_table_absente = False

HISTORY_CACHE = "/var/lib/secubox/waf/waf-history.json"
# Profils de vhost déclaratifs (lus aussi par sbxwaf) et relevé des signaux PHP (#3273), calculé en tâche de fond.
VHOST_PROFILES = Path("/etc/secubox/waf/vhost_profiles.json")
PHP_SIGNAUX_CACHE = Path("/var/lib/secubox/waf/php-signaux.json")
SITES_PHP_PERIODE = 3600   # #3974 : détection des sites PHP (journal nginx, en-têtes d'origine), wafctl root
LEURRES_PERIODE = 60  # s : ingestion de la mémoire des leurres (#3734)
PHP_SIGNAUX_PERIODE = 60  # s : le balayage du journal est rare, jamais par requête
# Relevé « populations d'attaquants » (#3919) : 7 jours du journal balayés par un PROCESSUS à part (nice 10), lu par
# gk3. Dossier 0770 secubox-waf, où l'API (secubox, membre du groupe) écrit déjà php-signaux.json.
POPULATIONS_CACHE = Path("/var/lib/secubox/waf/populations.json")
POPULATIONS_PERIODE = 1800  # s : 30 min (une passe coûtait 68 à 107 s de processeur sur gk2, boîte saturée)
POPULATIONS_DELAI = 540    # s : au-delà, le processus est tué (sous la période : jamais deux passes à la fois)
# Rapports multi-historiques (#4006) : 90 jours de bans.jsonl et archives, même patron (processus à part, nice 10).
RAPPORTS_CACHE = Path(_rapports.CACHE)
RAPPORTS_PERIODE = 3600
RAPPORTS_DELAI = 540


# #4257 : relevés lourds produits par la tâche de fond, en double tampon ; les routes ne font que lire le fichier.
HISTORIQUE_PERIODE = 3600            # s : balayage de tous les journaux (courant + tournés)
BANS_HISTORIQUE_CACHE = "/var/lib/secubox/waf/bans-historique.json"
BANS_HISTORIQUE_PERIODE = 120        # s
BANS_HISTORIQUE_FENETRES = (1, 6, 24, 72, 168, 744)   # heures précalculées ; une demande prend la plus petite qui la couvre
BANS_HISTORIQUE_MAX = 1000
STATS_CACHE = "/var/lib/secubox/waf/stats-chaudes.json"   # dernières stats chaudes, relues au démarrage à froid
STATS_ECRITURE_S = 300               # s entre deux écritures (usure de l'eMMC)
DOUBLE_TAMPON_S = 3600               # une passe dégradée ne remplace pas un relevé complet de moins d'1 h (#3011)


def _historique_valide(d: dict) -> bool:
    return isinstance(d.get("jours"), dict) or isinstance(d.get("fenetres"), list)


def _rafraichir_historique(maintenant: Optional[float] = None) -> bool:
    """Producteur (tâche de fond seulement) : balaie waf-threats.log* et écrit le relevé. True si écrit."""
    t = time.time() if maintenant is None else maintenant
    chemins = sorted(_glob.glob(THREATS_LOG + "*"))
    data = dict(_agreger_historique(chemins, fin=t))
    data["genere_le"] = int(t)
    data["complet"] = bool(chemins) and all(os.access(c, os.R_OK) for c in chemins)
    return _tampon.ecrire(HISTORY_CACHE, data, DOUBLE_TAMPON_S, _historique_valide, prefixe=".waf-history-")


ARCHIVE_JOURS_PERIODE = 1800        # s : test bon marché, l'écriture n'a lieu qu'une fois par jour clos (#4355)


def _archiver_jours() -> list:
    """Tâche de fond (#4355) : jours clos de l'agrégat de l'historique + débit, ajoutés à l'archive longue durée."""
    return _archive_jours.archiver(_tampon.lire(HISTORY_CACHE, _historique_valide), _debit.JOURNAL)


def _historique_du() -> bool:
    """Le relevé manque ou a dépassé sa période : la tâche de fond le refait."""
    try:
        return time.time() - os.stat(HISTORY_CACHE).st_mtime >= HISTORIQUE_PERIODE
    except OSError:
        return True


def _history_lu() -> dict:
    """Le dernier relevé de l'historique, tel quel, avec son âge ; jamais un balayage ici. Pas encore calculé : la forme
    vide (aucun fichier lu) annoncée `disponible: False`, jamais des zéros présentés comme mesurés."""
    d = _tampon.lire(HISTORY_CACHE, _historique_valide)
    if d is None:
        return {**_agreger_historique([]), "disponible": False, "age_s": None, "motif": "pas encore calculé"}
    age = _tampon.age(d)
    if age is None:
        try:
            age = max(0, int(time.time() - os.stat(HISTORY_CACHE).st_mtime))
        except OSError:
            age = None
    return {**d, "disponible": True, "age_s": age}


# Phase 7+ (#509) — disk-persisted counters + log byte position for
# the double-buffered cache.  Survives aggregator restart, populated
# incrementally by the warm refresh loop.
STATS_DISK_CACHE = "/var/lib/secubox/waf/stats-disk-cache.json"
# Table nft ou sbxwaf tient ses bannissements (#1218) — source de verite
# du chemin de blocage.
WAF_NFT_TABLE = "secubox"

# Runtime state
_compiled_patterns: Dict[str, List[dict]] = {}
_category_stats: Dict[str, dict] = {}
_request_counts: Dict[str, List[float]] = defaultdict(list)


# ═══════════════════════════════════════════════════════════════════════
# Warm Cache — background refresher per CLAUDE.md § Performance Patterns
#
# The threat log on a busy production board reaches 200 k+ JSONL entries
# (≈50 MB). Computing /stats means a full scan + GeoIP lookups, which
# takes ~6 s of CPU on the Marvell ARM target. The old design ran that
# scan on the request path (lazy read-through cache, 30 s TTL); once the
# log grew past ~50 k entries the scan started taking longer than the
# TTL itself, the cache never warmed, every request blocked the event
# loop, and the dashboard saw HAProxy 504s and rendered empty.
#
# New design: a single background asyncio task refreshes ALL expensive
# state every WAF_WARM_INTERVAL seconds OFF the request path. Endpoints
# return module-level dicts — O(1), no I/O. The first refresh happens at
# startup; until it completes, endpoints either serve a "loading"
# placeholder or compute synchronously (cold-start fallback).
#
# Per operator directive: "les cache double buffer ne doivent pas tomber
# et permettre juste d'aller plus vite... un echec de cron et de cache
# doit forcer le cron et faire du realtime".
# ═══════════════════════════════════════════════════════════════════════

WAF_WARM_INTERVAL = 30  # seconds between background refreshes
WAF_ALERTS_TAIL_BYTES = 512 * 1024  # how much of the log tail to keep hot
# #4290 : relecture de fond des ensembles nft du WAF. 14 500 bans sur gk2 : ~0,4 s de CPU de l'API + ~0,7 s de
# sudo/nft par passe, soit ~4 % d'un cœur à 30 s. Les gestes (ban, unban, retour arrière) vident déjà le cache :
# la liste est relue à la requête suivante ; seuls les bans posés par sbxwaf lui-même attendent la passe de fond.
WAF_BANS_PERIODE = 120

_warm_lock = threading.Lock()
_warm: Dict[str, Any] = {
    "stats": None,           # full dashboard stats dict
    "alerts_raw": None,      # list of latest threat entries (up to 500)
    "bans": None,            # active nft ban-set entries, flattened
    "last_refresh": 0.0,
    "refresh_count": 0,
    "refresh_duration_ms": 0,
}


# Back-compat shim so legacy call sites that still reference `stats_cache`
# (notably write-side endpoints that invalidate after a state change) keep
# working without an exception. Reads always return None so callers fall
# through to the warm cache; writes are absorbed silently. Remove once
# all references have been audited.
class _StatsCacheShim:
    def get(self, *_a, **_kw): return None
    def set(self, *_a, **_kw): pass
    def invalidate(self, *_a, **_kw): pass


stats_cache = _StatsCacheShim()


def _cfg():
    cfg = get_config("waf")
    return {
        "enabled": cfg.get("enabled", True) if cfg else True,
        "autoban_enabled": cfg.get("autoban_enabled", True) if cfg else True,
        "ban_duration": cfg.get("ban_duration", "4h") if cfg else "4h",
        "min_severity": cfg.get("min_severity", "high") if cfg else "high",
        "sensitivity": cfg.get("sensitivity", "moderate") if cfg else "moderate",
        "rate_limit": cfg.get("rate_limit", 100) if cfg else 100,
        "rate_window": cfg.get("rate_window", 60) if cfg else 60,
        "whitelist": cfg.get("whitelist", "127.0.0.1,192.168.255.1") if cfg else "127.0.0.1",
    }


def _load_rules():
    """Load and compile WAF rules from JSON."""
    global _compiled_patterns, _category_stats

    rules_file = Path(RULES_PATH)
    if not rules_file.exists():
        # Try local config path
        rules_file = Path("/home/reepost/CyberMindStudio/secubox-deb/secubox-deb/packages/secubox-waf/config/waf-rules.json")
        if not rules_file.exists():
            return

    try:
        data = json.loads(rules_file.read_text())
        categories = data.get("categories", {})

        _compiled_patterns.clear()
        _category_stats.clear()

        for cat_id, cat_data in categories.items():
            if not cat_data.get("enabled", True):
                continue

            patterns = []
            for rule in cat_data.get("patterns", []):
                try:
                    compiled = re.compile(rule["pattern"], re.IGNORECASE)
                    patterns.append({
                        "id": rule["id"],
                        "regex": compiled,
                        "desc": rule.get("desc", ""),
                        "cve": rule.get("cve"),
                    })
                except re.error:
                    pass  # Skip invalid patterns

            _compiled_patterns[cat_id] = patterns
            _category_stats[cat_id] = {
                "name": cat_data.get("name", cat_id),
                "severity": cat_data.get("severity", "medium"),
                "owasp": cat_data.get("owasp"),
                "rules_count": len(patterns),
                "enabled": True,
            }
    except Exception:
        pass


# Load rules on startup
_load_rules()


def _check_request(path: str, query: str = "", body: str = "", headers: dict = None) -> Optional[dict]:
    """Check request against WAF rules."""
    if not _cfg()["enabled"]:
        return None

    # Combine all inputs for scanning
    scan_text = f"{path} {query} {body}".lower()

    for cat_id, patterns in _compiled_patterns.items():
        for pattern in patterns:
            if pattern["regex"].search(scan_text):
                return {
                    "matched": True,
                    "category": cat_id,
                    "rule_id": pattern["id"],
                    "description": pattern["desc"],
                    "severity": _category_stats.get(cat_id, {}).get("severity", "medium"),
                    "cve": pattern.get("cve"),
                }

    return None


def _check_rate_limit(ip: str) -> dict:
    """Check if IP exceeds rate limit."""
    cfg = _cfg()
    window = cfg["rate_window"]
    max_requests = cfg["rate_limit"]

    now = datetime.now().timestamp()
    cutoff = now - window

    # Clean old entries
    _request_counts[ip] = [t for t in _request_counts[ip] if t > cutoff]
    _request_counts[ip].append(now)

    count = len(_request_counts[ip])
    return {
        "is_limited": count > max_requests,
        "count": count,
        "limit": max_requests,
        "window": window,
    }


def _log_threat(ip: str, threat: dict, request_path: str):
    """Log threat to file."""
    log_dir = Path(THREATS_LOG).parent
    log_dir.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",  # UTC with Z suffix
        "ip": ip,
        "path": request_path,
        "category": threat.get("category"),
        "rule_id": threat.get("rule_id"),
        "severity": threat.get("severity"),
        "description": threat.get("description"),
    }

    with open(THREATS_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _should_autoban(threat: dict) -> bool:
    """Determine if threat should trigger auto-ban."""
    cfg = _cfg()
    if not cfg["autoban_enabled"]:
        return False

    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    threat_severity = severity_order.get(threat.get("severity", "low"), 1)
    min_severity = severity_order.get(cfg["min_severity"], 3)

    return threat_severity >= min_severity


def _ban_ip(ip: str, duration: str = "4h", reason: str = "WAF auto-ban") -> tuple:
    """Bannit une adresse dans l'ensemble nft du WAF (#1225).

    Elle ecrit dans l'ensemble que la chaine waf_drop consulte — le seul endroit
    qui bloque vraiment — par le verbe `wafctl ban`, qui valide l'adresse et
    refuse le prive.

    Rend (succes, message). L'appelant DOIT propager l'echec : un bouton qui
    ment est pire qu'un bouton absent.
    """
    _ = reason  # le motif vit dans le journal de menaces, pas dans le set nft
    try:
        r = subprocess.run(["sudo", "-n", "/usr/sbin/wafctl", "ban", ip, duration],
                           capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, f"wafctl injoignable : {e}"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or "échec sans message").strip()
    return True, (r.stdout or "").strip()


def _unban_ip(ip: str) -> tuple:
    """Retire une adresse de l'ensemble nft. Rend (succes, message)."""
    try:
        r = subprocess.run(["sudo", "-n", "/usr/sbin/wafctl", "unban", ip],
                           capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, f"wafctl injoignable : {e}"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or "échec sans message").strip()
    return True, (r.stdout or "").strip()

def _raison_du_ban(ip: str, cache: dict) -> str:
    """Motif du bannissement, lu dans le journal de menaces.

    Le set nft ne porte que l'adresse et son echeance — c'est un pare-feu, pas
    une archive. Le « pourquoi » vit dans le journal : on y prend la derniere
    ligne `banned` de cette adresse. Sans elle, on le dit plutot que d'inventer.
    """
    return cache.get(ip) or "waf"


def _raisons_recentes(limite: int = 4000) -> dict:
    """Derniere categorie ayant valu un bannissement, par adresse."""
    out: Dict[str, str] = {}
    try:
        lignes = _read_log_tail(Path(THREATS_LOG))
    except Exception:
        return out
    for ligne in lignes[-limite:]:
        try:
            d = json.loads(ligne)
        except (ValueError, TypeError):
            continue
        if d.get("action") != "banned":
            continue
        ip = d.get("client_ip")
        if ip and ip != "local":
            out[ip] = d.get("category") or "waf"
    return out


def _get_bans() -> List[dict]:
    """Bannissements ACTIFS, lus dans l'ensemble nft du WAF (#1221).

    Le WAF applique lui-meme ses bannissements (#1218) : la source de verite est
    l'ensemble nft, celui-la meme que la chaine waf_drop consulte — on lit donc
    ce qui BLOQUE vraiment.

    L'echeance vient de nft (`expires`), le motif du journal de menaces, le pays
    de la base GeoIP. Rien n'est invente : un champ inconnu reste vide.

    `famille` (#3716, I4) : famille du dernier ban de l'adresse dans bans.jsonl,
    a defaut celle du motif — la meme que celle que recontrole `/ai/ban` (le
    relais du POC la lit ici). Lecture non stricte : bans.jsonl illisible, on
    se rabat sur le motif (la garde de `/ai/ban`, elle, refuse).
    """
    bans: List[dict] = []
    raisons = _raisons_recentes()
    try:
        familles = _gestes_ia.familles_bans_waf()
    except Exception:  # noqa: BLE001 — affichage : repli sur le motif
        familles = {}
    reader = _get_geoip_reader()
    maintenant = int(time.time())

    global _nft_table_absente
    absente = False
    for ensemble in ("waf_ban", "waf_ban6"):
        try:
            r = subprocess.run(
                ["sudo", "-n", "nft", "-j", "list", "set", "inet", WAF_NFT_TABLE, ensemble],
                capture_output=True, text=True, timeout=10)
            if r.returncode != 0 or not r.stdout:
                # « No such file or directory » : l'ensemble n'existe pas — un
                # rechargement du pare-feu a effacé la table (#1693). Ce n'est
                # PAS « aucun ban » : c'est « rien n'est bloqué ».
                if "No such file or directory" in (r.stderr or ""):
                    absente = True
                continue
            doc = json.loads(r.stdout)
        except Exception:
            continue

        for bloc in doc.get("nftables", []):
            jeu = bloc.get("set")
            if not jeu:
                continue
            for elem in jeu.get("elem", []) or []:
                e = elem.get("elem") if isinstance(elem, dict) else None
                if isinstance(e, dict):
                    ip, expire = e.get("val"), e.get("expires")
                else:
                    ip, expire = elem, None
                if not isinstance(ip, str):
                    continue
                categorie = _raison_du_ban(ip, raisons)
                bans.append({
                    "ip": ip,
                    "value": ip,
                    "scenario": categorie,
                    "reason": categorie,
                    "famille": familles[ip] if ip in familles else _gestes_ia.famille(categorie),
                    "duration": f"{int(expire)}s" if isinstance(expire, int) else "",
                    "expires_in": int(expire) if isinstance(expire, int) else None,
                    "type": "ban",
                    "origin": "sbxwaf",
                    "id": None,
                    "created_at": "",
                    "country": _lookup_country(ip, reader),
                    "asn": "",
                    "asn_org": "",
                })
    bans.sort(key=lambda b: b.get("expires_in") or 0, reverse=True)
    _ = maintenant
    _nft_table_absente = absente
    return bans


def _load_stats_disk_cache() -> dict:
    """Load the persisted counter state + last-read byte position.

    Schema : {byte_position: int, counters: {...}, ip_countries: {...},
              today_iso: 'YYYY-MM-DD', threats_today: int,
              last_updated: int}

    Counters are full-history accumulators ; `threats_today` is reset
    at the day rollover.
    """
    p = Path(STATS_DISK_CACHE)
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _save_stats_disk_cache(state: dict) -> None:
    try:
        p = Path(STATS_DISK_CACHE)
        p.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write : tmp → rename so a half-written file never
        # corrupts the cache on the next load.
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.replace(p)
    except Exception:
        pass


# Classification par ORIGINE et par TYPE (#1221).
#
# Le journal de menaces melange desormais deux producteurs : sbxwaf, qui ne voit
# que le HTTP, et sbx-authwatch, qui couvre ce que le HTTP ne montre pas — SSH,
# SMTP, IMAP et les leurres de service. Sans distinction, le tableau de bord
# affiche un total qui ne dit plus de quelle surface vient la menace.
#
# L'origine se lit dans `tool`, que authwatch renseigne ; le type se deduit du
# prefixe de categorie. On ne devine rien : une categorie inconnue reste
# rangee sous « http », qui est le cas historique.
_TYPES_AUTHWATCH = {
    "auth_ssh:": "ssh",
    "auth_smtp:": "smtp",
    "auth_imap:": "imap",
    "leurre:": "leurre",
}


def _origine_et_type(entry: dict) -> tuple:
    """Rend (origine, type) pour une ligne du journal de menaces."""
    cat = str(entry.get("category") or "")
    for prefixe, typ in _TYPES_AUTHWATCH.items():
        if cat.startswith(prefixe):
            return "authwatch", typ
    if str(entry.get("tool") or "") == "authwatch":
        return "authwatch", "autre"
    return "waf", "http"


def _heure_utc(ts) -> Optional[str]:
    """Clé horaire UTC (« 2026-10-26T06 ») d'un horodatage du journal ; un horodatage sans fuseau est en heure locale (#3176)."""
    try:
        d = datetime.fromisoformat(str(ts))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.astimezone()
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H")


def _fenetre_24h(par_heure) -> dict:
    """Menaces bloquées sur les 24 dernières heures, à l'heure près (#3176), et la série horaire (24 valeurs, la plus récente à droite)."""
    maintenant = datetime.now(timezone.utc)
    cles = [(maintenant - timedelta(hours=h)).strftime("%Y-%m-%dT%H") for h in range(23, -1, -1)]
    serie = [int(par_heure.get(k, 0)) for k in cles]
    return {"menaces_24h": sum(serie), "hourly_blocks": serie}


def _get_threat_stats() -> dict:
    """Get threat statistics from log with GeoIP country lookup.

    Phase 7+ (#509) — double-buffered cache : the first call after a
    cold start does ONE full-log pass and persists counters + the byte
    position to disk.  Subsequent calls only read the new tail since
    the last position.  Log rotation / truncation is detected via the
    file shrinking ; counters are reset cleanly.
    """
    state = _load_stats_disk_cache()
    today = datetime.now().date().isoformat()

    # Reset accumulators if the day has rolled over.
    if state.get("today_iso") != today:
        state["today_iso"] = today
        state["threats_today"] = 0
        state["observed_today"] = 0   # detect-mode matches seen today (not blocked)
        state["etats_today"] = 0      # lignes d'état (#3257), ni menace ni observation

    counters = state.get("counters", {})
    by_category = defaultdict(int, counters.get("by_category", {}))
    by_severity = defaultdict(int, counters.get("by_severity", {}))
    top_ips = defaultdict(int, counters.get("top_ips", {}))
    top_countries = defaultdict(int, counters.get("top_countries", {}))
    top_vhosts = defaultdict(int, counters.get("top_vhosts", {}))
    # Noms demandés que la box NE SERT PAS (#1219). Le moteur répond 421 et
    # journalise `host_anomaly:*` ; ces requêtes sont volontairement exclues des
    # statistiques de visite (elles n'atteignent aucun backend), si bien que
    # rien ne les totalisait nulle part. Or la liste est parlante : entre le
    # balayage, elle révèle les vhosts qui MANQUENT — un nom legacy encore
    # référencé ailleurs, un service jamais publié.
    noms_non_routes = defaultdict(int, counters.get("noms_non_routes", {}))
    # #1221 : d'ou vient la menace, et sur quelle surface.
    par_origine = defaultdict(int, counters.get("par_origine", {}))
    par_type = defaultdict(int, counters.get("par_type", {}))
    # Ce qui etait VISE sur les surfaces hors HTTP (#1221). Un compte inexistant
    # tente depuis des centaines de sources en dit plus long qu'un total : c'est
    # la que se lit le ciblage.
    # EFFICACITE par categorie (#1224) : ce qui a ete BLOQUE contre ce qui n'a
    # ete qu'observe. Une categorie qui detecte beaucoup et ne bloque jamais
    # n'est pas une protection, c'est un compteur — et rien ne le disait.
    efficacite = defaultdict(lambda: defaultdict(int))
    for _cat, _actions in (counters.get("efficacite") or {}).items():
        for _a, _n in (_actions or {}).items():
            efficacite[_cat][_a] = int(_n or 0)
    comptes_vises = defaultdict(int, counters.get("comptes_vises", {}))
    leurres_touches = defaultdict(int, counters.get("leurres_touches", {}))
    # #3176 : menaces bloquées PAR HEURE (UTC). blocked_24h valait total_threats — le journal depuis sa rotation, pas 24 h. Ces compteurs
    # survivent à la rotation (le fichier tourné n'est jamais relu, donc rien n'est compté deux fois) ; seule une reprise complète les vide.
    par_heure = defaultdict(int, counters.get("par_heure", {}))
    total_threats = counters.get("total_threats", 0)
    threats_today = state.get("threats_today", 0)
    # detect-mode matches: seen and logged but NOT blocked — kept apart from the
    # block counters so blocked_24h stays truthful. Persisted like the rest
    # because the reader is incremental (byte_position) and would otherwise
    # only count the newest lines.
    observed_threats = counters.get("observed_threats", 0)
    observed_today = state.get("observed_today", 0)
    # LIGNES D'ÉTAT (#3257, relecture finale M1) : multipart-*, body-inspect-*
    # et toute gravité « audit » disent ce que le WAF a pu lire, pas qu'on
    # l'attaque. Chaque pièce jointe de plus de 1 Mio écrit multipart-tronque :
    # comptée en menace, elle gonflait le total et mettait l'usager en tête.
    etats = counters.get("etats", 0)
    etats_today = state.get("etats_today", 0)
    ip_countries: Dict[str, str] = dict(state.get("ip_countries", {}))

    log_path = Path(THREATS_LOG)
    if not log_path.exists():
        # Return whatever's cached.
        return {**_finalize_stats(
            total_threats, threats_today, by_category, by_severity,
            top_ips, top_countries, top_vhosts, ip_countries,
            observed_threats, observed_today, noms_non_routes,
            par_origine, par_type, comptes_vises, leurres_touches, efficacite,
        ), "etats": etats, "etats_today": etats_today, **_fenetre_24h(par_heure)}

    geoip_reader = _get_geoip_reader()
    try:
        size_now = log_path.stat().st_size
        byte_position = state.get("byte_position", 0)

        # Reprise unique à l'arrivée d'un compteur (#1219). Le lecteur est
        # incrémental : un compteur ajouté après coup ne verrait QUE les lignes
        # à venir et afficherait une liste vide pendant des jours, alors que
        # l'historique est déjà sur le disque. On relit donc le journal en
        # entier, une fois — et on repart de zéro pour TOUS les compteurs, faute
        # de quoi les anciens seraient comptés deux fois.
        if ("noms_non_routes" not in counters or "par_origine" not in counters
                or "comptes_vises" not in counters
                or "efficacite" not in counters
                or "par_heure" not in counters
                or "etats" not in counters):
            by_category.clear(); by_severity.clear(); top_ips.clear()
            top_countries.clear(); top_vhosts.clear(); noms_non_routes.clear()
            par_origine.clear(); par_type.clear()
            comptes_vises.clear(); leurres_touches.clear(); efficacite.clear()
            par_heure.clear()
            ip_countries.clear()
            total_threats = 0
            observed_threats = 0
            # LES COMPTEURS DU JOUR AUSSI. Sans cette remise a zero, chaque
            # relecture complete RAJOUTAIT les lignes du jour a un compteur qui
            # les portait deja : apres cinq deploiements successifs, le tableau
            # de bord annoncait 103 814 menaces « aujourd'hui » pour un total
            # cumule bien inferieur — un chiffre qui se contredisait lui-meme.
            threats_today = 0
            observed_today = 0
            etats = 0
            etats_today = 0
            byte_position = 0

        # Log rotation / truncation : the file shrank since last read.
        # Drop accumulators ; we'll rebuild from the new (smaller) file.
        if size_now < byte_position:
            by_category.clear(); by_severity.clear(); top_ips.clear()
            top_countries.clear(); top_vhosts.clear(); noms_non_routes.clear()
            # #4204 : MÊMES remises à zéro que la relecture complète ci-dessus. Sans elles, par_origine (« requêtes
            # analysées »), par_type, comptes_vises, leurres_touches, efficacite et par_heure cumulaient d'une rotation
            # à l'autre (108 758 « aujourd'hui » sur gk2 le 02/12 pour 936 menaces).
            par_origine.clear(); par_type.clear()
            comptes_vises.clear(); leurres_touches.clear(); efficacite.clear()
            par_heure.clear()
            total_threats = 0
            threats_today = 0
            observed_threats = 0
            observed_today = 0
            etats = 0
            etats_today = 0
            byte_position = 0
            ip_countries.clear()

        if size_now > byte_position:
            with open(log_path) as f:
                f.seek(byte_position)
                for line in f:
                    try:
                        entry = json.loads(line.strip())

                        if str(entry.get("category") or "") in CATEGORIES_HORS_MENACE:
                            continue           # #4157 : vie privée (IA, robots.txt), jamais une menace

                        if _est_ligne_d_etat(entry):
                            etats += 1
                            if entry.get("timestamp", "").startswith(today):
                                etats_today += 1
                            continue

                        # A "detect" record was MATCHED but let through — the
                        # request was NOT blocked. Counting it as a block would
                        # conflate "blocked" with "would have blocked" and make
                        # blocked_24h a lie the moment an operator arms a detect
                        # category. It gets its own observed-only counter.
                        if entry.get("action") == "detect":
                            observed_threats += 1
                            if entry.get("timestamp", "").startswith(today):
                                observed_today += 1
                            continue

                        total_threats += 1

                        if entry.get("timestamp", "").startswith(today):
                            threats_today += 1
                        _h = _heure_utc(entry.get("timestamp", ""))
                        if _h:
                            par_heure[_h] += 1

                        by_category[entry.get("category", "unknown")] += 1
                        by_severity[entry.get("severity", "unknown")] += 1

                        ip = entry.get("client_ip") or entry.get("ip", "unknown")
                        top_ips[ip] += 1

                        if ip not in ip_countries:
                            ip_countries[ip] = _lookup_country(ip, geoip_reader)
                        top_countries[ip_countries[ip]] += 1

                        vhost = entry.get("host") or entry.get("vhost", "unknown")
                        top_vhosts[vhost] += 1

                        # Un Host non routé : on garde le NOM demandé, pas la
                        # classe — c'est le nom qui dit s'il manque un vhost.
                        _act = str(entry.get("action") or "inconnu")
                        efficacite[str(entry.get("category") or "inconnu")][_act] += 1

                        _orig, _typ = _origine_et_type(entry)
                        par_origine[_orig] += 1
                        par_type[_typ] += 1
                        if _typ in ("ssh", "smtp", "imap"):
                            # authwatch porte le compte vise dans `path`.
                            _cible = str(entry.get("path") or "").strip()
                            if _cible:
                                comptes_vises[_cible] += 1
                        elif _typ == "leurre":
                            _svc = str(entry.get("host") or "").strip()
                            if _svc:
                                leurres_touches[_svc] += 1

                        if str(entry.get("category", "")).startswith("host_anomaly"):
                            if vhost and vhost != "unknown":
                                noms_non_routes[vhost] += 1
                    except json.JSONDecodeError:
                        pass
                byte_position = f.tell()
    except Exception:
        pass

    # Cap the ip_countries dict so it doesn't grow without bound.
    # Top-1000 most recently seen IPs is plenty for the dashboard.
    if len(ip_countries) > 1200:
        ip_countries = dict(
            sorted(ip_countries.items(), key=lambda kv: -top_ips.get(kv[0], 0))[:1000]
        )

    # Deux jours d'heures suffisent à la fenêtre de 24 h : le reste est oublié, le cache ne grossit pas.
    _seuil = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y-%m-%dT%H")
    par_heure = defaultdict(int, {k: n for k, n in par_heure.items() if k >= _seuil})

    # Persist before returning so the next call starts from here.
    _save_stats_disk_cache({
        "today_iso": today,
        "threats_today": threats_today,
        "observed_today": observed_today,
        "etats_today": etats_today,
        "byte_position": byte_position,
        "counters": {
            "total_threats": total_threats,
            "observed_threats": observed_threats,
            "etats": etats,
            "by_category": dict(by_category),
            "by_severity": dict(by_severity),
            "top_ips": dict(top_ips),
            "top_countries": dict(top_countries),
            "top_vhosts": dict(top_vhosts),
            "noms_non_routes": dict(noms_non_routes),
            "par_origine": dict(par_origine),
            "par_type": dict(par_type),
            "comptes_vises": dict(comptes_vises),
            "leurres_touches": dict(leurres_touches),
            "efficacite": {c: dict(a) for c, a in efficacite.items()},
            "par_heure": dict(par_heure),
        },
        "ip_countries": ip_countries,
        "last_updated": int(time.time()),
    })

    return {**_finalize_stats(
        total_threats, threats_today, by_category, by_severity,
        top_ips, top_countries, top_vhosts, ip_countries,
        observed_threats, observed_today, noms_non_routes,
        par_origine, par_type, comptes_vises, leurres_touches, efficacite,
    ), "etats": etats, "etats_today": etats_today, **_fenetre_24h(par_heure)}


#: #4157 : traçage des robots d'IA et contournements de robots.txt — dimension vie privée, observation
#: seule : ni menace, ni observation de menace, ni ban (miroir de `ligneHorsMenace`, sbxwaf/publics.go).
CATEGORIES_HORS_MENACE = frozenset({"ai_crawler", "robots_contournement"})


def _est_ligne_d_etat(entry: dict) -> bool:
    """Ligne d'état du WAF (#3257) : multipart-*, body-inspect-*, ou gravité
    « audit ». Comptée à part, jamais en menace ni en observation."""
    cat = str(entry.get("category") or "")
    return (cat.startswith(("multipart-", "body-inspect-"))
            or str(entry.get("severity") or "") == "audit")


def _finalize_stats(
    total_threats: int, threats_today: int,
    by_category, by_severity, top_ips, top_countries, top_vhosts,
    ip_countries: dict,
    observed_threats: int = 0, observed_today: int = 0,
    noms_non_routes=None, par_origine=None, par_type=None,
    comptes_vises=None, leurres_touches=None, efficacite=None,
) -> dict:
    """Shape the dashboard-friendly result : top-10 lists + plain dicts."""
    top_ips_sorted = sorted(top_ips.items(), key=lambda x: -x[1])[:10]
    return {
        "total_threats": total_threats,
        "threats_today": threats_today,
        # detect-mode: matched but let through. Separate from the block counts.
        "observed_threats": observed_threats,
        "observed_today": observed_today,
        "by_category": dict(by_category),
        "by_severity": dict(by_severity),
        "top_ips": {ip: count for ip, count in top_ips_sorted},
        "top_ips_countries": {
            ip: ip_countries.get(ip, "??") for ip, _ in top_ips_sorted
        },
        "top_countries": dict(
            sorted(top_countries.items(), key=lambda x: -x[1])[:10]
        ),
        "top_vhosts": dict(
            sorted(top_vhosts.items(), key=lambda x: -x[1])[:10]
        ),
        # Liste de pays : 25 et non 10. Un top-10 est un aperçu ; pour juger
        # d'où vient le trafic il faut voir la traîne.
        "pays": dict(
            sorted(top_countries.items(), key=lambda x: -x[1])[:25]
        ),
        "noms_non_routes": dict(
            sorted((noms_non_routes or {}).items(), key=lambda x: -x[1])[:40]
        ),
        "noms_non_routes_total": sum((noms_non_routes or {}).values()),
        "noms_non_routes_distincts": len(noms_non_routes or {}),
        "par_origine": dict(par_origine or {}),
        "par_type": dict(par_type or {}),
        "comptes_vises": dict(
            sorted((comptes_vises or {}).items(), key=lambda x: -x[1])[:20]
        ),
        "leurres_touches": dict(
            sorted((leurres_touches or {}).items(), key=lambda x: -x[1])[:15]
        ),
        # Trie par volume : les categories les plus sollicitees d'abord, ce
        # sont celles dont l'efficacite compte le plus.
        "efficacite": dict(
            sorted(
                ((c, dict(a)) for c, a in (efficacite or {}).items()),
                key=lambda x: -sum(x[1].values()),
            )[:20]
        ),
    }


# ───────────────────────────────────────────────────────────────────────
# Warm-cache helpers (called only from the background refresher)
# ───────────────────────────────────────────────────────────────────────

def _read_log_tail(path: Path, max_bytes: int = WAF_ALERTS_TAIL_BYTES) -> List[str]:
    """Return up to max_bytes-worth of complete trailing lines without
    loading the full file. Threat-log entries are JSON one-liners of
    ~200-400 bytes each, so 512 KB ≈ 1.5-2.5 k entries — enough for any
    realistic dashboard view."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            chunk = min(size, max_bytes)
            f.seek(-chunk, 2)
            data = f.read().decode("utf-8", errors="ignore")
    except Exception:
        return []
    lines = data.split("\n")
    # If we landed mid-line, the first split fragment is partial.
    if chunk < size:
        lines = lines[1:]
    return [ln for ln in lines if ln.strip()]


def _decorate_dashboard_stats(stats: dict) -> dict:
    """Mirror of the legacy /stats endpoint's post-processing — adds the
    dashboard-friendly fields the React widget expects."""
    cfg = _cfg()
    stats["running"] = cfg["enabled"]
    stats["version"] = "1.2.0"
    stats["rules_loaded"] = sum(len(p) for p in _compiled_patterns.values())
    stats["blocked_today"] = stats.get("threats_today", 0)
    # #3176 : 24 dernières heures (compteurs horaires), et non plus le journal depuis sa rotation. Repli : un relevé sans fenêtre (cache ancien).
    stats["blocked_24h"] = stats.get("menaces_24h", stats.get("total_threats", 0))

    cats = stats.get("by_category", {})
    stats["categories_list"] = [
        {"name": cat, "count": count}
        for cat, count in sorted(cats.items(), key=lambda x: -x[1])[:8]
    ]
    countries = stats.get("top_countries", {})
    stats["top_countries"] = [
        {"country": c, "count": cnt}
        for c, cnt in sorted(countries.items(), key=lambda x: -x[1])[:5]
    ]
    vhosts = stats.get("top_vhosts", {})
    stats["top_vhosts"] = [
        {"vhost": v, "count": cnt}
        for v, cnt in sorted(vhosts.items(), key=lambda x: -x[1])[:5]
    ]

    # Last threat — tail-read up to 2 KB, take the last complete line.
    log_path = Path(THREATS_LOG)
    if log_path.exists():
        try:
            tail = _read_log_tail(log_path, max_bytes=4096)
            if tail:
                last = json.loads(tail[-1])
                ts = last.get("timestamp", "")
                time_ago = "recently"
                if ts:
                    try:
                        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                        diff = datetime.now(dt.tzinfo) - dt
                        mins = int(diff.total_seconds() / 60)
                        if mins < 1:
                            time_ago = "just now"
                        elif mins < 60:
                            time_ago = f"{mins}m ago"
                        else:
                            time_ago = f"{mins // 60}h ago"
                    except Exception:
                        pass
                stats["last_threat"] = {
                    "ip": last.get("ip") or last.get("client_ip", "unknown"),
                    "type": last.get("category", "attack"),
                    "vhost": last.get("host") or last.get("vhost"),
                    "time_ago": time_ago,
                }
        except Exception:
            pass

    return stats


def _read_alerts_raw() -> List[dict]:
    """Read up to ~500 most recent threat entries from the log tail."""
    log_path = Path(THREATS_LOG)
    if not log_path.exists():
        return []
    parsed: List[dict] = []
    for line in _read_log_tail(log_path):
        try:
            entry = json.loads(line)
            entry["client_ip"] = entry.get("client_ip") or entry.get("ip", "unknown")
            parsed.append(entry)
        except json.JSONDecodeError:
            continue
    # Newest first.
    return list(reversed(parsed))[:500]


def _protected_vhost_count() -> int:
    """Number of vhosts protected by the WAF = the HAProxy→sbxwaf route map."""
    for p in ("/etc/secubox/waf/haproxy-routes.json",):
        try:
            d = json.loads(Path(p).read_text())
            if isinstance(d, dict) and d:
                return len(d)
        except Exception:
            pass
    return 0


def _refresh_warm_caches() -> dict:
    """Compute every expensive piece of state ONCE. Called from the
    background loop via asyncio.to_thread so the event loop stays free."""
    t0 = time.time()
    new_stats = _decorate_dashboard_stats(_get_threat_stats())
    new_alerts = _read_alerts_raw()
    with _warm_lock:
        bans_prec, bans_age = _warm["bans"], time.time() - _warm.get("bans_lus", 0.0)
    if bans_prec is not None and bans_age < WAF_BANS_PERIODE:
        new_bans = bans_prec                  # #4290 : relevé encore frais (un geste l'aurait vidé)
    else:
        try:
            new_bans = _get_bans()
        except Exception:
            new_bans = []
        with _warm_lock:
            _warm["bans_lus"] = time.time()
    # Le moteur (sbxwaf) est la seule couche de détection : il écrit un journal
    # riche (#744) et applique lui-même ses bannissements en nft (#1218).
    new_stats["vhosts_count"] = _protected_vhost_count()
    duration_ms = int((time.time() - t0) * 1000)

    with _warm_lock:
        _warm["stats"] = new_stats
        _warm["alerts_raw"] = new_alerts
        if not (new_bans is bans_prec and _warm["bans"] is None):   # un geste survenu pendant la passe garde la priorité
            _warm["bans"] = new_bans
        _warm["last_refresh"] = time.time()
        _warm["refresh_count"] += 1
        _warm["refresh_duration_ms"] = duration_ms
        ecrire = time.time() - _warm.get("stats_ecrites", 0.0) >= STATS_ECRITURE_S
    if ecrire and _tampon.ecrire(STATS_CACHE, {"genere_le": int(time.time()), "complet": True, "stats": new_stats},
                                 DOUBLE_TAMPON_S, lambda d: isinstance(d.get("stats"), dict), prefixe=".stats-chaudes-"):
        with _warm_lock:
            _warm["stats_ecrites"] = time.time()
    return {
        "duration_ms": duration_ms,
        "alerts": len(new_alerts),
        "bans": len(new_bans),
    }


def _rafraichir_php_signaux(maintenant: Optional[float] = None) -> None:
    """Balaie le journal des menaces et écrit le relevé des signaux PHP (#3273). Appelé par la tâche de fond seulement."""
    quand = datetime.fromtimestamp(maintenant if maintenant is not None else time.time(), tz=timezone.utc)
    etat = _php_signaux.calculer(_php_signaux.lignes_du_journal(Path(THREATS_LOG)), quand)
    _php_signaux.ecrire_cache(PHP_SIGNAUX_CACHE, etat)


# Dossier qui contient le paquet `api` : le processus de calcul y est lancé (`python3 -m api.populations`).
_POPULATIONS_CWD = str(Path(__file__).resolve().parent.parent)
_populations_tache: Optional["asyncio.Task"] = None
_populations_delai_signale = False


def _argv_populations() -> List[str]:
    return ["nice", "-n", "10", "ionice", "-c", "2", "-n", "7", sys.executable, "-m", "api.populations", "--ecrire", str(POPULATIONS_CACHE)]


async def _lancer_populations() -> Optional[int]:
    """Une passe du relevé des populations (#3919) dans un processus à part, même utilisateur que l'API : le balayage
    de 7 jours de journal ne prend jamais le GIL de l'API. Tué au-delà de POPULATIONS_DELAI (signalé une fois).
    Rend le code de sortie, ou None (délai dépassé, lancement impossible)."""
    global _populations_delai_signale
    debut = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *_argv_populations(), cwd=_POPULATIONS_CWD, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
    except OSError as e:
        log.warning("populations : lancement impossible : %s", e)
        return None
    try:
        _, err = await asyncio.wait_for(proc.communicate(), POPULATIONS_DELAI)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        if not _populations_delai_signale:
            log.warning("populations : calcul tué après %d s, le relevé précédent reste servi", POPULATIONS_DELAI)
            _populations_delai_signale = True
        return None
    except asyncio.CancelledError:      # arrêt de l'API : pas de processus orphelin
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
    _populations_delai_signale = False
    duree = time.monotonic() - debut
    if proc.returncode != 0:
        log.warning("populations : sortie %s en %.1f s : %s", proc.returncode, duree,
                    (err or b"").decode("utf-8", "replace").strip()[-300:])
    else:
        log.info("populations : relevé écrit en %.1f s", duree)
    return proc.returncode


def _demarrer_populations() -> bool:
    """Lance une passe si aucune n'est en cours (jamais deux à la fois) ; la boucle de fond n'attend pas sa fin."""
    global _populations_tache
    if _populations_tache is not None and not _populations_tache.done():
        return False
    _populations_tache = asyncio.create_task(_lancer_populations())
    return True


_rapports_tache: Optional["asyncio.Task"] = None


async def _lancer_rapports() -> Optional[int]:
    """Une passe des rapports (#4006) dans un processus à part (même patron que les populations)."""
    argv = ["nice", "-n", "10", "ionice", "-c", "2", "-n", "7", sys.executable, "-m", "api.rapports", "--ecrire", str(RAPPORTS_CACHE)]
    try:
        proc = await asyncio.create_subprocess_exec(*argv, cwd=_POPULATIONS_CWD, stdin=asyncio.subprocess.DEVNULL,
                                                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
    except OSError as e:
        log.warning("rapports : lancement impossible : %s", e)
        return None
    try:
        _, err = await asyncio.wait_for(proc.communicate(), RAPPORTS_DELAI)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        log.warning("rapports : calcul tué après %d s, le relevé précédent reste servi", RAPPORTS_DELAI)
        return None
    except asyncio.CancelledError:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
    if proc.returncode != 0:
        log.warning("rapports : sortie %s : %s", proc.returncode, (err or b"").decode("utf-8", "replace").strip()[-300:])
    return proc.returncode


def _demarrer_rapports() -> bool:
    global _rapports_tache
    if _rapports_tache is not None and not _rapports_tache.done():
        return False
    _rapports_tache = asyncio.create_task(_lancer_rapports())
    return True


async def _warm_loop():
    """Background refresher. Survives individual failures so a single
    bad log line can't kill the loop."""
    # Stagger the very first refresh by 1 s so uvicorn finishes binding
    # before we burn CPU on the initial full scan.
    await asyncio.sleep(1)
    dernier_sites_php = dernier_php = dernier_leurres = derniere_purge = dernier_stats7j = dernier_filtres_ia = dernier_populations = dernier_dossiers = 0.0
    _leurres_panne = _dossiers_panne = _activite_panne = ""
    dernier_activite = dernier_rapports = dernier_deception = dernier_debit = 0.0
    dernier_bans_hist = dernier_archive = 0.0
    while True:
        if time.time() - dernier_debit >= _debit.PERIODE_S:   # #4179 : relevé du compteur de requêtes de sbxwaf
            try:
                await asyncio.to_thread(_debit.echantillonner, Path(VISITS_STATS))
            except Exception:  # noqa: BLE001 — un relevé manqué laisse un écart, jamais une valeur inventée
                pass
            try:
                await asyncio.to_thread(_debit.echantillonner_sites, Path(VISITS_STATS))   # #4651 : by_vhost sur 24 h
            except Exception:  # noqa: BLE001 — idem : un relevé manqué laisse « Requêtes reçues » à null
                pass
            dernier_debit = time.time()
        try:
            await asyncio.to_thread(_refresh_warm_caches)
        except Exception:
            # Swallow — next tick will retry. Logging would spam.
            pass
        if time.time() - dernier_bans_hist >= BANS_HISTORIQUE_PERIODE:   # #4257 : attaquants suivis, par fenêtre
            try:
                await asyncio.to_thread(_rafraichir_bans_historique)
            except Exception as e:  # noqa: BLE001 — le relevé précédent reste servi avec son âge
                log.warning("bans/history : calcul en échec : %s", e)
            dernier_bans_hist = time.time()
        if await asyncio.to_thread(_historique_du):                  # #4257 : historique de tous les journaux, 1 h
            try:
                await asyncio.to_thread(_rafraichir_historique)
            except Exception as e:  # noqa: BLE001 — le relevé précédent reste servi avec son âge
                log.warning("historique : calcul en échec : %s", e)
        if time.time() - dernier_archive >= ARCHIVE_JOURS_PERIODE:   # #4355 : un jour clos archivé sur le SSD, une fois
            try:
                ecrits = await asyncio.to_thread(_archiver_jours)
                if ecrits:
                    log.info("archive journalière : %d jour(s) écrit(s) : %s", len(ecrits), ", ".join(ecrits))
            except Exception as e:  # noqa: BLE001 — le jour reste à écrire, repris au passage suivant
                log.warning("archive journalière : écriture en échec : %s", e)
            dernier_archive = time.time()
        if time.time() - dernier_dossiers >= _dossiers.PERIODE_S:   # #3963 : agrégat par site, seuls les octets neufs sont lus
            try:
                await asyncio.to_thread(_dossiers.rafraichir)
            except Exception as e:  # noqa: BLE001 — le relevé précédent reste servi avec son âge, repris au tour suivant
                if str(e) != _dossiers_panne:
                    log.warning("dossiers : calcul en échec : %s", e)
                    _dossiers_panne = str(e)
            else:
                _dossiers_panne = ""
            dernier_dossiers = time.time()
        if time.time() - dernier_activite >= _activite.PERIODE_S:   # #3969 : activité des campagnes, octets neufs seulement
            try:
                await asyncio.to_thread(_activite.rafraichir)
            except Exception as e:  # noqa: BLE001 — la vue précédente reste servie avec son âge
                if str(e) != _activite_panne:
                    log.warning("activité des campagnes : calcul en échec : %s", e)
                    _activite_panne = str(e)
            else:
                _activite_panne = ""
            dernier_activite = time.time()
        if time.time() - dernier_deception >= _deception.PERIODE_AUTO_S:   # #4110 : détournement automatique (mode auto)
            try:
                r = await asyncio.to_thread(_deception.appliquer_auto)
                if r.get("poses") or r.get("refus"):
                    log.info("deception auto : %s", r)
            except Exception as e:  # noqa: BLE001 — repris au tour suivant
                log.warning("deception auto : %s", e)
            dernier_deception = time.time()
        if time.time() - dernier_leurres >= LEURRES_PERIODE:
            try:
                await asyncio.to_thread(_leurres.ingerer)       # la mémoire se remplit même sans visiteur
                if time.time() - derniere_purge >= 86400:
                    await asyncio.to_thread(_leurres.purger)
                    derniere_purge = time.time()
            except Exception as e:  # noqa: BLE001 — repris au tour suivant, le curseur n'a pas avancé
                if str(e) != _leurres_panne:        # une trace par motif : une mémoire figée ne doit pas être muette
                    log.warning("mémoire des leurres : ingestion en échec : %s", e)
                    _leurres_panne = str(e)
            else:
                _leurres_panne = ""
            dernier_leurres = time.time()
        if time.time() - dernier_php >= PHP_SIGNAUX_PERIODE:
            try:
                await asyncio.to_thread(_rafraichir_php_signaux)
                dernier_php = time.time()
            except Exception:
                pass  # le relevé précédent reste servi ; la route annonce son âge
        if time.time() - dernier_sites_php >= SITES_PHP_PERIODE:     # #3974 : sites PHP détectés (wafctl, root)
            try:
                await asyncio.to_thread(_modes.detecter_sites)
            except Exception as e:  # noqa: BLE001 — la couverture déjà écrite reste, repris au tour suivant
                log.warning("sites PHP : détection en échec : %s", getattr(e, "detail", e))
            dernier_sites_php = time.time()
        if time.time() - dernier_stats7j >= _modes.STATS7J_TTL:      # #3741 : touches 7 j par catégorie
            try:
                await asyncio.to_thread(_modes.rafraichir_stats7j)
            except Exception as e:  # noqa: BLE001 — le cache précédent reste servi, repris au tour suivant
                log.warning("stats7j : calcul en échec : %s", e)
            dernier_stats7j = time.time()
        if time.time() - dernier_filtres_ia >= _filtres_ia_vue.CACHE_TTL:   # #3748 : onglet Filtres IA
            try:
                await asyncio.to_thread(_filtres_ia_vue.rafraichir)
            except Exception as e:  # noqa: BLE001 — le cache précédent reste servi, repris au tour suivant
                log.warning("filtres-ia : calcul en échec : %s", e)
            dernier_filtres_ia = time.time()
        if time.time() - dernier_populations >= POPULATIONS_PERIODE:   # #3919 : relevé populations, lu par gk3
            if _demarrer_populations():
                dernier_populations = time.time()
        # #4006 : après une passe des populations (le rapport en lit le relevé), jamais pendant
        if time.time() - dernier_rapports >= RAPPORTS_PERIODE and (_populations_tache is None or _populations_tache.done()):
            if _demarrer_rapports():
                dernier_rapports = time.time()
        await asyncio.sleep(WAF_WARM_INTERVAL)


@asynccontextmanager
async def _lifespan(_app):
    task = asyncio.create_task(_warm_loop())
    try:
        yield
    finally:
        for t in (task, _populations_tache, _rapports_tache, _redaction_tache):
            if t is None:
                continue
            t.cancel()
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass


app = FastAPI(title="SecuBox WAF", lifespan=_lifespan)


# Garde des routes de lecture que la veille V2 (gk3) lit avec le compte de service `ai-lecture` (#3720) : sans
# porteur, `require_lecture` inchangé (session, tableau de bord LAN) ; porteur EdDSA ⇒ jeton `ai-lecture` lié à GET
# et au chemin exact, ou 401 (jamais de repli anonyme). Seul le CHEMIN est lié : chaque route bornée ses paramètres.
require_lecture_ai = require_lecture_ou_compte("ai-lecture")

# === Public Endpoints ===

def _json_octets(obj: Any) -> bytes:
    """Corps JSON compact, même forme que la réponse FastAPI par défaut (dict/list/str/nombres/None)."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


async def _reponse_hors_boucle(obj: Any) -> Response:
    """#4427 : les grosses réponses (GET /bans : ~16 000 adresses, ~3,9 Mo) étaient converties par jsonable_encoder SUR
    la boucle d'événements, 2,1 s par appel sur gk2 : toutes les routes attendaient (499, /health à 20-50 s). La
    sérialisation se fait dans un fil ; le contenu rendu est inchangé."""
    return Response(content=await asyncio.to_thread(_json_octets, obj), media_type="application/json")


@app.get("/history", dependencies=[Depends(require_lecture)])
async def waf_history():
    """Tendances des menaces par jour + top attaquants persistants, sur toute la
    fenêtre de rétention des logs (courant + tournés). Relevé de la tâche de fond
    (#4257, 1 h) lu tel quel avec son âge : jamais de balayage dans la requête."""
    return await _reponse_hors_boucle(await asyncio.to_thread(_history_avec_debit))


def _history_avec_debit() -> dict:
    """#4179 : chaque tranche de 24 h porte aussi le débit de requêtes analysées (None si non couverte)."""
    data = _history_lu()
    fen = data.get("fenetres")
    if isinstance(fen, list) and fen:
        deb = _debit.fenetres(float(fen[-1]["fin"]), len(fen), float(data.get("fenetre_s") or 86400))
        data["fenetres"] = [dict(f, debit=d) for f, d in zip(fen, deb)]
    return data


@app.get("/history/archive", dependencies=[Depends(require_lecture)])
async def waf_history_archive(jours: int = Query(365, ge=7, le=3660)):
    """#4355 : archive journalière longue durée (un fichier par mois, écrit par la tâche de fond) : série continue des
    jours clos, un jour sans fiche vaut `total: null` (jamais une valeur inventée). Lecture seule de petits fichiers."""
    return await asyncio.to_thread(_archive_jours.serie, _archive_jours.repertoire(), jours)


CAMPAIGNS_FILE = "/var/cache/secubox/waf/campaigns.json"


@app.get("/campaigns", dependencies=[Depends(require_lecture_ai)])
async def waf_campaigns(limite: int = Query(20, ge=1, le=1000)):
    """Campagnes d'attaque corrélées (#1070 phase D) : attaquants regroupés par
    MÊME workflow (même jeu de sondes, même outil), à travers le temps et les IP.
    Produit par le timer secubox-waf-campaigns (corrélateur Go de sbxwaf) ; on lit
    ici son instantané JSON. Absent → vue vide (corrélateur pas encore passé)."""
    try:
        data = json.loads(Path(CAMPAIGNS_FILE).read_text())
    except (OSError, ValueError):
        return {"available": False, "attaquants": 0, "campagnes": []}
    camps = data.get("campagnes", [])
    total = len(camps) if isinstance(camps, list) else 0
    camps = camps[:limite] if isinstance(camps, list) else []
    for c in camps:
        c["exemple_sequence"] = c.get("exemple_sequence", [])[:12]
        c["nb_attaquants"] = len(c.get("attaquants", []))
    return {"available": True, "attaquants": data.get("attaquants", 0), "total": total, "campagnes": camps}


@app.get("/campaigns/activite", dependencies=[Depends(require_lecture_ai)])
async def waf_campaigns_activite():
    """Activité des campagnes sur 7 jours, par tranche de 6 h (#3969) : agrégat de la tâche de fond, jamais calculé
    ici. Tranche non mesurée = null ; aucune adresse. Rien de mesuré → `{"disponible": False}`."""
    return await asyncio.to_thread(_activite.vue)


@app.get("/populations", dependencies=[Depends(require_lecture_ai)])
async def waf_populations():
    """Populations d'attaquants sur 7 jours (#3919), lues par gk3 : le cache de la tâche de fond tel quel, avec son
    âge. Jamais de calcul ici ; cache absent ou illisible → `{"disponible": False}` (jamais un zéro inventé)."""
    releve = await asyncio.to_thread(_populations.lire_cache, str(POPULATIONS_CACHE))
    if releve is None:
        return {"disponible": False}
    genere = releve.get("genere_le")
    age = int(_maintenant() - genere) if isinstance(genere, (int, float)) and not isinstance(genere, bool) else None
    return await _reponse_hors_boucle({**releve, "disponible": True, "age_s": age})


# ── Rapports de menaces multi-historiques (#4006) ──────────────────────────────────────────────────────────────
# Lecture : le cache de la tâche de fond, jamais un calcul ici ; aucune adresse (dossiers sans IP). Rédaction IA :
# POST administrateur, en tâche de fond, une à la fois ; vérifiée par le code avant d'être gardée.
_RAPPORT_ID = r"^[A-Za-z0-9_:.-]{1,80}$"
_redaction_tache: Optional["asyncio.Task"] = None
_redaction_cle: Optional[str] = None


def _rapport_lu(genre: str, ident: str) -> tuple:
    if genre not in _rapports.GENRES:
        raise HTTPException(404, detail={"motif": "genre inconnu"})
    releve = _rapports.lire_cache(str(RAPPORTS_CACHE))
    if releve is None:
        raise HTTPException(503, detail={"motif": "relevé pas encore calculé"})
    cle = f"{genre}:{ident}"
    r = releve["rapports"].get(cle)
    if not isinstance(r, dict):
        raise HTTPException(404, detail={"motif": "sujet inconnu"})
    return releve, cle, r


EXPORT_MAX = 5000


def _export_journal(chemin: str = None, maximum: int = EXPORT_MAX) -> list:
    """Les `maximum` dernières entrées du journal des menaces, lues en flux (deque bornée), lignes illisibles ignorées."""
    from collections import deque
    try:
        with open(chemin or THREATS_LOG, encoding="utf-8", errors="replace") as f:
            lignes = deque(f, maxlen=maximum)
    except OSError:
        return []
    out = []
    for l in lignes:
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out


@app.get("/export")
async def waf_export(_user: dict = Depends(require_jwt)):
    """Bouton « Exporter » (#4030 : la route manquait, HTTP 404) : les dernières entrées du journal des menaces, en JSON.
    Administrateur seulement : le journal porte des adresses."""
    entrees = await asyncio.to_thread(_export_journal)
    return {"genere_le": int(time.time()), "entrees": len(entrees), "max": EXPORT_MAX, "menaces": entrees}


@app.get("/rapports", dependencies=[Depends(require_lecture_ai)])
async def waf_rapports():
    """Les sujets (campagnes, acteurs) qui ont un rapport, avec l'âge du relevé ; `{"disponible": False}` sans cache."""
    releve = await asyncio.to_thread(_rapports.lire_cache, str(RAPPORTS_CACHE))
    if releve is None:
        return {"disponible": False}
    genere = releve.get("genere_le")
    age = int(_maintenant() - genere) if isinstance(genere, (int, float)) and not isinstance(genere, bool) else None
    return {"disponible": True, "age_s": age, "complet": releve.get("complet"), "manques": releve.get("manques", []),
            "sujets": releve.get("sujets", []), "redaction_en_cours": _redaction_cle if _redaction_tache and not _redaction_tache.done() else None}


@app.get("/rapports/{genre}/{ident}", dependencies=[Depends(require_lecture_ai)])
async def waf_rapport(genre: str, ident: str = ParamChemin(..., pattern=_RAPPORT_ID)):
    """Le rapport d'un sujet : dossier de faits, séries, lecture par règles (toujours), lecture IA vérifiée si elle
    existe (avec son taux de phrases retenues et `perimee` si le dossier a changé depuis), et l'export Markdown."""
    releve, cle, r = await asyncio.to_thread(_rapport_lu, genre, ident)
    ia = (await asyncio.to_thread(_rapports.lire_ia)).get(cle)
    if isinstance(ia, dict):
        ia = {**ia, "perimee": ia.get("signature") != _rapports.signature(r["dossier"])}
    else:
        ia = None
    en_cours = _redaction_cle == cle and _redaction_tache is not None and not _redaction_tache.done()
    return {"cle": cle, "genere_le": releve.get("genere_le"), **r, "ia": ia, "redaction_en_cours": en_cours,
            "markdown": _rapports.markdown(r, ia)}


async def _rediger_rapport(cle: str, dossier: dict) -> None:
    try:
        res = await _rapports.rediger(cle, dossier, _rapports.urls_moteurs(get_config("waf")))
    except Exception as e:  # noqa: BLE001 — la rédaction ne doit jamais tuer la boucle ; repli enregistré
        log.warning("rapports : rédaction en échec (%s) : %s", cle, e)
        res = {"cle": cle, "etat": "repli", "motif": "erreur interne", "quand": int(time.time()),
               "signature": _rapports.signature(dossier)}
    log.info("rapports : %s rédigé (%s, %s %% retenues)", cle, res.get("etat"), res.get("taux_retenues_pct"))
    await asyncio.to_thread(_rapports.garder_ia, cle, res)


@app.post("/rapports/{genre}/{ident}/rediger")
async def waf_rapport_rediger(genre: str, ident: str = ParamChemin(..., pattern=_RAPPORT_ID), _user: dict = Depends(require_jwt)):
    """Demande la rédaction IA du rapport (une à la fois) ; le résultat, vérifié, se lit ensuite par GET."""
    global _redaction_tache, _redaction_cle
    _, cle, r = await asyncio.to_thread(_rapport_lu, genre, ident)
    if _redaction_tache is not None and not _redaction_tache.done():
        return {"etat": "occupe", "en_cours": _redaction_cle}
    _redaction_cle = cle
    _redaction_tache = asyncio.create_task(_rediger_rapport(cle, r["dossier"]))
    return {"etat": "en_cours", "cle": cle}


@app.get("/status", dependencies=[Depends(require_lecture)])
async def status():
    """WAF status (public)."""
    cfg = _cfg()
    total_rules = sum(len(p) for p in _compiled_patterns.values())
    active_categories = len(_compiled_patterns)

    return {
        "module": "waf",
        "enabled": cfg["enabled"],
        "autoban_enabled": cfg["autoban_enabled"],
        "total_rules": total_rules,
        "active_categories": active_categories,
        "sensitivity": cfg["sensitivity"],
    }


# === Protected Endpoints ===

@app.get("/info", dependencies=[Depends(require_jwt)])
async def info():
    """Detailed WAF info."""
    cfg = _cfg()
    return {
        "config": cfg,
        "rules_path": RULES_PATH,
        "threats_log": THREATS_LOG,
    }


@app.get("/detections", dependencies=[Depends(require_lecture)])
async def get_detections():
    """Detections COMPORTEMENTALES, celles qui ne tiennent pas dans un fichier
    de motifs (#1222).

    Le panneau listait les 18 categories de waf-rules.json et rien d'autre. Or
    plusieurs protections ne reposent sur aucun motif : elles jugent un
    comportement — un hote qu'on ne sert pas, un robot qui s'annonce, une
    authentification qui echoue, une connexion a un service inexistant. Elles
    protegeaient sans figurer nulle part.

    L'etat rendu est MESURE, jamais suppose : on lit le fichier de profils, on
    interroge systemd, on compte les ports reellement en ecoute. Une detection
    dont on ne peut pas etablir l'etat est rendue « inconnue » plutot
    qu'affichee active.
    """
    detections = []

    # ── Hotes non routes ──────────────────────────────────────────────────
    detections.append({
        "id": "host_anomaly",
        "nom": "Hôtes non routés",
        "emoji": "🚪",
        "resume": "Un navigateur n'envoie jamais un nom qu'on ne publie pas",
        "classes": ["hôte vide", "IP littérale", "nom généré (DGA)", "nom non servi"],
        "actif": _unite_active("secubox-waf-ng"),
        "detail": "4 classes, du signal certain au gradué",
    })

    # ── Anti-robots par vhost ─────────────────────────────────────────────
    coches = []
    try:
        profils = json.loads(VHOST_PROFILES.read_text())
        coches = [str(v) for v in (profils.get("anti_robots") or [])]
    except (OSError, ValueError, AttributeError):
        coches = []
    detections.append({
        "id": "robots",
        "nom": "Anti-robots",
        "emoji": "🤖",
        "resume": "48 robots nommés ; robots.txt reste servi",
        "classes": coches,
        "actif": bool(coches),
        "detail": (f"{len(coches)} vhost(s) coché(s)" if coches
                   else "aucun vhost coché — la case est dans le panneau Vhost"),
    })

    # ── authwatch : journaux hors HTTP ────────────────────────────────────
    aw = _unite_active("secubox-authwatch")
    detections.append({
        "id": "authwatch_journaux",
        "nom": "Authentification SSH / SMTP / IMAP",
        "emoji": "🔑",
        "resume": "Ce que le HTTP ne montre pas : sbxwaf est derrière HAProxy",
        "classes": ["SSH", "SMTP (postfix)", "IMAP/POP3 (dovecot)"],
        "actif": aw,
        "detail": ("compte inexistant → banni au premier essai ; compte réel → patient"
                   if aw else "service sbx-authwatch arrêté"),
    })

    # ── Leurres de service ────────────────────────────────────────────────
    ports = _ports_leurres()
    detections.append({
        "id": "leurres",
        "nom": "Leurres de service",
        "emoji": "🕳️",
        "resume": "Personne ne se connecte à un service qu'on n'offre pas",
        "classes": ports,
        "actif": bool(ports),
        "detail": (f"{len(ports)} port(s) en écoute, bannissement au premier contact"
                   if ports else "aucun leurre en écoute"),
    })

    # ── Analyse des requêtes PHP (#3273) ──────────────────────────────────
    armes = _vhosts_php_armes()
    releve = _php_signaux.lire_cache(PHP_SIGNAUX_CACHE)
    detail = "signaux en 24 h : inconnu (relevé absent)"
    if releve:
        # Un relevé altéré (compteur ou fenêtre non entiers) rend « inconnu », jamais une erreur 500.
        try:
            n = sum(int(releve["familles"].get(f, 0)) for f in _php_signaux.FAMILLES)
            detail = f"{n} signaux en {int(releve.get('fenetre_h', 24))} h"
        except (TypeError, ValueError, OverflowError):
            detail = "signaux en 24 h : inconnu (relevé illisible)"
    detections.append({
        "id": "analyse_php",
        "nom": "Analyse des requêtes PHP",
        "emoji": "🐘",
        "resume": "PHP2Shell, Roundcube, Nextcloud et entrées PHP hostiles : signalés, jamais bloqués",
        "mode": "detect",
        "classes": armes,
        "actif": bool(armes) and _unite_active("secubox-waf-ng"),
        "detail": detail,
    })

    return {"detections": detections, "count": len(detections)}


def _vhosts_php_armes() -> List[str]:
    """Vhosts dont les envois sont analysés comme du PHP : ceux dont le service est déclaré PHP, plus les motifs
    d'hôte (`php_hotes`, rendus tels quels). Fichier absent ou illisible : aucun (rien n'est supposé armé)."""
    try:
        profils = json.loads(VHOST_PROFILES.read_text())
        services = {str(x) for x in (profils.get("php_services") or [])}
        vhosts = profils.get("vhosts") or {}
        hotes = sorted(str(h) for h, svc in vhosts.items() if str(svc) in services)
        motifs = [m for m in (profils.get("php_hotes") or []) if isinstance(m, str)]
    except (OSError, ValueError, AttributeError):
        return []
    return hotes + motifs


@app.get("/php/signaux", dependencies=[Depends(require_lecture)])
async def get_php_signaux():
    """Signaux de l'analyse PHP sur 24 h, par famille, règle, vhost et adresse publique (#3273).

    Lit le relevé écrit par la tâche de fond : le journal n'est jamais relu ici. Sans relevé, l'état est « inconnu »
    et les compteurs sont nuls (null), jamais zéro."""
    releve = _php_signaux.lire_cache(PHP_SIGNAUX_CACHE)
    if releve is None:
        return {"fenetre_h": _php_signaux.FENETRE_H, "etat": "inconnu", "calcule_a": None,
                "familles": None, "regles": None, "vhosts": None, "adresses": None}
    return _php_signaux.appliquer_fraicheur(releve, _maintenant())


def _maintenant() -> float:
    """Horloge de l'API (remplaçable par les tests)."""
    return time.time()


def _unite_active(unite: str) -> bool:
    """Etat REEL d'une unite systemd. Une erreur rend False : on n'affiche pas
    « actif » sur une supposition."""
    try:
        r = subprocess.run(["systemctl", "is-active", unite],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.strip() == "active"
    except Exception:
        return False


# Ports leurres declares par defaut dans sbx-authwatch. Sert de reference quand
# l'unite ne les enumere pas explicitement (« --leurres defaut »).
_LEURRES_DEFAUT = ["23", "445", "1433", "3306", "3389", "5432", "5900", "6379", "9200", "27017"]


def _ports_leurres() -> List[str]:
    """Ports leurres REELLEMENT en ecoute.

    On n'identifie PAS le processus : l'API tourne sous `secubox` et `ss -lntp`
    ne lui montre pas les noms de processus des autres comptes — le premier
    essai affichait donc « aucun leurre » pendant que neuf ports ecoutaient. On
    croise donc deux choses accessibles sans privilege : les ports que l'unite
    declare, et les ports effectivement en ecoute (`ss -lnt`, sans -p).
    """
    if not _unite_active("secubox-authwatch"):
        return []

    candidats = list(_LEURRES_DEFAUT)
    try:
        r = subprocess.run(["systemctl", "show", "secubox-authwatch", "-p", "ExecStart"],
                           capture_output=True, text=True, timeout=5)
        ligne = r.stdout or ""
        if "--leurres" in ligne:
            apres = ligne.split("--leurres", 1)[1].strip()
            spec = apres.split()[0] if apres.split() else ""
            if spec and spec != "defaut":
                explicites = []
                for part in spec.split(","):
                    port = part.split(":")[0].strip()
                    if port.isdigit():
                        explicites.append(port)
                if explicites:
                    candidats = explicites
    except Exception:
        pass

    try:
        r = subprocess.run(["ss", "-lnt"], capture_output=True, text=True, timeout=5)
        ecoute = r.stdout if r.returncode == 0 else ""
    except Exception:
        return []

    ouverts = set()
    for ligne in ecoute.splitlines()[1:]:
        champs = ligne.split()
        if len(champs) < 4:
            continue
        adresse = champs[3]
        if ":" in adresse:
            ouverts.add(adresse.rsplit(":", 1)[-1])

    # Un port declare ET en ecoute n'est pas forcement un LEURRE : sur gk2, le
    # 445 est tenu par samba et authwatch a echoue a s'y lier. Le compte de
    # service appartient au groupe systemd-journal : on lit donc les echecs de
    # liaison du service et on les retire, plutot que d'annoncer une protection
    # qui n'existe pas.
    echoues = set()
    try:
        r = subprocess.run(
            ["journalctl", "-u", "secubox-authwatch", "--since", "-1h",
             "--no-pager", "-o", "cat"],
            capture_output=True, text=True, timeout=8)
        for ligne in (r.stdout or "").splitlines():
            if "address already in use" not in ligne:
                continue
            marque = "port "
            if marque in ligne:
                port = ligne.split(marque, 1)[1].split(")", 1)[0].strip()
                if port.isdigit():
                    echoues.add(port)
    except Exception:
        pass

    return [p for p in candidats if p in ouverts and p not in echoues]


# GET /categories : servi par api/modes.py (#3741) — mode, seuil, durée, motifs + structurels.


@app.get("/rules", dependencies=[Depends(require_jwt)])
async def get_rules():
    """Get all WAF rules by category."""
    rules = {}
    for cat_id, patterns in _compiled_patterns.items():
        rules[cat_id] = [
            {"id": p["id"], "pattern": p["regex"].pattern, "desc": p["desc"], "cve": p.get("cve")}
            for p in patterns
        ]
    return {"rules": rules}


@app.get("/rules/{category}", dependencies=[Depends(require_jwt)])
async def get_category_rules(category: str):
    """Get rules for a specific category."""
    if category not in _compiled_patterns:
        raise HTTPException(404, f"Category not found: {category}")

    patterns = _compiled_patterns[category]
    return {
        "category": category,
        "info": _category_stats.get(category, {}),
        "rules": [
            {"id": p["id"], "pattern": p["regex"].pattern, "desc": p["desc"], "cve": p.get("cve")}
            for p in patterns
        ]
    }


class ToggleCategoryRequest(BaseModel):
    enabled: bool


@app.post("/category/{category}/toggle", dependencies=[Depends(require_jwt)])
async def toggle_category(category: str, req: ToggleCategoryRequest):
    """Enable or disable a WAF category."""
    if category not in _category_stats:
        raise HTTPException(404, f"Category not found: {category}")

    # Update in-memory state
    if req.enabled:
        _load_rules()  # Reload to re-enable
    else:
        _compiled_patterns.pop(category, None)
        if category in _category_stats:
            _category_stats[category]["enabled"] = False

    return {"success": True, "category": category, "enabled": req.enabled}


def _empty_stats_skeleton() -> dict:
    """Minimal shape returned when the warm cache hasn't refreshed yet
    (first second after boot, or refresh task crashed). Keeps the
    dashboard from rendering `undefined`-laden cards."""
    return {
        "total_threats": 0, "threats_today": 0,
        "by_category": {}, "by_severity": {},
        "top_ips": {}, "top_ips_countries": {},
        "top_countries": [], "top_vhosts": [], "categories_list": [],
        "running": _cfg()["enabled"],
        "version": "1.2.0",
        "rules_loaded": sum(len(p) for p in _compiled_patterns.values()),
        "blocked_today": 0, "blocked_24h": 0,
        "loading": True,
    }


VISITS_STATS = os.environ.get(
    "SECUBOX_WAF_VISITS_STATS", "/var/log/secubox/waf/visits-stats.json")


@app.get("/visits", dependencies=[Depends(require_lecture)])
async def get_visits():
    """Non-attacker visit statistics (#747) — the WAF sees ALL inbound traffic,
    so this is real 'who actually visited' data: total requests, client-type /
    OS / per-vhost / status breakdowns, plus the busiest client IPs geo-mapped to
    countries here (the engine ships only the IPs; the API holds the GeoIP DB).
    Public, served straight from the engine's periodic JSON snapshot."""
    try:
        snap = json.loads(Path(VISITS_STATS).read_text())
    except (OSError, ValueError):
        return {"available": False, "total": 0, "by_client_type": {}, "by_os": {},
                "by_status": {}, "by_vhost": {}, "top_countries": {}, "top_ips": {}}
    reader = _get_geoip_reader()
    top_ips = snap.get("top_ips") or {}
    by_country: Dict[str, int] = defaultdict(int)
    for ip, n in top_ips.items():
        pays = _lookup_country(ip, reader)
        # Le LAN n'est pas une origine geographique (#1221). Il pesait 37 182
        # sur 37 700 : la carte affichait une seule barre et les vrais pays
        # etaient invisibles. On l'ecarte de la repartition — le total general
        # le compte toujours, c'est la LECTURE PAR PAYS qu'il rendait inutile.
        if pays in ("LAN", "??", "", None):
            continue
        by_country[pays] += int(n or 0)
    return {
        "available": True,
        "total": int(snap.get("total", 0)),
        "by_client_type": snap.get("by_client_type") or {},
        "by_os": snap.get("by_os") or {},
        "by_status": snap.get("by_status") or {},
        "by_vhost": dict(sorted((snap.get("by_vhost") or {}).items(),
                                key=lambda kv: -int(kv[1] or 0))[:10]),
        "top_countries": dict(sorted(by_country.items(),
                                     key=lambda kv: -kv[1])[:10]),
        "top_ips": dict(sorted(top_ips.items(),
                               key=lambda kv: -int(kv[1] or 0))[:10]),
        "updated_unix": int(snap.get("updated_unix", 0)),
    }


def _fin_de_fichier(chemin: str, octets: int = 3_000_000) -> list[str]:
    """Les dernières lignes d'un journal, sans le charger entier.

    Le registre pèse 85 Mio et grossit : le relire en entier à chaque appel
    coûterait plusieurs secondes de CPU sur une carte ARM, pour une réponse
    qui n'a besoin que du présent. On lit la fin, et on jette la première
    ligne — coupée en son milieu par le décalage, elle n'est pas du JSON.
    """
    p = Path(chemin)
    if not p.exists():
        return []
    taille = p.stat().st_size
    with p.open("rb") as f:
        if taille > octets:
            f.seek(taille - octets)
            f.readline()
        return f.read().decode("utf-8", "replace").splitlines()


# Un nom de témoin ne dit pas toujours ce qu'il fait, mais ceux-là ne trompent
# personne : ils portent une SESSION. C'est l'information qu'on cherche —
# « où suis-je identifié ? » — et non l'inventaire complet des témoins.
_MOTIFS_SESSION = ("session", "sess", "auth", "token", "sid", "login", "csrf",
                   "remember", "jwt", "sbx_", "oc_", "_mastodon", "connect")


_JOIGNABLE_CACHE: dict[str, tuple[float, bool]] = {}
_JOIGNABLE_TTL = 600.0


async def _joignable(hote: str) -> bool:
    """Le nom public répond-il encore ?

    POURQUOI UNE SONDE ET PAS UN FICHIER. Un domaine abandonné garde longtemps
    son certificat, son entrée de routage et son bloc `enabled = true` : sur
    cette box, `mail.gk2.secubox.in` et `git.gk2.secubox.in` ont les trois, et pointent
    même vers des conteneurs bien vivants — c'est le NOM PUBLIC qui est mort.
    Aucun fichier ne le dit ; seule une connexion le montre.

    Le résultat est gardé 10 minutes : la question ne change pas d'une seconde
    à l'autre, et le menu ne doit pas ouvrir neuf connexions à chaque ouverture.
    """
    import time
    vu = _JOIGNABLE_CACHE.get(hote)
    if vu and (time.monotonic() - vu[0]) < _JOIGNABLE_TTL:
        return vu[1]
    # ON NE VERIFIE PAS LE CERTIFICAT : la question est « ce nom repond-il ? »,
    # pas « son certificat est-il valide pour moi ? ». Une chaine interne ferait
    # echouer la verification sur des services parfaitement vivants.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ok = False
    try:
        fut = asyncio.open_connection(hote, 443, ssl=ctx, server_hostname=hote)
        _, w = await asyncio.wait_for(fut, timeout=2.5)
        w.close()
        ok = True
    except Exception:
        # ECHEC = INJOIGNABLE, sans distinguer la cause : un nom qui ne resout
        # pas, un port ferme ou une poignee de main refusee reviennent au meme
        # pour la personne qui cliquerait dessus.
        ok = False
    _JOIGNABLE_CACHE[hote] = (time.monotonic(), ok)
    return ok


@app.get("/cookies", dependencies=[Depends(require_lecture)])
async def get_cookies():
    """Inventaire agrégé des témoins posés, par service.

    POURQUOI CETTE ROUTE EXISTE. Un utilisateur du Hall est identifié sur une
    dizaine de services à la fois, sans aucun endroit où le voir. Le registre
    RGPD sait déjà tout cela — il servait à l'audit, il sert ici à la personne
    concernée. Aucune valeur n'est rendue : le registre n'en contient pas.
    """
    par_service: dict[str, dict] = {}
    for ligne in _fin_de_fichier(COOKIE_LEDGER):
        ligne = ligne.strip()
        if not ligne or not ligne.startswith("{"):
            continue
        try:
            e = json.loads(ligne)
        except (ValueError, TypeError):
            continue
        vhost = e.get("vhost") or ""
        nom = e.get("name") or ""
        if not vhost or not nom:
            continue
        s = par_service.setdefault(vhost, {"vhost": vhost, "temoins": {}, "vu": ""})
        t = s["temoins"].setdefault(nom, {
            "nom": nom, "vu": "", "secure": False, "httponly": False,
            "samesite": None, "session": any(m in nom.lower() for m in _MOTIFS_SESSION),
        })
        ts = e.get("ts") or ""
        # On garde le PLUS RÉCENT : un témoin posé hier puis reposé ce matin
        # est un témoin d'aujourd'hui, et c'est la fraîcheur qui dit si la
        # session est encore vivante.
        if ts > t["vu"]:
            t["vu"] = ts
            t["secure"] = bool(e.get("secure"))
            t["httponly"] = bool(e.get("httponly"))
            t["samesite"] = e.get("samesite")
        if ts > s["vu"]:
            s["vu"] = ts

    # On écarte les noms qui ne répondent plus : une identité sur un domaine
    # mort n'est pas une identité, c'est un souvenir — et la lister invite à
    # cliquer sur une porte murée.
    noms = list(par_service)
    # `return_exceptions=True` : sans lui, la PREMIERE sonde en echec fait
    # echouer tout le rassemblement et l'inventaire revient vide — c'est
    # exactement ce qui s'est produit. Et en cas de doute on GARDE le service :
    # cacher une identite reelle est pire que d'en montrer une perimee.
    vivants = await asyncio.gather(*[_joignable(v) for v in noms],
                                   return_exceptions=True)
    for nom_v, vivant in zip(noms, vivants):
        if vivant is False:
            par_service.pop(nom_v, None)

    services = []
    for s in par_service.values():
        temoins = sorted(s["temoins"].values(), key=lambda t: (not t["session"], t["nom"]))
        services.append({
            "vhost": s["vhost"], "vu": s["vu"],
            "total": len(temoins),
            "sessions": sum(1 for t in temoins if t["session"]),
            "temoins": temoins[:12],
        })
    # Les services où l'on est identifié d'abord, puis les plus récents : c'est
    # l'ordre dans lequel la question « où suis-je connecté ? » se pose.
    services.sort(key=lambda s: (-s["sessions"], s["vu"]), reverse=False)
    services.sort(key=lambda s: (s["sessions"] > 0, s["vu"]), reverse=True)
    return {"services": services, "registre": COOKIE_LEDGER}


from secubox_core.compte_service import require_jwt_ou_compte, require_lecture_ou_compte  # noqa: E402  #4183
_ia_ou_posture = require_lecture_ou_compte("ai-lecture", "posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@app.get("/stats", dependencies=[Depends(_ia_ou_posture)])
async def get_stats():
    """Threat statistics for the dashboard (public).

    Always served from the warm cache populated by `_warm_loop()` every
    WAF_WARM_INTERVAL seconds. If the very first refresh hasn't completed
    yet, fall back to a synchronous compute so the dashboard isn't blank
    on cold-start."""
    with _warm_lock:
        cached = _warm["stats"]
        last_refresh = _warm["last_refresh"]
    if cached is not None:
        out = dict(cached)
        out["cache_last_run"] = last_refresh
        out["source"] = "warm-cache"
        return out

    # Démarrage à froid (#4257) : jamais de balayage dans la requête. Les dernières stats chaudes écrites par la
    # tâche de fond (double tampon), avec leur âge ; à défaut, « pas encore calculé ».
    d = await asyncio.to_thread(_tampon.lire, STATS_CACHE, lambda x: isinstance(x.get("stats"), dict))
    if d is None:
        return {"disponible": False, "source": "pas-encore-calcule", "cache_last_run": None}
    out = dict(d["stats"])
    out.update(source="dernier-releve", cache_last_run=d.get("genere_le"), age_s=_tampon.age(d))
    return out


def _slice_alerts(alerts: List[dict], limit: int, aggregate: bool) -> dict:
    """Slice and optionally aggregate the warm alerts list."""
    if not aggregate:
        # #1240 : on ajoute le PAYS a chaque alerte — le /micro affiche un petit
        # drapeau par ligne d'IP. Lecteur GeoIP ouvert UNE fois pour le lot ; on
        # COPIE chaque alerte (jamais muter le cache chaud partage).
        _geo = _get_geoip_reader()
        out = []
        for a in alerts[:limit]:
            ip = a.get("client_ip", "")
            a2 = dict(a)
            a2["country"] = _lookup_country(ip, _geo) if ip and ip != "local" else ""
            out.append(a2)
        return {"alerts": out, "aggregated": False}

    # Le lecteur GeoIP est ouvert UNE fois pour tout le lot : chaque appel a
    # _get_geoip_reader ouvrirait sinon la base par adresse agregee.
    _geo = _get_geoip_reader()
    with _warm_lock:
        _bans_chauds = _warm.get("bans")
    _deja_bannies = {b.get("ip") for b in (_bans_chauds or []) if b.get("ip")}
    ip_groups: Dict[str, dict] = defaultdict(
        lambda: {"alerts": [], "count": 0, "categories": set(), "severities": set()}
    )
    for alert in alerts:
        ip = alert.get("client_ip", "unknown")
        ip_groups[ip]["alerts"].append(alert)
        ip_groups[ip]["count"] += 1
        _cat = alert.get("category") or ""
        if _cat:
            ip_groups[ip]["categories"].add(_cat)
        ip_groups[ip]["severities"].add(alert.get("severity", ""))
        if "first_seen" not in ip_groups[ip]:
            ip_groups[ip]["first_seen"] = alert.get("timestamp")
        ip_groups[ip]["last_seen"] = alert.get("timestamp")

    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    aggregated = []
    for ip, data in sorted(ip_groups.items(), key=lambda x: x[1]["count"], reverse=True)[:limit]:
        max_sev = max(data["severities"], key=lambda s: sev_order.get(s, 0), default="low")
        # Le pays manquait a la forme agregee : la colonne du panneau affichait
        # un globe generique sur chaque ligne. On le resout ici, une fois par
        # adresse — la base GeoIP est deja ouverte pour le reste.
        aggregated.append({
            # Deja banni ? Le tableau proposait « Ban » sur des adresses que le
            # pare-feu ecartait deja : un bouton sans effet, et une lecture
            # fausse de l'etat.
            "currently_banned": ip in _deja_bannies,
            "country": _lookup_country(ip, _geo) if ip and ip != "local" else "",
            "client_ip": ip,
            "count": data["count"],
            "categories": list(data["categories"]),
            "max_severity": max_sev,
            "first_seen": data.get("first_seen"),
            "last_seen": data.get("last_seen"),
            "latest_alert": data["alerts"][0] if data["alerts"] else None,
        })
    return {"alerts": aggregated, "aggregated": True}


@app.get("/alerts", dependencies=[Depends(require_lecture_ai)])
async def get_alerts(limit: int = Query(50, ge=1, le=500), aggregate: bool = False):
    """Recent threat alerts, sliced/aggregated from the warm cache."""
    with _warm_lock:
        raw = _warm["alerts_raw"]
    if raw is None:
        # Démarrage à froid (#4257) : la tâche de fond lit le journal, jamais la requête.
        return {**_slice_alerts([], limit, aggregate), "disponible": False, "motif": "pas encore calculé"}
    return _slice_alerts(raw, limit, aggregate)


@app.get("/bans", dependencies=[Depends(require_lecture_ai)])
async def get_bans():
    """Active IP bans from the WAF nft set. Read from warm cache; the
    underlying `nft list set` call is too slow to run on the request
    path. Cold start falls through to a synchronous fetch."""
    with _warm_lock:
        bans = _warm["bans"]
    if bans is None:
        bans = await asyncio.to_thread(_get_bans)
    # Les bans sont-ils APPLIQUÉS ? « 0 actif » d'un WAF calme ≠ table effacée
    # ou sbxwaf arrêté — le tableau de bord doit voir la différence (#1693).
    appl = _application(_lire_etat_nft(NFT_ETAT), _nft_table_absente, time.time())
    return await _reponse_hors_boucle({"bans": bans, "total": len(bans), "application": appl})


def _aggregate_threats_fenetres(fenetres, limit: int, maintenant: Optional[datetime] = None) -> Dict[int, List[dict]]:
    """Walk waf-threats.log ONCE and aggregate per-IP for each window (hours) of `fenetres`.

    Each entry carries first-seen / last-seen / top categories / max severity so the
    UI can show 'silence but track' status even after the nft ban expired.
    Producteur de la tâche de fond seulement (#4257) : jamais appelé par une route."""
    log_path = Path(THREATS_LOG)
    fenetres = sorted(set(int(h) for h in fenetres))
    if not log_path.exists():
        return {h: [] for h in fenetres}
    fin = maintenant or datetime.utcnow()
    coupures = {h: (fin - timedelta(hours=h)).isoformat() + "Z" for h in fenetres}
    plus_ancienne = coupures[fenetres[-1]]

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    par_fenetre: Dict[int, dict] = {h: {} for h in fenetres}

    # threats.log is rotated by logrotate ; for very large logs we tail by size.
    raw_lines = _read_log_tail(log_path, max_bytes=8 * 1024 * 1024)
    for raw in raw_lines:
        try:
            e = json.loads(raw)
        except Exception:
            continue
        ts = e.get("timestamp", "")
        if not isinstance(ts, str) or ts < plus_ancienne:
            continue
        # mitm WAF writes the source IP as "client_ip" ; the in-process WAF writes it as "ip".
        ip = e.get("client_ip") or e.get("ip")
        if not ip:
            continue
        # Trafic interne (loopback/privé) fondu sous « local » (cf. sbxwaf #1163).
        ip = bucket_ip(ip)
        cat = e.get("category") or "unknown"
        sev = e.get("severity") or "low"
        for h in fenetres:
            if ts < coupures[h]:
                continue
            rec = par_fenetre[h].setdefault(ip, {
                "ip": ip, "count": 0, "first_seen": ts, "last_seen": ts,
                "categories": {}, "severity_max": "low", "sample_path": e.get("path", ""),
            })
            rec["count"] += 1
            if ts < rec["first_seen"]:
                rec["first_seen"] = ts
            if ts > rec["last_seen"]:
                rec["last_seen"] = ts
                rec["sample_path"] = e.get("path", "")
            rec["categories"][cat] = rec["categories"].get(cat, 0) + 1
            if sev_rank.get(sev, 0) > sev_rank.get(rec["severity_max"], 0):
                rec["severity_max"] = sev

    out: Dict[int, List[dict]] = {}
    for h, by_ip in par_fenetre.items():
        lignes = []
        for rec in by_ip.values():
            cats = sorted(rec["categories"].items(), key=lambda kv: kv[1], reverse=True)
            rec["top_categories"] = [{"category": c, "count": n} for c, n in cats[:3]]
            del rec["categories"]
            lignes.append(rec)
        lignes.sort(key=lambda r: r["count"], reverse=True)
        out[h] = lignes[:limit]
    return out


def _aggregate_threats(hours: int, limit: int) -> List[dict]:
    """Une seule fenêtre (compatibilité des appelants hors route) ; `currently_banned` posé depuis le cache chaud."""
    return _marquer_bannies(_aggregate_threats_fenetres([hours], limit)[hours])


def _marquer_bannies(rows: List[dict]) -> List[dict]:
    """`currently_banned` d'après l'ensemble nft du cache chaud (lecture mémoire, aucun appel nft)."""
    with _warm_lock:
        bans = _warm.get("bans")
    active = {b.get("ip") for b in (bans or []) if b.get("ip")}
    return [dict(r, currently_banned=r.get("ip") in active) for r in rows]


def _bans_historique_valide(d: dict) -> bool:
    return isinstance(d.get("fenetres"), dict)


def _rafraichir_bans_historique(maintenant: Optional[float] = None) -> bool:
    """Producteur (#4257) : un seul balayage pour toutes les fenêtres, écrit en double tampon. True si écrit."""
    t = time.time() if maintenant is None else maintenant
    lisible = os.access(THREATS_LOG, os.R_OK)
    par = _aggregate_threats_fenetres(BANS_HISTORIQUE_FENETRES, BANS_HISTORIQUE_MAX,
                                      datetime.fromtimestamp(t, tz=timezone.utc).replace(tzinfo=None))
    releve = {"genere_le": int(t), "complet": lisible, "fenetres": {str(h): rows for h, rows in par.items()}}
    return _tampon.ecrire(BANS_HISTORIQUE_CACHE, releve, DOUBLE_TAMPON_S, _bans_historique_valide, prefixe=".bans-historique-")


def _bans_historique_lu(hours: int, limit: int) -> dict:
    """Lecture seule du relevé : la plus petite fenêtre précalculée qui couvre `hours`."""
    fen = next((h for h in BANS_HISTORIQUE_FENETRES if h >= hours), BANS_HISTORIQUE_FENETRES[-1])
    d = _tampon.lire(BANS_HISTORIQUE_CACHE, _bans_historique_valide)
    if d is None:
        return {"window_hours": fen, "total_ips": 0, "tracked": [], "disponible": False, "motif": "pas encore calculé",
                "genere_le": None, "age_s": None}
    rows = d["fenetres"].get(str(fen))
    rows = _marquer_bannies(rows[:limit] if isinstance(rows, list) else [])
    return {"window_hours": fen, "total_ips": len(rows), "tracked": rows, "disponible": True,
            "genere_le": d.get("genere_le"), "age_s": _tampon.age(d)}


@app.get("/bans/history", dependencies=[Depends(require_lecture)])
async def get_bans_history(hours: int = 24, limit: int = 100):
    """Tracked attackers — IPs we have threat-logged in the window.

    Surfaces every source IP that hit a WAF rule even AFTER its nft ban
    decision expires. Lets the operator audit "who was silenced and is
    still being silenced" vs "who was silenced and may slip back in".
    `currently_banned=True` means there is an active nft drop right now.
    """
    if hours < 1 or hours > 24 * 31:
        hours = 24
    if limit < 1 or limit > 1000:
        limit = 100
    # #4257 : relevé de la tâche de fond (toutes les 2 min), jamais de balayage du journal dans la requête.
    return await _reponse_hors_boucle(await asyncio.to_thread(_bans_historique_lu, hours, limit))


class BanRequest(BaseModel):
    ip: str
    duration: str = "4h"
    reason: str = "Manual WAF ban"


@app.post("/ban", dependencies=[Depends(require_jwt)])
async def ban_ip(req: BanRequest):
    """Bannit manuellement une adresse. L'echec est PROPAGE : un bouton qui
    annonce un succes sans rien faire est pire qu'un bouton absent."""
    ok, message = _ban_ip(req.ip, req.duration, req.reason)
    if not ok:
        raise HTTPException(500, f"bannissement refusé : {message}")
    stats_cache.invalidate()
    with _warm_lock:
        _warm["bans"] = None  # forcer la relecture de l'ensemble nft
    return {"success": True, "ip": req.ip, "duration": req.duration, "message": message}


# ── Actor Intelligence 2.0, phase 1 (#2240) : actions défensives, décisions, modes ────────────────────────────────────────────────────────────
# Lecture seule des fichiers que sbxwaf écrit déjà (journal de bans append-only, états des bans automatiques) ; rien n'est recopié.
BANS_JOURNAL = Path("/var/lib/secubox/waf/bans.jsonl")
ETATS_BAN = {"acteurs": Path("/var/lib/secubox/waf/actor-ban-etat.json"), "campagnes": Path("/var/lib/secubox/waf/campagne-ban-etat.json")}
AUDIT_LOG = Path("/var/log/secubox/audit.log")
_JOURNAL_FENETRE_S = 30 * 86400      # le journal grossit sans fin : seuls les 30 derniers jours intéressent la vue


def _lire_journal_bans(now: int) -> List[dict]:
    out: List[dict] = []
    try:
        with open(BANS_JOURNAL, encoding="utf-8") as f:
            for ligne in f:
                try:
                    r = json.loads(ligne)
                except ValueError:
                    continue
                if isinstance(r, dict) and int(r.get("at") or 0) >= now - _JOURNAL_FENETRE_S:
                    out.append(r)
    except OSError:
        pass
    return out


def _lire_etats_ban() -> dict:
    etats = {}
    for cle, chemin in ETATS_BAN.items():
        try:
            etats[cle] = json.loads(chemin.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            etats[cle] = None
    return etats


def _ips_bannies_actives() -> set:
    with _warm_lock:
        bans = _warm["bans"]
    if bans is None:
        bans = _get_bans()
    return {b["ip"] for b in bans}


def _audit(action: str, detail: str, user, lever: bool = False) -> None:
    """Toute décision de sécurité est une ligne de /var/log/secubox/audit.log (ajout seul). `lever` : l'échec
    d'écriture est propagé (OSError) au lieu d'être seulement journalisé — pour un geste qui doit être défait s'il
    n'est pas audité (#3716)."""
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "module": "waf", "action": action,
                                "detail": detail[:300], "by": str((user or {}).get("sub") or "")}, ensure_ascii=False) + "\n")
    except OSError as e:
        log.warning("audit non écrit (%s) : %s", action, e)
        if lever:
            raise


@app.get("/enforcement", dependencies=[Depends(require_lecture_ai)])
async def enforcement(statut: str = Query("", pattern="^(|active|expired|released)$"),
                      limite: int = Query(200, ge=1, le=1000),
                      depuis: Optional[int] = Query(None, ge=0, le=4_102_444_800)):
    """Actions défensives (bans posés par sbxwaf) : type, cible, raison, durée, échéance, rollback possible.

    `depuis=<époque>` (#3720, veille V2) : seulement les bans posés à `at >= depuis`, lus depuis la FIN de bans.jsonl
    (jamais le journal entier), les plus ANCIENS d'abord pour que la veille avance par `depuis = max(created_at)` ;
    `complet` faux si `limite` ou la borne de relecture a coupé."""
    now = int(time.time())
    if depuis is None:
        lignes, actifs = await asyncio.to_thread(lambda: (_lire_journal_bans(now), _ips_bannies_actives()))
        complet = True
    else:
        (lignes, complet), actifs = await asyncio.to_thread(lambda: (_lire_bans_depuis(depuis), _ips_bannies_actives()))
    acts = _actions_def(lignes, now, actifs, limite=10**9)
    if statut:
        acts = [a for a in acts if a["status"] == statut]
    if depuis is None:
        return {"genere_le": now, "total": len(acts), "actions": acts[:limite]}
    acts = [a for a in acts if a["created_at"] >= depuis]
    acts.sort(key=lambda a: (a["created_at"], a["id"]))
    return {"genere_le": now, "total": len(acts), "depuis": depuis, "complet": complet and len(acts) <= limite,
            "actions": acts[:limite]}


#: Relecture par la fin de bans.jsonl pour `depuis` : marge sur l'ordre (sbxwaf écrit à peu près dans l'ordre de
#: `at`), octets et enregistrements relus au plus (≈ 110 o/ligne : 16 Mio ≈ 150 000 bans, des semaines).
_BANS_DEPUIS_MARGE_S = 600
_BANS_DEPUIS_OCTETS = 16 * 1024 * 1024
_BANS_DEPUIS_LIGNES = 200_000


def _lire_bans_depuis(depuis: int):
    def at(r):
        try:
            return int(r.get("at") or 0)
        except (TypeError, ValueError):
            return 0
    return _veille.lire_fin_jsonl(BANS_JOURNAL, lambda r: at(r) >= depuis,
                                  lambda r: at(r) < depuis - _BANS_DEPUIS_MARGE_S,
                                  _BANS_DEPUIS_OCTETS, _BANS_DEPUIS_LIGNES)


# ── Lectures de la veille V2 (#3720) ─────────────────────────────────────
FLUX_MAX_LIGNES = 2000
FLUX_OCTETS_MAX = 1024 * 1024          # par réponse : ≈ 2 000 lignes de 480 o tiennent dedans
MESURES_JOURNAL = Path("/var/lib/secubox/waf/mesures.jsonl")
_MESURES_OCTETS = 8 * 1024 * 1024     # fin relue au plus ; sbxwaf en garde toujours davantage au compactage (#3820)
ACTORD_PROPOSITIONS = Path("/run/secubox/actord-propositions.json")
_ACTORD_OCTETS_MAX = 2 * 1024 * 1024


@app.get("/menaces/flux", dependencies=[Depends(require_lecture_ai)])
async def menaces_flux(depuis: Optional[str] = Query(None, max_length=40, pattern=r"^[0-9]{1,20}:[0-9]{1,15}$"),
                       max: int = Query(500, ge=1, le=FLUX_MAX_LIGNES)):
    """Flux à curseur du journal des menaces : `depuis=<inode>:<octet>` (début de ligne ; absent : début du fichier
    courant), au plus `max` lignes entières et `FLUX_OCTETS_MAX` octets ; à la rotation, fin de `.1` puis courant
    depuis 0. Chaque ligne porte sa position (identité unique, garde les doublons réels). Les `essais` des leurres
    de service sont rendus sans mot de passe en clair (`masquer_essais`)."""
    try:
        flux = await asyncio.to_thread(_veille.lire_flux, Path(THREATS_LOG), depuis, max, FLUX_OCTETS_MAX)
    except _veille.PositionInvalide:
        raise HTTPException(422, detail={"motif": "position"}) from None
    # #3795 : leurres de service (#3728) — jamais un mot de passe tenté en clair hors de gk2 (HMAC à clé locale + longueur).
    cle = _veille.cle_leurres()
    for x in flux["lignes"]:
        x["ligne"] = _veille.masquer_essais(x.get("ligne"), cle)
    return flux


def _horodatage_epoque(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    return None


@app.get("/mesures", dependencies=[Depends(require_lecture_ai)])
async def mesures(depuis: int = Query(0, ge=0, le=4_102_444_800), limite: int = Query(500, ge=1, le=2000)):
    """Mesures Actor Intelligence (`mesures.jsonl`) d'horodatage `>= depuis`, lues par la FIN (8 Mio au plus), dans
    l'ordre du fichier ; `complet` faux si une borne a coupé (la veille relance avec le dernier `ts`)."""
    def ts(r):
        return _horodatage_epoque(r.get("ts"))
    recs, complet = await asyncio.to_thread(
        _veille.lire_fin_jsonl, MESURES_JOURNAL, lambda r: (ts(r) or 0) >= depuis,
        lambda r: ts(r) is not None and ts(r) < depuis - _BANS_DEPUIS_MARGE_S, _MESURES_OCTETS, limite)
    return {"genere_le": int(time.time()), "depuis": depuis, "complet": complet, "mesures": recs}


_PROPOSITIONS_LOG_S = 600
_propositions_logue: Dict[str, float] = {}


def _noter_propositions(motif: str) -> None:
    """Une ligne de journal par motif toutes les 10 min au plus (la veille interroge souvent)."""
    t = time.monotonic()
    if t - _propositions_logue.get(motif, -_PROPOSITIONS_LOG_S) >= _PROPOSITIONS_LOG_S:
        _propositions_logue[motif] = t
        log.warning("actord-propositions : %s (%s)", motif, ACTORD_PROPOSITIONS)


def _lire_propositions():
    """(données, None) ou (None, motif) : `absent`, `illisible` (droits, autre erreur d'E/S), `invalide`
    (JSON illisible ou fichier > 2 Mio)."""
    try:
        with open(ACTORD_PROPOSITIONS, "rb") as f:
            brut = f.read(_ACTORD_OCTETS_MAX + 1)
    except FileNotFoundError:
        return None, "absent"
    except OSError:      # PermissionError compris : groupe du fichier pas encore secubox-waf
        return None, "illisible"
    if len(brut) > _ACTORD_OCTETS_MAX:
        return None, "invalide"
    try:
        return json.loads(brut.decode("utf-8")), None
    except (UnicodeDecodeError, ValueError):
        return None, "invalide"


@app.get("/actord/propositions", dependencies=[Depends(require_lecture_ai)])
async def actord_propositions():
    """Instantané des propositions d'actord (`/run/secubox/actord-propositions.json`, 2 Mio au plus), tel quel ;
    sinon `{"available": false, "motif": "absent"|"illisible"|"invalide"}`."""
    data, motif = await asyncio.to_thread(_lire_propositions)
    if motif:
        _noter_propositions(motif)
        return {"available": False, "motif": motif, "propositions": None}
    return {"available": True, "propositions": data}


@app.get("/enforcement/mode", dependencies=[Depends(require_lecture)])
async def enforcement_mode():
    """PASSIVE_ONLY | SIMULATION | ACTIVE, par source (acteurs, campagnes) et au global."""
    return _mode_global(await asyncio.to_thread(_lire_etats_ban), int(time.time()))


@app.get("/decisions", dependencies=[Depends(require_lecture_ai)])
async def decisions_ban():
    """Décisions des bans automatiques : BLOCKED, WOULD_BLOCK (simulation) ou OBSERVE (écarté, avec le motif)."""
    now = int(time.time())
    return {"genere_le": now, "decisions": _decisions_def(await asyncio.to_thread(_lire_etats_ban), now)}


REEVALUATIONS_JOURNAL = Path("/var/lib/secubox/waf/reevaluations.jsonl")
_REEVAL_LIGNES_MAX = 5000   # dernières lignes relues ; sbxwaf en garde toujours au moins autant au compactage (#3820)


def _lire_reevaluations() -> List[dict]:
    try:
        with open(REEVALUATIONS_JOURNAL, encoding="utf-8") as f:
            fin = f.readlines()[-_REEVAL_LIGNES_MAX:]
    except OSError:
        return []
    out: List[dict] = []
    for ligne in fin:
        try:
            r = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


@app.get("/reevaluations", dependencies=[Depends(require_lecture_ai)])
async def reevaluations_ban(limite: int = Query(100, ge=1, le=1000)):
    """Kill switch logique : ce que sbxwaf a décidé à l'échéance de chaque ban (RELEASE ou EXTEND), avec le motif et la durée."""
    return _reevaluations_def(await asyncio.to_thread(_lire_reevaluations), int(time.time()), limite)


@app.post("/enforcement/{ident}/rollback", dependencies=[Depends(require_jwt)])
async def enforcement_rollback(ident: str, user=Depends(require_jwt)):
    """Annule une action défensive ACTIVE : retire l'adresse du set nft. Refus net si elle n'est plus active ; l'échec est propagé et audité."""
    now = int(time.time())
    lignes, actifs = await asyncio.to_thread(lambda: (_lire_journal_bans(now), _ips_bannies_actives()))
    action = _trouver_action(lignes, now, actifs, ident)
    if action is None:
        raise HTTPException(404, "action inconnue")
    if not action["rollback"]["available"]:
        raise HTTPException(409, f"rien à annuler : l'action est « {action['status']} »")
    ok, message = _unban_ip(action["target"])
    _audit("enforcement-rollback" if ok else "enforcement-rollback-echec", f"{ident} {action['target']} ← {action['source_decision']} : {message}", user)
    if not ok:
        raise HTTPException(500, f"annulation refusée : {message}")
    stats_cache.invalidate()
    with _warm_lock:
        _warm["bans"] = None
    return {"success": True, "id": ident, "target": action["target"], "status": "rolled_back"}


@app.post("/unban/{ip}", dependencies=[Depends(require_jwt)])
async def unban_ip(ip: str):
    """Retire un bannissement. L'echec est propage."""
    ok, message = _unban_ip(ip)
    if not ok:
        raise HTTPException(500, f"levée du ban refusée : {message}")
    stats_cache.invalidate()
    with _warm_lock:
        _warm["bans"] = None
    return {"success": True, "ip": ip, "message": message}


class CheckRequest(BaseModel):
    path: str
    query: str = ""
    body: str = ""
    headers: dict = None
    ip: str = None


@app.post("/check", dependencies=[Depends(require_jwt)])
async def check_threat(req: CheckRequest):
    """Check a request for threats (for HAProxy integration)."""
    # Rate limit check
    if req.ip:
        rate_result = _check_rate_limit(req.ip)
        if rate_result["is_limited"]:
            return {
                "blocked": True,
                "reason": "rate_limit",
                "details": rate_result,
            }

    # WAF pattern check
    threat = _check_request(req.path, req.query, req.body, req.headers)

    if threat:
        if req.ip:
            _log_threat(req.ip, threat, req.path)

            cfg = _cfg()
            whitelist = cfg["whitelist"].split(",")
            if req.ip not in whitelist and _should_autoban(threat):
                _ban_ip(req.ip, cfg["ban_duration"], f"WAF: {threat['rule_id']}")
                threat["auto_banned"] = True

        return {"blocked": True, "reason": "waf_match", "threat": threat}

    return {"blocked": False}


@app.post("/reload", dependencies=[Depends(require_jwt)])
async def reload_rules():
    """Reload WAF rules from file."""
    _load_rules()
    stats_cache.invalidate()  # rules changed → cached stats stale
    total_rules = sum(len(p) for p in _compiled_patterns.values())
    return {
        "success": True,
        "categories": len(_compiled_patterns),
        "rules": total_rules,
    }


class AutobanConfig(BaseModel):
    enabled: bool = None
    ban_duration: str = None
    min_severity: str = None
    sensitivity: str = None


@app.post("/autoban/config", dependencies=[Depends(require_jwt)])
async def update_autoban_config(req: AutobanConfig):
    """Update auto-ban configuration."""
    # In production, this would update the TOML config file
    return {"success": True, "config": req.dict(exclude_none=True)}


# ── Health & Auto-Repair ──────────────────────────────────────────

@app.get("/health")
async def health_check():
    """Layer 1: Basic health check."""
    rules_loaded = len(_compiled_patterns) > 0
    log_writable = os.access(Path(THREATS_LOG).parent, os.W_OK) if Path(THREATS_LOG).parent.exists() else False

    status = "ok" if rules_loaded and log_writable else "degraded"
    rules_count = sum(len(p) for p in _compiled_patterns.values())
    return {
        "status": status,
        "healthy": status == "ok",
        "module": "waf",
        "version": "1.2.0",
        "dev_stage": "production",
        "enabled": "enabled",
        "message": f"WAF active ({rules_count} rules)" if status == "ok" else "WAF degraded",
        "checks": {
            "rules_loaded": rules_loaded,
            "rules_count": rules_count,
            "log_writable": log_writable,
            "categories": len(_compiled_patterns)
        }
    }


@app.get("/doctor", dependencies=[Depends(require_lecture)])
async def doctor_check():
    """Layer 2: Doctor health - can we self-repair?"""
    issues = []
    can_repair = True

    # Check rules file
    rules_path = Path(RULES_PATH)
    if not rules_path.exists():
        issues.append({"type": "rules_missing", "repairable": True})
    elif len(_compiled_patterns) == 0:
        issues.append({"type": "rules_not_loaded", "repairable": True})

    # Check log directory
    log_dir = Path(THREATS_LOG).parent
    if not log_dir.exists():
        issues.append({"type": "log_dir_missing", "repairable": True})
    elif not os.access(log_dir, os.W_OK):
        issues.append({"type": "log_not_writable", "repairable": True})

    # Check sbxwaf route map (WAF route table)
    routes_file = Path("/etc/secubox/waf/haproxy-routes.json")
    if not routes_file.exists():
        issues.append({"type": "routes_missing", "repairable": False})
        can_repair = False

    return {
        "healthy": len(issues) == 0,
        "issues": issues,
        "can_repair": can_repair,
        "repair_endpoint": "/repair"
    }


@app.post("/repair", dependencies=[Depends(require_jwt)])
async def repair_waf():
    """Auto-repair WAF: reload rules, fix logs, sync routes."""
    repairs = []

    # 1. Ensure log directory
    log_dir = Path(THREATS_LOG).parent
    if not log_dir.exists():
        log_dir.mkdir(parents=True, exist_ok=True)
        repairs.append({"action": "create_log_dir", "status": "ok"})

    # Fix log permissions
    if log_dir.exists():
        try:
            os.chmod(log_dir, 0o755)
            log_file = Path(THREATS_LOG)
            if log_file.exists():
                os.chmod(log_file, 0o666)
            repairs.append({"action": "fix_log_perms", "status": "ok"})
        except Exception as e:
            repairs.append({"action": "fix_log_perms", "status": "error", "message": str(e)})

    # 2. Reload rules
    try:
        _load_rules()
        total = sum(len(p) for p in _compiled_patterns.values())
        repairs.append({"action": "reload_rules", "status": "ok", "rules": total})
    except Exception as e:
        repairs.append({"action": "reload_rules", "status": "error", "message": str(e)})

    # 3. Clear expired bans (handled by sbxwaf's nft-ban directly)

    # 4. Verify sbxwaf route map
    routes_file = Path("/etc/secubox/waf/haproxy-routes.json")
    if routes_file.exists():
        try:
            routes = json.loads(routes_file.read_text())
            repairs.append({"action": "check_routes", "status": "ok", "routes": len(routes)})
        except Exception as e:
            repairs.append({"action": "check_routes", "status": "error", "message": str(e)})
    else:
        repairs.append({"action": "check_routes", "status": "warning", "message": "routes.json not found"})

    return {
        "success": all(r["status"] in ("ok", "warning") for r in repairs),
        "repairs": repairs
    }


@app.get("/whitelist", dependencies=[Depends(require_jwt)])
async def get_whitelist():
    """Get whitelisted IPs."""
    cfg = _cfg()
    return {"whitelist": cfg["whitelist"].split(",")}


class WhitelistRequest(BaseModel):
    ip: str
    action: str  # "add" or "remove"


@app.post("/whitelist", dependencies=[Depends(require_jwt)])
async def update_whitelist(req: WhitelistRequest):
    """Add or remove IP from whitelist."""
    # In production, this would update the TOML config file
    return {"success": True, "ip": req.ip, "action": req.action}

# GeoIP lookup with caching
import urllib.request
import ssl

_geoip_cache = {}

# GeoIP database reader (local MaxMind database)
_geoip_reader = None
_geoip_cache = {}
# Premier chemin lisible (#4499) : /var/lib/secubox/geoip n'existe que là où il a été rempli à la main.
GEOIP_DB_PATHS = ("/var/lib/secubox/geoip/GeoLite2-Country.mmdb", "/var/lib/GeoIP/GeoLite2-Country.mmdb",
                  "/usr/share/GeoIP/GeoLite2-Country.mmdb")
GEOIP_DB_PATH = GEOIP_DB_PATHS[0]


def _get_geoip_reader():
    global _geoip_reader
    if _geoip_reader is None:
        for chemin in GEOIP_DB_PATHS:
            try:
                _geoip_reader = geoip2.database.Reader(chemin)
                break
            except Exception:
                continue
    return _geoip_reader


def _lookup_country(ip: str, reader=None) -> str:
    """Lookup country code for IP address."""
    if ip in _geoip_cache:
        return _geoip_cache[ip]

    # Skip private/local IPs
    if ip.startswith(("10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3", "unknown")):
        _geoip_cache[ip] = "LAN"
        return "LAN"

    if reader is None:
        reader = _get_geoip_reader()

    if reader:
        try:
            response = reader.country(ip)
            country = response.country.iso_code or "??"
            _geoip_cache[ip] = country
            return country
        except geoip2.errors.AddressNotFoundError:
            _geoip_cache[ip] = "??"
            return "??"
        except Exception:
            pass

    _geoip_cache[ip] = "??"
    return "??"


@app.get("/geoip/{ip}", dependencies=[Depends(require_lecture_ai)])
async def get_geoip(ip: str = ParamChemin(..., min_length=2, max_length=45, pattern=r"^[0-9A-Fa-f:.]+$")):
    """Lookup country code for IP address using local MaxMind database."""
    if ip in _geoip_cache:
        return {"ip": ip, "country": _geoip_cache[ip]}
    
    # Skip private IPs
    if ip.startswith(("10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.", "172.19.")):
        _geoip_cache[ip] = "LAN"
        return {"ip": ip, "country": "LAN"}
    
    # Try local database
    reader = _get_geoip_reader()
    if reader:
        try:
            response = reader.country(ip)
            country = response.country.iso_code or ""
            if country:
                _geoip_cache[ip] = country
                return {"ip": ip, "country": country}
        except Exception:
            pass
    
    return {"ip": ip, "country": ""}


# ── Gestes d'une box d'IA, compte de service ai-ban (#3716) ─────────────
# Exception écrite à RULES-CODE § 3 : `require_ai_ban`, pas `require_jwt`. Bans lus FRAIS dans nft (recontrôle du
# cas sûr, cible déjà bannie) ; audit qui lève (un geste non audité n'est pas fait, ou est défait).
try:
    from api import gestes_ia as _gestes_ia
except ImportError:  # standalone
    import gestes_ia as _gestes_ia


def _bans_stricts() -> List[dict]:
    """`waf_ban` lu dans nft, motif du journal des menaces : lecture STRICTE (lève si nft ne répond pas ou si la
    table manque — `_get_bans` rend alors une liste vide) et LÉGÈRE (sans GeoIP), pour les gardes de `/ai/ban`. Le
    motif ne couvre que la fin du journal des menaces (4000 lignes, ≈ 6 h) : ce n'est que le REPLI du cas sûr, dont la
    famille vient d'abord de bans.jsonl (`gestes_ia.familles_bans_waf`, I4)."""
    adresses = _gestes_ia.lire_waf_ban()
    raisons = _raisons_recentes()
    return [{"ip": ip, "reason": _raison_du_ban(ip, raisons)} for ip in sorted(adresses)]


_gestes_ia.configurer(bans=_bans_stricts, audit=lambda action, detail, user: _audit(action, detail, user, lever=True))
app.include_router(_gestes_ia.router)

# ── Filtres du WAF proposés par une box d'IA, compte de service ai-filtres (#3732) ──
# Même exception à RULES-CODE § 3 (`require_ai_filtres`), même processus désigné ; écriture par secubox-cvectl (root).
try:
    from api import filtres_ia as _filtres_ia
except ImportError:  # standalone
    import filtres_ia as _filtres_ia

_filtres_ia.configurer(audit=lambda action, detail, user: _audit(action, detail, user, lever=True))
app.include_router(_filtres_ia.router)

# ── Ban posé par secubox-garde, compte de service garde (#3794) ─────────
# Même exception à RULES-CODE § 3 (`require_garde`), même processus désigné ; même chemin `wafctl ban` que l'ai-ban.
try:
    from api import garde_ban as _garde_ban
except ImportError:  # standalone
    import garde_ban as _garde_ban

_garde_ban.configurer(audit=lambda action, detail, user: _audit(action, detail, user, lever=True))
app.include_router(_garde_ban.router)


# ── Mémoire des leurres de service (#3734) ──────────────────────────────
try:
    from api import leurres as _leurres
except ImportError:  # standalone
    import leurres as _leurres


def _bans_chauds() -> List[dict]:
    with _warm_lock:
        bans = _warm["bans"]
    return bans if bans is not None else _get_bans()


def _vider_bans_chauds(resultat: tuple) -> tuple:
    stats_cache.invalidate()
    with _warm_lock:
        _warm["bans"] = None
    return resultat


_leurres.configurer(bans=_bans_chauds, audit=_audit,
                    ban=lambda ip, duree: _vider_bans_chauds(_ban_ip(ip, duree, "leurre")),
                    unban=lambda ip: _vider_bans_chauds(_unban_ip(ip)))
app.include_router(_leurres.router)

# ── Deception Center (#4105, SAD) : propositions d'actord, décors, détournements, faux positifs ──
try:
    from api import deception as _deception
except ImportError:  # standalone
    import deception as _deception
_deception.configurer(audit=_audit)
app.include_router(_deception.router)


# ── Bannir un acteur depuis sa fiche (#3960) : aperçu, geste de l'administrateur, levée ──
try:
    from api import acteurs as _acteurs
except ImportError:  # standalone
    import acteurs as _acteurs

_acteurs.configurer(audit=lambda action, detail, user: _audit(action, detail, user, lever=True),
                    liste_blanche=lambda: (_cfg() or {}).get("whitelist", "127.0.0.1").split(","),
                    apres=lambda: _vider_bans_chauds((True, "")))
app.include_router(_acteurs.router)


# ── Page Modes (#3741) : mode par catégorie, touches 7 j, leurres de service, hôtes PHP ──
try:
    from api import modes as _modes
except ImportError:  # standalone
    import modes as _modes

_modes.configurer(audit=_audit, journal=THREATS_LOG, regles_livrees=RULES_PATH,
                  liste_blanche=lambda: (_cfg() or {}).get("whitelist", "127.0.0.1").split(","))
app.include_router(_modes.router)

# ── Annonce publique (#4159) : réglages de robots.txt / security.txt / humans.txt, aperçu exact, compteurs 7 j ──
try:
    from api import publics as _publics
except ImportError:  # standalone
    import publics as _publics

app.include_router(_publics.router)

# ── Bibliothèque figée OWASP CRS / Nuclei (#4020) : vue par famille ; l'écriture passe par /categories/modes ──
try:
    from api import bibliotheque as _bibliotheque
except ImportError:  # standalone
    import bibliotheque as _bibliotheque

_bibliotheque.configurer(categories=_modes.lire_categories, stats7j=_modes.stats7j)
app.include_router(_bibliotheque.router)


# ── Onglet Filtres IA (#3748) : filtres de l'IA en vigueur, touches, bans, recoupement avec les leurres ──
try:
    from api import filtres_ia_vue as _filtres_ia_vue
except ImportError:  # standalone
    import filtres_ia_vue as _filtres_ia_vue


def _leurres_par_adresse() -> Dict[str, List[str]]:
    _leurres.ingerer()
    return {a["ip"]: a["services"] for a in _leurres._memoire.attaquants(int(time.time()), limite=1_000_000)}


_filtres_ia_vue.configurer(audit=_audit, journal=THREATS_LOG, bans=_bans_chauds, leurres=_leurres_par_adresse,
                           liste_blanche=lambda: (_cfg() or {}).get("whitelist", "127.0.0.1").split(","))
app.include_router(_filtres_ia_vue.router)


# ── Dossiers par site (#3963) : l'agrégat est tenu par `_warm_loop`, les routes ne lisent que son résultat ──
_dossiers.configurer(journal=THREATS_LOG, populations=POPULATIONS_CACHE, vie=NFT_ETAT, **ETATS_BAN)
app.include_router(_dossiers.router)
_activite.configurer(journal=THREATS_LOG, campagnes=CAMPAIGNS_FILE, vie=NFT_ETAT)
