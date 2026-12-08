# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox DNS Guard - AI-Powered DNS Anomaly Detection
Detects DGA domains, DNS tunneling, exfiltration, and malicious domains.

Features:
- DGA (Domain Generation Algorithm) detection
- DNS tunneling and exfiltration detection
- High query rate anomaly detection
- Malicious domain lookup
- Automatic blocklist generation
- liste propre au module (le blocage réel vit dans Unbound : ad-guard, webfilter ; D3, #2050)
"""
import os
import sys
import re
import json
import math
import time
import logging
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, List, Any, Set
from enum import Enum
from collections import Counter

from fastapi import FastAPI, Depends, HTTPException, Query
from secubox_core.auth import require_lecture
from pydantic import BaseModel, Field
import httpx

from secubox_core.auth import require_jwt
from secubox_core.config import get_config

try:
    from . import metriques
except ImportError:                                  # lancé hors paquet (tests, uvicorn api.main) : import absolu
    from api import metriques

# Configuration
CONFIG_PATH = Path("/etc/secubox/dns-guard.toml")
DATA_DIR = Path("/var/lib/secubox/dns-guard")
BLOCKLIST_FILE = DATA_DIR / "blocklist.txt"
PENDING_FILE = DATA_DIR / "pending.json"
ALERTS_FILE = DATA_DIR / "alerts.jsonl"
STATS_FILE = DATA_DIR / "stats.json"

# Sources des métriques du panneau (#1978) : le puits et les compteurs DNS d'ad-guard (le blocage réel vit dans Unbound).
AD_GUARD_DB = Path("/var/lib/secubox/ad-guard/dnstv/dnstv.db")
PUITS_STATUS = Path("/var/lib/secubox/ad-guard/sinkhole-status.json")
FENETRE = "aujourd'hui (UTC)"


app = FastAPI(title="SecuBox DNS Guard", version="1.3.0")
logger = logging.getLogger("secubox.dns-guard")


class DetectionType(str, Enum):
    DGA = "dga"
    TUNNELING = "tunneling"
    EXFILTRATION = "exfiltration"
    HIGH_RATE = "high_rate"
    MALICIOUS = "malicious"
    UNUSUAL_TLD = "unusual_tld"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DnsAlert(BaseModel):
    id: str
    type: DetectionType
    severity: Severity
    domain: str
    client_ip: Optional[str] = None
    description: str
    details: Dict[str, Any] = {}
    timestamp: str
    blocked: bool = False


class BlocklistEntry(BaseModel):
    domain: str
    reason: str
    added_at: str
    source: str  # manual, auto, feed
    expires_at: Optional[str] = None


class DnsGuard:
    """DNS anomaly detection and blocking."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.blocklist_file = data_dir / "blocklist.txt"
        self.whitelist_file = data_dir / "whitelist.txt"
        self.pending_file = data_dir / "pending.json"
        self.alerts_file = data_dir / "alerts.jsonl"
        self.feeds_dir = data_dir / "feeds"
        self._ensure_dirs()
        self._load_blocklist()
        self._load_whitelist()
        self._load_pending()

        # Known suspicious TLDs
        self.suspicious_tlds = {
            "tk", "ml", "ga", "cf", "gq",  # Freenom (high abuse)
            "top", "xyz", "club", "work", "date",  # High abuse rate
            "bid", "loan", "download", "stream"
        }

        # DGA detection thresholds (configurable)
        self.dga_entropy_threshold = 3.5
        self.dga_consonant_threshold = 0.7

        # Threat feed URLs
        self.threat_feeds = {
            "malware-domains": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
            "phishing": "https://phishing.army/download/phishing_army_blocklist.txt",
            "abuse-ch": "https://urlhaus.abuse.ch/downloads/hostfile/"
        }

    def _ensure_dirs(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.feeds_dir.mkdir(parents=True, exist_ok=True)

    def _load_blocklist(self):
        """Load blocked domains."""
        self.blocklist: Set[str] = set()
        if self.blocklist_file.exists():
            self.blocklist = set(
                line.strip()
                for line in self.blocklist_file.read_text().split("\n")
                if line.strip() and not line.startswith("#")
            )

    def _save_blocklist(self):
        """Save blocklist to file."""
        with open(self.blocklist_file, "w") as f:
            f.write("# SecuBox DNS Guard Blocklist\n")
            f.write(f"# Updated: {datetime.utcnow().isoformat()}\n")
            for domain in sorted(self.blocklist):
                f.write(f"{domain}\n")

    def _load_whitelist(self):
        """Load whitelisted domains (never block these)."""
        self.whitelist: Set[str] = set()
        if self.whitelist_file.exists():
            self.whitelist = set(
                line.strip()
                for line in self.whitelist_file.read_text().split("\n")
                if line.strip() and not line.startswith("#")
            )

        # Always whitelist common safe domains
        self.whitelist.update([
            "google.com", "googleapis.com", "gstatic.com",
            "microsoft.com", "windows.com", "windowsupdate.com",
            "apple.com", "icloud.com",
            "github.com", "githubusercontent.com",
            "cloudflare.com", "cloudflare-dns.com",
            "amazon.com", "amazonaws.com", "aws.amazon.com"
        ])

    def _save_whitelist(self):
        """Save whitelist to file."""
        with open(self.whitelist_file, "w") as f:
            f.write("# SecuBox DNS Guard Whitelist\n")
            f.write(f"# Updated: {datetime.utcnow().isoformat()}\n")
            for domain in sorted(self.whitelist):
                f.write(f"{domain}\n")

    def is_whitelisted(self, domain: str) -> bool:
        """Check if domain is whitelisted."""
        domain = domain.lower()

        # Check exact match
        if domain in self.whitelist:
            return True

        # Check parent domains
        parts = domain.split(".")
        for i in range(1, len(parts)):
            parent = ".".join(parts[i:])
            if parent in self.whitelist:
                return True

        return False

    async def download_threat_feed(self, feed_name: str) -> Dict[str, Any]:
        """Download and process a threat feed."""
        if feed_name not in self.threat_feeds:
            return {"success": False, "error": f"Unknown feed: {feed_name}"}

        url = self.threat_feeds[feed_name]
        feed_file = self.feeds_dir / f"{feed_name}.txt"

        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(url, timeout=60.0, follow_redirects=True)
                response.raise_for_status()

            # Parse the feed (handle different formats)
            domains = set()
            for line in response.text.split("\n"):
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue

                # Handle hosts file format (127.0.0.1 domain.com or 0.0.0.0 domain.com)
                if line.startswith(("127.0.0.1", "0.0.0.0")):
                    parts = line.split()
                    if len(parts) >= 2:
                        domain = parts[1].lower()
                        if domain and domain != "localhost":
                            domains.add(domain)
                # Plain domain format
                elif re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', line):
                    domains.add(line.lower())

            # Save feed file
            feed_file.write_text("\n".join(sorted(domains)))

            # Add to blocklist (excluding whitelisted)
            added = 0
            for domain in domains:
                if not self.is_whitelisted(domain) and domain not in self.blocklist:
                    self.blocklist.add(domain)
                    added += 1

            self._save_blocklist()

            return {
                "success": True,
                "feed": feed_name,
                "total_domains": len(domains),
                "added_to_blocklist": added
            }

        except Exception as e:
            return {"success": False, "error": str(e)}

    def _load_pending(self):
        """Load pending blocks (awaiting approval)."""
        self.pending: Dict[str, BlocklistEntry] = {}
        if self.pending_file.exists():
            try:
                data = json.loads(self.pending_file.read_text())
                self.pending = {k: BlocklistEntry(**v) for k, v in data.items()}
            except Exception:
                pass

    def _save_pending(self):
        self.pending_file.write_text(json.dumps(
            {k: v.model_dump() for k, v in self.pending.items()},
            indent=2
        ))

    def _generate_alert_id(self) -> str:
        return f"dns-{int(time.time() * 1000)}"

    def record_alert(self, alert: DnsAlert):
        """Record a DNS alert."""
        with open(self.alerts_file, "a") as f:
            f.write(json.dumps(alert.model_dump()) + "\n")

    def get_alerts(self, hours: int = 24) -> List[DnsAlert]:
        """Get recent alerts."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        alerts = []

        if not self.alerts_file.exists():
            return alerts

        with open(self.alerts_file) as f:
            for line in f:
                try:
                    data = json.loads(line)
                    ts = datetime.fromisoformat(data["timestamp"].rstrip("Z"))
                    if ts >= cutoff:
                        alerts.append(DnsAlert(**data))
                except Exception:
                    continue

        return alerts

    # DGA Detection
    def calculate_entropy(self, domain: str) -> float:
        """Calculate Shannon entropy of domain name."""
        if not domain:
            return 0

        # Get second-level domain
        parts = domain.lower().split(".")
        if len(parts) >= 2:
            sld = parts[-2]
        else:
            sld = domain

        if len(sld) <= 1:
            return 0

        freq = Counter(sld)
        entropy = 0
        for count in freq.values():
            p = count / len(sld)
            entropy -= p * math.log2(p)

        return entropy

    def calculate_consonant_ratio(self, domain: str) -> float:
        """Calculate consonant ratio (DGA domains have high consonant ratios)."""
        vowels = set("aeiou")
        parts = domain.lower().split(".")
        sld = parts[-2] if len(parts) >= 2 else domain

        if len(sld) == 0:
            return 0

        letters = [c for c in sld if c.isalpha()]
        if len(letters) == 0:
            return 0

        consonants = sum(1 for c in letters if c not in vowels)
        return consonants / len(letters)

    def detect_dga(self, domain: str) -> Optional[DnsAlert]:
        """Detect DGA-generated domains."""
        entropy = self.calculate_entropy(domain)
        consonant_ratio = self.calculate_consonant_ratio(domain)

        is_dga = (
            entropy > self.dga_entropy_threshold and
            consonant_ratio > self.dga_consonant_threshold
        )

        if is_dga:
            alert = DnsAlert(
                id=self._generate_alert_id(),
                type=DetectionType.DGA,
                severity=Severity.HIGH,
                domain=domain,
                description=f"Possible DGA domain detected: {domain}",
                details={
                    "entropy": round(entropy, 3),
                    "consonant_ratio": round(consonant_ratio, 3),
                    "thresholds": {
                        "entropy": self.dga_entropy_threshold,
                        "consonant": self.dga_consonant_threshold
                    }
                },
                timestamp=datetime.utcnow().isoformat() + "Z"
            )
            self.record_alert(alert)
            return alert

        return None

    # DNS Tunneling Detection
    # TLD de sonde ou d'usage local : jamais du trafic exfiltré vers l'extérieur (les sondes Chrome
    # `this-url-does-not-exist-<uuid>.invalid` portent un label de plus de 50 caractères).
    _TLD_SANS_TUNNEL = {"invalid", "test", "localhost", "local", "example"}
    _RE_BASE64 = re.compile(r"^[A-Za-z0-9+/=]{20,}$")
    _RE_MOTS_A_TIRETS = re.compile(r"^[a-z0-9]+(?:-+[a-z0-9]+){2,}$")
    _RE_MOT_ET_SUFFIXE_NUM = re.compile(r"^[A-Za-z]{12,}\d{1,3}$")        # productionresultssa13 : un nom, pas des données
    # Listes DNSBL/DNSWL interrogées par un serveur de courrier : le label est un haché PAR CONCEPTION (pas du tunneling).
    _ZONES_DNSBL = ("rspamd.com", "dnswl.org", "msbl.org", "spamhaus.org", "uribl.com", "surbl.org", "barracudacentral.org",
                    "spamcop.net", "sorbs.net", "mailspike.net", "abuseat.org", "spameatingmonkey.net")

    def detect_tunneling(self, domain: str, query_length: int = 0) -> Optional[DnsAlert]:
        """Detect DNS tunneling attempts.

        Chaque label est jugé SEUL (#2520) : la version précédente testait la concaténation de tous les sous-domaines, donc tout nom à
        trois labels ou plus fait de lettres (firefox.settings.services.mozilla.com) passait pour du base64 — 443 faux positifs sur
        452 alertes dans le trafic réel d'une box."""
        parts = [p for p in domain.rstrip(".").split(".") if p]       # casse conservée : le base64 la mêle
        if len(parts) < 2 or parts[-1].lower() in self._TLD_SANS_TUNNEL:
            return None
        sous_domaines = parts[:-2] if len(parts) > 2 else parts[:-1]
        max_label_len = max(len(p) for p in parts)

        # Étiquette très longue : des données encodées, sauf du texte à mots séparés par des tirets.
        for label in parts:
            if len(label) > 50 and not self._RE_MOTS_A_TIRETS.match(label.lower()):
                alert = DnsAlert(
                    id=self._generate_alert_id(),
                    type=DetectionType.TUNNELING,
                    severity=Severity.CRITICAL,
                    domain=domain,
                    description=f"DNS tunneling detected: abnormally long subdomain ({max_label_len} chars)",
                    details={
                        "max_label_length": max_label_len,
                        "total_length": len(domain)
                    },
                    timestamp=datetime.utcnow().isoformat() + "Z"
                )
                self.record_alert(alert)
                return alert

        # Étiquette de type base64 : 20 caractères ou plus, lettres ET chiffres mêlés, entropie élevée.
        hote = ".".join(parts).lower()
        if any(hote == z or hote.endswith("." + z) for z in self._ZONES_DNSBL):
            return None
        for brut in sous_domaines:
            if self._RE_MOT_ET_SUFFIXE_NUM.match(brut):
                continue
            if (self._RE_BASE64.match(brut) and any(c.isdigit() for c in brut) and any(c.isalpha() for c in brut)
                    and self.calculate_entropy(brut) >= 3.5):
                alert = DnsAlert(
                    id=self._generate_alert_id(),
                    type=DetectionType.TUNNELING,
                    severity=Severity.HIGH,
                    domain=domain,
                    description="Possible DNS tunneling: base64-like subdomain pattern",
                    details={"label": brut},
                    timestamp=datetime.utcnow().isoformat() + "Z"
                )
                self.record_alert(alert)
                return alert

        return None

    # Unusual TLD Detection
    def detect_unusual_tld(self, domain: str) -> Optional[DnsAlert]:
        """Detect queries to suspicious TLDs."""
        parts = domain.lower().split(".")
        tld = parts[-1] if parts else ""

        if tld in self.suspicious_tlds:
            alert = DnsAlert(
                id=self._generate_alert_id(),
                type=DetectionType.UNUSUAL_TLD,
                severity=Severity.MEDIUM,
                domain=domain,
                description=f"Query to suspicious TLD: .{tld}",
                details={"tld": tld},
                timestamp=datetime.utcnow().isoformat() + "Z"
            )
            self.record_alert(alert)
            return alert

        return None

    # Blocklist Management
    def add_to_blocklist(
        self,
        domain: str,
        reason: str,
        source: str = "manual",
        immediate: bool = False
    ):
        """Add domain to blocklist (pending or immediate)."""
        entry = BlocklistEntry(
            domain=domain.lower(),
            reason=reason,
            added_at=datetime.utcnow().isoformat() + "Z",
            source=source
        )

        if immediate:
            self.blocklist.add(domain.lower())
            self._save_blocklist()
        else:
            self.pending[domain.lower()] = entry
            self._save_pending()

    def approve_pending(self, domain: str) -> bool:
        """Approve a pending blocklist entry."""
        domain = domain.lower()
        if domain not in self.pending:
            return False

        self.blocklist.add(domain)
        del self.pending[domain]

        self._save_blocklist()
        self._save_pending()

        return True

    def remove_from_blocklist(self, domain: str) -> bool:
        """Remove domain from blocklist."""
        domain = domain.lower()
        if domain not in self.blocklist:
            return False

        self.blocklist.discard(domain)
        self._save_blocklist()

        return True

    def is_blocked(self, domain: str) -> bool:
        """Check if domain is blocked (whitelist takes precedence)."""
        domain = domain.lower()

        # Whitelist takes precedence
        if self.is_whitelisted(domain):
            return False

        # Check exact match
        if domain in self.blocklist:
            return True

        # Check parent domains
        parts = domain.split(".")
        for i in range(1, len(parts)):
            parent = ".".join(parts[i:])
            if parent in self.blocklist:
                return True

        return False

    def analyze_domain(self, domain: str) -> List[DnsAlert]:
        """Run all detection methods on a domain."""
        alerts = []

        # Skip whitelisted domains
        if self.is_whitelisted(domain):
            return alerts

        # Check if already blocked
        if self.is_blocked(domain):
            return alerts

        # Run detectors
        dga_alert = self.detect_dga(domain)
        if dga_alert:
            alerts.append(dga_alert)

        tunnel_alert = self.detect_tunneling(domain)
        if tunnel_alert:
            alerts.append(tunnel_alert)

        tld_alert = self.detect_unusual_tld(domain)
        if tld_alert:
            alerts.append(tld_alert)

        return alerts

    def get_stats(self) -> Dict[str, Any]:
        """Get DNS guard statistics."""
        alerts = self.get_alerts(24)

        by_type = {}
        for alert in alerts:
            by_type[alert.type.value] = by_type.get(alert.type.value, 0) + 1

        # Count feed domains
        feed_domains = 0
        for feed_file in self.feeds_dir.glob("*.txt"):
            try:
                feed_domains += len(feed_file.read_text().strip().split("\n"))
            except Exception:
                pass

        return {
            "blocklist_count": len(self.blocklist),
            "whitelist_count": len(self.whitelist),
            "pending_count": len(self.pending),
            "alerts_24h": len(alerts),
            "feed_domains": feed_domains,
            "by_type": by_type
        }


# Global instance
guard = DnsGuard(DATA_DIR)


# ============================================================================
# API Endpoints
# ============================================================================

from secubox_core.compte_service import require_jwt_ou_compte, require_lecture_ou_compte  # noqa: E402  #4183
_posture_lecture = require_lecture_ou_compte("posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@app.get("/status", dependencies=[Depends(_posture_lecture)])
def status():
    """Public status endpoint. Route SYNCHRONE (exécutée dans un fil) : elle lit des bases SQLite, jamais sur la boucle partagée de l'agrégateur.

    Les chiffres du panneau viennent du puits et des compteurs DNS d'ad-guard ; un chiffre absent est None (le panneau écrit « — »), jamais 0.
    Le puits ne distingue pas malware et phishing : ces deux champs sont toujours None ici."""
    stats = guard.get_stats()
    jour = time.strftime("%Y-%m-%d", time.gmtime())
    dns = metriques.compteurs_dns(AD_GUARD_DB, jour)
    puits = metriques.lire_puits(PUITS_STATUS)
    return {
        "module": "dns-guard",
        "status": "ok",
        "version": "1.0.0",
        "blocklist_count": stats["blocklist_count"],
        "alerts_24h": stats["alerts_24h"],
        "queries_24h": dns["requetes"] if dns else None,
        "blocked_24h": dns["bloquees"] if dns else None,
        "malware_blocked": None,
        "phishing_blocked": None,
        "blocklist_size": puits["blocklist_size"] if puits else stats["blocklist_count"],
        "fenetre": FENETRE,
        "sources": {"dns": dns is not None, "puits": puits is not None},
    }


@app.get("/top-blocked", dependencies=[Depends(require_lecture)])
def top_blocked(limit: int = Query(10, ge=1, le=metriques.TOP_MAX)):
    """Domaines les plus bloqués du jour, tous appareils confondus (aucune adresse de client)."""
    jour = time.strftime("%Y-%m-%d", time.gmtime())
    return {"domains": metriques.top_bloques(AD_GUARD_DB, jour, limit), "fenetre": FENETRE}


@app.get("/threats", dependencies=[Depends(require_jwt)])
def threats(limit: int = Query(20, ge=1, le=100)):
    """Menaces récentes (alertes du module, 24 h) : porte l'adresse du client, donc réservée à l'administrateur."""
    return {"threats": metriques.menaces(guard.get_alerts(24))[-limit:][::-1]}


@app.get("/health")
async def health():
    """Health check."""
    return {"status": "healthy"}


@app.get("/stats", dependencies=[Depends(require_jwt)])
async def get_stats():
    """Get DNS guard statistics."""
    return guard.get_stats()


@app.post("/analyze", dependencies=[Depends(require_jwt)])
async def analyze_domain(domain: str):
    """Analyze a domain for anomalies."""
    alerts = guard.analyze_domain(domain)
    return {
        "domain": domain,
        "alerts": alerts,
        "is_blocked": guard.is_blocked(domain)
    }


@app.get("/alerts", dependencies=[Depends(require_jwt)])
async def list_alerts(hours: int = 24):
    """List recent alerts."""
    alerts = guard.get_alerts(hours)
    return {"alerts": alerts, "count": len(alerts)}


@app.get("/blocklist", dependencies=[Depends(require_jwt)])
async def get_blocklist():
    """Get current blocklist."""
    return {"domains": sorted(guard.blocklist), "count": len(guard.blocklist)}


@app.post("/blocklist", dependencies=[Depends(require_jwt)])
async def add_to_blocklist(
    domain: str,
    reason: str = "manual",
    immediate: bool = False
):
    """Add domain to blocklist."""
    guard.add_to_blocklist(domain, reason, "manual", immediate)
    return {
        "status": "blocked" if immediate else "pending",
        "domain": domain
    }


@app.delete("/blocklist/{domain}", dependencies=[Depends(require_jwt)])
async def remove_from_blocklist(domain: str):
    """Remove domain from blocklist."""
    if not guard.remove_from_blocklist(domain):
        raise HTTPException(status_code=404, detail="Domain not in blocklist")
    return {"status": "removed"}


@app.get("/pending", dependencies=[Depends(require_jwt)])
async def get_pending():
    """Get pending blocklist entries."""
    return {"pending": list(guard.pending.values())}


@app.post("/pending/{domain}/approve", dependencies=[Depends(require_jwt)])
async def approve_pending(domain: str):
    """Approve a pending blocklist entry."""
    if not guard.approve_pending(domain):
        raise HTTPException(status_code=404, detail="Domain not in pending list")
    return {"status": "approved"}


@app.delete("/pending/{domain}", dependencies=[Depends(require_jwt)])
async def reject_pending(domain: str):
    """Reject a pending blocklist entry."""
    domain = domain.lower()
    if domain not in guard.pending:
        raise HTTPException(status_code=404, detail="Domain not in pending list")
    del guard.pending[domain]
    guard._save_pending()
    return {"status": "rejected"}


@app.post("/sync", dependencies=[Depends(require_jwt)])
async def sync_blocklist():
    """Historique : poussait la liste vers dnsmasq. Un seul moteur DNS vit sur la box, Unbound (D3, #2050) ; la liste de ce module reste le
    résultat de la détection d'anomalies, consultable, mais ne bloque rien par elle-même."""
    return {"status": "aucun_moteur",
            "detail": "La liste de dns-guard n'est plus poussée vers dnsmasq : le blocage réel vit dans Unbound (ad-guard, webfilter)."}


@app.get("/check/{domain}", dependencies=[Depends(require_lecture)])
async def check_domain(domain: str):
    """Check if a domain is blocked (public endpoint)."""
    return {
        "domain": domain,
        "blocked": guard.is_blocked(domain),
        "whitelisted": guard.is_whitelisted(domain)
    }


# Whitelist Management
@app.get("/whitelist", dependencies=[Depends(require_jwt)])
async def get_whitelist():
    """Get current whitelist."""
    return {"domains": sorted(guard.whitelist), "count": len(guard.whitelist)}


@app.post("/whitelist", dependencies=[Depends(require_jwt)])
async def add_to_whitelist(domain: str):
    """Add domain to whitelist."""
    guard.whitelist.add(domain.lower())
    guard._save_whitelist()
    return {"status": "whitelisted", "domain": domain}


@app.delete("/whitelist/{domain}", dependencies=[Depends(require_jwt)])
async def remove_from_whitelist(domain: str):
    """Remove domain from whitelist."""
    domain = domain.lower()
    if domain not in guard.whitelist:
        raise HTTPException(status_code=404, detail="Domain not in whitelist")
    guard.whitelist.discard(domain)
    guard._save_whitelist()
    return {"status": "removed"}


# Threat Feeds
@app.get("/feeds", dependencies=[Depends(require_jwt)])
async def list_feeds():
    """List available threat feeds."""
    feeds = []
    for name, url in guard.threat_feeds.items():
        feed_file = guard.feeds_dir / f"{name}.txt"
        feeds.append({
            "name": name,
            "url": url,
            "downloaded": feed_file.exists(),
            "domains": len(feed_file.read_text().split("\n")) if feed_file.exists() else 0
        })
    return {"feeds": feeds}


@app.post("/feeds/{feed_name}/download", dependencies=[Depends(require_jwt)])
async def download_feed(feed_name: str):
    """Download and import a threat feed."""
    result = await guard.download_threat_feed(feed_name)
    if not result["success"]:
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@app.post("/feeds/download-all", dependencies=[Depends(require_jwt)])
async def download_all_feeds():
    """Download all available threat feeds."""
    results = {}
    for feed_name in guard.threat_feeds.keys():
        results[feed_name] = await guard.download_threat_feed(feed_name)

    total_added = sum(r.get("added_to_blocklist", 0) for r in results.values() if r.get("success"))
    return {"results": results, "total_added": total_added}


# ============================================================================
# Ad/Tracker DNS Sinkhole (#740) — control surface over secubox-adblock-sync
# ============================================================================
import json as _json
from pathlib import Path as _Path

for _tp in ("/usr/lib/secubox/toolbox", "/usr/lib/python3/dist-packages"):
    if _tp not in sys.path:
        sys.path.append(_tp)

_SINK_STATUS = _Path("/var/lib/secubox/ad-guard/sinkhole-status.json")
_SINK_WL_DOMAINS = _Path("/var/lib/secubox/filterlists/whitelist-domains.txt")
_SINK_IP_ALLOW = _Path("/var/lib/secubox/ad-guard/ip-allowlist.txt")
_SINK_SOURCES = _Path("/etc/secubox/toolbox/filter-sources.json")
_SINK_SYNC = "/usr/sbin/secubox-adblock-sync"


def _sink_read(p: _Path) -> list:
    if p.exists():
        return sorted({ln.strip() for ln in p.read_text().splitlines()
                       if ln.strip() and not ln.startswith("#")})
    return []


def _sink_write(p: _Path, lines) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(sorted(set(lines))) + "\n")


def _sink_sudo(*args):
    """Run the privileged sinkhole tool; background for long ops."""
    return subprocess.Popen(["sudo", "-n", _SINK_SYNC, *args])


@app.get("/sinkhole/status", dependencies=[Depends(require_jwt)])
async def sinkhole_status():
    """Last sinkhole sync state: enabled, # domains NXDOMAIN'd, per-source counts."""
    if _SINK_STATUS.exists():
        try:
            return _json.loads(_SINK_STATUS.read_text())
        except Exception:
            pass
    return {"ok": True, "enabled": False, "blocked": 0}


@app.post("/sinkhole/sync", dependencies=[Depends(require_jwt)])
async def sinkhole_sync(force: bool = False):
    """Recompile lists + re-render Unbound. Background (compile ~60s)."""
    _sink_sudo("sync", *(["--force"] if force else []))
    return {"status": "started", "force": force}


@app.post("/sinkhole/enable", dependencies=[Depends(require_jwt)])
async def sinkhole_enable():
    _sink_sudo("sync")
    return {"status": "enabling"}


@app.post("/sinkhole/disable", dependencies=[Depends(require_jwt)])
async def sinkhole_disable():
    _sink_sudo("disable")
    return {"status": "disabling"}


@app.get("/sinkhole/sources", dependencies=[Depends(require_jwt)])
async def sinkhole_sources():
    """Modular filter sources with their enabled state + description."""
    try:
        try:
            import secubox_filterlists as _F            # #2863 : livre par secubox-core (le toolbox n'est pas necessaire)
        except ImportError:
            from secubox_toolbox import filterlists as _F
        srcs = _F.load_sources()
        return {"sources": [
            {"name": n, "enabled": bool(c.get("enabled")), "format": c.get("format"),
             "kinds": c.get("kinds", []), "desc": c.get("desc", "")}
            for n, c in srcs.items()]}
    except Exception as e:
        return {"sources": [], "error": str(e)}


@app.post("/sinkhole/sources/{name}", dependencies=[Depends(require_jwt)])
async def sinkhole_toggle_source(name: str, enabled: bool):
    """Enable/disable a filter source (persisted to filter-sources.json)."""
    cfg = {"sources": {}}
    if _SINK_SOURCES.exists():
        try:
            cfg = _json.loads(_SINK_SOURCES.read_text())
        except Exception:
            pass
    cfg.setdefault("sources", {}).setdefault(name, {})["enabled"] = enabled
    _SINK_SOURCES.parent.mkdir(parents=True, exist_ok=True)
    _SINK_SOURCES.write_text(_json.dumps(cfg, indent=2))
    return {"status": "ok", "name": name, "enabled": enabled,
            "note": "run /sinkhole/sync to apply"}


@app.get("/sinkhole/whitelist", dependencies=[Depends(require_jwt)])
async def sinkhole_whitelist():
    """Domains never sinkholed (applied at next sync)."""
    return {"domains": _sink_read(_SINK_WL_DOMAINS)}


@app.post("/sinkhole/whitelist", dependencies=[Depends(require_jwt)])
async def sinkhole_whitelist_add(domain: str):
    items = set(_sink_read(_SINK_WL_DOMAINS))
    items.add(domain.strip().lower())
    _sink_write(_SINK_WL_DOMAINS, items)
    return {"status": "ok", "domain": domain, "note": "run /sinkhole/sync to apply"}


@app.delete("/sinkhole/whitelist/{domain}", dependencies=[Depends(require_jwt)])
async def sinkhole_whitelist_del(domain: str):
    items = set(_sink_read(_SINK_WL_DOMAINS))
    items.discard(domain.strip().lower())
    _sink_write(_SINK_WL_DOMAINS, items)
    return {"status": "removed", "domain": domain}


@app.get("/sinkhole/ip-allowlist", dependencies=[Depends(require_jwt)])
async def sinkhole_ip_allowlist():
    """Client IPs that bypass the sinkhole (Unbound view)."""
    return {"ips": _sink_read(_SINK_IP_ALLOW)}


@app.post("/sinkhole/ip-allowlist", dependencies=[Depends(require_jwt)])
async def sinkhole_ip_add(ip: str):
    items = set(_sink_read(_SINK_IP_ALLOW))
    items.add(ip.strip())
    _sink_write(_SINK_IP_ALLOW, items)
    return {"status": "ok", "ip": ip, "note": "run /sinkhole/sync to apply"}


@app.delete("/sinkhole/ip-allowlist/{ip}", dependencies=[Depends(require_jwt)])
async def sinkhole_ip_del(ip: str):
    items = set(_sink_read(_SINK_IP_ALLOW))
    items.discard(ip.strip())
    _sink_write(_SINK_IP_ALLOW, items)
    return {"status": "removed", "ip": ip}


# ============================================================================
# Pièges DNS (#4591) : serveurs de commande connus redirigés vers l'enregistreur de la box
# ============================================================================
# Routes `def` (pool de fils) : lectures et écritures de fichiers, jamais dans la boucle. L'API n'écrit que le TOML (double
# tampon) ; secubox-dns-pieges.path déclenche le ctl root qui pose Unbound et nft. Aucun sudo.

try:
    from . import pieges
except ImportError:                                  # lancé hors paquet (tests, uvicorn api.main)
    from api import pieges


class PiegeEntree(BaseModel):
    domaine: str = Field(..., max_length=253)
    ports: List[int] = Field(..., min_length=1, max_length=pieges.MAX_PORTS)
    source: str = Field("", max_length=pieges.MAX_TEXTE)
    raison: str = Field("", max_length=pieges.MAX_TEXTE)


def _acteur(user: Any) -> str:
    s = str((user or {}).get("sub") or (user or {}).get("username") or "?") if isinstance(user, dict) else "?"
    return re.sub(r"[^A-Za-z0-9_.@:-]", "_", s)[:64]


def _pieges_audit(action: str, detail: str) -> None:
    """Toute décision sur les pièges est auditée ; un audit impossible fait échouer la route (500), jamais en silence."""
    pieges.audit(action, detail)


def _pieges_vue() -> dict:
    try:
        cfg = pieges.lire_config()
        erreur_cfg = None
    except pieges.ErreurPiege as e:
        cfg, erreur_cfg = {"reglages": dict(pieges.REGLAGES_DEFAUT), "pieges": []}, str(e)
    etat = pieges.lire_json(pieges.ETAT, 256 * 1024)
    applique = {p.get("domaine") for p in (etat or {}).get("pieges") or [] if isinstance(p, dict)}
    return {"pieges": [{**p, "applique": p["domaine"] in applique} for p in cfg["pieges"]], "reglages": cfg["reglages"],
            "erreur_config": erreur_cfg, "etat": etat, "ports_reserves": sorted(pieges.PORTS_RESERVES)}


@app.get("/pieges", dependencies=[Depends(require_lecture)])
def pieges_lister():
    """Pièges déclarés, état de leur application (adresse du piège, garde nft, dernière erreur)."""
    return _pieges_vue()


@app.post("/pieges")
def pieges_ajouter(entree: PiegeEntree, user=Depends(require_jwt)):
    try:
        cfg = pieges.lire_config()
        nouveau = pieges.valider_piege({"domaine": entree.domaine, "ports": entree.ports, "source": entree.source,
                                        "raison": entree.raison,
                                        "ajoute": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        if any(p["domaine"] == nouveau["domaine"] for p in cfg["pieges"]):
            raise HTTPException(status_code=409, detail="domaine déjà piégé")
        cfg["pieges"].append(nouveau)
        pieges.valider({"reglages": cfg["reglages"], "piege": cfg["pieges"]})
    except pieges.ErreurPiege as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    _pieges_audit("piege-ajout", f"acteur={_acteur(user)} domaine={nouveau['domaine']} ports={','.join(map(str, nouveau['ports']))}"
                                 f" source={nouveau['source'][:80]}")
    pieges.ecrire_config(cfg)
    return {"ok": True, "piege": nouveau, "application": "demandee"}


@app.delete("/pieges/{domaine}")
def pieges_retirer(domaine: str, user=Depends(require_jwt)):
    try:
        d = pieges.normaliser_domaine(domaine)
        cfg = pieges.lire_config()
    except pieges.ErreurPiege as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    reste = [p for p in cfg["pieges"] if p["domaine"] != d]
    if len(reste) == len(cfg["pieges"]):
        raise HTTPException(status_code=404, detail="domaine non piégé")
    _pieges_audit("piege-retrait", f"acteur={_acteur(user)} domaine={d}")
    pieges.ecrire_config({"reglages": cfg["reglages"], "pieges": reste})
    return {"ok": True, "retire": d, "application": "demandee"}


@app.post("/pieges/retablir")
def pieges_retablir(user=Depends(require_jwt)):
    """Retour arrière : la configuration précédente (validée) remplace la courante, puis est réappliquée."""
    try:
        cfg = pieges.retablir_config()
    except pieges.ErreurPiege as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    _pieges_audit("piege-retablir", f"acteur={_acteur(user)} pieges={','.join(p['domaine'] for p in cfg['pieges'])}")
    return {"ok": True, "pieges": [p["domaine"] for p in cfg["pieges"]], "application": "demandee"}


@app.get("/pieges/appareils", dependencies=[Depends(require_lecture)])
def pieges_appareils():
    """Appareils qui ont touché un piège : « infection » s'ils ont tenté la connexion, « suspect » s'ils n'ont que résolu."""
    if pieges.JOURNAL.exists() and not os.access(pieges.JOURNAL, os.R_OK | os.X_OK):
        # Le groupe secubox-dns-pieges est donné au compte secubox par le postinst : un processus démarré avant ne l'a pas.
        raise HTTPException(status_code=503, detail="journal des pièges illisible : le service qui sert cette API doit être "
                                                    "redémarré pour prendre le groupe secubox-dns-pieges")
    a = pieges.lire_appareils()
    return {"appareils": a, "infections": sum(1 for x in a if x["niveau"] == "infection"), "total": len(a)}


@app.get("/pieges/evenements", dependencies=[Depends(require_lecture)])
def pieges_evenements(limit: int = Query(50, ge=1, le=500)):
    return {"evenements": pieges.lire_evenements(limit)}


# ============================================================================
# Startup
# ============================================================================

@app.on_event("startup")
async def startup():
    """Initialize on startup."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logger.info("DNS Guard started")
