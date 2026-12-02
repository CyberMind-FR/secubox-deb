# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox VHost API - Nginx Virtual Host Management

Three-fold perspective:
1. Components: Nginx server + ACME certificates
2. Status: Running state, vhost count, certificates
3. Access: Configured domains and their backends

SecuBox is an appliance and network model - distributed peer applications.
"""
import subprocess
import os
import json
import re
import asyncio
import time
from pathlib import Path
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from secubox_core.auth import require_jwt
from secubox_core.config import get_config
from api.antirobots import basculer_anti_robots, lire_anti_robots
from api.exposure_read import read_exposure
from api.modules_read import module_de
from api.exposure_seed import ensure_snippet
from secubox_core.auth import require_lecture
from secubox_core.garde_exposition import exiger_mot_de_passe_change  # #3401

app = FastAPI(title="SecuBox VHost", version="1.1.0")
config = get_config("vhost")

NGINX_VHOST_DIR = Path(config.get("nginx_vhost_dir", "/etc/nginx/sites-available") if config else "/etc/nginx/sites-available")
NGINX_ENABLED_DIR = Path(config.get("nginx_enabled_dir", "/etc/nginx/sites-enabled") if config else "/etc/nginx/sites-enabled")
ACME_DIR = Path(config.get("acme_dir", "/etc/acme") if config else "/etc/acme")
# The real cert store is the combined HAProxy PEMs (same source the certs module
# reads); the legacy acme.sh /etc/acme layout is empty on this platform.
CERTS_PEM_DIR = Path(config.get("certs_pem_dir", "/data/haproxy/certs")
                     if config else "/data/haproxy/certs")


def _pem_cert_count() -> int:
    try:
        return len(list(CERTS_PEM_DIR.glob("*.pem"))) if CERTS_PEM_DIR.exists() else 0
    except Exception:
        return 0
DATA_PATH = Path(config.get("data_path", "/srv/vhost") if config else "/srv/vhost")


def run_cmd(cmd: list, timeout: int = 30) -> tuple:
    """Run command and return (success, stdout, stderr)"""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.returncode == 0, result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        return False, "", "Command timed out"
    except Exception as e:
        return False, "", str(e)


def nginx_running() -> bool:
    """Check if nginx is running"""
    success, _, _ = run_cmd(["pgrep", "nginx"])
    return success


def get_nginx_version() -> str:
    """Get nginx version"""
    success, _, err = run_cmd(["nginx", "-v"])
    if err:
        import re
        match = re.search(r'nginx/(\d+\.\d+\.\d+)', err)
        if match:
            return match.group(1)
    return "unknown"


def acme_available() -> bool:
    """Check if acme.sh is available"""
    success, _, _ = run_cmd(["which", "acme.sh"])
    return success


# =============================================================================
# STATUS - Module state and health
# =============================================================================

@app.get("/status", dependencies=[Depends(require_lecture)])
async def status():
    """Get unified VHost status (public endpoint)"""
    running = nginx_running()

    # Count vhosts
    vhost_count = 0
    enabled_count = 0
    if NGINX_VHOST_DIR.exists():
        vhost_count = len(list(NGINX_VHOST_DIR.glob("*.conf")))
    if NGINX_ENABLED_DIR.exists():
        enabled_count = len([f for f in NGINX_ENABLED_DIR.glob("*.conf") if f.is_symlink() or f.is_file()])

    # Count certificates
    cert_count = _pem_cert_count()

    return {
        "module": "vhost",
        "version": "1.0.0",
        "enabled": config.get("enabled", True) if config else True,
        "components": {
            "nginx": {
                "name": "nginx",
                "installed": True,
                "running": running,
                "version": get_nginx_version() if running else None,
            },
            "acme": {
                "name": "acme.sh",
                "installed": acme_available(),
                "running": True,
            }
        },
        "vhost_count": vhost_count,
        "enabled_count": enabled_count,
        "cert_count": cert_count,
        "running": running,
        "installed": True,
    }


@app.get("/health")
async def health():
    """Health check endpoint"""
    running = nginx_running()
    return {
        "status": "ok" if running else "degraded",
        "nginx": "ok" if running else "down",
    }


# =============================================================================
# COMPONENTS - Three-fold architecture (What)
# =============================================================================

@app.get("/components", dependencies=[Depends(require_lecture)])
async def get_components():
    """List system components (public, three-fold: what)"""
    running = nginx_running()
    acme = acme_available()

    vhost_count = 0
    if NGINX_VHOST_DIR.exists():
        vhost_count = len(list(NGINX_VHOST_DIR.glob("*.conf")))

    cert_count = _pem_cert_count()

    return {
        "components": [
            {
                "name": "Nginx Web Server",
                "type": "service",
                "description": "HTTP/HTTPS reverse proxy",
                "installed": True,
                "running": running,
                "version": get_nginx_version() if running else None,
            },
            {
                "name": "ACME Client",
                "type": "tool",
                "description": "Let's Encrypt certificate automation",
                "installed": acme,
                "running": False,
            },
            {
                "name": "VHost Configs",
                "type": "config",
                "path": str(NGINX_VHOST_DIR),
                "description": "Virtual host configurations",
                "count": vhost_count,
            },
            {
                "name": "SSL Certificates",
                "type": "certs",
                "path": str(ACME_DIR),
                "description": "Let's Encrypt certificates",
                "count": cert_count,
            },
        ]
    }


# =============================================================================
# ACCESS - VHosts list and connection info
# =============================================================================

from secubox_core.compte_service import require_jwt_ou_compte, require_lecture_ou_compte  # noqa: E402  #4183
_posture_lecture = require_lecture_ou_compte("posture-lecture")  # #4183 : lue aussi par la posture (compte posture-lecture, GET signé)

@app.get("/access", dependencies=[Depends(_posture_lecture)])
async def get_access():
    """Get all vhosts with their access URLs (public)"""
    vhosts = []
    routes = _load_haproxy_routes()
    vus = set()

    if NGINX_VHOST_DIR.exists():
        for conf_file in sorted(NGINX_VHOST_DIR.glob("*.conf")):
            if conf_file.name.startswith("_") or conf_file.name == "default.conf":
                continue
            nginx_actif = (NGINX_ENABLED_DIR / conf_file.name).exists()

            backend = ""
            content = ""
            try:
                content = conf_file.read_text()
                for line in content.split("\n"):
                    if "proxy_pass" in line:
                        backend = line.split()[-1].rstrip(";")
                        break
            except OSError:
                pass

            # Le nom du fichier n'est PAS le domaine : cet onglet servait des
            # liens courts inexploitables (https://ab au lieu de
            # https://ab.gk2.secubox.in). Même résolution que l'onglet Vhosts.
            domain = _resoudre_domaine(conf_file.stem, content, routes)
            routee = domain in routes
            if not backend and routee:
                cible = routes[domain]
                backend = (f"{cible[0]}:{cible[1]}"
                           if isinstance(cible, (list, tuple)) and len(cible) >= 2
                           else str(cible))

            # TLS terminé par HAProxy pour tout vhost public : c'est ce que le
            # visiteur tape, pas ce que déclare le fichier nginx local.
            is_public = _is_public_fqdn(domain)
            ssl = is_public or "listen 443" in content or "ssl_certificate" in content

            vus.add(domain)
            vhosts.append({
                "domain": domain,
                "url": f"https://{domain}" if ssl else f"http://{domain}",
                "backend": backend,
                "ssl": ssl,
                "enabled": nginx_actif or routee,
                "nginx_enabled": nginx_actif,
                "haproxy_routed": routee,
            })

    # Vhosts routés par le front sans fichier nginx : ils étaient absents de cet
    # onglet alors qu'ils répondent.
    for domain, cible in routes.items():
        if domain in vus:
            continue
        vus.add(domain)
        backend = (f"{cible[0]}:{cible[1]}"
                   if isinstance(cible, (list, tuple)) and len(cible) >= 2
                   else str(cible))
        vhosts.append({
            "domain": domain,
            "url": f"https://{domain}",
            "backend": backend,
            "ssl": True,
            "enabled": True,
            "nginx_enabled": False,
            "haproxy_routed": True,
        })

    vhosts.sort(key=lambda v: v["domain"])
    return {"vhosts": vhosts, "count": len(vhosts)}


# =============================================================================
# VHOSTS MANAGEMENT
# =============================================================================

class VHostCreate(BaseModel):
    domain: str
    backend: str = ""            # not required for a pure redirect vhost
    tls_mode: str = "off"  # off, acme, manual
    websocket: bool = False
    auth: bool = False
    auth_user: Optional[str] = None
    auth_pass: Optional[str] = None
    ssl_redirect: bool = True
    redirect_to: Optional[str] = None   # e.g. "https://example.com" → 301 redirect vhost


class VHostUpdate(BaseModel):
    backend: Optional[str] = None
    tls_mode: Optional[str] = None
    websocket: Optional[bool] = None
    auth: Optional[bool] = None
    auth_user: Optional[str] = None
    auth_pass: Optional[str] = None
    enabled: Optional[bool] = None


# Table de routage hôte -> [ip, port] du front. Elle a DÉMÉNAGÉ : le WAF Go
# (sbxwaf, --routes) la lit dans /etc/secubox/waf. Historiquement, /srv/mitmproxy
# était l'emplacement du temps de l'ancien addon mitmproxy (retiré). Pointer sur
# cet ancien chemin ne levait aucune erreur — _load_haproxy_routes rendait
# simplement {} — et le panneau perdait EN SILENCE tous les vhosts servis par
# HAProxy sans fichier nginx (anibal-amiot, entre autres), ainsi que les
# backends. On pointe donc sur la table unique courante.
HAPROXY_ROUTES_CANDIDATS = (
    Path("/etc/secubox/waf/haproxy-routes.json"),
)


def _fichier_routes() -> Path:
    for p in HAPROXY_ROUTES_CANDIDATS:
        if p.exists():
            return p
    return HAPROXY_ROUTES_CANDIDATS[0]


HAPROXY_ROUTES_FILE = _fichier_routes()
HAPROXY_CERTS_DIR = Path("/data/haproxy/certs")


def _is_public_fqdn(name: str) -> bool:
    name = (name or "").strip().rstrip(";")
    if not name or name in ("_", "localhost") or name.endswith(".local"):
        return False
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", name):
        return False
    return "." in name


def _server_name_fqdn(content: str):
    """First public FQDN from any server_name directive (skips _, localhost, IPs)."""
    for line in content.split("\n"):
        s = line.strip()
        if s.startswith("server_name"):
            for tok in s[len("server_name"):].strip().rstrip(";").split():
                if _is_public_fqdn(tok):
                    return tok
    return None


def _load_haproxy_routes() -> dict:
    """Public FQDN -> backend target from the HAProxy/sbxwaf route map."""
    try:
        d = json.loads(_fichier_routes().read_text())
        return {k: v for k, v in d.items() if _is_public_fqdn(k)}
    except Exception:
        return {}


def _resoudre_domaine(stem: str, content: str, routes: dict) -> str:
    """Nom RÉEL du vhost, dans l'ordre des sources les plus sûres.

    Le nom du FICHIER de configuration n'est PAS le domaine : `ab.conf` sert
    `ab.gk2.secubox.in`. Construire une URL sur le stem donnait des liens courts
    inexploitables (https://ab). On prend donc le server_name FQDN de la conf ;
    à défaut la table de routage du front, indexée par FQDN, où l'on retrouve le
    stem comme premier label ; le stem ne reste qu'en dernier recours.
    """
    domaine = _server_name_fqdn(content)
    if not domaine:
        domaine = next((k for k in routes if k.split(".")[0] == stem), None) or stem
    return domaine


@app.get("/vhosts", dependencies=[Depends(require_jwt)])
async def list_vhosts():
    """List all virtual hosts with full, clickable public URLs.

    Public vhosts are HAProxy-fronted (TLS terminated there), so the real domain
    is the nginx server_name FQDN — NOT the config filename. We fall back to the
    HAProxy route map for backends whose nginx config only has local names, and
    append HAProxy public routes that have no nginx config, so the list is the
    COMPLETE set of reachable vhosts with working https:// links.
    """
    vhosts = []
    routes = _load_haproxy_routes()
    seen = set()
    # Lu une seule fois pour toute la liste : le fichier est petit mais la
    # liste compte des centaines de vhosts.
    anti_robots = lire_anti_robots()

    if NGINX_VHOST_DIR.exists():
        for conf_file in sorted(NGINX_VHOST_DIR.glob("*.conf")):
            if conf_file.name.startswith("_") or conf_file.name == "default.conf":
                continue
            stem = conf_file.stem
            nginx_actif = (NGINX_ENABLED_DIR / conf_file.name).exists()
            backend = ""
            websocket = False
            content = ""
            try:
                content = conf_file.read_text()
                for line in content.split("\n"):
                    if "proxy_pass" in line:
                        backend = line.split()[-1].rstrip(";")
                    if "Upgrade" in line:
                        websocket = True
            except Exception:
                pass

            domain = _resoudre_domaine(stem, content, routes)

            if not backend and domain in routes:
                cible = routes[domain]
                if isinstance(cible, (list, tuple)) and len(cible) >= 2:
                    backend = f"{cible[0]}:{cible[1]}"
                else:
                    backend = str(cible)

            is_public = _is_public_fqdn(domain)
            ssl = is_public  # HAProxy terminates TLS for every public vhost
            url = f"https://{domain}" if is_public else None
            tls_mode = "haproxy" if is_public else "off"

            cert_expires = None
            if is_public:
                cert_path = HAPROXY_CERTS_DIR / f"{domain}.pem"
                if cert_path.exists():
                    success, out, _ = run_cmd(
                        ["openssl", "x509", "-in", str(cert_path), "-noout", "-enddate"])
                    if success:
                        cert_expires = out.split("=")[-1].strip()

            # Un vhost peut être joignable SANS être activé côté nginx : le front
            # HAProxy le route alors directement vers son backend. Afficher
            # « Disabled » pour un site qui répond (chess.ganimed.fr) était un
            # mensonge du tableau ; on distingue donc les deux faits et l'état
            # affiché devient « joignable par au moins un chemin ».
            routee = domain in routes
            seen.add(domain)
            vhosts.append({
                "domain": domain,
                "backend": backend,
                "tls_mode": tls_mode,
                "ssl": ssl,
                "websocket": websocket,
                "enabled": nginx_actif or routee,
                "nginx_enabled": nginx_actif,
                "haproxy_routed": routee,
                "cert_expires": cert_expires,
                "url": url,
                "source": "nginx",
                "config_file": str(conf_file),
                "exposure": read_exposure(domain),
                "anti_robots": domain.lower() in anti_robots,
                "module": module_de(domain, content=content),
            })

    # Append HAProxy public vhosts with no nginx config (complete the list).
    for domain, target in routes.items():
        if domain in seen:
            continue
        seen.add(domain)
        try:
            backend = f"{target[0]}:{target[1]}" if isinstance(target, (list, tuple)) else str(target)
        except Exception:
            backend = ""
        vhosts.append({
            "domain": domain,
            "backend": backend,
            "tls_mode": "haproxy",
            "ssl": True,
            "websocket": False,
            "enabled": True,
            "nginx_enabled": False,
            "haproxy_routed": True,
            "cert_expires": None,
            "url": f"https://{domain}",
            "source": "haproxy",
            "config_file": None,
            "exposure": read_exposure(domain),
            "anti_robots": domain.lower() in anti_robots,
            "module": module_de(domain),
        })

    vhosts.sort(key=lambda v: v["domain"])
    return {"vhosts": vhosts, "count": len(vhosts)}


@app.get("/vhost/{domain}", dependencies=[Depends(require_jwt)])
async def get_vhost(domain: str):
    """Get single vhost details"""
    conf_file = NGINX_VHOST_DIR / f"{domain}.conf"
    if not conf_file.exists():
        raise HTTPException(404, "VHost not found")

    enabled = (NGINX_ENABLED_DIR / f"{domain}.conf").exists()

    # Parse config
    backend = ""
    tls_mode = "off"
    websocket = False
    ssl = False
    config_content = ""

    try:
        content = conf_file.read_text()
        config_content = content
        for line in content.split("\n"):
            if "proxy_pass" in line:
                backend = line.split()[-1].rstrip(";")
            if "Upgrade" in line:
                websocket = True
        ssl = "listen 443" in content or "ssl_certificate" in content
        if ssl:
            tls_mode = "acme" if "/etc/acme/" in content else "manual"
    except:
        pass

    # Certificate info
    cert_info = {}
    if ssl:
        cert_path = ACME_DIR / domain / "fullchain.cer"
        if cert_path.exists():
            success, out, _ = run_cmd([
                "openssl", "x509", "-in", str(cert_path), "-noout", "-subject", "-dates", "-issuer"
            ])
            if success:
                for line in out.split("\n"):
                    if "=" in line:
                        key, val = line.split("=", 1)
                        cert_info[key.strip().lower()] = val.strip()

    return {
        "domain": domain,
        "backend": backend,
        "tls_mode": tls_mode,
        "ssl": ssl,
        "websocket": websocket,
        "enabled": enabled,
        "cert_info": cert_info if cert_info else None,
        "config_content": config_content,
        "anti_robots": domain.lower() in lire_anti_robots(),
        "module": module_de(domain),
    }


def generate_vhost_config(domain: str, backend: str, tls_mode: str, websocket: bool,
                           ssl_redirect: bool = True, exposure_include: bool = False,
                           redirect_to: str = "") -> str:
    """Generate nginx vhost configuration.

    When redirect_to is set, the vhost is a pure 301 redirect (no backend proxy,
    no exposure gate) — e.g. www.example.com → https://example.com.
    """
    conf = f"""# VHost for {domain}
# Generated by SecuBox VHost Manager

server {{
    listen 80;
    server_name {domain};
"""

    ssl_active = False
    cert_path = ""
    key_path = ""

    if tls_mode == "acme":
        cert_path = f"{ACME_DIR}/{domain}/fullchain.cer"
        key_path = f"{ACME_DIR}/{domain}/{domain}.key"
        if Path(cert_path).exists() and Path(key_path).exists():
            ssl_active = True
    elif tls_mode == "manual":
        cert_path = f"{DATA_PATH}/ssl/{domain}/fullchain.pem"
        key_path = f"{DATA_PATH}/ssl/{domain}/privkey.pem"
        if Path(cert_path).exists() and Path(key_path).exists():
            ssl_active = True

    if ssl_active and ssl_redirect:
        conf += f"""    location /.well-known/acme-challenge/ {{ root /var/www/acme; }}
    location / {{ return 301 https://$host$request_uri; }}
}}

server {{
    listen 443 ssl http2;
    server_name {domain};
    ssl_certificate {cert_path};
    ssl_certificate_key {key_path};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
"""

    conf += "\n    location / {\n"
    if redirect_to:
        # Pure 301 redirect vhost (no backend). $request_uri preserves path+query.
        conf += f"        return 301 {redirect_to}$request_uri;\n"
    else:
        if exposure_include:
            # Seeded by ensure_snippet() at create time (Fix 3, ref #793) — only emitted
            # when seeding succeeded, so nginx never references a missing include.
            conf += f"        include /etc/nginx/snippets/exposure/{domain}.conf;\n"
        conf += f"        proxy_pass {backend};\n"
        conf += "        proxy_http_version 1.1;\n"
        conf += "        proxy_set_header Host $host;\n"
        conf += "        proxy_set_header X-Real-IP $remote_addr;\n"
        conf += "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        conf += "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        if websocket:
            conf += "        proxy_set_header Upgrade $http_upgrade;\n"
            conf += '        proxy_set_header Connection "upgrade";\n'
        conf += "        proxy_connect_timeout 60s;\n"
        conf += "        proxy_send_timeout 60s;\n"
        conf += "        proxy_read_timeout 60s;\n"
    conf += "    }\n"
    conf += f"    access_log /var/log/nginx/{domain}_access.log;\n"
    conf += f"    error_log /var/log/nginx/{domain}_error.log;\n"
    conf += "}\n"

    return conf


@app.post("/vhost", dependencies=[Depends(require_jwt), Depends(exiger_mot_de_passe_change)])
async def create_vhost(vhost: VHostCreate):
    """Create a new virtual host"""
    NGINX_VHOST_DIR.mkdir(parents=True, exist_ok=True)

    conf_file = NGINX_VHOST_DIR / f"{vhost.domain}.conf"
    if conf_file.exists():
        raise HTTPException(400, "VHost already exists")

    redirect_to = (vhost.redirect_to or "").strip()
    if not redirect_to and not vhost.backend:
        raise HTTPException(400, "backend required unless redirect_to is set")

    # A pure redirect vhost has no proxy/gate → no snippet to seed. Otherwise seed
    # the exposure snippet FIRST; only include it if seeding succeeded — nginx must
    # never reload with an include pointing at a file that may not exist (ref #793
    # Fix 3). A failed seed leaves the vhost ungated but loadable.
    seeded = False
    if not redirect_to:
        seeded = ensure_snippet(vhost.domain)
        if not seeded:
            import logging
            logging.getLogger(__name__).warning(
                "exposure snippet seed failed for %s; vhost created ungated", vhost.domain)

    # Generate config
    conf_content = generate_vhost_config(
        vhost.domain, vhost.backend, vhost.tls_mode,
        vhost.websocket, vhost.ssl_redirect, exposure_include=seeded,
        redirect_to=redirect_to
    )
    conf_file.write_text(conf_content)

    # Enable vhost
    enabled_link = NGINX_ENABLED_DIR / f"{vhost.domain}.conf"
    if not enabled_link.exists():
        enabled_link.symlink_to(conf_file)

    return {"success": True, "message": f"VHost {vhost.domain} created", "reload_required": True}


@app.put("/vhost/{domain}", dependencies=[Depends(require_jwt)])
async def update_vhost(domain: str, update: VHostUpdate):
    """Update an existing virtual host"""
    conf_file = NGINX_VHOST_DIR / f"{domain}.conf"
    if not conf_file.exists():
        raise HTTPException(404, "VHost not found")

    # Get current config
    current = await get_vhost(domain)

    backend = update.backend or current["backend"]
    tls_mode = update.tls_mode or current["tls_mode"]
    websocket = update.websocket if update.websocket is not None else current["websocket"]

    # Re-seed (idempotent, never overwrites an existing snippet) and re-wire the
    # exposure include exactly like create_vhost — otherwise regenerating the
    # config here would silently drop the include line for a previously-gated
    # vhost while the on-disk snippet still restricts it (ref #793 Fix B).
    seeded = ensure_snippet(domain)

    # Regenerate config
    conf_content = generate_vhost_config(domain, backend, tls_mode, websocket,
                                          exposure_include=seeded)
    conf_file.write_text(conf_content)

    # Handle enable/disable
    enabled_link = NGINX_ENABLED_DIR / f"{domain}.conf"
    if update.enabled is not None:
        if update.enabled and not enabled_link.exists():
            enabled_link.symlink_to(conf_file)
        elif not update.enabled and enabled_link.exists():
            enabled_link.unlink()

    return {"success": True, "message": f"VHost {domain} updated", "reload_required": True}


class AntiRobotsUpdate(BaseModel):
    enabled: bool


@app.post("/vhost/{domain}/anti-robots", dependencies=[Depends(require_jwt)])
async def set_anti_robots(domain: str, req: AntiRobotsUpdate):
    """Coche ou décoche « refuser les robots » pour ce vhost (#1216).

    Point d'entrée DÉDIÉ, et non un champ de PUT /vhost/{domain} : ce dernier
    régénère la configuration nginx, alors que la majorité des vhosts visés
    (gitea en tête) sont servis par HAProxy et n'ont aucun fichier nginx. Un
    champ dans le PUT aurait donc échoué précisément là où la case est utile.

    L'écriture est déléguée à wafctl, qui valide le nom d'hôte, écrit
    atomiquement et recharge le WAF ; sans ce rechargement la case cocherait
    sans rien changer.
    """
    ok, message = basculer_anti_robots(domain, req.enabled)
    if not ok:
        raise HTTPException(500, f"anti-robots: {message}")
    return {
        "domain": domain,
        "anti_robots": req.enabled,
        "message": message or ("robots refusés" if req.enabled else "robots acceptés"),
    }


@app.delete("/vhost/{domain}", dependencies=[Depends(require_jwt)])
async def delete_vhost(domain: str):
    """Delete a virtual host"""
    conf_file = NGINX_VHOST_DIR / f"{domain}.conf"
    enabled_link = NGINX_ENABLED_DIR / f"{domain}.conf"

    if enabled_link.exists():
        enabled_link.unlink()
    if conf_file.exists():
        conf_file.unlink()

    return {"success": True, "message": f"VHost {domain} deleted", "reload_required": True}


# =============================================================================
# CERTIFICATES
# =============================================================================

@app.get("/certificates", dependencies=[Depends(require_lecture)])
async def list_certificates():
    """List all certificates from the combined HAProxy PEM store (the real cert
    source, same as the certs module). Parsing shells out to openssl once per
    PEM — dozens of blocking subprocesses — so it runs OFF the event loop and is
    cached; otherwise it would freeze the shared aggregator loop (board-wide)."""
    now = time.time()
    if _CERT_CACHE["data"] is not None and now - _CERT_CACHE["ts"] < 60:
        certs = _CERT_CACHE["data"]
    else:
        certs = await asyncio.to_thread(_read_pem_certs)
        _CERT_CACHE.update(ts=now, data=certs)
    return {"certificates": certs, "count": len(certs)}


_CERT_CACHE: dict = {"ts": 0.0, "data": None}


def _read_pem_certs() -> list:
    """Blocking: parse every PEM in the store IN-PROCESS via cryptography (no
    per-cert subprocess — dozens of openssl spawns would exhaust the box). Run
    via to_thread + cached by the caller."""
    certs = []
    if not CERTS_PEM_DIR.exists():
        return certs
    try:
        from cryptography import x509
    except Exception:
        x509 = None
    for cert_file in sorted(CERTS_PEM_DIR.glob("*.pem")):
        stem = cert_file.stem
        # _wildcard_.example.com.pem  ->  *.example.com
        domain = (f"*.{stem[len('_wildcard_.'):]}"
                  if stem.startswith("_wildcard_.") else stem)
        expires = ""
        issuer = ""
        try:
            data = cert_file.read_bytes()
            leaf = None
            if x509 is not None:
                # combined PEM = key + leaf + chain; take the first certificate.
                if hasattr(x509, "load_pem_x509_certificates"):
                    parsed = x509.load_pem_x509_certificates(data)
                    leaf = parsed[0] if parsed else None
                else:
                    leaf = x509.load_pem_x509_certificate(data)
            if leaf is not None:
                dt = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after
                # match the OpenSSL notAfter format the webui's new Date() parses
                expires = dt.strftime("%b %e %H:%M:%S %Y GMT").replace("  ", " ")
                try:
                    issuer = leaf.issuer.rfc4514_string()
                except Exception:
                    issuer = ""
        except Exception:
            pass
        certs.append({
            "domain": domain,
            "expires": expires,
            "issuer": issuer,
            "cert_file": str(cert_file),
        })
    return certs


class CertRequest(BaseModel):
    domain: str
    email: str


@app.post("/certificate/issue", dependencies=[Depends(require_jwt), Depends(exiger_mot_de_passe_change)])
async def request_certificate(req: CertRequest, background_tasks: BackgroundTasks):
    """Request a Let's Encrypt certificate"""
    if not acme_available():
        raise HTTPException(400, "acme.sh not installed")

    def do_request():
        subprocess.run([
            "acme.sh", "--issue", "-d", req.domain,
            "--webroot", "/var/www/acme", "--accountemail", req.email
        ], stdout=open("/var/log/vhost-cert.log", "w"), stderr=subprocess.STDOUT)

    background_tasks.add_task(do_request)
    return {"success": True, "message": f"Certificate request started for {req.domain}"}


# =============================================================================
# SERVICE CONTROL
# =============================================================================

@app.post("/reload", dependencies=[Depends(require_jwt)])
async def reload_nginx():
    """Reload nginx configuration"""
    # Test config first
    success, _, err = run_cmd(["nginx", "-t"])
    if not success:
        raise HTTPException(400, f"Invalid config: {err}")

    success, _, err = run_cmd(["systemctl", "reload", "nginx"])
    if success:
        return {"success": True, "message": "Nginx reloaded"}
    raise HTTPException(500, f"Reload failed: {err}")


@app.post("/test", dependencies=[Depends(require_jwt)])
async def test_config():
    """Test nginx configuration"""
    success, out, err = run_cmd(["nginx", "-t"])
    return {
        "valid": success,
        "message": "Configuration is valid" if success else f"Invalid: {err}"
    }


# =============================================================================
# MIGRATION
# =============================================================================

class MigrateRequest(BaseModel):
    source: str = "192.168.255.1"


@app.post("/migrate", dependencies=[Depends(require_jwt)])
async def migrate(req: MigrateRequest, background_tasks: BackgroundTasks):
    """Migrate VHosts from OpenWrt source"""
    def do_migrate():
        subprocess.run(["/usr/sbin/vhostctl", "migrate", req.source],
                      stdout=open("/var/log/vhost-migrate.log", "w"),
                      stderr=subprocess.STDOUT)

    background_tasks.add_task(do_migrate)
    return {"success": True, "message": f"Migration from {req.source} started"}


# =============================================================================
# LOGS
# =============================================================================

@app.get("/logs/{domain}", dependencies=[Depends(require_jwt)])
async def get_access_logs(domain: str, lines: int = 100):
    """Get access logs for a domain"""
    log_file = Path(f"/var/log/nginx/{domain}_access.log")
    logs = []

    if log_file.exists():
        success, out, _ = run_cmd(["tail", f"-n{lines}", str(log_file)])
        if success:
            logs = out.split("\n")

    return {"domain": domain, "logs": logs}
