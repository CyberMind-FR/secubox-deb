#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox Users API v1.3.0 — Unified Identity Management with RBAC
Roles, Permissions, Access Control Lists, and Active Sessions
"""
import logging
import subprocess
import json
import os
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, validator
from typing import Optional, List, Dict, Any

import sys
# En QUEUE, jamais en tête : devant /usr/local, le websockets 10.4 de Debian
# masquait celui qu'attend uvicorn ≥ 0.54 → service en boucle (#1796).
if "/usr/lib/python3/dist-packages" not in sys.path:
    sys.path.append("/usr/lib/python3/dist-packages")
try:
    from secubox_core.auth import require_jwt, require_session, est_admin_reel
    from secubox_core.config import get_config
except ImportError:
    def est_admin_reel(_payload):
        return False
    async def require_jwt():
        return {"sub": "admin"}
    require_session = require_jwt
    def get_config(name):
        return {}

from . import engine as _engine_mod
from . import comptes_services as _cs
from . import notifications as _notif
from .redact import redact_user

app = FastAPI(
    title="SecuBox Users API",
    description="Unified Identity Management with RBAC",
    version="1.3.0",
    docs_url="/docs",
    redoc_url=None
)

config = get_config("users") if callable(get_config) else {}
USERSCTL = "/usr/sbin/usersctl"
USERS_FILE = os.environ.get("USERS_FILE", "/etc/secubox/users.json")
ROLES_FILE = os.environ.get("ROLES_FILE", "/etc/secubox/roles.json")
SERVICES = ["nextcloud", "gitea", "email", "matrix", "jellyfin", "peertube", "jabber"]
SESSIONS_FILE = os.environ.get("SECUBOX_AUTH_SESSIONS", "/var/lib/secubox/auth/sessions.json")

# Single engine instance — all mutations go through here
_engine = _engine_mod.Engine(users_path=Path(USERS_FILE))


def _refus_moteur(exc: Exception, statut: int) -> HTTPException:
    """Registre occupé : 503 partout, jamais un 400 ou un 404 trompeur."""
    if isinstance(exc, _engine_mod.EngineBusy):
        return HTTPException(status_code=503, detail=str(exc), headers={"Retry-After": "5"})
    return HTTPException(status_code=statut, detail=str(exc))


@app.exception_handler(_engine_mod.EngineBusy)
def _moteur_occupe(_request, exc):
    from fastapi.responses import JSONResponse
    return JSONResponse({"detail": str(exc)}, status_code=503, headers={"Retry-After": "5"})

# ══════════════════════════════════════════════════════════════════
# Default Permissions & Roles
# ══════════════════════════════════════════════════════════════════

# Available permissions in the system
PERMISSIONS = {
    # User management
    "users.view": "View user list",
    "users.create": "Create new users",
    "users.edit": "Edit existing users",
    "users.delete": "Delete users",
    "users.password": "Reset user passwords",
    # Role management
    "roles.view": "View roles",
    "roles.create": "Create roles",
    "roles.edit": "Edit roles",
    "roles.delete": "Delete roles",
    "roles.assign": "Assign roles to users",
    # Group management
    "groups.view": "View groups",
    "groups.create": "Create groups",
    "groups.edit": "Edit groups",
    "groups.delete": "Delete groups",
    "groups.members": "Manage group members",
    # Service access
    "services.view": "View services status",
    "services.manage": "Manage service access",
    "services.provision": "Provision users to services",
    # System
    "system.view": "View system status",
    "system.config": "Modify system configuration",
    "system.audit": "View audit logs",
    "system.export": "Export data",
    "system.import": "Import data",
    # Module-specific
    "dashboard.view": "Access dashboard",
    "security.view": "View security modules",
    "security.manage": "Manage security settings",
    "network.view": "View network modules",
    "network.manage": "Manage network settings",
}

# Default roles
DEFAULT_ROLES = [
    {
        "id": "admin",
        "name": "Administrator",
        "description": "Full system access",
        "permissions": list(PERMISSIONS.keys()),
        "builtin": True,
        "color": "#ff4466"
    },
    {
        "id": "operator",
        "name": "Operator",
        "description": "Manage users and services",
        "permissions": [
            "users.view", "users.create", "users.edit", "users.password",
            "groups.view", "groups.members",
            "services.view", "services.manage",
            "system.view", "dashboard.view",
            "security.view", "network.view"
        ],
        "builtin": True,
        "color": "#ffaa33"
    },
    {
        "id": "user",
        "name": "User",
        "description": "Basic user access",
        "permissions": [
            "dashboard.view", "services.view", "system.view"
        ],
        "builtin": True,
        "color": "#33ff66"
    },
    {
        "id": "guest",
        "name": "Guest",
        "description": "Read-only access",
        "permissions": ["dashboard.view"],
        "builtin": True,
        "color": "#888888"
    }
]

# ══════════════════════════════════════════════════════════════════
# Models
# ══════════════════════════════════════════════════════════════════

class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    services: List[str] = []
    #: CRÉATION FORCÉE (#1375) : vide, la liste `services_par_defaut` de
    #: /etc/secubox/users.toml s'applique. `forcer=False` n'ouvre aucun service.
    forcer: bool = True
    #: Adresse EXTERNE, facultative, où envoyer un mot de passe réinitialisé.
    email_recuperation: Optional[str] = None
    #: « Doit changer le mot de passe à la prochaine connexion » (#4533). Levé par défaut : le mot de passe vient d'un
    #: administrateur, la personne choisit le sien. Toujours levé si aucun mot de passe n'est donné.
    doit_changer: bool = True
    #: Notifications (#4548), voir `notifications.py` : défauts sûrs, rien n'est envoyé sans choix explicite.
    alertes_mail: bool = False
    alertes_categories: List[str] = []
    avis_connexion: List[str] = []

    @validator('username')
    def validate_username(cls, v):
        if not v or len(v) < 3:
            raise ValueError('Username must be at least 3 characters')
        v = v.lower()
        if not _engine_mod.USERNAME_RE.match(v):
            raise ValueError('Username: lettres, chiffres, _ - et . (ni en tête ni doublé)')
        return v

class UserUpdate(BaseModel):
    email: Optional[str] = None
    enabled: Optional[bool] = None
    services: Optional[List[str]] = None
    email_recuperation: Optional[str] = None
    #: Lever ou baisser « doit changer le mot de passe à la prochaine connexion » (#4533). None : inchangé.
    doit_changer: Optional[bool] = None
    #: Geste EXPLICITE (#4533), distinct du champ « nouveau mot de passe » vide (= inchangé) : retirer le mot de passe.
    #: Le compte ne se connecte plus jusqu'à ce qu'un administrateur lui en pose un. Booléen strict.
    effacer_mdp: bool = False
    #: Notifications (#4548) ; None = inchangé. `alertes_categories` vide = toutes les catégories.
    alertes_mail: Optional[bool] = None
    alertes_categories: Optional[List[str]] = None
    avis_connexion: Optional[List[str]] = None

class PasswordChange(BaseModel):
    password: str
    #: Posé par un administrateur sur le compte d'un autre : « à changer » par défaut (#4533). Ignoré pour son propre
    #: compte (on vient de le choisir).
    doit_changer: Optional[bool] = None

class GroupCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    permissions: List[str] = []

class RoleCreate(BaseModel):
    id: str
    name: str
    description: Optional[str] = ""
    permissions: List[str] = []
    color: Optional[str] = "#33ff66"

class RoleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None
    color: Optional[str] = None

class UserRoleAssign(BaseModel):
    roles: List[str]

class ACLEntry(BaseModel):
    resource: str
    permissions: List[str]

# ══════════════════════════════════════════════════════════════════
# Status Cache — Double-buffer pre-cache for instant responses
# ══════════════════════════════════════════════════════════════════
import asyncio
import time
import threading
from pathlib import Path
from secubox_core.auth import require_lecture

CACHE_DIR = Path("/var/cache/secubox/users")
STATUS_CACHE_FILE = CACHE_DIR / "status.json"
_status_cache: Dict[str, Any] = {}
_status_cache_lock = threading.Lock()
_cache_refresh_task = None


def _compute_status_sync() -> Dict[str, Any]:
    """Compute users status (synchronous, for background refresh)."""
    try:
        result = subprocess.run(
            [USERSCTL, "status", "--json"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            data = json.loads(result.stdout)
            data["cached_at"] = time.time()
            return data
    except Exception:
        pass

    # Fallback: basic status from files
    users = {}
    if os.path.exists(USERS_FILE):
        try:
            users = json.loads(Path(USERS_FILE).read_text())
        except Exception:
            pass

    return {
        "user_count": len(users.get("users", [])),
        "service_count": len(SERVICES),
        "cached_at": time.time(),
    }


def _refresh_status_cache():
    """Refresh status cache (called from background task)."""
    global _status_cache
    try:
        status_data = _compute_status_sync()
        with _status_cache_lock:
            _status_cache = status_data
        # Persist to file
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            STATUS_CACHE_FILE.write_text(json.dumps(status_data))
        except Exception:
            pass
    except Exception:
        pass


def _load_status_cache():
    """Load status cache from file for fast startup."""
    global _status_cache
    if STATUS_CACHE_FILE.exists():
        try:
            _status_cache = json.loads(STATUS_CACHE_FILE.read_text())
        except Exception:
            pass


async def _periodic_status_refresh():
    """Refresh status cache every 60 seconds."""
    while True:
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, _refresh_status_cache)
        except Exception:
            pass
        await asyncio.sleep(60)


@app.on_event("startup")
async def startup_event():
    """Start background cache refresh."""
    global _cache_refresh_task
    _load_status_cache()
    _cache_refresh_task = asyncio.create_task(_periodic_status_refresh())


@app.on_event("shutdown")
async def shutdown_event():
    """Stop background cache refresh."""
    global _cache_refresh_task
    if _cache_refresh_task:
        _cache_refresh_task.cancel()


# ══════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════

def run_usersctl(*args, parse_json=False):
    """Run usersctl command."""
    cmd = [USERSCTL] + list(args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if parse_json and result.returncode == 0:
            return json.loads(result.stdout)
        return {
            "success": result.returncode == 0,
            "output": result.stdout,
            "error": result.stderr if result.returncode != 0 else None
        }
    except json.JSONDecodeError:
        return {"success": True, "output": result.stdout}
    except Exception as e:
        return {"success": False, "error": str(e)}

def load_users() -> dict:
    """Load users via engine (read-only helper for query endpoints)."""
    return _engine._load()

def save_users(data: dict):
    """Atomic save via engine. Mutations should use _engine.* methods directly."""
    _engine._save(data)

# #2903 : ces services sont des CONTENEURS LXC, pas des unites secubox-<nom>. L'etat vient du cgroup du
# conteneur (existe seulement s'il tourne, lisible sans privilege), le reveil du cycle de vie du module.
CGROUP_DIR = Path("/sys/fs/cgroup")
MODULES_DIR = Path("/etc/secubox/modules.d")
CONTENEUR_DE = {"nextcloud": "nextcloud", "gitea": "gitea", "email": "mail", "matrix": "matrix",
                "jellyfin": "jellyfin", "peertube": "peertube"}


def etat_service(name: str) -> str:
    """« en marche », « en veille » (arrete mais reveille a la demande) ou « arrêté »."""
    ctn = CONTENEUR_DE.get(name)
    if ctn is None:                                  # pas un conteneur : l'unite systemd fait foi
        return "en marche" if check_service(name) else "arrêté"
    if (CGROUP_DIR / f"lxc.payload.{ctn}").exists():
        return "en marche"
    try:
        import tomllib
        cycle = tomllib.loads((MODULES_DIR / f"{ctn}.toml").read_text(encoding="utf-8")).get("lifecycle")
    except Exception:  # noqa: BLE001 — fichier absent ou illisible : pas de reveil promis
        cycle = None
    return "en veille" if cycle == "on-demand" else "arrêté"


def check_service(name: str) -> bool:
    """Check if a service is running."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", f"secubox-{name}"],
            capture_output=True, text=True
        )
        return result.stdout.strip() == "active"
    except:
        return False

def get_service_ctl(name: str) -> Optional[str]:
    """Get service controller path."""
    ctl = f"/usr/sbin/{name}ctl"
    return ctl if os.path.exists(ctl) else None

def load_roles() -> List[dict]:
    """Load roles from JSON file or return defaults."""
    if os.path.exists(ROLES_FILE):
        try:
            with open(ROLES_FILE) as f:
                data = json.load(f)
                return data.get("roles", DEFAULT_ROLES)
        except:
            pass
    return DEFAULT_ROLES.copy()

def save_roles(roles: List[dict]):
    """Save roles to JSON file."""
    os.makedirs(os.path.dirname(ROLES_FILE), exist_ok=True)
    with open(ROLES_FILE, "w") as f:
        json.dump({"roles": roles, "permissions": PERMISSIONS}, f, indent=2)

def get_user_permissions(username: str) -> List[str]:
    """Get all permissions for a user based on their roles."""
    data = load_users()
    roles = load_roles()
    role_map = {r["id"]: r for r in roles}

    for user in data.get("users", []):
        if user.get("username") == username:
            # LE RÔLE EST AU SINGULIER dans users.json v2 (`role: "admin"`).
            # Ne lire que `roles` (liste) rangeait tout administrateur en
            # `user` — sans users.view ni users.edit (#1377).
            user_roles = list(user.get("roles") or [])
            if user.get("role"):
                user_roles.append(user["role"])
            if not user_roles:
                user_roles = ["user"]
            all_perms = set()
            for role_id in user_roles:
                if role_id in role_map:
                    all_perms.update(role_map[role_id].get("permissions", []))
            return list(all_perms)
    # UN APPAREIL ADMIS (sbx-…) n'est pas dans users.json : son profil vit dans
    # le registre des appareils. Mais un appareil N'ADMINISTRE JAMAIS (#1581,
    # #1811) : profil `admin` ou non, il reçoit au plus les permissions `user`.
    try:
        from secubox_core import appareils
        if appareils.get(username):
            role = appareils.profil_de(username)
            if role not in ("guest", "user"):
                role = "user"
            if role in role_map:
                return list(role_map[role].get("permissions", []))
    except Exception:
        pass
    return []


def _est_admin(username: str) -> bool:
    """Compte de users.json, actif, de rôle administrateur — jamais un appareil."""
    for user in load_users().get("users", []):
        if user.get("username") == username:
            if user.get("enabled") is False:
                return False
            return user.get("role") == "admin" or "admin" in (user.get("roles") or [])
    return False


#: Permissions qui MODIFIENT un compte : agir ainsi sur un administrateur est
#: réservé à un administrateur (#1811) — un opérateur posait le mot de passe ou
#: retirait le second facteur d'un compte d'administration.
_MUTANTES = {"users.edit", "users.password", "users.delete", "roles.assign",
             "services.provision", "services.manage"}

def user_has_permission(username: str, permission: str) -> bool:
    """Check if user has a specific permission."""
    perms = get_user_permissions(username)
    return permission in perms or "admin" in perms


def require_permission(permission: str, allow_self_for_param: str = ""):
    """FastAPI dependency factory: requires the JWT subject to have `permission`,
    OR — if `allow_self_for_param` is set — the URL path param of that name
    to equal the JWT subject (`sub`)."""
    # Session seulement : ce contrôle tranche LUI-MÊME (permission, ou le
    # compte lui-même pour son propre mot de passe) — sinon un opérateur ne
    # pourrait plus changer le sien (#1581).
    async def _check(
        request: Request,
        creds=Depends(require_session),
    ):
        # creds is the decoded JWT payload (dict with 'sub' etc.)
        subject = creds.get("sub", "") if isinstance(creds, dict) else "admin"
        if allow_self_for_param:
            # FastAPI provides path params via request.path_params
            target = request.path_params.get(allow_self_for_param, "")
            if target and target == subject:
                return creds
        if user_has_permission(subject, permission):
            cible = request.path_params.get("username", "")
            if (permission in _MUTANTES and cible and cible != subject
                    and _est_admin(cible) and not _est_admin(subject)):
                raise HTTPException(status_code=403,
                                    detail="Seul un administrateur agit sur un compte d'administrateur")
            return creds
        raise HTTPException(status_code=403, detail=f"Permission requise : {permission}")
    return _check


# ══════════════════════════════════════════════════════════════════
# Public Endpoints
# ══════════════════════════════════════════════════════════════════

@app.get("/status", dependencies=[Depends(require_lecture)])
async def get_status():
    """Get users system status. Returns cached data instantly."""
    # Return from cache (instant)
    if _status_cache:
        return _status_cache

    # Fallback: file cache
    if STATUS_CACHE_FILE.exists():
        try:
            return json.loads(STATUS_CACHE_FILE.read_text())
        except Exception:
            pass

    # Last resort: compute (first request only)
    return _compute_status_sync()

@app.get("/services", dependencies=[Depends(require_lecture)])
async def list_services():
    """List available services and their status."""
    service_status = {}
    for svc in SERVICES:
        ctl = get_service_ctl(svc)
        etat = etat_service(svc)
        service_status[svc] = {
            "running": etat == "en marche",
            "etat": etat,
            "ctl_available": ctl is not None,
            "icon": {
                "nextcloud": "cloud",
                "gitea": "git-branch",
                "email": "mail",
                "matrix": "message-square",
                "jellyfin": "film",
                "peertube": "video",
                "jabber": "message-circle"
            }.get(svc, "box")
        }
    return {"services": service_status}

@app.get("/components", dependencies=[Depends(require_lecture)])
async def get_components():
    """Get components status."""
    return run_usersctl("components", parse_json=True)

@app.get("/access", dependencies=[Depends(require_lecture)])
async def get_access():
    """Get access information."""
    return run_usersctl("access", parse_json=True)

# ══════════════════════════════════════════════════════════════════
# Protected User Endpoints
# ══════════════════════════════════════════════════════════════════

@app.get("/users", dependencies=[Depends(require_permission("users.view"))])
async def list_users():
    """List all users."""
    data = load_users()
    # EXPURGÉ (#1409) : jamais de haché, de secret TOTP ni de code de secours.
    return {
        "users": [redact_user(u) for u in data.get("users", [])],
        "total": len(data.get("users", []))
    }

@app.get("/user/{username}", dependencies=[Depends(require_permission("users.view", allow_self_for_param="username"))])
async def get_user(username: str):
    """Get user details."""
    data = load_users()
    for user in data.get("users", []):
        if user.get("username") == username:
            # Add service status
            user["service_status"] = {}
            for svc in user.get("services", []):
                user["service_status"][svc] = check_service(svc)
            return redact_user(user)
    raise HTTPException(status_code=404, detail="User not found")

@app.post("/user", dependencies=[Depends(require_permission("users.create"))])
def create_user(user: UserCreate):
    """Create a new user and provision to services."""
    # Delegate identity creation to engine.
    # The legacy API role "user" maps to engine role "viewer" (least privilege).
    engine_role = "viewer"
    try:    # refus AVANT toute création : un canal inconnu ou sans adresse ne laisse pas un compte à moitié réglé
        _notif.appliquer({"email": user.email}, alertes_mail=user.alertes_mail,
                         alertes_categories=user.alertes_categories, avis_connexion=user.avis_connexion)
    except _notif.NotificationsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    try:
        new_user = _engine.create_user(
            user.username,
            email=user.email,
            role=engine_role,
            # Le mot de passe saisi vaut pour SecuBox (#3708) : sans empreinte, le compte ne s'ouvrait que par la première
            # configuration, fermée dès qu'un administrateur est configuré. À changer à la première connexion.
            password=user.password or None,
            must_change=user.doit_changer,
        )
    except ValueError as exc:                       # EngineError, PolicyError
        raise _refus_moteur(exc, 400) from None

    # COMPTES DANS LES SERVICES (#1375), par le helper root. Avant : des `ctl`
    # appelés en processus, sans sudo — donc en échec — avec des sous-commandes
    # qui n'existaient pas (`user-add`).
    voulus = [x for x in user.services if x in _cs.GERES]
    if not voulus and user.forcer:
        voulus = _cs.conf()["services_par_defaut"]
    rec = _engine.get_user(user.username) or new_user
    rec = dict(rec, email=user.email)
    provision_results = {}
    for svc in voulus:
        try:
            _cs.agit(rec, svc, "creer", password=user.password)
            provision_results[svc] = True
        except _cs.ActionRefusee as e:
            provision_results[svc] = e.detail

    with _engine.verrou():
        doc = _engine._load()
        for u in doc.get("users", []):
            if u.get("username") == user.username:
                u["services"] = [x for x in voulus if provision_results.get(x) is True]
                u["provision_results"] = provision_results
                if user.email_recuperation:
                    u["email_recuperation"] = user.email_recuperation.strip()
                _notif.appliquer(u, alertes_mail=user.alertes_mail, alertes_categories=user.alertes_categories,
                                 avis_connexion=user.avis_connexion)
                break
        _engine._save(doc)
    new_user = _engine.get_user(user.username) or new_user
    _auditer_compte("compte_cree", user.username, doit_changer=bool(new_user.get("must_change_password")))

    # Expurgé : l'enregistrement brut porte l'empreinte et le secret TOTP (#1753).
    return {"success": True, "user": redact_user(new_user), "provision_results": provision_results}

def _sujet(creds) -> Optional[str]:
    return creds.get("sub") if isinstance(creds, dict) else None


def _auditer_compte(evenement: str, compte: str, **champs) -> None:
    """Une ligne dans /var/log/secubox/audit.log (#4533) pour un geste déjà fait : un journal indisponible ne défait
    pas le geste, il est signalé au journal du service."""
    try:
        _engine_mod._comptes_admin().auditer(evenement, compte=compte, **champs)
    except OSError as exc:
        logging.getLogger("secubox.users").warning("audit.log non écrit (%s) : %s %s", exc.__class__.__name__,
                                                   evenement, compte)


def _regler_notifications(username: str, update: "UserUpdate", par: Optional[str]) -> None:
    """Alertes par courriel et avis de connexion (#4548) : l'adresse prise en compte est celle de la demande si elle en
    donne une, sinon celle du compte. Audité (avant/après, jamais l'adresse) une fois écrit."""
    with _engine.verrou():
        doc = _engine._load()
        u = _engine._find(doc, username)
        if not u:
            raise HTTPException(status_code=404, detail="User not found")
        vu = dict(u, email=update.email if update.email is not None else u.get("email"))
        try:
            modif = _notif.appliquer(vu, alertes_mail=update.alertes_mail, alertes_categories=update.alertes_categories,
                                     avis_connexion=update.avis_connexion)
        except _notif.NotificationsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        for k in modif:
            u[k] = vu[k]
        if modif:
            _engine._save(doc)
    if modif:
        _auditer_compte("notifications_reglees", username, par=par,
                        modifications={k: {"avant": a, "apres": b} for k, (a, b) in modif.items()})


@app.get("/notifications/catalogue", dependencies=[Depends(require_lecture)])
def catalogue_notifications():
    """Catégories d'alerte (vide = « toutes ») et canaux d'avis de connexion, avec ce qui est réellement émis."""
    return _notif.catalogue()


@app.put("/user/{username}", dependencies=[Depends(require_permission("users.edit"))])
def update_user(username: str, update: UserUpdate, creds=Depends(require_session)):
    """Update user."""
    par = _sujet(creds)
    notifs = (update.alertes_mail, update.alertes_categories, update.avis_connexion)
    if any(v is not None for v in notifs):
        # Validé et écrit AVANT le reste : un refus ne laisse aucun autre changement à moitié appliqué.
        _regler_notifications(username, update, par)
    if update.effacer_mdp is True:
        try:
            _engine.effacer_mot_de_passe(username, par=par)
        except _engine_mod.EngineError as exc:
            raise _refus_moteur(exc, 400) from None
    elif update.doit_changer is not None:
        try:
            _engine.regler_doit_changer(username, update.doit_changer, par=par)
        except _engine_mod.EngineError as exc:
            raise _refus_moteur(exc, 400) from None
    # For the enabled flag, delegate to engine to get session revocation + audit
    if update.enabled is not None:
        try:
            if update.enabled:
                _engine.enable_user(username)
            else:
                _engine.disable_user(username)
        except _engine_mod.EngineError as exc:
            raise _refus_moteur(exc, 404) from None

    # For email and services, update via engine's atomic I/O
    if update.email is not None or update.services is not None or update.email_recuperation is not None:
        with _engine.verrou():
            doc = _engine._load()
            found = False
            for user in doc.get("users", []):
                if user.get("username") == username:
                    found = True
                    if update.email is not None:
                        user["email"] = update.email
                    if update.email_recuperation is not None:
                        user["email_recuperation"] = update.email_recuperation.strip()
                    if update.services is not None:
                        user["services"] = update.services
                        user["updated"] = datetime.now().isoformat()
                    break
            if not found:
                raise HTTPException(status_code=404, detail="User not found")
            _engine._save(doc)

    user_record = _engine.get_user(username)
    if not user_record:
        raise HTTPException(status_code=404, detail="User not found")
    # Expurgé (#1753) : un porteur de `users.edit` recevait l'empreinte argon2
    # et le SECRET TOTP du compte visé — y compris ceux de l'admin.
    return {"success": True, "user": redact_user(user_record)}


@app.post("/user/{username}/disable", dependencies=[Depends(require_permission("users.edit"))])
def disable_user(username: str):
    """Disable user and revoke their sessions."""
    try:
        revoked = _engine.disable_user(username)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 404) from None
    return {"ok": True, "revoked_sessions": revoked}


@app.post("/user/{username}/enable", dependencies=[Depends(require_permission("users.edit"))])
def enable_user(username: str):
    """Re-enable a previously disabled user."""
    try:
        _engine.enable_user(username)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 404) from None
    return {"ok": True}

@app.delete("/user/{username}", dependencies=[Depends(require_permission("users.delete"))])
def delete_user(username: str):
    """Delete user and deprovision from services."""
    # Read services before deleting (engine will remove the record)
    user_record = _engine.get_user(username)
    if not user_record:
        raise HTTPException(status_code=404, detail="User not found")

    # Retirer ses comptes des services (#1375), par le helper root.
    deprovision_results = {}
    for svc in user_record.get("services", []):
        if svc not in _cs.GERES:
            continue
        try:
            _cs.agit(user_record, svc, "retirer")
            deprovision_results[svc] = True
        except _cs.ActionRefusee as e:
            deprovision_results[svc] = e.detail

    # Delegate deletion to engine
    try:
        _engine.delete_user(username)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 404) from None

    return {"success": True, "deprovision_results": deprovision_results}

@app.post("/user/{username}/sync", dependencies=[Depends(require_permission("services.provision"))])
async def sync_user(username: str):
    """Sync user to all their services."""
    data = load_users()
    for user in data.get("users", []):
        if user.get("username") == username:
            results = {}
            for svc in user.get("services", []):
                results[svc] = check_service(svc)
            return {"success": True, "sync_results": results}
    raise HTTPException(status_code=404, detail="User not found")

@app.post("/user/{username}/password", dependencies=[Depends(require_permission("users.password", allow_self_for_param="username"))])
def change_password(username: str, pwd: PasswordChange, creds=Depends(require_session)):
    """Change user password (admin path — caller holds users.password permission).
    Sets the internal password hash via engine and propagates to external services.
    #4533 : posé par un administrateur sur le compte d'un AUTRE, il est « à changer » à la prochaine connexion (sauf
    `doit_changer: false` explicite) ; choisi par la personne pour elle-même, jamais."""
    user_record = _engine.get_user(username)
    if not user_record:
        raise HTTPException(status_code=404, detail="User not found")
    par = _sujet(creds)
    soi = bool(par) and par == username
    a_changer = False if soi else pwd.doit_changer is not False
    if not pwd.password:
        raise HTTPException(status_code=400, detail="Mot de passe vide : jamais un mot de passe. Pour retirer le mot de "
                                                    "passe d'un compte, le geste « effacer le mot de passe ».")

    # Delegate hash storage to engine
    try:
        _engine.set_password(username, pwd.password, must_change=a_changer)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 400) from None
    _auditer_compte("mot_de_passe_pose", username, par=par, doit_changer=a_changer)
    if a_changer:
        _engine.revoke_sessions(username)

    # Même mot de passe dans ses services (#1375), par le helper root.
    results = {}
    for svc in user_record.get("services", []):
        if svc not in _cs.GERES:
            continue
        try:
            _cs.agit(user_record, svc, "reinitialiser", password=pwd.password)
            results[svc] = True
        except _cs.ActionRefusee as e:
            results[svc] = e.detail
    return {"success": True, "password_results": results}


# ══════════════════════════════════════════════════════════════════
# Comptes dans les services modulaires (#1375)
# ══════════════════════════════════════════════════════════════════

_CODE_HTTP = {2: 400, 3: 409, 4: 503}


class ActionService(BaseModel):
    #: Envoyer le mot de passe provisoire à l'adresse de récupération.
    envoyer: bool = False


def _utilisateur(username: str) -> dict:
    u = _engine.get_user(username)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return u


def _note_services(username: str, svc: str, present: bool) -> None:
    with _engine.verrou():
        doc = _engine._load()
        for u in doc.get("users", []):
            if u.get("username") == username:
                l = [x for x in u.get("services", []) if x != svc]
                if present:
                    l.append(svc)
                u["services"] = l
                u["updated"] = datetime.now().isoformat()
                break
        _engine._save(doc)


def _envoi(u: dict, quoi: str, pw: str, envoyer: bool) -> dict:
    if not envoyer:
        return {}
    dest = u.get("email_recuperation") or ""
    if not dest:
        return {"envoi": "aucune adresse de récupération"}
    ok, err = _cs.envoie(dest, *_cs.message_mot_de_passe(u, quoi, pw))
    return {"envoye_a": dest} if ok else {"envoi": "échec : " + err}


@app.get("/user/{username}/services", dependencies=[Depends(require_permission("users.view"))])
def services_de(username: str, rafraichir: bool = False):
    """État MESURÉ du compte de l'utilisateur dans chaque service géré."""
    u = _utilisateur(username)
    return {"username": username, "services": _cs.etat(u, force=rafraichir),
            "defaut": _cs.conf()["services_par_defaut"],
            "email": u.get("email"), "email_recuperation": u.get("email_recuperation")}


@app.post("/user/{username}/services/{service}/{action}",
          dependencies=[Depends(require_permission("users.edit"))])
def service_action(username: str, service: str, action: str, corps: Optional[ActionService] = None):
    """creer · retirer · activer · desactiver · reinitialiser · reparer."""
    u = _utilisateur(username)
    try:
        r = _cs.agit(u, service, action)
    except _cs.ActionRefusee as e:
        raise HTTPException(status_code=_CODE_HTTP.get(e.code, 502), detail=e.detail)
    if action in ("creer", "reparer") and ("creer" in r["etapes"] or "activer" in r["etapes"]):
        _note_services(username, service, True)
    elif action == "retirer":
        _note_services(username, service, False)
    if r.get("mot_de_passe"):
        r.update(_envoi(u, _cs.LIBELLES[service], r["mot_de_passe"], bool(corps and corps.envoyer)))
    return {"ok": True, "service": service, "action": action, **r}


@app.post("/user/{username}/services/tout", dependencies=[Depends(require_permission("users.edit"))])
def services_tout(username: str, corps: Optional[ActionService] = None):
    """CRÉER PARTOUT : répare chaque service par défaut (crée ce qui manque).
    Un seul mot de passe provisoire pour tous les services créés."""
    u = _utilisateur(username)
    pw = _cs.mot_de_passe_provisoire()
    resultats, cree = {}, False
    for svc in _cs.conf()["services_par_defaut"]:
        try:
            r = _cs.agit(u, svc, "reparer", password=pw)
            resultats[svc] = r["etapes"]
            if "creer" in r["etapes"]:
                cree = True
            if "creer" in r["etapes"] or "activer" in r["etapes"]:
                _note_services(username, svc, True)
        except _cs.ActionRefusee as e:
            resultats[svc] = {"erreur": e.detail}
    out = {"ok": True, "resultats": resultats}
    if cree:
        out["mot_de_passe"] = pw
        out.update(_envoi(u, "services SecuBox", pw, bool(corps and corps.envoyer)))
    return out


@app.post("/user/{username}/password/reinitialiser",
          dependencies=[Depends(require_permission("users.password"))])
def reinitialise_mot_de_passe(username: str, corps: Optional[ActionService] = None):
    """Mot de passe SecuBox provisoire (à changer à la connexion), propagé aux
    services de l'utilisateur, envoyé si demandé à son adresse de récupération."""
    u = _utilisateur(username)
    pw = _cs.mot_de_passe_provisoire()
    try:
        _engine.set_password(username, pw, must_change=True)     # une écriture : jamais « choisi » même un instant
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 400) from None
    services = {}
    for svc in u.get("services", []):
        if svc in _cs.GERES:
            try:
                _cs.agit(u, svc, "reinitialiser", password=pw)
                services[svc] = True
            except _cs.ActionRefusee as e:
                services[svc] = e.detail
    out = {"ok": True, "mot_de_passe": pw, "services": services}
    out.update(_envoi(u, "compte SecuBox", pw, bool(corps and corps.envoyer)))
    return out


# ══════════════════════════════════════════════════════════════════
# TOTP Admin Endpoints
# ══════════════════════════════════════════════════════════════════

@app.post("/user/{username}/totp/disable", dependencies=[Depends(require_permission("users.edit"))])
def disable_user_totp(username: str):
    """Admin: disable TOTP for a user (clears secret and backup codes)."""
    try:
        _engine.disable_totp(username)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 404) from None
    return {"ok": True}


@app.put("/user/{username}/otp-mode", dependencies=[Depends(require_permission("users.edit"))])
def set_user_otp_mode(username: str, corps: Dict[str, Any], creds=Depends(require_session)):
    """Second facteur PAR COMPTE (#2745) : defaut | hors_lan | toujours | jamais. Désactiver (`jamais`) le second facteur d'un ADMINISTRATEUR l'ouvre depuis internet
    avec le seul mot de passe : confirmation explicite (`confirmer: true`, un booléen, pas « true » ni 1) et journal (qui, quel compte, ancien et nouveau mode)."""
    mode = corps.get("mode")
    if not isinstance(mode, str) or mode not in _engine_mod.OTP_MODES:
        raise HTTPException(status_code=400, detail="Mode du second facteur : defaut, hors_lan, toujours ou jamais.")
    u = _engine.get_user(username)
    if not u:
        raise HTTPException(status_code=404, detail=f"user not found: {username}")
    confirme = corps.get("confirmer") is True
    if mode == "jamais" and u.get("role") == "admin" and not confirme:
        raise HTTPException(status_code=400, detail="Désactiver le second facteur d'un administrateur l'ouvre depuis internet avec le seul mot de passe : confirmation explicite requise (confirmer: true).")
    par = creds.get("sub") if isinstance(creds, dict) else None
    try:
        _engine.set_otp_mode(username, mode, par=par, confirme=True if confirme else None)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 400) from None
    return {"ok": True, "otp_mode": mode}


@app.post("/user/{username}/totp/backup-codes", dependencies=[Depends(require_permission("users.edit", allow_self_for_param="username"))])
def regen_backup_codes(username: str):
    """Admin: regenerate TOTP backup codes for a user (returns plaintext — shown once)."""
    try:
        codes = _engine.regenerate_backup_codes(username)
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 400) from None
    return {"backup_codes": codes}


# ══════════════════════════════════════════════════════════════════
# Per-User Session Endpoints
# ══════════════════════════════════════════════════════════════════

@app.get("/user/{username}/sessions", dependencies=[Depends(require_permission("users.view", allow_self_for_param="username"))])
async def list_user_sessions(username: str):
    """List active sessions for a specific user."""
    rows: list = []
    sessions_path = Path(SESSIONS_FILE)
    try:
        data = json.loads(sessions_path.read_text())
        if isinstance(data, list):
            rows = data
        else:
            rows = data.get("sessions", [])
    except (FileNotFoundError, json.JSONDecodeError):
        rows = []
    return [r for r in rows if r.get("username") == username or r.get("sub") == username]


@app.post("/user/{username}/sessions/revoke", dependencies=[Depends(require_permission("users.edit", allow_self_for_param="username"))])
async def revoke_user_sessions(username: str):
    """Revoke all active sessions for a specific user."""
    revoked = _engine.revoke_sessions(username)
    return {"revoked": revoked}


# ══════════════════════════════════════════════════════════════════
# Group Endpoints
# ══════════════════════════════════════════════════════════════════

@app.get("/groups", dependencies=[Depends(require_permission("groups.view"))])
async def list_groups():
    """List all groups."""
    data = load_users()
    return {"groups": data.get("groups", [])}

@app.post("/group", dependencies=[Depends(require_permission("groups.create"))])
def create_group(group: GroupCreate):
    """Create a new group."""
    with _engine.verrou():
        doc = _engine._load()

        for g in doc.get("groups", []):
            if g.get("name") == group.name:
                raise HTTPException(status_code=400, detail="Group already exists")

        new_group = {
            "name": group.name,
            "description": group.description,
            "permissions": group.permissions,
            "members": [],
            "created": datetime.now().isoformat()
        }
        doc.setdefault("groups", []).append(new_group)
        _engine._save(doc)

    return {"success": True, "group": new_group}

@app.delete("/group/{name}", dependencies=[Depends(require_permission("groups.delete"))])
def delete_group(name: str):
    """Delete a group."""
    with _engine.verrou():
        doc = _engine._load()
        for i, group in enumerate(doc.get("groups", [])):
            if group.get("name") == name:
                doc["groups"].pop(i)
                _engine._save(doc)
                return {"success": True}
    raise HTTPException(status_code=404, detail="Group not found")

# ══════════════════════════════════════════════════════════════════
# Role & Permission Endpoints (RBAC)
# ══════════════════════════════════════════════════════════════════

@app.get("/permissions", dependencies=[Depends(require_lecture)])
async def list_permissions():
    """List all available permissions in the system."""
    return {
        "permissions": [
            {"id": k, "description": v}
            for k, v in PERMISSIONS.items()
        ],
        "categories": {
            "users": [p for p in PERMISSIONS if p.startswith("users.")],
            "roles": [p for p in PERMISSIONS if p.startswith("roles.")],
            "groups": [p for p in PERMISSIONS if p.startswith("groups.")],
            "services": [p for p in PERMISSIONS if p.startswith("services.")],
            "system": [p for p in PERMISSIONS if p.startswith("system.")],
            "modules": [p for p in PERMISSIONS if p.startswith(("dashboard.", "security.", "network."))],
        }
    }

@app.get("/roles", dependencies=[Depends(require_lecture)])
async def list_roles():
    """List all roles."""
    roles = load_roles()
    return {"roles": roles, "total": len(roles)}

@app.get("/role/{role_id}", dependencies=[Depends(require_lecture)])
async def get_role(role_id: str):
    """Get role details."""
    roles = load_roles()
    for role in roles:
        if role.get("id") == role_id:
            return role
    raise HTTPException(status_code=404, detail="Role not found")

@app.post("/role", dependencies=[Depends(require_permission("roles.create"))])
async def create_role(role: RoleCreate):
    """Create a new role."""
    roles = load_roles()

    # Check if role exists
    for r in roles:
        if r.get("id") == role.id:
            raise HTTPException(status_code=400, detail="Role already exists")

    # Validate permissions
    invalid_perms = [p for p in role.permissions if p not in PERMISSIONS]
    if invalid_perms:
        raise HTTPException(status_code=400, detail=f"Invalid permissions: {invalid_perms}")

    new_role = {
        "id": role.id,
        "name": role.name,
        "description": role.description,
        "permissions": role.permissions,
        "color": role.color,
        "builtin": False,
        "created": datetime.now().isoformat()
    }
    roles.append(new_role)
    save_roles(roles)

    return {"success": True, "role": new_role}

@app.put("/role/{role_id}", dependencies=[Depends(require_permission("roles.edit"))])
async def update_role(role_id: str, update: RoleUpdate):
    """Update a role."""
    roles = load_roles()

    for role in roles:
        if role.get("id") == role_id:
            if role.get("builtin"):
                raise HTTPException(status_code=403, detail="Cannot modify built-in role")

            if update.name is not None:
                role["name"] = update.name
            if update.description is not None:
                role["description"] = update.description
            if update.permissions is not None:
                # Validate permissions
                invalid_perms = [p for p in update.permissions if p not in PERMISSIONS]
                if invalid_perms:
                    raise HTTPException(status_code=400, detail=f"Invalid permissions: {invalid_perms}")
                role["permissions"] = update.permissions
            if update.color is not None:
                role["color"] = update.color

            role["updated"] = datetime.now().isoformat()
            save_roles(roles)
            return {"success": True, "role": role}

    raise HTTPException(status_code=404, detail="Role not found")

@app.delete("/role/{role_id}", dependencies=[Depends(require_permission("roles.delete"))])
async def delete_role(role_id: str):
    """Delete a role."""
    roles = load_roles()

    for i, role in enumerate(roles):
        if role.get("id") == role_id:
            if role.get("builtin"):
                raise HTTPException(status_code=403, detail="Cannot delete built-in role")
            roles.pop(i)
            save_roles(roles)
            return {"success": True}

    raise HTTPException(status_code=404, detail="Role not found")

@app.get("/user/{username}/roles", dependencies=[Depends(require_permission("roles.view", allow_self_for_param="username"))])
async def get_user_roles(username: str):
    """Get roles assigned to a user."""
    data = load_users()
    roles = load_roles()
    role_map = {r["id"]: r for r in roles}

    for user in data.get("users", []):
        if user.get("username") == username:
            user_roles = user.get("roles", ["user"])
            return {
                "username": username,
                "roles": [role_map.get(r, {"id": r, "name": r}) for r in user_roles],
                "role_ids": user_roles
            }
    raise HTTPException(status_code=404, detail="User not found")

class RoleChange(BaseModel):
    role: str


@app.put("/user/{username}/role", dependencies=[Depends(require_permission("roles.assign"))])
def changer_role(username: str, demande: RoleChange, creds=Depends(require_session)):
    """Changer le rôle unique d'un compte (#4735) : admin, operator, viewer. Jamais le sien (pas de verrouillage
    hors de la box par soi-même), jamais le dernier administrateur configuré ; audité, sessions révoquées à la
    rétrogradation d'un administrateur."""
    if not est_admin_reel(creds):              # plafond de jeton, appareils et lecture exclus (relecture #4737)
        raise HTTPException(status_code=403, detail="administrateur réel requis")
    par = _sujet(creds)
    if par and par == username:
        raise HTTPException(status_code=409, detail="on ne change pas son propre rôle : demandez à un autre administrateur")
    try:
        _engine.changer_role(username, demande.role, par=par)
    except _engine_mod.CompteInconnu as exc:
        raise _refus_moteur(exc, 404) from None
    except _engine_mod.DernierAdmin as exc:
        raise _refus_moteur(exc, 409) from None
    except _engine_mod.EngineError as exc:
        raise _refus_moteur(exc, 400) from None
    return {"success": True, "username": username, "role": demande.role}


@app.put("/user/{username}/roles",dependencies=[Depends(require_permission("roles.assign"))])
def assign_user_roles(username: str, assignment: UserRoleAssign):
    """Assign roles to a user. (`roles.assign` n'appartient qu'au rôle admin,
    et `require_permission` refuse déjà d'agir sur un administrateur sans
    l'être — #1811.)"""
    roles = load_roles()
    valid_role_ids = {r["id"] for r in roles}

    # Validate role IDs
    invalid_roles = [r for r in assignment.roles if r not in valid_role_ids]
    if invalid_roles:
        raise HTTPException(status_code=400, detail=f"Invalid roles: {invalid_roles}")

    # Use engine's atomic I/O
    with _engine.verrou():
        doc = _engine._load()
        for user in doc.get("users", []):
            if user.get("username") == username:
                user["roles"] = assignment.roles
                user["roles_updated"] = datetime.now().isoformat()
                _engine._save(doc)
                return {"success": True, "roles": assignment.roles}

    raise HTTPException(status_code=404, detail="User not found")

@app.get("/user/{username}/permissions", dependencies=[Depends(require_permission("users.view", allow_self_for_param="username"))])
async def get_user_permissions_endpoint(username: str):
    """Get all effective permissions for a user."""
    perms = get_user_permissions(username)
    if not perms:
        # Check if user exists
        data = load_users()
        if not any(u.get("username") == username for u in data.get("users", [])):
            raise HTTPException(status_code=404, detail="User not found")

    return {
        "username": username,
        "permissions": perms,
        "permission_details": [
            {"id": p, "description": PERMISSIONS.get(p, "Unknown")}
            for p in perms
        ]
    }

@app.post("/user/{username}/check-permission", dependencies=[Depends(require_permission("users.view", allow_self_for_param="username"))])
async def check_user_permission(username: str, permission: str):
    """Check if a user has a specific permission."""
    has_perm = user_has_permission(username, permission)
    return {
        "username": username,
        "permission": permission,
        "granted": has_perm
    }

# ══════════════════════════════════════════════════════════════════
# ACL Endpoints
# ══════════════════════════════════════════════════════════════════

@app.get("/acl", dependencies=[Depends(require_lecture)])
async def get_acl():
    """Get the full Access Control List matrix."""
    data = load_users()
    roles = load_roles()

    acl_matrix = []
    for user in data.get("users", []):
        user_roles = user.get("roles", ["user"])
        user_perms = get_user_permissions(user.get("username", ""))

        acl_matrix.append({
            "username": user.get("username"),
            "email": user.get("email"),
            "enabled": user.get("enabled", True),
            "roles": user_roles,
            "permissions_count": len(user_perms),
            "is_admin": "admin" in user_roles or all(p in user_perms for p in PERMISSIONS.keys())
        })

    return {
        "users": acl_matrix,
        "roles": roles,
        "total_permissions": len(PERMISSIONS)
    }

@app.post("/acl/validate", dependencies=[Depends(require_permission("roles.view"))])
async def validate_acl(entries: List[ACLEntry]):
    """Validate a list of ACL entries."""
    results = []
    for entry in entries:
        invalid_perms = [p for p in entry.permissions if p not in PERMISSIONS]
        results.append({
            "resource": entry.resource,
            "valid": len(invalid_perms) == 0,
            "invalid_permissions": invalid_perms
        })
    return {"results": results}

# ══════════════════════════════════════════════════════════════════
# Import/Export
# ══════════════════════════════════════════════════════════════════

@app.get("/export", dependencies=[Depends(require_permission("system.export"))])
async def export_users():
    """Export all users — expurgé (e1d29ab37, effacé par la fusion aff481735, #1753).

    Le commentaire d'origine promettait « Remove sensitive data » en ne retirant
    que `provision_results` : l'export portait les empreintes et les secrets
    TOTP. `/import` refuse d'ailleurs toute ligne portant `password_hash`."""
    data = load_users()
    return {"users": [redact_user(u) for u in data.get("users", [])],
            "groups": data.get("groups", [])}

@app.post("/import", dependencies=[Depends(require_permission("system.import"))])
def import_users(file: UploadFile = File(...)):
    """Import users from JSON file. Each row goes through engine.create_user so
    username regex, role enum, and must_change_password defaults are enforced."""
    try:
        content = file.file.read()
        import_data = json.loads(content)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON file")

    if "users" not in import_data:
        raise HTTPException(status_code=400, detail="Invalid format: missing 'users' key")

    created: list = []
    skipped: list = []
    errors: list = []

    for row in import_data.get("users", []):
        username = row.get("username")
        if not username:
            errors.append({"username": None, "error": "missing username"})
            continue

        # Reject raw password_hash injection — callers must use the engine policy
        if "password_hash" in row:
            errors.append({"username": username, "error": "password_hash injection not allowed; set password via engine"})
            continue

        email = row.get("email")
        role = row.get("role", "viewer")

        pw = row.get("password")
        if role == "admin" and not pw:
            errors.append({"username": username, "error": "un administrateur s'importe avec un mot de passe (#3708)"})
            continue

        try:
            _engine.create_user(username, email=email, role=role, password=pw or None)
            created.append(username)
        except _engine_mod.EngineBusy as exc:
            raise _refus_moteur(exc, 503) from None
        except _engine_mod.EngineError as exc:
            err_msg = str(exc)
            # Distinguish "already exists" (skipped) from other engine errors
            if "exists" in err_msg:
                skipped.append(username)
            else:
                errors.append({"username": username, "error": err_msg})
        except Exception as exc:
            # Catch-all so one bad row doesn't break the import
            errors.append({"username": username, "error": f"unexpected: {exc}"})

    return {"created": created, "skipped": skipped, "errors": errors}

# ══════════════════════════════════════════════════════════════════
# Active Sessions
# ══════════════════════════════════════════════════════════════════

@app.get("/sessions", dependencies=[Depends(require_permission("system.audit"))])
async def get_sessions():
    """Get active user sessions from auth module."""
    sessions = []
    now = int(datetime.now().timestamp())

    # Read sessions from auth module file
    if os.path.exists(SESSIONS_FILE):
        try:
            data = json.loads(Path(SESSIONS_FILE).read_text())
            # Handle both array and object with "sessions" key
            if isinstance(data, list):
                sessions = data
            else:
                sessions = data.get("sessions", [])
            # Filter out expired sessions
            sessions = [s for s in sessions if s.get("expires", 0) > now]
        except Exception:
            pass

    # Enrich with user info
    data = load_users()
    user_map = {u["username"]: u for u in data.get("users", [])}

    enriched = []
    for s in sessions:
        username = s.get("username", s.get("sub", "unknown"))
        user_info = user_map.get(username, {})
        # Handle different timestamp formats
        created = s.get("created", s.get("created_at", s.get("iat", "")))
        expires = s.get("expires", s.get("expires_at", s.get("exp", "")))
        # Convert unix timestamp to ISO if needed
        if isinstance(expires, int):
            expires = datetime.fromtimestamp(expires).isoformat()
        enriched.append({
            "id": s.get("id", s.get("jti", "")),
            "username": username,
            "email": user_info.get("email", ""),
            "ip": s.get("ip", s.get("client_ip", "unknown")),
            "user_agent": (s.get("user_agent", "") or "")[:50],
            "type": s.get("type", "jwt"),
            "created_at": created,
            "expires_at": expires,
            "last_active": s.get("last_active", ""),
            "current": s.get("current", False),
        })

    return {
        "sessions": enriched,
        "total": len(enriched),
        "timestamp": datetime.now().isoformat()
    }


@app.delete("/session/{session_id}", dependencies=[Depends(require_permission("users.edit"))])
def revoke_session(session_id: str):
    """Revoke a specific session.

    ÉCRIT DIRECTEMENT sessions.json (#1409) : la route de secubox-auth qu'on
    appelait (DELETE /session/{id}) n'existe pas — la révocation ne faisait
    rien. Le format est celui qu'auth lit : une LISTE de lignes {id=jti,…}.
    """
    trouve = {"n": 0}

    def _sans(rows):
        reste = [r for r in rows if str(r.get("id", r.get("jti", ""))) != session_id]
        trouve["n"] = len(rows) - len(reste)
        return reste
    _ecrire_sessions(_sans)
    if not trouve["n"]:
        raise HTTPException(status_code=404, detail="Session inconnue")
    return {"success": True, "session_id": session_id}


def _lire_sessions() -> list:
    try:
        data = json.loads(Path(SESSIONS_FILE).read_text())
    except (OSError, ValueError):
        return []
    if isinstance(data, list):
        return data
    # Ancien format fautif écrit par revoke-all : on le relit pour le réparer.
    return list(data.get("sessions", [])) if isinstance(data, dict) else []


def _ecrire_sessions(transforme) -> list:
    """TOUJOURS une liste — un dict cassait le login. Sous le verrou et par
    renommage atomique de secubox_core (#1803) : auth écrit le même fichier."""
    from secubox_core import sessions as _reg
    return _reg.muter(transforme, chemin=SESSIONS_FILE)


def _revoque_compte(username: str) -> int:
    """« Révoquer les sessions » d'un compte (#1803). Le moteur n'avait pas de
    rappel ici — seul secubox-auth en câble un — : le bouton rendait 0."""
    compte = {"n": 0}

    def _sans(rows):
        reste = [r for r in rows if r.get("username") != username]
        compte["n"] = len(rows) - len(reste)
        return reste
    _ecrire_sessions(_sans)
    return compte["n"]


_engine.set_revoke_callback(_revoque_compte)


@app.post("/sessions/revoke-all", dependencies=[Depends(require_permission("users.edit"))])
def revoke_all_sessions():
    """EMERGENCY: Revoke ALL active sessions immediately.
    This is a panic button - all users will be logged out.

    #1409 : écrit une LISTE vide. L'ancienne version écrivait un dict
    {"sessions": [], …} que secubox-auth ne sait pas lire : le bouton de
    panique cassait le login au lieu de déconnecter.
    """
    revoked = len(_lire_sessions())
    _ecrire_sessions(lambda rows: [])
    _engine._audit("sessions_revoke_all", "*", {"revoked": revoked})
    return {"success": True, "revoked": revoked, "errors": []}


@app.get("/health")
async def health():
    return {"status": "ok", "service": "secubox-users", "version": "1.3.0"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)


# ── PROFILEUR : invitation, admission, profils (#1297) ───────────────────────
# Inclus en fin de fichier parce que le routeur n'a besoin que de `app` : rien
# à déplacer dans un module qui en compte déjà mille lignes.
#
# Deux surfaces dans ce routeur, et elles n'ont rien à voir : `/invitation/*`
# est OUVERTE (c'est la seule porte de SecuBox qui accepte un inconnu, bornée
# en conséquence), `/invitations/*` exige un jeton.

# LE PARCOURS D'ADMISSION A DÉMÉNAGÉ dans secubox-acces (#1344). Il n'a jamais
# été de la gestion d'utilisateurs : il fait entrer un appareil dans SBX OS. Le
# garder monté ici faisait cohabiter deux files — celle qu'on regarde et celle
# qu'on oublie — et l'ancienne acceptait encore des clés qui n'en étaient pas.
# app.include_router(_routeur_invitations)
