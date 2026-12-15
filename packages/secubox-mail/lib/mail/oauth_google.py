# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Gmail par OAuth2 (#4750) : flux « code » + PKCE S256, state à usage unique, jeton d'accès rafraîchi à la volée.

Appelé par lib/mail/externes.py (root, sur l'hôte) ; aucune dépendance hors bibliothèque standard (urllib, TLS vérifié
par le contexte par défaut : certificats système, nom d'hôte contrôlé).

- Client OAuth (client_id, client_secret, redirect_uri) : /etc/secubox/secrets/mail/google-oauth.toml (0600 root), posé
  par `mailctl externes oauth-client` (le secret n'est jamais affiché, jamais en argument). Absent : pas de bouton,
  l'API répond « client OAuth Google non configuré ».
- State : 32 octets aléatoires, gardé SOUS SON EMPREINTE (sha256) dans /var/lib/secubox/mail/externes/oauth/ (0700/0600),
  avec la boîte, son propriétaire, le porteur qui a ouvert le flux, le vérificateur PKCE et l'échéance (10 min).
  Consommé par renommage atomique AVANT tout contrôle : un state rejoué, même après un échec, ne vaut plus rien.
- Lien au NAVIGATEUR (relecture #4751, fixation) : chaque flux tire aussi un aléa `lien`, posé par l'API en cookie
  HttpOnly; Secure; SameSite=Lax (chemin /api/v1/mail/externes/oauth/) et gardé ici sous son empreinte. Le retour exige
  ce cookie : une URL d'autorisation transmise à un tiers (A déclare le Gmail de B et lui envoie l'URL) ne termine
  rien dans le navigateur de B. Libre-service : la session au retour doit en plus être celle du porteur.
- Jetons : le refresh_token va dans le fichier secret de la boîte (externes.enregistrer : 0600, écriture atomique) ; le
  jeton d'accès ne vit qu'en mémoire du processus, jusqu'à son expiration (moins une marge). Jamais journalisés, jamais
  rendus par l'API : les erreurs ne recopient jamais la réponse de Google, seulement un code court.
- `invalid_grant` (jeton révoqué, mot de passe Google changé, accès retiré) : ReconnexionRequise, sans attente
  exponentielle ; la boîte affiche « reconnexion Google requise ».
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

CLIENT = os.environ.get("SECUBOX_MAIL_GOOGLE_OAUTH", "/etc/secubox/secrets/mail/google-oauth.toml")
AUTORISATION = "https://accounts.google.com/o/oauth2/v2/auth"
JETON = "https://oauth2.googleapis.com/token"
REVOCATION = "https://oauth2.googleapis.com/revoke"
PROFIL_GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/profile"     # adresse du compte autorisé (portée mail)
PORTEE = "https://mail.google.com/"
CHEMIN_RAPPEL = "/api/v1/mail/externes/oauth/callback"
TTL_STATE_S = 600
MAX_STATES = 64                 # tous porteurs confondus : borne le dossier
MAX_STATES_PORTEUR = 5          # flux ouverts en même temps par un porteur
MAX_STATES_PROPRIO = 3          # flux ouverts en même temps pour les boîtes d'une même personne
RESERVE_ADMIN = 16              # places que le libre-service ne peut jamais prendre
MARGE_S = 60                    # jeton d'accès considéré expiré une minute avant son échéance
DELAI_HTTP_S = 20
RE_CLIENT_ID = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,200}\.apps\.googleusercontent\.com$")
RE_STATE = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
RE_CODE = re.compile(r"^[A-Za-z0-9/_.~+-]{10,512}$")
RE_REDIRECTION = re.compile(r"^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?" + re.escape(CHEMIN_RAPPEL) + "$")
RETOURS = ("admin", "personne")


class NonConfigure(ValueError):
    """Client OAuth Google absent ou illisible."""


class ReconnexionRequise(RuntimeError):
    """Google refuse le refresh_token (invalid_grant) : la personne doit se reconnecter."""


class Indisponible(RuntimeError):
    """Google injoignable ou réponse illisible : réessayer plus tard (aucune attente exponentielle)."""


def _hacher(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


class StateRefuse(ValueError):
    """State inconnu, rejoué, expiré ou d'un autre porteur. `motif` : code court, jamais le state."""

    def __init__(self, motif: str):
        super().__init__(motif)
        self.motif = motif


# ─── Client OAuth ────────────────────────────────────────────────────────────
def _toml(chemin: str) -> dict:
    import tomllib  # noqa: PLC0415
    with open(chemin, "rb") as f:
        return tomllib.load(f)


def client() -> dict | None:
    """{client_id, client_secret, redirect_uri} si le fichier existe et est valide, sinon None (jamais d'exception)."""
    try:
        d = _toml(CLIENT)
    except (OSError, ValueError):
        return None
    g = d.get("google", d) if isinstance(d, dict) else {}
    if not isinstance(g, dict):
        return None
    cid, sec, red = str(g.get("client_id") or ""), str(g.get("client_secret") or ""), str(g.get("redirect_uri") or "")
    if not RE_CLIENT_ID.match(cid) or not _secret_ok(sec) or not RE_REDIRECTION.match(red):
        return None
    return {"client_id": cid, "client_secret": sec, "redirect_uri": red}


def exiger_client() -> dict:
    c = client()
    if not c:
        raise NonConfigure("client OAuth Google non configuré")
    return c


def statut() -> dict:
    """Vue publique : jamais le secret."""
    c = client()
    return {"configure": bool(c), "redirect_uri": c["redirect_uri"] if c else None,
            "client_id": c["client_id"] if c else None}


def _secret_ok(s: str) -> bool:
    return 8 <= len(s) <= 256 and all(33 <= ord(x) < 127 for x in s) and '"' not in s and "\\" not in s


def poser_client(brut: dict) -> dict:
    """Écrit le client OAuth (0600, atomique). Validé avant écriture ; le secret n'est jamais rendu."""
    if not isinstance(brut, dict):
        raise ValueError("objet attendu")
    cid = str(brut.get("client_id") or "").strip()
    sec = str(brut.get("client_secret") or "").strip()
    red = str(brut.get("redirect_uri") or "").strip()
    if not RE_CLIENT_ID.match(cid):
        raise ValueError("client_id invalide (attendu : …apps.googleusercontent.com)")
    if not _secret_ok(sec):
        raise ValueError("client_secret invalide")
    if not RE_REDIRECTION.match(red):
        raise ValueError("redirect_uri invalide (attendu : https://admin.<domaine>" + CHEMIN_RAPPEL + ")")
    texte = ("# Client OAuth Google (#4750) — posé par `mailctl externes oauth-client`. Secret : ne pas versionner.\n"
             f'[google]\nclient_id = "{cid}"\nclient_secret = "{sec}"\nredirect_uri = "{red}"\n')
    d = os.path.dirname(CLIENT)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = CLIENT + ".tmp"
    try:
        os.unlink(tmp)                  # reste d'une pose interrompue (jamais suivi : unlink ne suit pas un lien)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(texte)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, CLIENT)
    fdd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fdd)
    finally:
        os.close(fdd)
    return statut()


def retirer_client() -> dict:
    try:
        os.unlink(CLIENT)
    except FileNotFoundError:
        pass
    return statut()


# ─── PKCE et state ───────────────────────────────────────────────────────────
def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def defi_pkce(verificateur: str) -> str:
    return b64url(hashlib.sha256(verificateur.encode()).digest())


def empreinte(state: str) -> str:
    return hashlib.sha256(state.encode()).hexdigest()


def _dossier(etat: str) -> str:
    d = os.path.join(etat, "oauth")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _lire(chemin: str) -> dict:
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def purger(etat: str, t: float | None = None) -> list:
    """Retire les states échus ; rend les enregistrements encore valides."""
    t = time.time() if t is None else t
    vivants = []
    for f in glob.glob(os.path.join(_dossier(etat), "*.json")):
        r = _lire(f)
        if not isinstance(r.get("expire"), (int, float)) or r["expire"] <= t:
            try:
                os.unlink(f)
            except OSError:
                pass
        else:
            vivants.append(r)
    return vivants


def ouvrir(etat: str, ident: str, proprio: str | None, porteur: str, adresse: str, retour: str,
           t: float | None = None) -> dict:
    """Nouveau flux : rend {url, expire}. Le state n'est gardé que sous son empreinte."""
    c = exiger_client()
    if retour not in RETOURS:
        raise ValueError("retour invalide")
    if not porteur:
        raise ValueError("porteur inconnu")
    t = time.time() if t is None else t
    vivants = purger(etat, t)
    personnes = [r for r in vivants if r.get("retour") == "personne"]
    plein = (len(vivants) >= MAX_STATES
             or sum(1 for r in vivants if r.get("porteur") == porteur) >= MAX_STATES_PORTEUR
             or (retour == "personne" and (len(personnes) >= MAX_STATES - RESERVE_ADMIN
                                           or sum(1 for r in personnes if r.get("proprietaire") == proprio) >= MAX_STATES_PROPRIO)))
    if plein:
        raise ValueError("trop de connexions Google en cours : réessayez dans quelques minutes")
    state, verif, lien = secrets.token_urlsafe(32), secrets.token_urlsafe(64), secrets.token_urlsafe(32)
    rec = {"id": ident, "proprietaire": proprio, "porteur": porteur, "verificateur": verif, "retour": retour,
           "lien": _hacher(lien), "expire": t + TTL_STATE_S}
    f = os.path.join(_dossier(etat), empreinte(state) + ".json")
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(rec, fh)
    q = {"client_id": c["client_id"], "redirect_uri": c["redirect_uri"], "response_type": "code", "scope": PORTEE,
         "access_type": "offline", "prompt": "consent", "login_hint": adresse, "state": state,
         "code_challenge": defi_pkce(verif), "code_challenge_method": "S256"}
    # `lien` : pour le cookie du navigateur seulement (posé par l'API, jamais rendu dans le corps JSON).
    return {"url": AUTORISATION + "?" + urllib.parse.urlencode(q), "expire": int(rec["expire"]), "lien": lien}


def consommer(etat: str, state: str, porteur: str | None = None, t: float | None = None, lien: str | None = None) -> dict:
    """Usage unique : le fichier est retiré par renommage atomique AVANT les contrôles. `lien` : cookie du navigateur
    qui a ouvert le flux, EXIGÉ. `porteur` : session du navigateur au retour ; différente : refus ; absente : refus en
    libre-service (le propriétaire doit être connecté)."""
    if not RE_STATE.match(str(state or "")):
        raise StateRefuse("state_invalide")
    t = time.time() if t is None else t
    f = os.path.join(_dossier(etat), empreinte(state) + ".json")
    pris = f + ".pris." + secrets.token_hex(4)
    try:
        os.rename(f, pris)
    except FileNotFoundError:
        raise StateRefuse("state_inconnu_ou_rejoue") from None
    try:
        r = _lire(pris)
    finally:
        try:
            os.unlink(pris)
        except OSError:
            pass
    if not r or not isinstance(r.get("expire"), (int, float)) or r["expire"] <= t:
        raise StateRefuse("state_expire")
    import hmac  # noqa: PLC0415
    if not lien or not isinstance(r.get("lien"), str) or not hmac.compare_digest(_hacher(str(lien)), r["lien"]):
        raise StateRefuse("navigateur_inconnu")
    if porteur and porteur != r.get("porteur"):
        raise StateRefuse("autre_porteur")
    if r.get("retour") == "personne" and not porteur:
        raise StateRefuse("session_requise")
    return r


# ─── HTTP ────────────────────────────────────────────────────────────────────
def _http(url: str, donnees: dict | None = None, jeton: str | None = None) -> tuple[int, dict]:
    """POST formulaire (donnees) ou GET (jeton Bearer). TLS vérifié (contexte par défaut). Rend (statut, JSON)."""
    corps = urllib.parse.urlencode(donnees).encode() if donnees is not None else None
    req = urllib.request.Request(url, data=corps, method="POST" if corps is not None else "GET")
    req.add_header("Accept", "application/json")
    if corps is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    if jeton:
        req.add_header("Authorization", "Bearer " + jeton)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=DELAI_HTTP_S, context=ctx) as r:   # noqa: S310 — URL fixe https
            brut, statut_http = r.read(65536), r.status
    except urllib.error.HTTPError as exc:
        brut, statut_http = exc.read(65536), exc.code
    except (urllib.error.URLError, OSError) as exc:
        raise Indisponible("google_injoignable") from exc
    try:
        d = json.loads(brut.decode() or "{}")
    except (ValueError, UnicodeDecodeError):
        d = {}
    return statut_http, d if isinstance(d, dict) else {}


HTTP = _http                    # tests : remplacé (aucun réseau)


def echanger(code: str, verificateur: str) -> dict:
    """Code d'autorisation → {refresh_token, access_token, expires_in}. Jamais la réponse brute dans une erreur."""
    if not RE_CODE.match(str(code or "")):
        raise StateRefuse("code_invalide")
    c = exiger_client()
    s, d = HTTP(JETON, {"grant_type": "authorization_code", "code": code, "redirect_uri": c["redirect_uri"],
                        "client_id": c["client_id"], "client_secret": c["client_secret"], "code_verifier": verificateur})
    if s != 200:
        raise StateRefuse("echange_refuse")
    if not d.get("refresh_token") or not d.get("access_token"):
        raise StateRefuse("sans_refresh_token")
    if PORTEE not in str(d.get("scope") or "").split():
        raise StateRefuse("portee_refusee")
    return d


def adresse_du_compte(jeton_acces: str) -> str:
    """Adresse du compte Google autorisé (profil Gmail, couvert par la portée mail)."""
    s, d = HTTP(PROFIL_GMAIL, None, jeton_acces)
    if s != 200 or not d.get("emailAddress"):
        raise StateRefuse("profil_illisible")
    return str(d["emailAddress"]).strip().lower()


def revoquer(jeton: str) -> bool:
    """Révocation chez Google (au mieux) ; rend True si Google l'a acceptée."""
    try:
        s, _ = HTTP(REVOCATION, {"token": jeton})
    except Indisponible:
        return False
    return s == 200


# ─── Jeton d'accès (cache mémoire) ───────────────────────────────────────────
_CACHE: dict = {}               # empreinte(refresh_token) -> (jeton d'accès, échéance)


def oublier(refresh: str) -> None:
    _CACHE.pop(empreinte(refresh), None)


def jeton_acces(refresh: str, t: float | None = None) -> str:
    """Jeton d'accès valide, rafraîchi seulement s'il manque ou expire. invalid_grant : ReconnexionRequise."""
    t = time.time() if t is None else t
    k = empreinte(refresh)
    jeton, fin = _CACHE.get(k, (None, 0.0))
    if jeton and fin - MARGE_S > t:
        return jeton
    c = exiger_client()
    s, d = HTTP(JETON, {"grant_type": "refresh_token", "refresh_token": refresh, "client_id": c["client_id"],
                        "client_secret": c["client_secret"]})
    if s == 400 and d.get("error") == "invalid_grant":
        _CACHE.pop(k, None)
        raise ReconnexionRequise("reconnexion_google")
    if s != 200 or not d.get("access_token"):
        raise Indisponible("oauth_indisponible")
    try:
        duree = max(0, min(int(d.get("expires_in") or 0), 3600))
    except (TypeError, ValueError):
        duree = 0
    _CACHE[k] = (str(d["access_token"]), t + duree)
    return _CACHE[k][0]
