# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Boîtes externes filtrées OVH / Gmail / IMAP (#4729). Appelé par `mailctl externes …` (root, sur l'hôte).

Décision du propriétaire (15/12) : « ne faire que le filtrage sieve et forcer manuellement plutôt que de dédoubler les
contenus en les rapatriant ».

- Filtrage SUR PLACE, déclenché à la main (« Filtrer maintenant ») ; #4752 : option par boîte « filtrer
  automatiquement » (`auto`, DÉSACTIVÉE par défaut, décision du propriétaire), seule lue par la minuterie
  secubox-mail-externes-auto (`run-auto`, toutes les 30 min). Les seuls messages NOUVEAUX de
  l'INBOX distante (UIDVALIDITY + dernier UID) sont notés par rspamd (externes_releve.py, dans le conteneur, identifiants
  sur l'entrée standard), puis les règles de la boîte (politique d'administration + règles toutes faites, traduites du
  Sieve de lib/mail/arc.py par `plan_regles`) sont appliquées CHEZ LE FOURNISSEUR : MOVE vers un dossier, mot-clé
  $SBX-<couleur>. Rien du message n'est gardé sur la box : seulement l'UID atteint et une ligne d'audit par action.
- Webmail : Roundcube lit la boîte distante directement (greffon ident_switch, #3028) ; la box ajoute l'identité de
  l'adresse externe à la boîte locale et l'envoi part par le SMTP du fournisseur (transport `sbxext`, TLS implicite,
  certificat vérifié), choisi sur submission/submissions seulement, après le contrôle du propriétaire (jamais de carte
  de transport globale : pas de relais ouvert par alias, renvoi ou liste).
- Usurpation : liste des adresses externes poussée à rspamd (sbx_externes.lua) ; un message qui s'en réclame sans
  être authentifié par le fournisseur devient violet, raison « usurpation ».

Rattachement (#4744, décision du propriétaire) : une boîte externe appartient à la PERSONNE SBX (user_uuid), pas à une
boîte locale. Chaque boîte a son identifiant `ext-<12 hex>` (tiré au hasard). Une personne peut en déclarer plusieurs
(OVH + Gmail + autre…), jusqu'au plafond `[externes] max_par_personne` de mail.toml (défaut 5, lu ici). `local_user` est
FACULTATIF : sans lui, le filtrage marche (règles = politique d'administration + règles par défaut), mais ni identité
webmail ni envoi par le fournisseur ne sont posés (pas de compte Roundcube à qui l'attacher). Plusieurs boîtes externes
peuvent être liées à la même boîte locale (une identité Roundcube et une ligne d'envoi par adresse externe).

Secrets : /etc/secubox/secrets/mail/externes/<propriétaire>/<id>.json (dossier 0700, fichier 0600, root) ; propriétaire
= user_uuid de la personne, ou `admin` pour une boîte déclarée par l'administrateur. À part des rapatriements #3033.
État : /var/lib/secubox/mail/externes/<id>.json (aucun secret, aucun contenu de message).
Ancien rangement (#4729/#4740, une entrée par boîte locale, <boîte>.json) : converti par `migrer` (postinst, idempotent,
audité ; anciens fichiers gardés dans <secrets>/.avant-4744/, jamais affichés).

Observation par défaut : mots-clés seulement ; `deplacer BOITE on` active les déplacements (MOVE).
Sous-commandes : profils | list | add (JSON sur stdin) | del ID | deplacer ID on|off | suspendre ID on|off |
lier ID BOITE|- | etat ID | run [ID] | auto ID on|off | run-auto | deploy | migrer | oauth-client [--statut|--retirer] | oauth-debut ID |
oauth-fin | oauth-revoquer ID (#4750, Gmail par OAuth2 : voir lib/mail/oauth_google.py). Options : `--proprietaire ID` (libre-service #4740 : la boîte doit appartenir à cette
personne, sinon « boîte inconnue », code 5) ; `--usager` (run : délai minimal entre deux filtrages de la boîte).

Libre-service (#4740) : chaque personne déclare SES boîtes depuis « Mon courrier » ; le propriétaire (identifiant de
session, posé par l'API, jamais par la page) est gardé dans l'entrée ; au plus max_par_personne() boîtes par personne.
L'administrateur peut suspendre n'importe quelle boîte : une boîte suspendue n'est plus filtrée et son propriétaire
ne peut pas la retirer (ni donc la redéclarer pour lever la suspension).
"""
from __future__ import annotations

import datetime as dt
import fcntl
import glob
import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys

SECRETS = os.environ.get("SECUBOX_MAIL_EXTERNES_SECRETS", "/etc/secubox/secrets/mail/externes")
ETAT = os.environ.get("SECUBOX_MAIL_EXTERNES_ETAT", "/var/lib/secubox/mail/externes")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
CONFIG = os.environ.get("CONFIG_FILE", "/etc/secubox/mail.toml")
TEMPLATES = os.environ.get("TEMPLATES_DIR", "/usr/lib/secubox/mail/templates")
ICI = os.path.dirname(os.path.abspath(__file__))
CLE_COULEURS = "/etc/secubox/secrets/mail-couleurs.key"
SBX_DB = os.environ.get("SECUBOX_SBX_DB", "/var/lib/secubox/sbxid/sbx.db")
RESOLVEUR = None                # tests : résolveur remplacé (aucun DNS)
ATTENTE_DECLARATION_S = 30      # verrou des déclarations (plafond, doublon, frein, écriture)

RELEVE_CT = "/usr/local/lib/secubox-mail/externes_releve.py"
PF_DIR = "/etc/postfix/sbx-externes"
PF_TRANSPORT, PF_SASL, PF_LOGIN = PF_DIR + "/transport", PF_DIR + "/sasl", PF_DIR + "/login"
PF_RELAIS = PF_DIR + "/relais.cidr"
PF_FICHIERS = ("/etc/postfix/main.cf", "/etc/postfix/master.cf", PF_TRANSPORT, PF_SASL, PF_LOGIN, PF_RELAIS)
RS_LUA, RS_MAP, RS_LOCAL = "/etc/rspamd/sbx_externes.lua", "/etc/rspamd/sbx_externes.map", "/etc/rspamd/rspamd.local.lua"
RS_FICHIERS = (RS_LUA, RS_MAP, RS_LOCAL)

PROFILS = {
    "ovh": {"nom": "OVH (MX Plan, Email Pro)", "imap_host": "ssl0.ovh.net", "imap_port": 993,
            "smtp_host": "ssl0.ovh.net", "smtp_port": 465, "gmail": False, "authserv": None,
            "note": "identifiant = adresse complète, mot de passe du compte e-mail OVH"},
    "gmail": {"nom": "Gmail", "imap_host": "imap.gmail.com", "imap_port": 993,
              "smtp_host": "smtp.gmail.com", "smtp_port": 465, "gmail": True, "authserv": "mx.google.com",
              "note": "« Connecter avec Google » (OAuth2, #4750) si l'administrateur a posé le client OAuth ; sinon mot de "
                      "passe d'APPLICATION (validation en deux étapes requise)"},
    "imap": {"nom": "IMAP générique", "imap_host": "", "imap_port": 993, "smtp_host": "", "smtp_port": 465, "gmail": False, "authserv": None,
             "note": "IMAPS 993 et SMTP en TLS implicite 465 seulement"},
}
COULEURS = ("vert", "bleu", "jaune", "orange", "rouge", "violet")
RE_ADRESSE = re.compile(r"^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")
RE_HOTE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")
RE_MOT = re.compile(r"^\$[A-Za-z0-9-]{1,40}$")
BACKOFF_BASE_S, BACKOFF_MAX_S = 15 * 60, 24 * 3600
MAX_PAR_PERSONNE = 5            # défaut ; réglable : [externes] max_par_personne (1..50) dans mail.toml (#4744)
RE_ID = re.compile(r"^ext-[0-9a-f]{12}$")
ADMIN = "admin"                 # dossier des boîtes déclarées par l'administrateur (jamais un user_uuid)
DELAI_USAGER_S = 60             # entre deux filtrages demandés par une personne, en plus du verrou
FREIN_GESTE_S, FREIN_JOUR = 60, 10   # ajout/retrait en libre-service : 1 par minute, 10 par 24 h et par personne
RE_PROPRIO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$")
COMPTEURS_JOURS = 30
AUTHS = ("mot_de_passe", "oauth")    # #4750 : OAuth2 Google pour le seul profil gmail


# ─── Validation ──────────────────────────────────────────────────────────────
def adresse(v, quoi: str = "adresse") -> str:
    a = str(v or "").strip().lower()
    if not RE_ADRESSE.match(a):
        raise ValueError(f"{quoi} invalide")
    return a


def hote(v) -> str:
    h = str(v or "").strip().lower()
    if not RE_HOTE.match(h) or re.fullmatch(r"[0-9.]+", h):
        raise ValueError("hôte invalide (un nom, jamais une adresse littérale)")
    return h


def hote_public(h: str, resoudre=None) -> str:
    """Profil IMAP libre : un nom qui résout en privé, bouclage, lien local… est refusé. Nom introuvable maintenant :
    accepté (revérifié par le filtrage avant chaque connexion, et l'adresse jointe l'est aussi)."""
    resoudre = resoudre or RESOLVEUR or (lambda n: [i[4][0] for i in __import__("socket").getaddrinfo(n, None)])
    try:
        adresses = resoudre(h)
    except OSError:
        return h
    if any(not ipaddress.ip_address(a.split("%")[0]).is_global for a in adresses):
        raise ValueError("hôte refusé : il désigne une adresse privée ou locale")
    return h


def port(v) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise ValueError("port invalide") from None
    if not 1 <= p <= 65535:
        raise ValueError("port invalide")
    return p


def secret_valide(v) -> str:
    s = str(v or "")
    if not s or len(s) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in s) or s != s.strip():
        raise ValueError("mot de passe absent ou illisible (caractères de contrôle, espaces en bordure)")
    return s


def proprietaire(v) -> str | None:
    if v is None or v == "":
        return None
    p = str(v)
    if not RE_PROPRIO.match(p) or p == ADMIN:
        raise ValueError("propriétaire invalide")
    return p


def ident(v) -> str:
    i = str(v or "").strip()
    if not RE_ID.match(i):
        raise ValueError("identifiant de boîte invalide")
    return i


def nouvel_id() -> str:
    return "ext-" + os.urandom(6).hex()


def boite_locale(v) -> str | None:
    """Boîte locale FACULTATIVE (#4744) : None, « » ou « - » = aucune."""
    if v is None or str(v).strip() in ("", "-"):
        return None
    return adresse(v, "boîte locale")


def comptes_lies(user_uuid: str) -> set:
    """Comptes « email » liés à la personne dans la base sbx (lecture seule) ; base absente/illisible : aucun."""
    import sqlite3  # noqa: PLC0415
    if not os.path.exists(SBX_DB):
        return set()
    try:
        c = sqlite3.connect(f"file:{SBX_DB}?mode=ro", uri=True, timeout=2)
        try:
            return {str(r[0]).strip().lower() for r in c.execute(
                "SELECT app_id FROM sbx_app_links WHERE user_uuid=? AND app='email'", (user_uuid,))}
        finally:
            c.close()
    except sqlite3.Error:
        return set()


def controler_liaison(lu: str | None, proprio: str | None) -> None:
    """Défense en profondeur : une boîte à propriétaire ne se lie qu'à un compte lié à CETTE personne (délier : libre)."""
    if lu and proprio and lu not in comptes_lies(proprio):
        raise ValueError("boîte locale non liée à cette personne")


def _config_externes() -> dict:
    try:
        import tomllib  # noqa: PLC0415
        with open(CONFIG, "rb") as f:
            d = tomllib.load(f).get("externes", {})
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, ModuleNotFoundError):
        return {}


def max_par_personne() -> int:
    """Plafond par personne, lu côté serveur dans mail.toml ; valeur absente ou hors bornes : défaut."""
    v = _config_externes().get("max_par_personne", MAX_PAR_PERSONNE)
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 50 else MAX_PAR_PERSONNE


def valider_ajout(brut: dict) -> dict:
    if not isinstance(brut, dict):
        raise ValueError("objet attendu")
    profil = str(brut.get("profil") or "imap")
    if profil not in PROFILS:
        raise ValueError("profil inconnu")
    pr = PROFILS[profil]
    local = boite_locale(brut.get("local_user"))
    user = str(brut.get("user") or "").strip()
    # « : » refusé : la carte SASL de Postfix sépare identifiant et mot de passe au premier deux-points.
    if not user or len(user) > 255 or ":" in user or any(ord(c) < 33 or ord(c) == 127 for c in user):
        raise ValueError("identifiant distant invalide")
    ext = adresse(brut.get("adresse") or user, "adresse externe")
    auth = str(brut.get("auth") or "mot_de_passe")
    if auth not in AUTHS or (auth == "oauth" and profil != "gmail"):
        raise ValueError("authentification inconnue (OAuth : Gmail seulement)")
    if auth == "oauth":
        _oauth().exiger_client()
    # Profils connus (ovh, gmail) : hôtes et ports du profil IMPOSÉS, ceux du corps ignorés (relecture #4746).
    libre = profil == "imap"
    e = {
        "local_user": local, "mode": "filtre", "profil": profil, "adresse": ext, "user": user,
        "host": hote((brut.get("host") if libre else None) or pr["imap_host"]),
        "port": port((brut.get("port") if libre else None) or pr["imap_port"]),
        "smtp_host": hote((brut.get("smtp_host") if libre else None) or pr["smtp_host"]),
        "smtp_port": port((brut.get("smtp_port") if libre else None) or pr["smtp_port"]),
        "envoi": bool(brut.get("envoi", True)), "deplacer": brut.get("deplacer") is True,
        "depuis": horodatage(),
        "ssl": "imaps", "auth": auth,
        "proprietaire": proprietaire(brut.get("proprietaire")), "suspendu": False,
        "auto": False,              # #4752 : jamais à la déclaration ; geste explicite (`auto ID on`) seulement
    }
    # OAuth : le mot de passe d'application reste FACULTATIF (seul l'envoi SMTP s'en sert : Postfix ne sait pas faire
    # XOAUTH2 sans greffon SASL hors Debian). Sans lui, envoi coupé, dit clairement par `envoi_motif`.
    if auth == "oauth" and not brut.get("password"):
        e["envoi"] = False
    else:
        e["password"] = secret_valide(brut.get("password"))
    if local and ext == local:
        raise ValueError("l'adresse externe ne peut pas être la boîte locale")
    hote_public(e["host"])          # tout profil : jamais une adresse privée ou locale
    hote_public(e["smtp_host"])
    return e


# ─── Fichiers ────────────────────────────────────────────────────────────────
def maintenant() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def horodatage(t: dt.datetime | None = None) -> str:
    return (t or maintenant()).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(action: str, **champs) -> None:
    ligne = {"ts": horodatage(), "module": "mail", "action": action,
             "acteur": os.environ.get("SBX_ACTEUR") or os.environ.get("SUDO_USER") or "root", **champs}
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"externes: audit non écrit ({exc.__class__.__name__})", file=sys.stderr)


def ecrire_json(chemin: str, donnees: dict, mode: int) -> None:
    d = os.path.dirname(chemin)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = chemin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(donnees, f)
    os.chmod(tmp, mode)
    os.replace(tmp, chemin)


def lire_json(chemin: str) -> dict:
    try:
        with open(chemin, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def dossier(proprio: str | None) -> str:
    return os.path.join(SECRETS, proprietaire(proprio) or ADMIN)


def chemin_secret(i: str, proprio: str | None) -> str:
    return os.path.join(dossier(proprio), ident(i) + ".json")


def _coherente(c: dict, f: str) -> bool:
    """Entrée lisible : identifiant = nom du fichier, propriétaire = nom du dossier, boîte locale absente ou valide."""
    i = os.path.basename(f)[:-5]
    d = os.path.basename(os.path.dirname(f))
    lu = c.get("local_user")
    return (c.get("id") == i and RE_ID.match(i) is not None and d == (c.get("proprietaire") or ADMIN)
            and (lu is None or RE_ADRESSE.match(str(lu)) is not None) and RE_ADRESSE.match(str(c.get("adresse") or "")) is not None)


def entrees() -> list:
    out = []
    for f in sorted(glob.glob(os.path.join(SECRETS, "*", "ext-*.json"))):
        c = lire_json(f)
        if _coherente(c, f):
            c["mode"] = "filtre"
            out.append(c)
    return out


def chemin_etat(i: str) -> str:
    return os.path.join(ETAT, ident(i) + ".json")


# ─── Liste, ajout, retrait ───────────────────────────────────────
def public(e: dict) -> dict:
    """Vue sans secret pour l'API et le panneau."""
    etat = lire_json(chemin_etat(e["id"]))
    jours = etat.get("compteurs") or {}
    total = {c: 0 for c in COULEURS}
    for _jour, cs in jours.items():
        for c, n in (cs or {}).items():
            if c in total and isinstance(n, int):
                total[c] += n
    return {k: e.get(k) for k in ("id", "local_user", "mode", "profil", "adresse", "host", "port", "user", "smtp_host",
                                   "smtp_port", "envoi", "proprietaire")} | {"deplacer": e.get("deplacer") is True,
        "suspendu": e.get("suspendu") is True, "auto": e.get("auto") is True, "depuis": e.get("depuis"),
        "lancement": etat.get("lancement"),
        "dernier": etat.get("dernier"), "dernier_ok": etat.get("dernier_ok"), "ok": etat.get("ok"),
        "erreur": etat.get("erreur"), "filtres_total": etat.get("filtres_total", 0),
        "deplaces_total": etat.get("deplaces_total", 0),
        "echecs_auth": etat.get("echecs_auth", 0),
        "prochain_essai": etat.get("prochain_essai"), "couleurs_30j": total, "reste": etat.get("reste", False),
        # #4750 : jamais un jeton, seulement l'état de la connexion Google.
        "auth": "oauth" if e.get("auth") == "oauth" else "mot_de_passe",
        "oauth_connecte": bool((e.get("oauth") or {}).get("refresh_token")) if e.get("auth") == "oauth" else None,
        "oauth_depuis": (e.get("oauth") or {}).get("depuis") if e.get("auth") == "oauth" else None,
        "oauth_reconnexion": e.get("auth") == "oauth" and etat.get("oauth_reconnexion") is True,
        "envoi_motif": ("envoi par le webmail impossible : Postfix ne sait pas s'authentifier chez Gmail par OAuth ; "
                        "ajoutez un mot de passe d'application pour envoyer") if e.get("auth") == "oauth" and not e.get("password") else None}


def lister(proprio: str | None = None) -> dict:
    out = [public(e) for e in entrees() if proprio is None or e.get("proprietaire") == proprio]
    return {"externes": out, "count": len(out), "profils": PROFILS, "max_par_personne": max_par_personne(),
            "oauth": {"configure": _oauth().statut()["configure"]},
            "deploiement": lire_json(os.path.join(ETAT, "deploiement.json")) or None,
            "preconfig": lire_json(os.path.join(ETAT, "preconfig.json")) or None}


class Inconnue(ValueError):
    """Boîte absente, ou d'une autre personne : même réponse (pas d'énumération des boîtes d'autrui)."""


def trouver(i: str) -> dict:
    """Entrée d'identifiant `i`, quel qu'en soit le propriétaire ; {} si absente."""
    i = ident(i)
    for e in entrees():
        if e["id"] == i:
            return e
    return {}


def exiger(i: str, proprio: str | None = None) -> dict:
    """Entrée de la boîte ; avec `proprio`, seulement si elle appartient à cette personne (sinon : « inconnue »)."""
    try:
        e = trouver(i)
    except ValueError:
        raise Inconnue("boîte inconnue") from None
    if not e or (proprio is not None and e.get("proprietaire") != proprio):
        raise Inconnue("boîte inconnue")
    return e


def enregistrer(e: dict) -> None:
    """SECRETS/<propriétaire>/<id>.json : dossier 0700 et fichier 0600 (root), quel que soit l'umask."""
    d = dossier(e.get("proprietaire"))
    os.makedirs(SECRETS, mode=0o700, exist_ok=True)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    ecrire_json(chemin_secret(e["id"], e.get("proprietaire")), e | {"mode": "filtre"}, 0o600)


class Frein(ValueError):
    """Trop de déclarations/retraits pour cette personne (#4740) : code 6, HTTP 429."""


def freiner(proprio: str, t: dt.datetime | None = None) -> None:
    """Au plus 1 geste par minute et FREIN_JOUR par 24 h, par personne ; le geste accepté est compté."""
    t = t or maintenant()
    f = os.path.join(ETAT, "personnes", proprietaire(proprio) + ".json")
    gestes = []
    for x in lire_json(f).get("gestes") or []:
        try:
            g = dt.datetime.fromisoformat(str(x).replace("Z", "+00:00"))
        except ValueError:
            continue
        if 0 <= (t - g).total_seconds() < 86400:
            gestes.append(g)
    if any((t - g).total_seconds() < FREIN_GESTE_S for g in gestes):
        raise Frein("patientez une minute entre deux déclarations ou retraits")
    if len(gestes) >= FREIN_JOUR:
        raise Frein(f"au plus {FREIN_JOUR} déclarations ou retraits par jour")
    ecrire_json(f, {"gestes": [horodatage(g) for g in gestes] + [horodatage(t)]}, 0o600)


class Conflit(ValueError):
    """Entrée déjà déclarée pour cette boîte : remplacer seulement sur demande explicite (« remplacer »)."""


def verrou_declarations():
    """Verrou BLOQUANT (borné) de toutes les déclarations : plafond, doublon d'adresse, frein et écriture d'un même
    geste ne s'entrelacent jamais avec un autre (deux ajouts simultanés ne passent pas tous deux le plafond)."""
    import time  # noqa: PLC0415
    os.makedirs(ETAT, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(ETAT, "declarations.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fin = time.monotonic() + ATTENTE_DECLARATION_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= fin:
                os.close(fd)
                raise Conflit("déclaration en cours : réessayez plus tard") from None
            time.sleep(0.05)


def ajouter(brut: dict, ct: str, wc: str, executer=None) -> dict:
    fd = verrou_declarations()
    try:
        e = _ajouter_sous_verrou(brut)
    finally:
        lacher(fd)
    appliquer_tout(ct, wc, executer)
    return public(e)


def _ajouter_sous_verrou(brut: dict) -> dict:
    """Nouvelle boîte (identifiant tiré au hasard). L'administrateur peut REMPLACER une boîte existante en donnant son
    `id` et `remplacer: true` : propriétaire, suspension, état et identifiant sont gardés. En libre-service, jamais."""
    e = valider_ajout(brut)
    avant = {}
    if brut.get("id") is not None:
        if e["proprietaire"] or brut.get("remplacer") is not True:
            raise ValueError("identifiant fourni : remplacement par l'administrateur seulement (remplacer : true)")
        avant = trouver(brut["id"])
        if not avant:
            raise Inconnue("boîte inconnue")
        e["id"], e["proprietaire"], e["suspendu"] = avant["id"], avant.get("proprietaire"), avant.get("suspendu") is True
        e["depuis"], e["deplacer"] = avant.get("depuis") or e["depuis"], avant.get("deplacer") is True
        e["auto"] = avant.get("auto") is True
        refresh = (avant.get("oauth") or {}).get("refresh_token")
        if refresh and e["auth"] == "oauth" and avant.get("adresse") == e["adresse"] and avant.get("id") == e["id"]:
            e["oauth"] = avant["oauth"]             # même boîte, même adresse : connexion Google gardée
        elif refresh:
            # Autre adresse ou retour au mot de passe : l'accès accordé à la box est rendu à Google, puis oublié.
            google = _oauth().revoquer(refresh)
            _oauth().oublier(refresh)
            audit("mail_externe_oauth_revocation", id=e["id"], proprietaire=e.get("proprietaire"), motif="remplacement",
                  google=google)
    else:
        e["id"] = nouvel_id()
        while trouver(e["id"]):
            e["id"] = nouvel_id()
    if e["proprietaire"] and not avant:
        siennes = [x for x in entrees() if x.get("proprietaire") == e["proprietaire"]]
        plafond = max_par_personne()
        if len(siennes) >= plafond:
            raise ValueError(f"plafond atteint : {plafond} boîtes externes par personne")
    for autre in entrees():
        if autre.get("adresse") == e["adresse"] and autre["id"] != e["id"]:
            # Une adresse externe n'est filtrée que par UNE entrée sur la box. Libre-service : message neutre, sans
            # confirmer qu'une autre personne a déclaré cette adresse.
            if e["proprietaire"]:
                raise ValueError("adresse externe refusée")
            raise Conflit("adresse externe déjà déclarée sur la box (remplacer par son identifiant : " + autre["id"] + ")")
    controler_liaison(e["local_user"], e["proprietaire"])
    if e["proprietaire"] and not avant:
        freiner(e["proprietaire"])
    enregistrer(e)
    audit("mail_externe_ajout", id=e["id"], boite=e["local_user"], profil=e["profil"], hote=e["host"], envoi=e["envoi"], auth=e["auth"],
          proprietaire=e["proprietaire"], remplacement=bool(avant))
    return e


def regler_deplacer(i: str, actif: bool, proprio: str | None = None) -> dict:
    """Observation (défaut) ou application des déplacements chez le fournisseur ; audité."""
    e = exiger(i, proprio)
    e["deplacer"] = actif is True
    enregistrer(e)
    audit("mail_externe_deplacer", id=e["id"], actif=e["deplacer"], proprietaire=e.get("proprietaire"))
    return public(e)


def regler_auto(i: str, actif: bool, proprio: str | None = None) -> dict:
    """#4752 : « filtrer automatiquement » (défaut : non). Sous le verrou des déclarations ; en libre-service, le frein
    par personne des déclarations s'applique (1 geste par minute, FREIN_JOUR par 24 h). Audité."""
    fd = verrou_declarations()
    try:
        e = exiger(i, proprio)
        if proprio is not None and e.get("suspendu") is True:
            raise ValueError("boîte suspendue par l'administrateur")
        if (e.get("auto") is True) != (actif is True):
            if proprio is not None:
                freiner(proprio)
            e["auto"] = actif is True
            enregistrer(e)
            audit("mail_externe_auto", id=e["id"], actif=e["auto"], proprietaire=e.get("proprietaire"))
    finally:
        lacher(fd)
    return public(e)


def motif_hors_auto(e: dict, etat: dict, t: dt.datetime | None = None) -> str | None:
    """Pourquoi la minuterie ne lance PAS cette boîte (None : elle la lance). Option absente = non."""
    if e.get("auto") is not True:
        return "auto_desactive"
    if e.get("suspendu") is True:
        return "suspendue"
    if e.get("auth") == "oauth" and (etat.get("oauth_reconnexion") is True
                                     or not (e.get("oauth") or {}).get("refresh_token")):
        return "reconnexion_google"
    if en_attente(etat, t):
        return "attente_authentification"
    return None


def relever_auto(ct: str, executer=None) -> dict:
    """Passage de la minuterie (#4752) : seules les boîtes « filtrer automatiquement » ; jamais `forcer` ; verrou par
    boîte (un filtrage manuel en cours l'emporte) ; suspension, attente après échecs et reconnexion Google respectées.
    Aucune boîte éligible : rien n'est posé dans le conteneur."""
    executer = executer or attach
    eligibles, ignorees = [], {}
    for e in entrees():
        m = motif_hors_auto(e, lire_json(chemin_etat(e["id"])))
        if m:
            ignorees[e["id"]] = m
        else:
            eligibles.append(e)
    resultats = {}
    if eligibles:
        if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", RELEVE_CT, "0700", entree=releve_source()).returncode != 0:
            raise RuntimeError("relevé non posé dans le conteneur")
        for e in eligibles:
            try:
                fd = verrou(e["id"])
            except EnCours:
                resultats[e["id"]] = {"ok": False, "erreur": "filtrage_en_cours"}
                continue
            try:
                resultats[e["id"]] = _relever_une(ct, e, executer, False, False)
            except Exception as exc:  # noqa: BLE001 — une boîte en panne n'arrête jamais la passe
                # Classe seulement : le message pourrait citer la requête (identifiants sur l'entrée standard).
                resultats[e["id"]] = {"ok": False, "erreur": exc.__class__.__name__}
                audit("mail_externe_auto_echec", id=e["id"], erreur=exc.__class__.__name__,
                      proprietaire=e.get("proprietaire"))
            finally:
                lacher(fd)
    if eligibles or any(m != "auto_desactive" for m in ignorees.values()):
        audit("mail_externe_auto_passage", lancees=len(eligibles), ok=sum(1 for r in resultats.values() if r.get("ok")),
              ignorees={k: v for k, v in ignorees.items() if v != "auto_desactive"})
    return {"resultats": resultats, "ignorees": ignorees}


def suspendre(i: str, actif: bool) -> dict:
    """Administrateur seulement (#4740) : une boîte suspendue n'est plus filtrée ; audité."""
    e = exiger(i)
    e["suspendu"] = actif is True
    enregistrer(e)
    audit("mail_externe_suspension", id=e["id"], suspendu=e["suspendu"], proprietaire=e.get("proprietaire"))
    return public(e)


def lier(i: str, local, ct: str, wc: str, executer=None, proprio: str | None = None) -> dict:
    """Lie (ou délie avec None/« - ») la boîte externe à une boîte locale : identité webmail + envoi par le fournisseur.
    En libre-service, l'API ne transmet que la boîte liée à la session de la personne."""
    fd = verrou_declarations()
    try:
        e = exiger(i, proprio)
        lu = boite_locale(local)
        if lu and lu == e["adresse"]:
            raise ValueError("l'adresse externe ne peut pas être la boîte locale")
        controler_liaison(lu, e.get("proprietaire"))
        if e.get("local_user") == lu:
            return public(e)
        if proprio is not None:
            freiner(proprio)
        e["local_user"] = lu
        enregistrer(e)
        audit("mail_externe_liaison", id=e["id"], boite=lu, proprietaire=e.get("proprietaire"))
    finally:
        lacher(fd)
    appliquer_tout(ct, wc, executer)
    return public(e)


def retirer(i: str, ct: str, wc: str, executer=None, proprio: str | None = None) -> dict:
    e = exiger(i, proprio)
    i = e["id"]
    try:
        fd = verrou(i)                  # jamais pendant un filtrage de la boîte ; contrôle et retrait sous le verrou
    except EnCours:
        raise Conflit("filtrage en cours : réessayez plus tard") from None
    try:
        e = exiger(i, proprio)
        if proprio is not None:
            if e.get("suspendu") is True:
                raise ValueError("boîte suspendue par l'administrateur : retrait refusé")
            freiner(proprio)
        for f in (chemin_secret(i, e.get("proprietaire")), chemin_etat(i)):
            try:
                os.unlink(f)
            except FileNotFoundError:
                pass
    finally:
        lacher(fd)
    refresh = (e.get("oauth") or {}).get("refresh_token")
    if refresh:                         # #4750 : l'accès accordé à la box est rendu à Google (au mieux)
        audit("mail_externe_oauth_revocation", id=i, proprietaire=e.get("proprietaire"), motif="retrait",
              google=_oauth().revoquer(refresh))
    audit("mail_externe_retrait", id=i, boite=e.get("local_user"), proprietaire=e.get("proprietaire"), acteur_personne=proprio)
    appliquer_tout(ct, wc, executer)
    return {"ok": True, "id": i}


# ─── Exécution dans les conteneurs ───────────────────────────────────────────
def attach(ct: str, *cmd: str, entree: str | bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    texte = not isinstance(entree, bytes)
    return subprocess.run(["lxc-attach", "-n", ct, "--", "env", "HOME=/root", *cmd], input=entree, capture_output=True,
                          text=texte, timeout=timeout, check=False)


def conteneur_actif(ct: str) -> bool:
    try:
        r = subprocess.run(["lxc-info", "-n", ct, "-sH"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.stdout.strip() == "RUNNING"


SCRIPT_ECRIRE = r'''set -eu; umask 077; mkdir -p "$(dirname "$1")"; [ -L "$1" ] && exit 6; rm -f "$1.new"; cat > "$1.new"; chmod "$2" "$1.new"; mv -f "$1.new" "$1"'''
SCRIPT_SAUVER = r'''for f in "$@"; do mkdir -p "$(dirname "$f")" || exit 1; rm -f "$f.avant-ext" "$f.absent-ext"; if [ -f "$f" ]; then cp -p "$f" "$f.avant-ext"; else : > "$f.absent-ext"; fi; done'''
SCRIPT_RESTAURER = r'''for f in "$@"; do if [ -f "$f.absent-ext" ]; then rm -f "$f"; elif [ -f "$f.avant-ext" ]; then mv -f "$f.avant-ext" "$f"; fi; rm -f "$f.absent-ext" "$f.avant-ext"; done'''
SCRIPT_NETTOYER = r'''for f in "$@"; do rm -f "$f.avant-ext" "$f.absent-ext"; done'''


# ─── Envoi : cartes Postfix ──────────────────────────────────────────────────
def generer_postfix(liste: list) -> dict:
    """Trois cartes (texte) depuis les entrées filtrées avec envoi ET liées à une boîte locale (#4744 : sans boîte
    locale, aucun compte ne peut s'authentifier en submission pour cette adresse : rien n'est posé)."""
    transport, sasl, login = [], [], []
    for e in sorted((x for x in liste if x.get("mode") == "filtre" and x.get("envoi") and x.get("local_user")
                     and x.get("password")),      # #4750 : boîte OAuth sans mot de passe d'application : pas d'envoi
                    key=lambda x: x["adresse"]):
        a = adresse(e["adresse"])
        h, p = hote(e["smtp_host"]), port(e["smtp_port"])
        transport.append(f"{a} FILTER sbxext:[{h}]:{p}")
        sasl.append(f"{a} {e['user']}:{secret_valide(e['password'])}")
        login.append(f"{a} {adresse(e['local_user'])}")
    return {PF_TRANSPORT: "\n".join(transport) + "\n", PF_SASL: "\n".join(sasl) + "\n", PF_LOGIN: "\n".join(login) + "\n"}


SBXEXT_OPTIONS = {
    "smtp_tls_wrappermode": "yes", "smtp_tls_security_level": "secure", "smtp_tls_secure_cert_match": "nexthop",
    "smtp_tls_CAfile": "/etc/ssl/certs/ca-certificates.crt", "smtp_sasl_auth_enable": "yes",
    "smtp_sasl_password_maps": "hash:" + PF_SASL, "smtp_sender_dependent_authentication": "yes",
    "smtp_sasl_security_options": "noanonymous", "smtp_sasl_tls_security_options": "noanonymous",
}
# Le transport du fournisseur n'est choisi QUE sur submission/submissions, après le contrôle du propriétaire :
# `check_sender_access` rend « FILTER sbxext:[hôte]:port » pour ce seul message. Jamais de carte de transport globale
# (sender_dependent_default_transport_maps) : un message renvoyé, un alias, une redirection Sieve ou une liste mlmmj
# dont l'enveloppe porte l'adresse externe partirait sinon par le SMTP du fournisseur avec les identifiants de la
# personne (relais ouvert).
SUBMISSION_OPTIONS = {"smtpd_sender_login_maps": "hash:" + PF_LOGIN,
                      "smtpd_sender_restrictions": "reject_known_sender_login_mismatch,check_sender_access,hash:" + PF_TRANSPORT}
# Version précédente de cette PR (jamais publiée) : retirée si elle pointe sur notre carte.
SCRIPT_SANS_GLOBAL = r'''set -euf; [ "$(postconf -h sender_dependent_default_transport_maps)" = "hash:$1" ] && postconf -X sender_dependent_default_transport_maps; true'''


CLASSE = "sbx_externe_proprio"
# Port 25 (#4729) : un client de mynetworks (relais sans authentification) ne peut pas non plus utiliser une adresse
# externe déclarée sans être la boîte propriétaire. Seuls les clients de mynetworks entrent dans la classe : le courrier
# entrant d'Internet (MAIL FROM = l'adresse externe, cas légitime) n'est jamais concerné. La valeur existante de
# smtpd_sender_restrictions est gardée, notre contrôle est mis en tête (idempotent).
SCRIPT_RELAIS = r'''set -euf; umask 077
f="$1"; classe="$2"
case "$classe" in *[!a-z_]*|'') exit 5;; esac
# Lignes CIDR valides seulement (IPv4 nue -> /32, [IPv6]/n -> IPv6/n) ; nom d'hôte, fichier, table : ignorés.
postconf -h mynetworks | tr ', \t' '\n\n\n' | sed 's/^\[\([^]]*\)\]/\1/' | awk -v c="$classe" '
  /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $0 "/32\t" c; next }
  /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/([0-9]|[12][0-9]|3[0-2])$/ { print $0 "\t" c; next }
  /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$/ { print $0 "\t" c; next }' > "$f.new"
# Validation avant bascule : chaque ligne relue, et la table doit être acceptée par Postfix.
awk -F '\t' 'NF != 2 { exit 1 }' "$f.new"
postmap -q 127.0.0.1 "cidr:$f.new" >/dev/null 2>&1 || [ "$?" -eq 1 ]
mv -f -- "$f.new" "$f"
cur=$(postconf -h smtpd_sender_restrictions | tr ',' ' ' | sed "s|check_client_access cidr:$f||g")
postconf -e "smtpd_sender_restrictions=check_client_access cidr:$f $(printf '%s' "$cur" | tr -s ' ' | sed 's/^ //')"'''


# Classe ajoutée à smtpd_restriction_classes sans écraser les classes existantes (idempotent).
SCRIPT_CLASSE = r'''set -euf; c="$1"; case "$c" in *[!a-z_]*|'') exit 5;; esac
cur=$(postconf -h smtpd_restriction_classes | tr ',' ' ')
for x in $cur; do [ "$x" = "$c" ] && exit 0; done
postconf -e "smtpd_restriction_classes=$(printf '%s %s' "$cur" "$c" | tr -s ' ' | sed 's/^ //')"'''


def commandes_postconf() -> list:
    """Réglages posés par `postconf` (jamais d'édition de main.cf/master.cf à la main)."""
    cmds = [["sh", "-c", SCRIPT_SANS_GLOBAL, "sbx", PF_TRANSPORT],
            ["postconf", "-e", "smtpd_sender_login_maps=hash:" + PF_LOGIN],
            ["sh", "-c", SCRIPT_CLASSE, "sbx", CLASSE],
            ["postconf", "-e", CLASSE + "=reject_known_sender_login_mismatch"],
            ["sh", "-c", SCRIPT_RELAIS, "sbx", PF_RELAIS, CLASSE],
            ["postconf", "-M", "sbxext/unix=sbxext unix - - n - - smtp"]]
    cmds += [["postconf", "-P", f"sbxext/unix/{k}={v}"] for k, v in SBXEXT_OPTIONS.items()]
    for service in ("submission/inet", "submissions/inet"):
        cmds += [["postconf", "-P", f"{service}/{k}={v}"] for k, v in SUBMISSION_OPTIONS.items()]
    return cmds


def deployer_postfix(ct: str, liste: list, executer=attach) -> None:
    cartes = generer_postfix(liste)
    executer(ct, "sh", "-c", SCRIPT_NETTOYER, "sbx", *PF_FICHIERS)       # restes d'une pose interrompue
    if executer(ct, "sh", "-c", SCRIPT_SAUVER, "sbx", *PF_FICHIERS).returncode != 0:
        raise RuntimeError("postfix : sauvegarde impossible — rien n'a changé")

    def retour(motif: str) -> None:
        executer(ct, "sh", "-c", SCRIPT_RESTAURER, "sbx", *PF_FICHIERS)
        for f in (PF_TRANSPORT, PF_SASL, PF_LOGIN):
            executer(ct, "sh", "-c", 'umask 077; [ -f "$1" ] && postmap "$1"; true', "sbx", f)
        executer(ct, "postfix", "reload")
        audit("mail_externe_postfix_retour", motif=motif)
        raise RuntimeError(f"postfix : échec ({motif}) — configuration précédente remise")

    for chemin, texte in cartes.items():
        # 0600 root : la carte SASL porte des mots de passe ; postmap sous umask 077 garde le .db en 0600.
        if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", chemin, "0600", entree=texte).returncode != 0:
            retour("ecriture")
        if executer(ct, "sh", "-c", 'umask 077; postmap "$1"', "sbx", chemin).returncode != 0:
            retour("postmap")
    for cmd in commandes_postconf():
        if executer(ct, *cmd).returncode != 0:
            retour("postconf")
    if executer(ct, "postfix", "check").returncode != 0:
        retour("check")
    if executer(ct, "postfix", "reload").returncode != 0:
        retour("reload")
    executer(ct, "sh", "-c", SCRIPT_NETTOYER, "sbx", *PF_FICHIERS)
    audit("mail_externe_postfix_pose", expediteurs=sum(1 for e in liste if e.get("mode") == "filtre" and e.get("envoi")
                                                        and e.get("local_user") and e.get("password")))


# ─── Usurpation : règle rspamd ───────────────────────────────────────────────
def usurpation_active() -> bool:
    try:
        import tomllib  # noqa: PLC0415
        with open(CONFIG, "rb") as f:
            return bool(tomllib.load(f).get("externes", {}).get("usurpation", True))
    except (OSError, ValueError, ModuleNotFoundError):
        return True


def usurpation_externe(adresses: set, de: str | None, authentifie: bool, dmarc: str, spf: str, dkim: str,
                       ip_connue: bool = True) -> bool:
    """MIROIR de sbx_externes.lua::sbx_externe_usurpation (seul testé) : From = une adresse externe déclarée, message
    non soumis par une session de la box, et non authentifié par le fournisseur (DMARC en échec, ou ni DKIM ni SPF).
    Sans IP client fiable (boîte externe sans Authentication-Results connu), SPF ne compte pas."""
    if authentifie or not de or de.lower() not in adresses:
        return False
    if not ip_connue:
        spf = "none"
    return dmarc == "fail" or (dkim != "allow" and spf != "pass")


def generer_map(liste: list) -> str:
    if not usurpation_active():
        return ""
    return "".join(sorted({adresse(e["adresse"]) + "\n" for e in liste if e.get("mode") == "filtre" and e.get("adresse")}))


def deployer_rspamd(ct: str, liste: list, executer=attach) -> None:
    lua = open(os.path.join(TEMPLATES, "rspamd", "sbx_externes.lua"), encoding="utf-8").read()
    if executer(ct, "sh", "-c", SCRIPT_SAUVER, "sbx", *RS_FICHIERS).returncode != 0:
        raise RuntimeError("rspamd : sauvegarde impossible — rien n'a changé")

    def retour(motif: str) -> None:
        executer(ct, "sh", "-c", SCRIPT_RESTAURER, "sbx", *RS_FICHIERS)
        executer(ct, "systemctl", "reload-or-restart", "rspamd")
        audit("mail_externe_rspamd_retour", motif=motif)
        raise RuntimeError(f"rspamd : échec ({motif}) — configuration précédente remise")

    if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", RS_LUA, "0644", entree=lua).returncode != 0:
        retour("ecriture")
    if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", RS_MAP, "0644", entree=generer_map(liste)).returncode != 0:
        retour("ecriture")
    ligne = "dofile('/etc/rspamd/sbx_externes.lua')  -- SecuBox #4729"
    if executer(ct, "sh", "-c", 'touch "$2"; grep -qF "$1" "$2" || printf "%s\\n" "$1" >> "$2"', "sbx", ligne, RS_LOCAL).returncode != 0:
        retour("include")
    if executer(ct, "rspamadm", "configtest").returncode != 0:
        retour("configtest")
    if executer(ct, "systemctl", "reload-or-restart", "rspamd").returncode != 0:
        retour("reload")
    executer(ct, "sh", "-c", SCRIPT_NETTOYER, "sbx", *RS_FICHIERS)


# ─── Webmail : identités Roundcube ───────────────────────────────────────────
MARQUE_RC = "SecuBox boîte externe"     # seules les identités portant cette marque sont retirées par la box


def sql_identites(liste: list, avant: set) -> tuple[str, set]:
    """SQL (sqlite) qui ajoute l'identité de chaque adresse externe à SA boîte et retire celles que la box avait
    posées et qui ne sont plus déclarées. Les adresses sont validées par RE_ADRESSE (aucune apostrophe possible)."""
    voulues = {(adresse(e["local_user"]), adresse(e["adresse"])) for e in liste
               if e.get("mode") == "filtre" and e.get("envoi") and e.get("local_user") and e.get("password")}
    avant = {(adresse(lu), adresse(ext)) for lu, ext in avant}
    sql = ["BEGIN;"]
    for lu, ext in sorted(voulues):
        sql.append(
            "INSERT INTO identities (user_id, changed, del, standard, name, organization, email) "
            f"SELECT u.user_id, datetime('now'), 0, 0, '{ext}', '{MARQUE_RC}', '{ext}' FROM users u WHERE u.username = '{lu}' "
            f"AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.user_id AND i.email = '{ext}' AND i.del = 0);")
    for lu, ext in sorted(avant - voulues):
        sql.append(f"UPDATE identities SET del = 1, changed = datetime('now') WHERE email = '{ext}' AND standard = 0 AND organization = '{MARQUE_RC}' "
                   f"AND user_id IN (SELECT user_id FROM users WHERE username = '{lu}');")
    sql.append("COMMIT;")
    return "\n".join(sql) + "\n", voulues


def deployer_identites(wc: str, liste: list, executer=attach) -> None:
    f = os.path.join(ETAT, "identites.json")
    avant = set()
    for x in lire_json(f).get("posees", []):
        try:
            if isinstance(x, list) and len(x) == 2:
                avant.add((adresse(x[0]), adresse(x[1])))     # relu depuis le disque : revalidé avant le SQL
        except ValueError:
            continue
    sql, voulues = sql_identites(liste, avant)
    # La base est souvent déclarée dans config.inc.php.local seulement (gk2, 15/12) : il fait foi, lu en premier.
    r = executer(wc, "sh", "-c", "grep -ho 'sqlite:///[^?\"'\"'\"']*' /etc/roundcube/config.inc.php.local "
                 "/etc/roundcube/debian-db.php /etc/roundcube/config.inc.php 2>/dev/null | head -1 | sed 's#^sqlite:///#/#'")
    db = (r.stdout or "").strip()
    if r.returncode != 0 or not db.startswith("/"):
        raise RuntimeError("roundcube : base sqlite introuvable")
    # Écrit par le PROPRIÉTAIRE de la base (www-data) : sqlite3 en root laisserait un journal root illisible par Roundcube.
    ecrire = 'o=$(stat -c %U "$1") || exit 1; if [ "$o" = root ]; then exec sqlite3 -bail "$1"; fi; exec runuser -u "$o" -- sqlite3 -bail "$1"'
    if executer(wc, "sh", "-c", ecrire, "sh", db, entree=sql).returncode != 0:
        raise RuntimeError("roundcube : identités non posées")
    ecrire_json(f, {"posees": sorted([list(x) for x in voulues])}, 0o600)


CHAMPS_POSE = ("id", "local_user", "mode", "adresse", "user", "password", "smtp_host", "smtp_port", "envoi")


def empreinte_pose(liste: list) -> str:
    """Empreinte de ce que posent Postfix/rspamd/webmail. HMAC à clé locale (0600) : le mot de passe y entre sans
    qu'une empreinte nue permette de le deviner hors de la box."""
    os.makedirs(ETAT, mode=0o700, exist_ok=True)
    fk = os.path.join(ETAT, "empreinte.key")
    try:
        with open(fk, "rb") as f:
            cle = f.read()
    except OSError:
        cle = b""
    if len(cle) < 32:
        cle = os.urandom(32)
        fd = os.open(fk, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(cle)
    donnees = json.dumps({"u": usurpation_active(), "l": sorted(([{k: e.get(k) for k in CHAMPS_POSE} for e in liste]),
                                                              key=lambda x: str(x["id"]))}, sort_keys=True)
    return hmac.new(cle, donnees.encode(), hashlib.sha256).hexdigest()


def appliquer_tout(ct: str, wc: str, executer=None, forcer: bool = False) -> list:
    """Postfix, rspamd, Roundcube. Un conteneur arrêté : posé au prochain `deploy` (postinst, passage)."""
    executer = executer or attach
    liste, erreurs = entrees(), []
    # Aucune boîte filtrée et rien jamais posé : Postfix et rspamd restent intacts (pas de réglage inutile sur le parc).
    marque = os.path.join(ETAT, "pose")
    utile = any(e.get("mode") == "filtre" for e in liste) or os.path.exists(marque)
    # Configuration générée inchangée depuis la dernière pose réussie : rien à reposer (ni Postfix, ni rspamd, ni webmail).
    f_emp, emp = os.path.join(ETAT, "pose.empreinte"), empreinte_pose(liste)
    dep = lire_json(os.path.join(ETAT, "deploiement.json"))
    if utile and not forcer and dep.get("ok") is True and lire_json(f_emp).get("e") == emp:
        return []
    if utile and ct and (executer is not attach or conteneur_actif(ct)):
        for fn in (deployer_postfix, deployer_rspamd):
            try:
                fn(ct, liste, executer)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                erreurs.append(str(exc))
        if not erreurs:
            os.makedirs(ETAT, mode=0o700, exist_ok=True)
            open(marque, "a").close()
    if utile and wc and (executer is not attach or conteneur_actif(wc)):
        try:
            deployer_identites(wc, liste, executer)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            erreurs.append(str(exc))
    if utile:
        # Lu par le panneau : « envoi non posé » tant que la dernière pose a été défaite (retour arrière).
        ecrire_json(os.path.join(ETAT, "deploiement.json"), {"ok": not erreurs, "erreurs": erreurs[:5], "ts": horodatage()}, 0o600)
        ecrire_json(f_emp, {"e": emp if not erreurs else None}, 0o600)
    for e in erreurs:
        print("externes: " + e, file=sys.stderr)
    return erreurs


# ─── Relève ──────────────────────────────────────────────────────────────────
def attente_auth(echecs: int) -> int:
    return min(BACKOFF_BASE_S * (2 ** max(0, echecs - 1)), BACKOFF_MAX_S)


def en_attente(etat: dict, t: dt.datetime | None = None) -> bool:
    p = etat.get("prochain_essai")
    if not p:
        return False
    try:
        return dt.datetime.fromisoformat(p.replace("Z", "+00:00")) > (t or maintenant())
    except ValueError:
        return False


# ─── Règles : traduction du Sieve de la box (lib/mail/arc.py) ──────────────
def _arc():
    sys.path.insert(0, ICI)
    try:
        import arc  # noqa: PLC0415
    finally:
        sys.path.remove(ICI)
    return arc


_OAUTH = None


def _oauth():
    """lib/mail/oauth_google.py (#4750), chargé une fois : son cache de jetons d'accès vit le temps du processus."""
    global _OAUTH
    if _OAUTH is None:
        sys.path.insert(0, ICI)
        try:
            import oauth_google  # noqa: PLC0415
        finally:
            sys.path.remove(ICI)
        _OAUTH = oauth_google
    return _OAUTH


def plan_regles(politique: dict, regles: dict) -> list:
    """Sous-ensemble du Sieve de la box, rejoué chez le fournisseur, dans l'ordre de generer_global puis
    generer_boite. Un message n'étant qu'à UN endroit chez le fournisseur, le premier dossier retenu l'emporte.
    Hors du sous-ensemble : le renvoi (`renvoi_vert`, jamais de redirection depuis la boîte d'un tiers), la recherche
    de mots dans le CORPS (seul le sujet est lu) et le script personnel de la personne."""
    a = _arc()
    p = a.valider_politique(politique)
    plan = [{"si": {"couleurs": ["violet"]}, "dossier": a.QUARANTAINE, "stop": True}]
    for c in ("rouge", "orange"):
        if p[c] != "aucun":
            plan.append({"si": {"couleurs": [c]}, "dossier": a.DOSSIER_ACTION[p[c]], "stop": True})
    plan.append({"si": {"spam": True}, "dossier": a.JUNK, "stop": True})
    r = regles
    if r.get("alerte_paiement"):
        plan.append({"si": {"couleurs": ["jaune", "orange"], "sujet": list(a.MOTS_PAIEMENT)}, "mot": a.DRAPEAU_ALERTE})
    if r.get("promotions"):
        plan.append({"si": {"publicitaire": True}, "dossier": a.PROMOTIONS})
    if r.get("a_verifier"):
        si = {"couleurs": ["orange"]} | ({"publicitaire": False} if r.get("promotions") else {})
        plan.append({"si": si, "dossier": a.A_VERIFIER})
    if r.get("factures"):
        plan.append({"si": {"couleurs": ["vert", "bleu"], "sujet": list(a.MOTS_FACTURE)}, "dossier": a.FACTURES})
    return plan


def regles_de(boite: str | None) -> tuple[dict, dict]:
    """Politique (mail.toml) et règles toutes faites (arc.db). Les règles de « Mon courrier » sont rangées par boîte
    locale : elles s'appliquent si la boîte externe est liée à une boîte locale (#4744) ; sinon politique
    d'administration + règles par défaut (aucune règle personnelle). Illisibles : valeurs par défaut."""
    a = _arc()
    try:
        politique = a.lire_politique(CONFIG)
    except (OSError, ValueError) as exc:
        print(f"externes: politique illisible ({exc.__class__.__name__}), défaut", file=sys.stderr)
        politique = dict(a.POLITIQUE_DEFAUT)
    regles = dict(a.REGLES_DEFAUT)
    db = os.path.join(os.environ.get("SECUBOX_MAIL_ETAT", a.ETAT_DIR), "arc.db")
    if boite and os.path.exists(db):
        try:
            c = a.base(db)
            try:
                regles = a.lire_regles(c, boite)
            finally:
                c.close()
        except (OSError, a.sqlite3.Error) as exc:
            print(f"externes: règles illisibles ({exc.__class__.__name__}), défaut", file=sys.stderr)
    return politique, regles


# ─── Filtrage ────────────────────────────────────────────────────────────────
def requete(e: dict, etat: dict, plan: list | None = None, jeton: str | None = None) -> dict:
    """Entrée standard du filtrage (porte le mot de passe ou le jeton d'accès OAuth : jamais en argument, jamais
    journalisée). Avec `jeton` (#4750), XOAUTH2 et aucun mot de passe transmis."""
    imap = {"host": e["host"], "port": int(e.get("port", 993)), "user": e["user"]}
    imap |= {"oauth": jeton} if jeton else {"password": e.get("password") or ""}
    return {"boite": e.get("local_user") or e["adresse"], "imap": imap,
            "plan": plan or [], "plafonds": e.get("plafonds") or {},
            "deplacer": e.get("deplacer") is True, "depuis": e.get("depuis"),
            "authserv": (PROFILS.get(e.get("profil")) or {}).get("authserv"),
            "etat": {"dossiers": etat.get("dossiers") or {}}}


def fusionner(etat: dict, sortie: dict, t: dt.datetime | None = None) -> dict:
    t = t or maintenant()
    n = {k: v for k, v in etat.items() if k not in ("vus", "a_reprendre", "importes_total", "ignores_taille_total")}
    n["dernier"] = horodatage(t)
    ok = bool(sortie.get("ok"))
    n["ok"], n["erreur"], n["reste"] = ok, (None if ok else str(sortie.get("erreur") or "inconnue")[:80]), bool(sortie.get("reste"))
    if isinstance(sortie.get("etat"), dict):            # progrès partiel gardé même en échec
        n["dossiers"] = sortie["etat"].get("dossiers") or n.get("dossiers") or {}
    if ok:
        n["dernier_ok"], n["echecs_auth"], n["prochain_essai"] = horodatage(t), 0, None
    elif sortie.get("auth_echec"):
        n["echecs_auth"] = int(n.get("echecs_auth", 0)) + 1
        n["prochain_essai"] = horodatage(t + dt.timedelta(seconds=attente_auth(n["echecs_auth"])))
    jour = t.strftime("%Y%m%d")
    cs = dict(n.get("compteurs") or {})
    j = dict(cs.get(jour) or {})
    for c, k in (sortie.get("couleurs") or {}).items():
        if isinstance(k, int):
            j[c] = j.get(c, 0) + k
    cs[jour] = j
    n["compteurs"] = {d: cs[d] for d in sorted(cs)[-COMPTEURS_JOURS:]}
    for total, k in (("filtres_total", "filtres"), ("deplaces_total", "deplaces")):
        n[total] = int(n.get(total, 0)) + int(sortie.get(k) or 0)
    return n


def releve_source() -> str:
    with open(os.path.join(ICI, "externes_releve.py"), encoding="utf-8") as f:
        return f.read()


class EnCours(RuntimeError):
    """Un filtrage de cette boîte tourne déjà."""


def verrou(i: str):
    """Verrou non bloquant par boîte (ETAT/<id>.lock) : deux filtrages concurrents ne se marchent jamais dessus."""
    os.makedirs(ETAT, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(ETAT, ident(i) + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise EnCours("filtrage déjà en cours") from None
    return fd


def lacher(fd) -> None:
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


def trop_tot(etat: dict, t: dt.datetime | None = None) -> bool:
    """Dernier lancement il y a moins de DELAI_USAGER_S (#4740) ; horodatage illisible : pas de blocage."""
    p = etat.get("lancement")
    if not p:
        return False
    try:
        ecart = ((t or maintenant()) - dt.datetime.fromisoformat(p.replace("Z", "+00:00"))).total_seconds()
    except ValueError:
        return False
    return 0 <= ecart < DELAI_USAGER_S


def etat_boite(i: str, proprio: str | None = None) -> dict:
    """Pour l'API avant de lancer : filtrage en cours ? attente après échecs d'authentification ? suspendue ? trop tôt ?"""
    entree = exiger(i, proprio)
    i = entree["id"]
    try:
        lacher(verrou(i))
        en_cours = False
    except EnCours:
        en_cours = True
    e = lire_json(chemin_etat(i))
    return {"id": i, "local_user": entree.get("local_user"), "en_cours": en_cours, "attente": en_attente(e), "prochain_essai": e.get("prochain_essai"),
            "suspendu": entree.get("suspendu") is True, "trop_tot": trop_tot(e), "delai_s": DELAI_USAGER_S}


def relever(ct: str, cible: str | None = None, executer=attach, forcer: bool = False, usager: bool = False,
            proprio: str | None = None) -> dict:
    """Filtre les boîtes déclarées (ou la seule `cible`). Une ligne d'audit par action appliquée chez le fournisseur."""
    resultats = {}
    if proprio is not None:
        exiger(cible or "", proprio)        # une personne ne lance que SA boîte, jamais « toutes »
    if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", RELEVE_CT, "0700", entree=releve_source()).returncode != 0:
        raise RuntimeError("relevé non posé dans le conteneur")
    for e in entrees():
        i = e["id"]
        if cible and cible != i:
            continue
        try:
            fd = verrou(i)
        except EnCours:
            resultats[i] = {"ok": False, "erreur": "filtrage_en_cours"}
            continue
        try:
            resultats[i] = _relever_une(ct, e, executer, forcer, usager)
        finally:
            lacher(fd)
    return resultats


def _jeton_oauth(e: dict, f: str, etat: dict):
    """Jeton d'accès pour XOAUTH2, ou le résultat d'échec à rendre tel quel (dict). Jamais d'attente exponentielle :
    invalid_grant pose « reconnexion Google requise » ; Google injoignable : simple échec, réessayable."""
    o = _oauth()
    refresh = (e.get("oauth") or {}).get("refresh_token")
    if not refresh:
        return {"ok": False, "erreur": "oauth_a_connecter"}
    try:
        return o.jeton_acces(refresh)
    except o.ReconnexionRequise:
        if etat.get("oauth_reconnexion") is not True:
            audit("mail_externe_oauth_reconnexion", id=e["id"], motif="invalid_grant", proprietaire=e.get("proprietaire"))
        erreur = "reconnexion_google"
    except (o.Indisponible, o.NonConfigure) as exc:
        erreur = "oauth_non_configure" if isinstance(exc, o.NonConfigure) else "oauth_indisponible"
    n = dict(etat) | {"dernier": horodatage(), "ok": False, "erreur": erreur}
    if erreur == "reconnexion_google":
        n["oauth_reconnexion"] = True
    ecrire_json(f, n, 0o600)
    return {"ok": False, "erreur": erreur}


# ─── OAuth2 Google (#4750) ───────────────────────────────────────────────────
def oauth_debut(i: str, porteur: str, retour: str, proprio: str | None = None) -> dict:
    """URL d'autorisation Google pour la boîte Gmail `i` (de `proprio` en libre-service). Audité, sans le state."""
    e = exiger(i, proprio)
    if e.get("profil") != "gmail":
        raise ValueError("connexion Google : boîtes Gmail seulement")
    if e.get("suspendu") is True and proprio is not None:
        raise ValueError("boîte suspendue par l'administrateur")
    r = _oauth().ouvrir(ETAT, e["id"], e.get("proprietaire"), str(porteur or "")[:64], e["adresse"], retour)
    audit("mail_externe_oauth_debut", id=e["id"], proprietaire=e.get("proprietaire"), porteur=str(porteur or "")[:64])
    return r


def oauth_fin(brut: dict) -> dict:
    """Retour de Google : {state, code | error, porteur?}. Rend {ok, retour, id?, motif?} ; jamais un jeton.
    Le state est consommé avant tout contrôle ; la boîte et son propriétaire sont relus et doivent être inchangés."""
    o = _oauth()
    brut = brut if isinstance(brut, dict) else {}
    try:
        rec = o.consommer(ETAT, str(brut.get("state") or ""), str(brut.get("porteur") or "") or None,
                          lien=str(brut.get("lien") or "") or None)
    except o.StateRefuse as exc:
        audit("mail_externe_oauth_refus", motif=exc.motif)
        return {"ok": False, "motif": exc.motif, "retour": "admin"}
    retour, i = rec.get("retour") if rec.get("retour") in o.RETOURS else "admin", str(rec.get("id") or "")

    def refus(motif: str) -> dict:
        audit("mail_externe_oauth_refus", id=i, proprietaire=rec.get("proprietaire"), porteur=rec.get("porteur"), motif=motif)
        return {"ok": False, "motif": motif, "retour": retour, "id": i}

    if brut.get("error"):
        return refus("refus_google" if str(brut.get("error")) == "access_denied" else "erreur_google")
    fd = verrou_declarations()
    try:
        try:
            e = trouver(i)
        except ValueError:
            e = {}
        if not e or e.get("proprietaire") != rec.get("proprietaire") or e.get("profil") != "gmail":
            return refus("boite_changee")
        try:
            d = o.echanger(str(brut.get("code") or ""), str(rec.get("verificateur") or ""))
        except o.StateRefuse as exc:
            return refus(exc.motif)
        except (o.Indisponible, o.NonConfigure):
            return refus("google_injoignable")
        try:
            compte = o.adresse_du_compte(d["access_token"])
        except (o.StateRefuse, o.Indisponible) as exc:
            o.revoquer(d["refresh_token"])          # accès accordé mais compte non vérifié : rendu à Google
            return refus(exc.motif if isinstance(exc, o.StateRefuse) else "google_injoignable")
        if compte != e["adresse"]:
            o.revoquer(d["refresh_token"])
            return refus("autre_compte_google")
        ancien = (e.get("oauth") or {}).get("refresh_token")
        e["auth"], e["oauth"] = "oauth", {"refresh_token": d["refresh_token"], "depuis": horodatage()}
        enregistrer(e)
    finally:
        lacher(fd)
    if ancien and ancien != d["refresh_token"]:
        o.oublier(ancien)
    f = chemin_etat(i)
    etat = lire_json(f)
    etat |= {"oauth_reconnexion": False, "echecs_auth": 0, "prochain_essai": None}
    if etat.get("erreur") in ("reconnexion_google", "oauth_a_connecter"):
        etat["erreur"] = None
    ecrire_json(f, etat, 0o600)
    audit("mail_externe_oauth_connexion", id=i, proprietaire=e.get("proprietaire"), porteur=rec.get("porteur"))
    return {"ok": True, "retour": retour, "id": i}


def oauth_revoquer(i: str, proprio: str | None = None) -> dict:
    """Coupe la connexion Google de la boîte (jeton révoqué chez Google, au mieux, puis oublié). Audité."""
    fd = verrou_declarations()
    try:
        e = exiger(i, proprio)
        refresh = (e.get("oauth") or {}).get("refresh_token")
        google = _oauth().revoquer(refresh) if refresh else None
        if refresh:
            _oauth().oublier(refresh)
        e["oauth"] = None
        enregistrer(e)
    finally:
        lacher(fd)
    audit("mail_externe_oauth_revocation", id=e["id"], proprietaire=e.get("proprietaire"), motif="demande", google=google)
    return public(e)


def _relever_une(ct: str, e: dict, executer, forcer: bool, usager: bool = False) -> dict:
    lu = e["id"]
    f = chemin_etat(lu)
    etat = lire_json(f)
    if e.get("suspendu") is True:
        return {"ok": False, "erreur": "suspendue"}
    if en_attente(etat) and not forcer:
        return {"ok": False, "erreur": "attente_authentification", "prochain_essai": etat.get("prochain_essai")}
    if usager and trop_tot(etat):       # vérifié SOUS le verrou : deux clics rapprochés ne font qu'un filtrage
        return {"ok": False, "erreur": "trop_tot"}
    jeton = None
    if e.get("auth") == "oauth":
        pret = _jeton_oauth(e, f, etat)
        if isinstance(pret, dict):
            return pret
        jeton = pret
    etat["lancement"] = horodatage()
    ecrire_json(f, etat, 0o600)
    politique, regles = regles_de(e.get("local_user"))
    r = executer(ct, "python3", "-I", RELEVE_CT, entree=json.dumps(requete(e, etat, plan_regles(politique, regles), jeton)),
                 timeout=900)
    try:
        sortie = json.loads((r.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        sortie = {"ok": False, "erreur": "sortie_illisible"}   # jamais stderr recopié : il pourrait citer la requête
    if jeton and sortie.get("auth_echec"):
        # Jeton frais refusé par Gmail : accès retiré ou autre compte. Reconnexion, pas d'attente exponentielle aveugle.
        _oauth().oublier(e["oauth"]["refresh_token"])
        sortie = sortie | {"auth_echec": False, "erreur": "reconnexion_google"}
        etat["oauth_reconnexion"] = True
        audit("mail_externe_oauth_reconnexion", id=lu, motif="imap_refuse", proprietaire=e.get("proprietaire"))
    elif jeton and sortie.get("ok"):
        etat["oauth_reconnexion"] = False
    n = fusionner(etat, sortie)
    ecrire_json(f, n, 0o600)
    if sortie.get("auth_echec"):
        audit("mail_externe_auth_echec", id=lu, hote=e["host"], echecs=n["echecs_auth"], prochain=n["prochain_essai"])
    elif not sortie.get("ok"):
        audit("mail_externe_releve_echec", id=lu, hote=e["host"], erreur=n["erreur"])
    # Une ligne par action appliquée à distance : UID, dossier, mots-clés — jamais sujet, expéditeur ni contenu.
    for a in (sortie.get("actions") or [])[:2000]:
        if isinstance(a, dict) and isinstance(a.get("uid"), int):
            audit("mail_externe_action", id=lu, hote=e["host"], uid=a["uid"], dossier=str(a.get("dossier") or "")[:64] or None,
                  mots=[m for m in a.get("mots") or [] if isinstance(m, str) and RE_MOT.match(m)],
                  refus="deplacement_non_supporte" if a.get("refus") else None,
                  prevu=str(a.get("prevu") or "")[:64] or None, observation=not e.get("deplacer"))
    return {k: sortie.get(k) for k in ("ok", "erreur", "filtres", "deplaces", "deja", "ignores_taille",
                                       "echecs_message", "couleurs", "reste")}


# ─── Migration #4744 ─────────────────────────────────────────────────────────
def migrer() -> dict:
    """Ancien rangement (SECRETS/<boîte locale>.json, une entrée par boîte locale) vers SECRETS/<propriétaire>/<id>.json.
    Idempotent : sans ancien fichier, rien. Propriétaire, suspension, mode (deplacer), date de déclaration et état du
    filtrage (ETAT/<boîte>.json -> ETAT/<id>.json) sont gardés ; la boîte locale reste liée (identité, envoi). L'ancien
    fichier est gardé dans SECRETS/.avant-4744/ (0700/0600) ; rien n'est affiché qui porte un secret. Une ligne d'audit
    par entrée convertie ; une entrée illisible est laissée en place et comptée."""
    faits, ignores, occupees = [], 0, 0
    sauve = os.path.join(SECRETS, ".avant-4744")
    for f in sorted(glob.glob(os.path.join(SECRETS, "*.json"))):
        if os.path.islink(f) or not os.path.isfile(f):
            ignores += 1
            continue
        c = lire_json(f)
        try:
            lu = adresse(c.get("local_user"), "boîte locale")
            proprio = proprietaire(c.get("proprietaire"))
            adresse(c.get("adresse"), "adresse externe")
        except ValueError:
            ignores += 1
            continue
        if os.path.basename(f) != lu + ".json":
            ignores += 1
            continue
        # Verrou de l'ANCIENNE boîte (ETAT/<boîte>.lock, #4729/#4740) : jamais pendant un filtrage en cours.
        os.makedirs(ETAT, mode=0o700, exist_ok=True)
        fdv = os.open(os.path.join(ETAT, lu + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fdv, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fdv)
            occupees += 1
            continue
        try:
            faits.append(_migrer_une(f, c, lu, proprio, sauve))
        finally:
            lacher(fdv)
    bloquee = bool(ignores or occupees)
    if bloquee:
        audit("mail_externe_migration_bloquee", ignorees=ignores, occupees=occupees, migrees=len(faits))
    return {"migrees": faits, "ignorees": ignores, "occupees": occupees, "bloquee": bloquee}


def _migrer_une(f: str, c: dict, lu: str, proprio: str | None, sauve: str) -> dict:
    deja = [e for e in entrees() if e.get("adresse") == c.get("adresse")]
    if deja:                        # reprise après une interruption : l'entrée neuve existe déjà
        i = deja[0]["id"]
    else:
        i = nouvel_id()
        while trouver(i):
            i = nouvel_id()
        n = {k: v for k, v in c.items() if k != "mode"} | {"id": i, "local_user": lu, "proprietaire": proprio,
                                                            "suspendu": c.get("suspendu") is True,
                                                            "deplacer": c.get("deplacer") is True, "mode": "filtre"}
        enregistrer(n)
    ancien_etat = os.path.join(ETAT, lu + ".json")
    if os.path.isfile(ancien_etat) and not os.path.islink(ancien_etat):
        if not os.path.exists(chemin_etat(i)):
            os.replace(ancien_etat, chemin_etat(i))
        else:
            os.unlink(ancien_etat)
    os.makedirs(sauve, mode=0o700, exist_ok=True)
    os.chmod(sauve, 0o700)
    os.chmod(f, 0o600)
    os.replace(f, os.path.join(sauve, os.path.basename(f)))
    audit("mail_externe_migration", id=i, boite=lu, proprietaire=proprio, suspendu=c.get("suspendu") is True,
          deplacer=c.get("deplacer") is True)
    return {"id": i, "local_user": lu, "proprietaire": proprio}


def annuler_migration() -> dict:
    """`migrer --annuler` : chaque fichier de .avant-4744/ revient à sa place (0600), l'entrée neuve de même adresse est
    retirée et son état rendu à l'ancien nom. Audité ; un ancien fichier déjà présent n'est jamais écrasé."""
    sauve = os.path.join(SECRETS, ".avant-4744")
    faits, ignores = [], 0
    for f in sorted(glob.glob(os.path.join(sauve, "*.json"))):
        nom = os.path.basename(f)
        cible = os.path.join(SECRETS, nom)
        c = lire_json(f)
        if os.path.islink(f) or os.path.exists(cible) or c.get("local_user", "") + ".json" != nom:
            ignores += 1
            continue
        for e in [x for x in entrees() if x.get("adresse") == c.get("adresse")]:
            os.unlink(chemin_secret(e["id"], e.get("proprietaire")))
            ancien = os.path.join(ETAT, nom)
            if os.path.isfile(chemin_etat(e["id"])) and not os.path.exists(ancien):
                os.replace(chemin_etat(e["id"]), ancien)
            audit("mail_externe_migration_annulee", id=e["id"], boite=c.get("local_user"), proprietaire=e.get("proprietaire"))
        os.chmod(f, 0o600)
        os.replace(f, cible)
        faits.append({"local_user": c.get("local_user")})
    return {"restaurees": faits, "ignorees": ignores}


# ─── Entrée ──────────────────────────────────────────────────────────────────
def lire_client() -> dict:
    """`oauth-client` : JSON sur l'entrée standard ; au terminal, questions (secret saisi sans écho, jamais affiché)."""
    if sys.stdin.isatty():
        import getpass  # noqa: PLC0415
        return {"client_id": input("client_id : "), "client_secret": getpass.getpass("client_secret (masqué) : "),
                "redirect_uri": input("redirect_uri (https://admin.<domaine>/api/v1/mail/externes/oauth/callback) : ")}
    return json.load(sys.stdin)


def main(argv: list) -> int:
    ct = wc = ""
    proprio, usager = None, False
    args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--proprietaire" and i + 1 < len(argv):
            proprio = argv[i + 1]; i += 2; continue     # noqa: E702
        if argv[i] == "--usager":
            usager = True; i += 1; continue             # noqa: E702
        if argv[i] == "--conteneur" and i + 1 < len(argv):
            ct = argv[i + 1]; i += 2; continue          # noqa: E702
        if argv[i] == "--webmail" and i + 1 < len(argv):
            wc = argv[i + 1]; i += 2; continue          # noqa: E702
        args.append(argv[i]); i += 1                    # noqa: E702
    cmd, reste = (args[0] if args else "list"), args[1:]
    try:
        proprio = proprietaire(proprio)
        if cmd == "profils":
            print(json.dumps({"profils": PROFILS}))
        elif cmd in ("list", "status"):
            print(json.dumps(lister(proprio)))
        elif cmd in ("add", "del") and (cmd == "add" or len(reste) == 1):
            if cmd == "add":
                brut = json.load(sys.stdin)
                if isinstance(brut, dict) and proprio is not None:
                    brut = brut | {"proprietaire": proprio, "remplacer": False}
                r = ajouter(brut, ct, wc)
            else:
                r = retirer(ident(reste[0]), ct, wc, proprio=proprio)
            dep = lire_json(os.path.join(ETAT, "deploiement.json"))
            print(json.dumps(r | {"deploiement": dep or None}))
            return 3 if dep and not dep.get("ok") else 0     # 3 : enregistré, mais la pose a été défaite
        elif cmd == "deplacer" and len(reste) == 2 and reste[1] in ("on", "off"):
            print(json.dumps(regler_deplacer(ident(reste[0]), reste[1] == "on", proprio)))
        elif cmd == "auto" and len(reste) == 2 and reste[1] in ("on", "off"):
            print(json.dumps(regler_auto(ident(reste[0]), reste[1] == "on", proprio)))
        elif cmd == "run-auto" and not reste and proprio is None:
            print(json.dumps(relever_auto(ct)))
        elif cmd == "suspendre" and len(reste) == 2 and reste[1] in ("on", "off") and proprio is None:
            print(json.dumps(suspendre(ident(reste[0]), reste[1] == "on")))
        elif cmd == "lier" and len(reste) == 2:
            r = lier(ident(reste[0]), reste[1], ct, wc, proprio=proprio)
            dep = lire_json(os.path.join(ETAT, "deploiement.json"))
            print(json.dumps(r | {"deploiement": dep or None}))
            return 3 if dep and not dep.get("ok") else 0
        elif cmd == "migrer" and proprio is None and reste in ([], ["--annuler"]):
            if reste:
                print(json.dumps(annuler_migration()))
            else:
                r = migrer()
                print(json.dumps(r))
                return 7 if r["bloquee"] else 0     # 7 : ancien fichier non converti, ne pas poser (postinst)
        elif cmd == "oauth-debut" and len(reste) == 1:
            brut = json.load(sys.stdin)
            brut = brut if isinstance(brut, dict) else {}
            print(json.dumps(oauth_debut(ident(reste[0]), str(brut.get("porteur") or ""), str(brut.get("retour") or ""),
                                         proprio)))
        elif cmd == "oauth-fin" and not reste and proprio is None:
            r = oauth_fin(json.load(sys.stdin))
            print(json.dumps(r))
            return 0 if r["ok"] else 2
        elif cmd == "oauth-revoquer" and len(reste) == 1:
            print(json.dumps(oauth_revoquer(ident(reste[0]), proprio)))
        elif cmd == "oauth-client" and proprio is None and reste in ([], ["--retirer"], ["--statut"]):
            o = _oauth()
            if reste == ["--statut"]:
                print(json.dumps(o.statut()))
            elif reste == ["--retirer"]:
                print(json.dumps(o.retirer_client()))
                audit("mail_externe_oauth_client", geste="retrait")
            else:
                print(json.dumps(o.poser_client(lire_client())))
                audit("mail_externe_oauth_client", geste="pose")    # jamais le secret
        elif cmd == "etat" and len(reste) == 1:
            print(json.dumps(etat_boite(ident(reste[0]), proprio)))
        elif cmd == "run":
            cible = ident(reste[0]) if reste and reste[0] != "--forcer" else None
            forcer = "--forcer" in reste and proprio is None       # l'attente d'authentification : administrateur seul
            print(json.dumps({"resultats": relever(ct, cible, forcer=forcer, usager=usager or proprio is not None,
                                                   proprio=proprio)}))
        elif cmd == "deploy":
            erreurs = appliquer_tout(ct, wc, forcer=True)       # postinst, passage : repose toujours
            print(json.dumps({"erreurs": erreurs}))
            return 3 if erreurs else 0
        else:
            print("Usage: mailctl externes {profils|list|add|del ID|deplacer ID on|off|suspendre ID on|off|lier ID BOITE|-|"
                  "etat ID|run [ID] [--forcer]|auto ID on|off|run-auto|deploy|migrer [--annuler]|oauth-client [--statut|--retirer]|"
                  "oauth-debut ID|oauth-fin|oauth-revoquer ID} [--proprietaire ID] [--usager]", file=sys.stderr)
            return 1
    except Inconnue as exc:
        print(json.dumps({"error": str(exc)}))
        return 5
    except _oauth().NonConfigure as exc:
        print(json.dumps({"error": str(exc), "oauth_non_configure": True}))
        return 8
    except Frein as exc:
        print(json.dumps({"error": str(exc)}))
        return 6
    except Conflit as exc:
        print(json.dumps({"error": str(exc), "conflit": True}))
        return 4
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    except RuntimeError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
