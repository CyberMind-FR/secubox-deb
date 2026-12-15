# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Messagerie arc-en-ciel, lot 3a : antivirus DÉPORTÉ (clamd sur gk6), base SBX signée, collecte labo (#4722).

Appelé par `mailctl clamav ...` (root, sur l'hôte de la box courrier, gk2). Arbitrage du propriétaire (15/12) :
clamd ne tourne plus sur gk2 (mémoire) ; il vit dans le LXC `clamav` de gk6 (paquet secubox-clamav, mode maillage),
base officielle (freshclam) + base SBX du labo. Ce module, côté gk2 :

1. clamd local du conteneur mail ARRÊTÉ et désactivé (mémoire rendue), freshclam aussi.
2. Module rspamd antivirus -> `[clamav] serveur:port` (adresse de gk6 dans le maillage), délai court ; panne = le
   message PASSE (jamais bloqué parce que gk6 est arrêté) avec CLAM_VIRUS_FAIL, en-tête X-SBX-Antivirus: injoignable
   et compteur du jour (règle sbx_arc_en_ciel). Un antivirus.conf qui n'a pas été écrit par ce module n'est JAMAIS
   écrasé ni supprimé (sauf l'ancien `mailctl antivirus on`, migré avec copie gardée).
3. Base SBX : sha256 des charges CONFIRMÉES par le labo sas-analyse (famille confirmée ou élément du registre des
   botnets), jamais une empreinte venue du site `mail` (pas d'auto-alimentation), + EICAR + un CANARI propre à la série.
   Publiée en paquet SIGNÉ Ed25519 (clé privée sur gk2, `/etc/secubox/secrets/mail-clamav-signature.key`) dans
   `/var/lib/secubox/mail-clamav-public/sbx.bundle`, servi sur l'écouteur du MAILLAGE seulement ; gk6 le TIRE, vérifie la
   signature avec la clé publique épinglée, refuse une série plus ancienne, essaie, bascule, recharge (clamavctl).
   Règles YARA du sas telnet : jamais par défaut (`[clamav] yara = false`, liste blanche `yara_permises`).
4. Sonde : PING, VERSION (base officielle), STATS (mémoire déclarée), INSTREAM du canari (série SBX réellement chargée).
5. Collecte : pièces des messages violets à raison listée (`collecte_raisons`, défaut virus + usurpation) en Quarantaine
   -> site `mail` de sas-analyse (zip AES). Lecture MIME dans un processus à part, sans privilège, borné. Écritures par
   descripteur (O_NOFOLLOW, dir_fd). Rien n'est exécuté sur la box ; détonation au banc gk6 seulement.

Sous-commandes : publier | sonder | rspamd | retirer | collecte | cycle | etat | cle-publique
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import time

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

CONFIG = os.environ.get("CONFIG_FILE", "/etc/secubox/mail.toml")
ETAT_DIR = os.environ.get("SECUBOX_MAIL_ETAT", "/var/lib/secubox/mail")
PUBLIC_DIR = os.environ.get("SECUBOX_MAIL_CLAMAV_PUBLIC", "/var/lib/secubox/mail-clamav-public")
CLE_SIGNATURE = os.environ.get("SECUBOX_MAIL_CLAMAV_CLE", "/etc/secubox/secrets/mail-clamav-signature.key")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
SAS_ANALYSE = os.environ.get("SBX_SAS_ANALYSE", "/data/secubox/sas/analyse")
SAS_ECHANTILLONS = os.environ.get("SBX_SAS_ECHANTILLONS", "/data/secubox/sas/echantillons")
SAS_SITES = os.environ.get("SBX_SAS_SITES", "/data/secubox/sas/sites")
SAS_ETAT = os.environ.get("SBX_SAS_ETAT", "/var/lib/secubox-sas-analyse")
SAS_YARA = os.environ.get("SBX_SAS_YARA", "/etc/secubox/sas-telnet/yara")
SAS_LIB = os.environ.get("SBX_SAS_LIB", "/usr/lib/secubox/sas-analyse")
MIME_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "clamav_mime.py")
SITE = "mail"
GROUPE_LABO = "secubox-sas-telnet"
BUNDLE = "sbx.bundle"

ANTIVIRUS_CONF = "/etc/rspamd/local.d/antivirus.conf"
MARQUE = "# Généré par SecuBox (mailctl clamav, #4722 lot 3a)"
# Contenu reconnu de l'ancien chemin `mailctl antivirus on` (#1912 : mandataire 10.100.0.1:3310) : migré, copie gardée.
ANCIEN_AV = re.compile(r'servers\s*=\s*"10\.100\.0\.1:3310"')

SHA = re.compile(r"[0-9a-f]{64}")
RE_CONTENEUR = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
RE_YARA = re.compile(r"sbx-[a-z0-9-]{1,40}\.yar")
RE_LIGNE_HSB = re.compile(r"[0-9a-f]{64}:[1-9][0-9]*:Sbx\.[A-Za-z0-9._-]{1,80}")
RE_CHEMIN = re.compile(r"/var/vmail/[a-z0-9.-]{1,253}/[a-z0-9._%+-]{1,64}/\.Quarantaine/(cur|new)/[A-Za-z0-9.,:=_-]{1,200}")
RE_IPV4 = re.compile(r"(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}")
YARA_MAX = 256 * 1024
SIGNATURES_MAX = 200_000
SORTIE_MIME_MAX = 64 * 1024 * 1024

# Signature d'essai : la chaîne EICAR standard (fichier de test inoffensif), assemblée pour que le dépôt ne la porte
# pas d'un seul tenant. Canari : octets propres à SecuBox, inconnus de toute base, dont le NOM porte la série.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
EICAR_NOM = "Sbx.Test.EICAR"
CANARI = b"SecuBox canari ClamAV SBX #4722 - fichier de controle inoffensif\n"

CONF_DEFAUT = {"actif": False, "serveur": "", "nom_serveur": "gk6", "port": 3310, "timeout_s": 3, "yara": False,
               "yara_permises": [], "collecte": True, "collecte_raisons": ["virus", "usurpation"],
               "message_max_ko": 25600, "piece_max_ko": 10240, "pieces_max_jour": 50, "messages_max_passe": 200,
               "jours": 2}
BORNES = {"port": (1, 65535), "timeout_s": (2, 30), "message_max_ko": (64, 51200), "piece_max_ko": (1, 25600),
          "pieces_max_jour": (1, 500), "messages_max_passe": (1, 2000), "jours": (1, 14)}
RAISONS_VIOLET = ("virus", "usurpation", "score")


def av_conf(serveur: str, port: int, timeout_s: int, rejeter: bool = False) -> str:
    """rejeter : couleurs arc-en-ciel DÉSACTIVÉES ([couleurs].actif = false) — sans elles, rien ne mettrait un virus en
    Quarantaine ; le refus SMTP d'un virus avéré (comportement de l'ancien module) est alors gardé. Panne : jamais."""
    action = '  action = "reject";\n' if rejeter else ""
    return f"""{MARQUE} — NE PAS ÉDITER : réécrit à chaque déploiement.
# clamd DÉPORTÉ (LXC clamav de gk6, par le maillage). Couleurs actives : aucune action rspamd, CLAM_VIRUS colore en
# violet (Quarantaine) ; couleurs désactivées : un virus avéré est refusé. Panne (CLAM_VIRUS_FAIL) : le message passe
# avec X-SBX-Antivirus: injoignable — jamais bloqué parce que gk6 est arrêté.
clamav {{
{action}
  type = "clamav";
  servers = "{serveur}:{port}";
  symbol = "CLAM_VIRUS";
  scan_mime_parts = true;
  scan_text_mime = false;
  scan_image_mime = false;
  max_size = 26214400;
  timeout = {float(timeout_s)};
  retransmits = 1;
  log_clean = false;
}}
"""


# ─── Outils ───────────────────────────────────────────────────────────────────
def maintenant() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def jour() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def audit(action: str, **champs) -> None:
    ligne = {"ts": maintenant(), "module": "mail", "action": action,
             "acteur": os.environ.get("SBX_ACTEUR") or os.environ.get("SUDO_USER") or "root", **champs}
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


def conteneur_valide(ct: str) -> str:
    if not isinstance(ct, str) or not RE_CONTENEUR.fullmatch(ct):
        raise ValueError("--conteneur : nom invalide")
    return ct


def attach(ct: str, *cmd: str, entree: bytes | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    """Commande dans le conteneur, sortie en OCTETS. HOME fixé (postinst sous systemd-run : sans HOME, échecs vus le 15/12)."""
    return subprocess.run(["lxc-attach", "-n", conteneur_valide(ct), "--", "env", "HOME=/root", *cmd], input=entree,
                          capture_output=True, timeout=timeout)


def _txt(r) -> str:
    o = r.stdout
    return o.decode("utf-8", "replace") if isinstance(o, (bytes, bytearray)) else (o or "")


def lire_conf(chemin: str | None = None) -> dict:
    chemin = chemin or CONFIG
    brut = {}
    if tomllib is not None and os.path.exists(chemin):
        with open(chemin, "rb") as f:
            brut = tomllib.load(f).get("clamav", {}) or {}
    c = {k: (list(v) if isinstance(v, list) else v) for k, v in CONF_DEFAUT.items()}
    for k, v in brut.items():
        if k not in c:
            continue
        d = CONF_DEFAUT[k]
        if isinstance(d, bool):
            if not isinstance(v, bool):
                raise ValueError(f"[clamav].{k} : booléen attendu")
            c[k] = v
        elif isinstance(d, int):
            if not isinstance(v, int) or isinstance(v, bool):
                raise ValueError(f"[clamav].{k} : entier attendu")
            lo, hi = BORNES[k]
            c[k] = min(max(v, lo), hi)
        elif isinstance(d, list):
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"[clamav].{k} : liste de textes attendue")
            c[k] = v
        else:
            if not isinstance(v, str):
                raise ValueError(f"[clamav].{k} : texte attendu")
            c[k] = v.strip()
    if c["serveur"] and not RE_IPV4.fullmatch(c["serveur"]):
        raise ValueError("[clamav].serveur : adresse IPv4 du maillage attendue")
    if not re.fullmatch(r"[a-z0-9-]{1,32}", c["nom_serveur"]):
        raise ValueError("[clamav].nom_serveur invalide")
    if any(x not in RAISONS_VIOLET for x in c["collecte_raisons"]):
        raise ValueError(f"[clamav].collecte_raisons : parmi {', '.join(RAISONS_VIOLET)}")
    if any(not RE_YARA.fullmatch(x) for x in c["yara_permises"]):
        raise ValueError("[clamav].yara_permises : noms sbx-*.yar attendus")
    return c


def lire_json(chemin: str, defaut, maxi: int = 16 * 1024 * 1024):
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return defaut
    try:
        with os.fdopen(fd, "rb") as f:
            b = f.read(maxi + 1)
        if len(b) > maxi:
            return defaut
        return json.loads(b)
    except (OSError, ValueError):
        return defaut


def ecrire_atomique(chemin: str, donnees: bytes, mode: int = 0o640) -> None:
    tmp = f"{chemin}.{os.getpid()}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(donnees)
            os.fchmod(f.fileno(), mode)
        os.replace(tmp, chemin)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def base(chemin: str | None = None) -> sqlite3.Connection:
    chemin = chemin or os.path.join(ETAT_DIR, "clamav.db")
    os.makedirs(os.path.dirname(chemin), mode=0o750, exist_ok=True)
    c = sqlite3.connect(chemin, timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS pieces (sha256 TEXT PRIMARY KEY, premiere TEXT NOT NULL, derniere TEXT NOT NULL,"
              " nombre INTEGER NOT NULL, raison TEXT NOT NULL, extension TEXT NOT NULL, taille INTEGER NOT NULL,"
              " jour TEXT NOT NULL, deja_connue INTEGER NOT NULL DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, jour TEXT NOT NULL, raison TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS signatures (jour TEXT PRIMARY KEY, nombre INTEGER NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    try:
        os.chmod(chemin, 0o640)
    except OSError:  # pragma: no cover
        pass
    return c


def kv_lire(db, k: str, defaut=None):
    r = db.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
    if not r:
        return defaut
    try:
        return json.loads(r[0])
    except ValueError:
        return defaut


def kv_ecrire(db, k: str, v) -> None:
    db.execute("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, json.dumps(v)))
    db.commit()


# ─── 3. Base SBX ──────────────────────────────────────────────────────────────
def _famille(nom) -> str:
    n = re.sub(r"[^A-Za-z0-9]", "", nom or "")[:24]
    return n or "Inconnu"


def registre_botnets(etat_sas: str | None = None) -> set:
    r = lire_json(os.path.join(etat_sas or SAS_ETAT, "banc", "botnets", "registre.json"), {})
    out = set()
    for b in ((r or {}).get("botnets") or {}).values():
        for e in (b or {}).get("elements") or []:
            if isinstance(e, str) and SHA.fullmatch(e):
                out.add(e)
    return out


def exclus_site_mail(db=None, site_dir: str | None = None) -> set:
    """Empreintes venues du courrier : collectées ici ou listées par le site `mail` du labo. Jamais signées."""
    out = set()
    ix = lire_json(os.path.join(site_dir or os.path.join(SAS_SITES, SITE), "echantillons.json"), {})
    out.update(k for k in ((ix or {}).get("echantillons") or {}) if SHA.fullmatch(str(k)))
    if db is not None:
        # Pièces DÉPOSÉES par le courrier seulement : une pièce déjà connue du labo par ailleurs (deja_connue = 1, venue
        # du sas telnet) reste signable si le labo l'a confirmée.
        out.update(r[0] for r in db.execute("SELECT sha256 FROM pieces WHERE deja_connue = 0"))
    return out


def sources_signatures(analyse_dir: str | None = None, botnets: set | None = None,
                       exclus: set | None = None) -> list[tuple[str, int, str]]:
    """(sha256, taille, nom) des charges CONFIRMÉES par le labo, triées, sans doublon, sans empreinte venue du courrier.

    Retenue : famille au statut « confirmee » (règle du labo : 2 indices techniques + 1 source externe), ou élément
    d'un botnet du registre. Un ELF valide seul ne suffit plus (revue de sécurité, bloquant 1)."""
    analyse_dir = analyse_dir or SAS_ANALYSE
    botnets = botnets if botnets is not None else registre_botnets()
    exclus = exclus or set()
    out: dict[str, tuple[int, str]] = {}
    try:
        noms = sorted(os.listdir(analyse_dir))
    except OSError:
        return []
    for f in noms:
        if not f.endswith(".json") or not SHA.fullmatch(f[:-5]):
            continue
        sha = f[:-5]
        if sha in exclus:
            continue
        d = lire_json(os.path.join(analyse_dir, f), None, 4 * 1024 * 1024)
        if not isinstance(d, dict):
            continue
        loc = d.get("local") if isinstance(d.get("local"), dict) else {}
        taille = loc.get("taille")
        if loc.get("sha256") != sha or not isinstance(taille, int) or isinstance(taille, bool) or taille <= 0:
            continue
        if str(d.get("site") or "") == SITE:
            continue
        fam = d.get("famille") if isinstance(d.get("famille"), dict) else {}
        confirmee = fam.get("statut") == "confirmee" and isinstance(fam.get("nom"), str) and fam.get("nom")
        if not (confirmee or sha in botnets):
            continue
        out[sha] = (taille, f"Sbx.Lab.{_famille(fam.get('nom') if confirmee else 'Botnet')}-{sha[:12]}")
        if len(out) >= SIGNATURES_MAX:
            break
    return sorted((s, t, n) for s, (t, n) in out.items())


def generer_hsb(entrees: list[tuple[str, int, str]], serie: int = 0) -> str:
    vues, lignes = set(), []
    fixes = [(hashlib.sha256(CANARI).hexdigest(), len(CANARI), f"Sbx.Canari-s{int(serie)}"),
             (hashlib.sha256(EICAR).hexdigest(), len(EICAR), EICAR_NOM)]
    for sha, taille, nom in fixes + list(entrees):
        ligne = f"{sha}:{taille}:{nom}"
        if sha in vues or not RE_LIGNE_HSB.fullmatch(ligne):
            continue
        vues.add(sha)
        lignes.append(ligne)
    return "\n".join(lignes) + "\n"


def regles_yara(permises: list, dossier: str | None = None) -> dict[str, str]:
    dossier = dossier or SAS_YARA
    out = {}
    for n in sorted(set(permises)):
        if not RE_YARA.fullmatch(n):
            continue
        try:
            fd = os.open(os.path.join(dossier, n), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as f:
                b = f.read(YARA_MAX + 1)
        except OSError:
            continue
        if len(b) <= YARA_MAX:
            out[n] = b.decode("utf-8", "replace")
    return out


def jeu_signatures(conf: dict, serie: int, db=None, analyse_dir=None, botnets=None, yara_dir=None,
                   site_dir=None) -> dict[str, str]:
    jeu = {"sbx.hsb": generer_hsb(sources_signatures(analyse_dir, botnets, exclus_site_mail(db, site_dir)), serie)}
    if conf["yara"]:
        jeu.update(regles_yara(conf["yara_permises"], yara_dir))
    return jeu


def empreinte_jeu(jeu: dict) -> str:
    """Empreinte du CONTENU, série du canari exclue (sinon chaque passage « changerait »)."""
    h = hashlib.sha256()
    for k in sorted(jeu):
        t = re.sub(r":Sbx\.Canari-s\d+\n", ":Sbx.Canari\n", jeu[k]) if k == "sbx.hsb" else jeu[k]
        h.update(k.encode() + b"\0" + t.encode() + b"\0")
    return h.hexdigest()


def charger_cle(chemin: str | None = None, creer: bool = False):
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
    chemin = chemin or CLE_SIGNATURE
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        if not creer:
            raise RuntimeError("clé de signature absente (créée par le postinst : mailctl clamav cle-publique)")
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    os.makedirs(os.path.dirname(chemin), mode=0o750, exist_ok=True)
    fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    audit("clamav_cle_signature_creee")
    return k


def publique_pem(cle) -> bytes:
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return cle.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def signer_paquet(cle, jeu: dict, serie: int, emp: str) -> bytes:
    charge = json.dumps({"version": 1, "serie": int(serie), "emis": maintenant(), "empreinte": emp, "fichiers": jeu},
                        sort_keys=True, separators=(",", ":")).encode()
    return json.dumps({"charge": base64.b64encode(charge).decode(),
                       "signature": base64.b64encode(cle.sign(charge)).decode()}).encode()


def verifier_paquet(donnees: bytes, pub_pem: bytes) -> dict:
    """Même vérification que clamavctl sur gk6 : signature, forme, noms et lignes. Lève ValueError sinon."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    try:
        p = json.loads(donnees)
        charge = base64.b64decode(p["charge"], validate=True)
        sig = base64.b64decode(p["signature"], validate=True)
        serialization.load_pem_public_key(pub_pem).verify(sig, charge)
        c = json.loads(charge)
    except InvalidSignature:
        raise ValueError("signature invalide")
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError(f"paquet illisible ({type(e).__name__})")
    if c.get("version") != 1 or not isinstance(c.get("serie"), int) or not isinstance(c.get("fichiers"), dict):
        raise ValueError("paquet : forme inattendue")
    for nom, texte in c["fichiers"].items():
        if nom != "sbx.hsb" and not RE_YARA.fullmatch(nom):
            raise ValueError(f"paquet : fichier {nom!r} refusé")
        if nom == "sbx.hsb" and not all(RE_LIGNE_HSB.fullmatch(x) for x in texte.splitlines() if x):
            raise ValueError("paquet : ligne de signature invalide")
    if "sbx.hsb" not in c["fichiers"]:
        raise ValueError("paquet : sbx.hsb absent")
    return c


def publier_signatures(conf: dict, db=None, cle=None, public_dir: str | None = None, force: bool = False,
                       **sources) -> dict:
    """Double tampon : paquet signé écrit à côté, relu et vérifié, l'ancien gardé (.avant), puis bascule atomique."""
    db = db or base()
    public_dir = public_dir or PUBLIC_DIR
    cle = cle or charger_cle()
    serie = int(time.time())
    jeu = jeu_signatures(conf, serie, db, **sources)
    emp = empreinte_jeu(jeu)
    n = jeu["sbx.hsb"].count("\n")
    prec = kv_lire(db, "signatures", {}) or {}
    cible = os.path.join(public_dir, BUNDLE)
    if not force and prec.get("empreinte") == emp and os.path.isfile(cible):
        return {**prec, "change": False}
    os.makedirs(public_dir, mode=0o755, exist_ok=True)
    os.chmod(public_dir, 0o755)                       # lu par nginx (écouteur du maillage) : empreintes, rien de secret
    pub = publique_pem(cle)
    donnees = signer_paquet(cle, jeu, serie, emp)
    try:
        verifier_paquet(donnees, pub)
    except ValueError as e:
        audit("clamav_signatures_refusees", motif=str(e)[:80], signatures=n)
        raise RuntimeError(f"paquet SBX refusé à la relecture : {e}")
    if os.path.isfile(cible):
        with open(cible, "rb") as f:
            ecrire_atomique(cible + ".avant", f.read(), 0o644)
    ecrire_atomique(cible, donnees, 0o644)
    ecrire_atomique(os.path.join(public_dir, "sbx-signature.pub"), pub, 0o644)
    etat = {"empreinte": emp, "serie": serie, "nombre": n, "yara": sum(1 for k in jeu if k.endswith(".yar")),
            "maj": maintenant()}
    kv_ecrire(db, "signatures", etat)
    db.execute("INSERT INTO signatures (jour, nombre) VALUES (?, ?) ON CONFLICT(jour) DO UPDATE SET nombre = excluded.nombre",
               (jour(), n))
    db.commit()
    audit("clamav_signatures_publiees", signatures=n, serie=serie, yara=etat["yara"], empreinte=emp[:16])
    return {**etat, "change": True}


# ─── 4. Sonde du clamd déporté ────────────────────────────────────────────────
def _clamd(serveur: str, port: int, commande: bytes, flux: bytes | None = None, delai: float = 5.0) -> str:
    with socket.create_connection((serveur, port), timeout=delai) as s:
        s.settimeout(delai)
        s.sendall(commande)
        if flux is not None:
            for i in range(0, len(flux), 8192):
                bloc = flux[i:i + 8192]
                s.sendall(struct.pack(">I", len(bloc)) + bloc)
            s.sendall(struct.pack(">I", 0))
        rep = b""
        while len(rep) < 65536:
            b = s.recv(4096)
            if not b:
                break
            rep += b
            if rep.endswith(b"\0"):
                break
    return rep.rstrip(b"\0\n ").decode("utf-8", "replace")


def analyser_version(v: str) -> dict:
    """« ClamAV 1.4.3/27850/Mon Dec 15 08:21:02 2026 » -> moteur, version de daily, date."""
    m = re.fullmatch(r"ClamAV ([0-9][0-9.]*)(?:/(\d+)/(.+))?", v.strip())
    if not m:
        return {}
    return {"moteur": m.group(1), "daily": int(m.group(2)) if m.group(2) else None, "date": m.group(3)}


def analyser_memstats(stats: str) -> float | None:
    m = re.search(r"MEMSTATS: heap ([0-9.]+)M mmap ([0-9.]+)M .*?pools_total ([0-9.]+)M", stats, re.S)
    if not m:
        return None
    return round(sum(float(x) for x in m.groups()), 1)


def sonder(conf: dict, client=_clamd) -> dict:
    s = {"serveur": conf["serveur"], "nom": conf["nom_serveur"], "joignable": False, "t": maintenant()}
    if not conf["serveur"]:
        return {**s, "note": "aucun serveur ([clamav].serveur)"}
    try:
        s["joignable"] = client(conf["serveur"], conf["port"], b"zPING\0") == "PONG"
        if s["joignable"]:
            s["officielle"] = analyser_version(client(conf["serveur"], conf["port"], b"zVERSION\0"))
            s["memoire_mo"] = analyser_memstats(client(conf["serveur"], conf["port"], b"zSTATS\0"))
            r = client(conf["serveur"], conf["port"], b"zINSTREAM\0", flux=CANARI, delai=15.0)
            m = re.search(r"Sbx\.Canari-s(\d+)(?:\.UNOFFICIAL)? FOUND", r)
            s["sbx_serie"] = int(m.group(1)) if m else None
    except (OSError, ValueError) as e:
        s["joignable"] = False
        s["erreur"] = type(e).__name__
    return s


# ─── 1-2. Conteneur mail : clamd local arrêté, module rspamd ──────────────────
def arreter_clamd_local(ct: str, executer=attach) -> bool:
    """clamd et freshclam du conteneur mail : arrêtés et désactivés (la mémoire est rendue). True si changé."""
    actifs = [u for u in ("clamav-daemon.socket", "clamav-daemon", "clamav-freshclam")
              if executer(ct, "systemctl", "is-enabled", "--quiet", u, timeout=20).returncode == 0
              or executer(ct, "systemctl", "is-active", "--quiet", u, timeout=20).returncode == 0]
    if not actifs:
        return False
    executer(ct, "systemctl", "disable", "--now", *actifs, timeout=120)
    audit("clamav_local_arrete", unites=actifs)
    return True


S_AV_SAUVER = 'set -eu; f="$1"; rm -f "$f.avant-clamav" "$f.absent"; if [ -f "$f" ]; then cp -p "$f" "$f.avant-clamav"; else : > "$f.absent"; fi'
S_AV_ECRIRE = 'set -eu; f="$1"; [ -L "$f" ] && exit 6; umask 022; cat > "$f.new"; mv -f "$f.new" "$f"'
S_AV_RESTAURER = 'f="$1"; if [ -f "$f.absent" ]; then rm -f "$f"; elif [ -f "$f.avant-clamav" ]; then mv -f "$f.avant-clamav" "$f"; fi; rm -f "$f.absent" "$f.avant-clamav"'
S_AV_NETTOYER = 'rm -f "$1.absent" "$1.avant-clamav"'
S_AV_MIGRER = 'set -eu; f="$1"; [ -L "$f" ] && exit 6; cp -p "$f" "$f.avant-lot3a"'


S_AV_LIRE = 'f="$1"; if [ -e "$f" ] || [ -L "$f" ]; then cat -- "$f" || exit 11; else exit 10; fi'


def lire_av(ct: str, executer=attach) -> str:
    """Contenu d'antivirus.conf ; "" s'il est ABSENT (sortie 10). Toute autre erreur (lxc-attach en échec, lecture
    impossible) lève : on n'écrit alors RIEN, faute de savoir ce qui est en place."""
    r = executer(ct, "sh", "-c", S_AV_LIRE, "sh", ANTIVIRUS_CONF, timeout=20)
    if r.returncode == 10:
        return ""
    if r.returncode != 0:
        raise RuntimeError("antivirus.conf illisible dans le conteneur (lxc-attach ?) : rien n'est écrit")
    return _txt(r)


def couleurs_actives(chemin: str | None = None) -> bool:
    try:
        if tomllib is None or not os.path.exists(chemin or CONFIG):
            return True
        with open(chemin or CONFIG, "rb") as f:
            v = tomllib.load(f).get("couleurs", {}).get("actif", True)
        return v is not False
    except (OSError, ValueError):
        return True


def proprietaire_av(texte: str) -> str:
    """« absent », « nous » (écrit ici), « ancien » (mailctl antivirus on, migrable) ou « etranger » (intouchable)."""
    if not texte:
        return "absent"
    if texte.startswith(MARQUE):
        return "nous"
    if ANCIEN_AV.search(texte):
        return "ancien"
    return "etranger"


def deployer_rspamd(ct: str, conf: dict, executer=attach) -> bool:
    """antivirus.conf -> clamd déporté ; configtest puis rechargement ; copie gardée jusqu'au succès, retour arrière."""
    voulu = av_conf(conf["serveur"], conf["port"], conf["timeout_s"], rejeter=not couleurs_actives())
    actuel = lire_av(ct, executer)
    proprio = proprietaire_av(actuel)
    if proprio == "etranger":
        audit("clamav_rspamd_etranger", decision="non_modifie")
        raise RuntimeError("antivirus.conf écrit par autre chose que SecuBox : non modifié")
    if actuel == voulu:
        return False
    if proprio == "ancien":
        if executer(ct, "sh", "-c", S_AV_MIGRER, "sh", ANTIVIRUS_CONF).returncode != 0:
            raise RuntimeError("migration de l'ancien antivirus.conf : copie impossible")
        audit("clamav_rspamd_migre", depuis="mailctl antivirus on")
    executer(ct, "sh", "-c", S_AV_SAUVER, "sh", ANTIVIRUS_CONF)
    ok = executer(ct, "sh", "-c", S_AV_ECRIRE, "sh", ANTIVIRUS_CONF, entree=voulu.encode()).returncode == 0
    ok = ok and executer(ct, "rspamadm", "configtest", timeout=120).returncode == 0
    ok = ok and executer(ct, "systemctl", "reload", "rspamd", timeout=120).returncode == 0
    ok = ok and executer(ct, "systemctl", "is-active", "--quiet", "rspamd", timeout=20).returncode == 0
    if not ok:
        executer(ct, "sh", "-c", S_AV_RESTAURER, "sh", ANTIVIRUS_CONF)
        executer(ct, "systemctl", "reload", "rspamd", timeout=120)
        audit("clamav_rspamd_retour_arriere")
        raise RuntimeError("module antivirus rspamd refusé — configuration précédente remise")
    executer(ct, "sh", "-c", S_AV_NETTOYER, "sh", ANTIVIRUS_CONF)
    audit("clamav_rspamd_pose", serveur=conf["serveur"])
    return True


def retirer_rspamd(ct: str, executer=attach) -> bool:
    """Retire le module SEULEMENT s'il a été écrit ici."""
    if proprietaire_av(lire_av(ct, executer)) != "nous":
        return False
    executer(ct, "rm", "-f", ANTIVIRUS_CONF)
    executer(ct, "systemctl", "reload", "rspamd", timeout=120)
    audit("clamav_rspamd_retire")
    return True


# ─── 5. Collecte vers le labo ─────────────────────────────────────────────────
S_LISTER = r'''find /var/vmail -mindepth 5 -maxdepth 5 -type f -path '/var/vmail/*/*/.Quarantaine/*/*' -mmin "-$1" -size "-$2k" -printf '%T@ %p\n' 2>/dev/null | head -n 20000'''
# realpath : le fichier lu doit être exactement le chemin listé (aucun lien, aucun détour hors de la Quarantaine).
S_LIRE = r'''set -eu; [ -L "$1" ] && exit 6; r="$(realpath -e -- "$1")"; [ "$r" = "$1" ] || exit 6
case "$r" in /var/vmail/*/*/.Quarantaine/cur/*|/var/vmail/*/*/.Quarantaine/new/*) ;; *) exit 6 ;; esac
head -c "$2" -- "$r"'''


def zipae_module(lib: str | None = None):
    """Écrivain de zip AES du labo (sas_analyse.zipae) ; None si sas-analyse n'est pas installé."""
    lib = lib or SAS_LIB
    if not os.path.isfile(os.path.join(lib, "sas_analyse", "zipae.py")):
        return None
    import importlib.util  # noqa: PLC0415
    spec = importlib.util.spec_from_file_location("sbx_zipae", os.path.join(lib, "sas_analyse", "zipae.py"))
    m = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(m)
    except Exception:  # noqa: BLE001 — dépendance (cryptography) absente : pas de collecte
        return None
    return m


def _borner() -> None:  # pragma: no cover - exécuté dans l'enfant
    import resource  # noqa: PLC0415
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))          # aucun processus enfant
    if os.geteuid() == 0:
        if hasattr(os, "unshare"):
            os.unshare(os.CLONE_NEWNET)                          # aucun réseau (python >= 3.12)
        import pwd  # noqa: PLC0415
        p = pwd.getpwnam("nobody")
        os.setgroups([])
        os.setgid(p.pw_gid)
        os.setuid(p.pw_uid)


def lire_mime(brut: bytes, piece_max: int, delai: int = 30) -> dict | None:
    """MIME lu par clamav_mime.py, sans privilège et borné ; None = illisible (exception, délai, sortie démesurée)."""
    try:
        r = subprocess.run([sys.executable, "-I", MIME_PY, str(piece_max)], input=brut, capture_output=True,
                           timeout=delai, preexec_fn=_borner, cwd="/")
    except (subprocess.TimeoutExpired, OSError):
        return None
    if r.returncode != 0 or len(r.stdout) > SORTIE_MIME_MAX:
        return None
    try:
        d = json.loads(r.stdout)
        pieces = []
        for p in d.get("pieces") or []:
            data = base64.b64decode(p["b64"], validate=True)
            if hashlib.sha256(data).hexdigest() != p["sha256"] or len(data) > piece_max:
                return None
            pieces.append((p["sha256"], data, str(p.get("ext") or "")[:8]))
        return {"couleur": str(d.get("couleur") or "")[:16], "raison": str(d.get("raison") or "")[:32], "pieces": pieces}
    except (ValueError, KeyError, TypeError):
        return None


def connue_du_labo(sha: str) -> bool:
    return os.path.exists(os.path.join(SAS_ANALYSE, sha + ".json")) or \
        os.path.exists(os.path.join(SAS_ECHANTILLONS, sha + ".zip"))


_O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _sous_dossier(parent_fd: int, nom: str, gid: int | None) -> int:
    """Ouvre (crée) parent/nom par descripteur : jamais de lien suivi, propriétaire vérifié, droits posés par fchmod."""
    try:
        os.mkdir(nom, 0o750, dir_fd=parent_fd)
    except FileExistsError:
        pass
    fd = os.open(nom, _O_DIR, dir_fd=parent_fd)
    st = os.fstat(fd)
    if st.st_uid not in (0, os.geteuid()):
        os.close(fd)
        raise RuntimeError("dossier du site labo : propriétaire inattendu")
    os.fchmod(fd, 0o750)
    if gid is not None:
        try:
            os.fchown(fd, 0, gid)
        except PermissionError:  # pragma: no cover - hors root (tests)
            pass
    return fd


def _ecrire_dans(dir_fd: int, nom: str, donnees: bytes, gid: int | None) -> None:
    tmp = f".{nom}.{os.getpid()}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(donnees)
            os.fchmod(f.fileno(), 0o640)
            if gid is not None:
                try:
                    os.fchown(f.fileno(), 0, gid)
                except PermissionError:  # pragma: no cover
                    pass
        os.replace(tmp, nom, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise


class SiteLabo:
    """Le site `mail` du labo, tenu par descripteurs pour toute la passe."""

    def __init__(self, sites_dir: str, gid: int | None):
        self.gid = gid
        racine = os.open(sites_dir, _O_DIR)
        try:
            self.site = _sous_dossier(racine, SITE, gid)
        finally:
            os.close(racine)
        self.ech = _sous_dossier(self.site, "echantillons", gid)

    def deposer(self, sha: str, data: bytes, zipae) -> None:
        _ecrire_dans(self.ech, sha + ".zip", zipae.ecrire([(sha, data)]), self.gid)

    def index(self, db) -> None:
        ix = {}
        for sha, prem, der, nb, ext, taille in db.execute(
                "SELECT sha256, premiere, derniere, nombre, extension, taille FROM pieces WHERE deja_connue = 0 "
                "ORDER BY derniere DESC LIMIT 5000"):
            ix[sha] = {"sha256": sha, "type": "piece-mail" + (f"-{ext}" if ext else ""), "taille": taille,
                       "premiere": prem, "derniere": der, "nombre": nb, "urls": []}
        _ecrire_dans(self.site, "echantillons.json",
                     json.dumps({"t": maintenant(), "site": SITE, "echantillons": ix}).encode(), self.gid)

    def fermer(self) -> None:
        for fd in (self.ech, self.site):
            try:
                os.close(fd)
            except OSError:
                pass


def lister(ct: str, conf: dict, db, executer=attach) -> list[tuple[str, str]]:
    """(chemin, ident) des messages de Quarantaine pas encore vus, les plus récents d'abord, au plus messages_max_passe."""
    r = executer(ct, "sh", "-c", S_LISTER, "sh", str(conf["jours"] * 1440), str(conf["message_max_ko"]), timeout=120)
    vus, out = [], []
    for ligne in _txt(r).splitlines():
        t, _, chemin = ligne.partition(" ")
        try:
            mt = float(t)
        except ValueError:
            continue
        if RE_CHEMIN.fullmatch(chemin) and ".." not in chemin:
            vus.append((mt, chemin))
    for _mt, chemin in sorted(vus, reverse=True):
        # Identifiant : nom unique Maildir (avant « : »), haché ; jamais le chemin (il contient la boîte).
        ident = hashlib.sha256(os.path.basename(chemin).split(":", 1)[0].encode()).hexdigest()
        if db.execute("SELECT 1 FROM messages WHERE id = ?", (ident,)).fetchone():
            continue
        out.append((chemin, ident))
        if len(out) >= conf["messages_max_passe"]:
            break
    return out


def collecter(ct: str, conf: dict, executer=attach, db=None, zipae=None, sites_dir: str | None = None,
              gid: int | None = None, mime=lire_mime) -> dict:
    db = db or base()
    sites_dir = sites_dir or SAS_SITES
    bilan = {"messages": 0, "pieces": 0, "doublons": 0, "deja_connues": 0, "plafonnees": 0, "trop_grandes": 0,
             "illisibles": 0, "hors_raisons": 0}
    if not conf["collecte"]:
        return {**bilan, "note": "collecte désactivée"}
    if not os.path.isdir(sites_dir):
        return {**bilan, "note": "labo absent (secubox-sas-analyse non installé)"}
    zipae = zipae or zipae_module()
    if zipae is None:
        return {**bilan, "note": "labo absent (écrivain zip introuvable)"}
    if gid is None:
        try:
            import grp  # noqa: PLC0415
            gid = grp.getgrnam(GROUPE_LABO).gr_gid
        except (KeyError, ImportError):
            gid = None
    msg_max = conf["message_max_ko"] * 1024
    aujourd = jour()
    site, nouvelles = None, []
    try:
        for chemin, ident in lister(ct, conf, db, executer):
            lu = executer(ct, "sh", "-c", S_LIRE, "sh", chemin, str(msg_max + 1), timeout=60)
            brut = lu.stdout if isinstance(lu.stdout, (bytes, bytearray)) else (lu.stdout or "").encode()
            if lu.returncode != 0 or not brut:
                continue
            if len(brut) > msg_max:
                bilan["trop_grandes"] += 1
                db.execute("INSERT OR IGNORE INTO messages (id, jour, raison) VALUES (?, ?, ?)", (ident, aujourd, "trop_grand"))
                db.commit()
                continue
            d = mime(brut, conf["piece_max_ko"] * 1024)
            if d is None:
                bilan["illisibles"] += 1
                db.execute("INSERT OR IGNORE INTO messages (id, jour, raison) VALUES (?, ?, ?)", (ident, aujourd, "illisible"))
                db.commit()
                continue
            if d["couleur"] != "violet":
                # déplacé à la main en Quarantaine : pas violet, pas collecté, noté pour ne plus être relu
                db.execute("INSERT OR IGNORE INTO messages (id, jour, raison) VALUES (?, ?, ?)", (ident, aujourd, "hors_violet"))
                db.commit()
                continue
            raison = d["raison"] if d["raison"] in RAISONS_VIOLET else "inconnue"
            db.execute("INSERT OR IGNORE INTO messages (id, jour, raison) VALUES (?, ?, ?)", (ident, aujourd, raison))
            if raison not in conf["collecte_raisons"]:
                bilan["hors_raisons"] += 1
                db.commit()
                continue
            bilan["messages"] += 1
            for sha, data, ext in d["pieces"]:
                if db.execute("SELECT 1 FROM pieces WHERE sha256 = ?", (sha,)).fetchone():
                    db.execute("UPDATE pieces SET nombre = nombre + 1, derniere = ? WHERE sha256 = ?", (maintenant(), sha))
                    bilan["doublons"] += 1
                    continue
                connue = connue_du_labo(sha)
                deja_jour = db.execute("SELECT COUNT(*) FROM pieces WHERE jour = ? AND deja_connue = 0",
                                       (aujourd,)).fetchone()[0]
                if not connue and deja_jour >= conf["pieces_max_jour"]:
                    bilan["plafonnees"] += 1
                    continue
                if not connue:
                    site = site or SiteLabo(sites_dir, gid)
                    site.deposer(sha, data, zipae)
                    bilan["pieces"] += 1
                    nouvelles.append(sha)
                else:
                    bilan["deja_connues"] += 1
                db.execute("INSERT INTO pieces (sha256, premiere, derniere, nombre, raison, extension, taille, jour,"
                           " deja_connue) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)",
                           (sha, maintenant(), maintenant(), raison, ext, len(data), aujourd, int(connue)))
            db.commit()                      # par message : le plafond du jour reste juste même si la passe s'arrête
        if site is not None and bilan["pieces"]:
            site.index(db)
    finally:
        if site is not None:
            site.fermer()
    if any(bilan.values()):
        # Comptes et empreintes seulement : ni boîte, ni expéditeur, ni nom de fichier.
        audit("clamav_collecte_labo", **bilan, empreintes=nouvelles[:50])
    return bilan


def etat_labo(sha: str, botnets: set) -> str:
    if sha in botnets:
        return "botnet"
    if os.path.exists(os.path.join(SAS_ETAT, "banc", "file", sha)):
        return "en_file"
    d = lire_json(os.path.join(SAS_ANALYSE, sha + ".json"), None, 4 * 1024 * 1024)
    if isinstance(d, dict):
        fam = d.get("famille") if isinstance(d.get("famille"), dict) else {}
        return "famille:" + _famille(fam.get("nom")) if fam.get("nom") else "analyse"
    return "depose"


# ─── État pour l'interface ────────────────────────────────────────────────────
def _jours(n: int) -> list[str]:
    a = dt.datetime.now(dt.timezone.utc).date()
    return [(a - dt.timedelta(days=i)).isoformat() for i in range(n - 1, -1, -1)]


def compteurs_antivirus(ct: str, executer=attach) -> list[dict]:
    """sbx:antivirus:AAAAMMJJ (règle rspamd) : virus / injoignable par jour."""
    out = []
    for j in _jours(7):
        r = executer(ct, "redis-cli", "--raw", "HGETALL", "sbx:antivirus:" + j.replace("-", ""), timeout=15)
        lignes = [x.strip() for x in _txt(r).splitlines() if x.strip()] if r.returncode == 0 else []
        d = {k: int(v) for k, v in zip(lignes[0::2], lignes[1::2]) if v.isdigit() and k in ("virus", "injoignable")}
        out.append({"jour": j, "virus": d.get("virus", 0), "injoignable": d.get("injoignable", 0)})
    return out


def construire_etat(db, conf: dict, sonde: dict, rspamd, compteurs: list, erreurs: list) -> dict:
    sig = kv_lire(db, "signatures", {}) or {}
    js = _jours(7)
    sigj = dict(db.execute("SELECT jour, nombre FROM signatures WHERE jour >= ?", (js[0],)).fetchall())
    botnets = registre_botnets()
    pieces = [{"sha256": s, "extension": e, "raison": r, "premiere": p, "nombre": n,
               "etat_labo": "deja_connue" if dc else etat_labo(s, botnets)}
              for s, e, r, p, n, dc in db.execute(
                  "SELECT sha256, extension, raison, premiere, nombre, deja_connue FROM pieces ORDER BY premiere DESC LIMIT 12")]
    total = db.execute("SELECT COUNT(*) FROM pieces").fetchone()[0]
    du_jour = db.execute("SELECT COUNT(*) FROM pieces WHERE jour = ? AND deja_connue = 0", (jour(),)).fetchone()[0]
    return {"t": maintenant(), "actif": conf["actif"], "clamd": sonde, "rspamd": {"module": rspamd},
            "signatures": {"nombre": sig.get("nombre", 0), "serie": sig.get("serie"), "yara": sig.get("yara", 0),
                           "maj": sig.get("maj"), "par_jour": [{"jour": j, "nombre": sigj.get(j)} for j in js]},
            "detections": [{"jour": c["jour"], "n": c["virus"], "injoignable": c["injoignable"]} for c in compteurs],
            "collecte": {"actif": conf["collecte"], "raisons": conf["collecte_raisons"], "total": total,
                         "jour": du_jour, "plafond_jour": conf["pieces_max_jour"], "pieces": pieces},
            "erreurs": erreurs[:5]}


def chemin_etat() -> str:
    return os.path.join(ETAT_DIR, "clamav-etat.json")


NFT_TABLE = "secubox_mail_clamav"


def regles_nft_gk2(serveur: str, port: int, ip_mail: str) -> str:
    """Sur la box courrier : seul le conteneur mail atteint clamd de gk6 (l'hôte, par sa sonde, n'est pas transféré)."""
    return f"""# Généré par mailctl clamav (#4722 lot 3a) — NE PAS ÉDITER.
table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
  chain forward {{
    type filter hook forward priority -5; policy accept;
    ip daddr {serveur} tcp dport {port} ip saddr != {ip_mail} counter drop comment "seul le conteneur mail joint clamd"
  }}
}}
"""


def poser_nft_gk2(ct: str, conf: dict, run=subprocess.run, chemin: str | None = None) -> None:
    r = run(["lxc-info", "-n", conteneur_valide(ct), "-iH"], capture_output=True, text=True, timeout=20)
    ips = [x.strip() for x in (r.stdout or "").splitlines() if RE_IPV4.fullmatch(x.strip())]
    if r.returncode != 0 or not ips:
        raise RuntimeError("adresse du conteneur mail illisible : filtre vers clamd non posé")
    chemin = chemin or os.path.join(ETAT_DIR, "clamav-gk2.nft")
    ecrire_atomique(chemin + ".new", regles_nft_gk2(conf["serveur"], conf["port"], ips[0]).encode(), 0o640)
    if run(["nft", "-c", "-f", chemin + ".new"], capture_output=True).returncode != 0:
        os.unlink(chemin + ".new")
        raise RuntimeError("filtre nftables vers clamd refusé par nft -c")
    os.replace(chemin + ".new", chemin)
    if run(["nft", "-f", chemin], capture_output=True).returncode != 0:
        raise RuntimeError("filtre nftables vers clamd non chargé")


def retirer_nft_gk2(run=subprocess.run) -> None:
    run(["nft", "delete", "table", "inet", NFT_TABLE], capture_output=True)


def cycle(ct: str, executer=attach, db=None, sonde_fn=sonder, cle=None, run=subprocess.run) -> dict:
    """Passage de la minuterie : clamd local arrêté, base SBX publiée, module rspamd, sonde de gk6, collecte, état."""
    db = db or base()
    conf = lire_conf()
    erreurs, rspamd = [], None
    for etape in ("local", "publier", "rspamd"):
        try:
            if etape == "local":
                arreter_clamd_local(ct, executer)
            elif etape == "publier":
                publier_signatures(conf, db, cle=cle)
            elif conf["actif"] and conf["serveur"]:
                poser_nft_gk2(ct, conf, run)
                deployer_rspamd(ct, conf, executer)
                rspamd = True
            else:
                retirer_rspamd(ct, executer)
                retirer_nft_gk2(run)
                rspamd = False
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            erreurs.append(f"{etape} : {e}"[:200])
    sonde = sonde_fn(conf)
    try:
        collecter(ct, conf, executer, db)
    except (RuntimeError, OSError, subprocess.TimeoutExpired, sqlite3.Error) as e:
        erreurs.append(f"collecte : {e}"[:200])
    e = construire_etat(db, conf, sonde, rspamd, compteurs_antivirus(ct, executer), erreurs)
    ecrire_atomique(chemin_etat(), json.dumps(e).encode(), 0o640)
    return e


def lire_etat() -> dict:
    e = lire_json(chemin_etat(), None)
    if not isinstance(e, dict):
        return {"t": None, "note": "aucun passage encore (minuterie secubox-mail-clamav)"}
    return e


def main(argv: list[str]) -> int:
    ct = "mail"
    if "--conteneur" in argv:
        i = argv.index("--conteneur")
        if i + 1 >= len(argv) or not RE_CONTENEUR.fullmatch(argv[i + 1]):
            print("--conteneur : nom attendu ([a-z0-9-]{1,32})", file=sys.stderr)
            return 2
        ct = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = argv[0]
    try:
        if cmd == "etat":
            print(json.dumps(lire_etat()))
        elif cmd == "cle-publique":
            sys.stdout.write(publique_pem(charger_cle(creer=True)).decode())
        elif cmd == "publier":
            print(json.dumps(publier_signatures(lire_conf(), force="--force" in argv)))
        elif cmd == "sonder":
            print(json.dumps(sonder(lire_conf())))
        elif cmd == "rspamd":
            print(json.dumps({"pose": deployer_rspamd(ct, lire_conf())}))
        elif cmd == "retirer":
            print(json.dumps({"retire": retirer_rspamd(ct)}))
        elif cmd == "collecte":
            print(json.dumps(collecter(ct, lire_conf())))
        elif cmd == "cycle":
            print(json.dumps(cycle(ct)))
        else:
            print(f"sous-commande inconnue : {cmd}", file=sys.stderr)
            return 2
    except (ValueError, json.JSONDecodeError) as e:
        print(f"refusé : {e}", file=sys.stderr)
        return 1
    except (RuntimeError, OSError, subprocess.TimeoutExpired, sqlite3.Error) as e:
        print(f"échec : {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
