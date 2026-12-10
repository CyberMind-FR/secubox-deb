# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Alertes SMS Free Mobile de la box maître (#4626). Bibliothèque standard seule.

Trois déclencheurs :
1. alerte ROUGE du banc d'analyse : ligne d'audit `sas-analyse` / `sas_banc_rapport`, niveau recalculé sur le rapport
   rangé par secubox-sas-analyse (le banc gk6 calcule le sien mais ne le transmet pas) ;
2. ban massif : au moins `seuil` bans en `fenetre_minutes` (journal des bans du WAF + audit `sas-telnet ban_malware`) ;
3. module critique tombé : unité de la liste entrée en échec (drop-in OnFailure= posé par `appliquer-unites`).

Plafonds (par heure, par jour), déduplication par clé, compteur des alertes retenues envoyé plus tard en un SMS.
Chaque SMS envoyé ou retenu laisse une ligne `alertes-sms` dans audit.log, sans la clé. Un SMS ne porte jamais
d'adresse IP ni d'empreinte d'échantillon : `assainir` les masque, `envoyer_sms` refuse un texte qui en garderait.
"""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

MODULE = "alertes-sms"
CONFIG = Path(os.environ.get("SBX_ALERTES_SMS_CONFIG", "/etc/secubox/alertes-sms.toml"))
SECRET = Path(os.environ.get("SBX_ALERTES_SMS_SECRET", "/etc/secubox/secrets/free-sms.toml"))
AUDIT = Path(os.environ.get("SBX_AUDIT", "/var/log/secubox/audit.log"))
ETAT = Path(os.environ.get("SBX_ALERTES_SMS_ETAT", "/var/lib/secubox/alertes-sms"))
BANS_WAF = Path(os.environ.get("SBX_WAF_BANS", "/var/lib/secubox/waf/bans.jsonl"))
RAPPORTS_BANC = Path(os.environ.get("SBX_SAS_BANC_RAPPORTS", "/var/lib/secubox-sas-analyse/banc/rapports"))
DROPINS = Path(os.environ.get("SBX_ALERTES_SMS_DROPINS", "/etc/systemd/system"))
API = "https://smsapi.free-mobile.fr/sendmsg"
DELAI_HTTP = 15
SMS_MAX = 300
LIGNE_MAX = 64 * 1024
LECTURE_MAX = 4 << 20

#: Mêmes techniques « rouges » que secubox-sas-banc/sas_banc/alerte.py (TECHNIQUES_ROUGES).
TECHNIQUES_ROUGES = ("T1036.005", "T1053.003", "T1037.004")
CODES_HTTP = {200: "envoye", 400: "parametre_manquant", 402: "trop_de_sms", 403: "service_inactif_ou_identifiants",
              500: "erreur_serveur"}
DROPIN_NOM = "50-secubox-alertes-sms.conf"
ATTENTE_BANC_S = 1200
# Une panne n'est envoyée que si l'unité ne tourne toujours pas après ce délai : RuntimeMaxSec= (recyclage prévu de
# secubox-waf-ng toutes les 12 h) se termine en « timeout » et déclenche OnFailure=, puis Restart= relance en 5 s.
DELAI_PANNE_S = 90
CGROUPS = Path("/sys/fs/cgroup/system.slice")


def unite_tourne(unite: str, racine: Path | None = None) -> bool:
    """Vrai si le cgroup de l'unité contient au moins un processus (`populated 1`) ; illisible ou absent : faux."""
    try:
        txt = ((racine or CGROUPS) / unite / "cgroup.events").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return "populated 1" in txt.splitlines()
UID_SECRET = 0  # propriétaire exigé du fichier d identifiants (root)
COMPTE = "secubox-alertes-sms"
RE_UNITE = re.compile(r"[A-Za-z0-9:_.\\-]{1,128}\.service")
RE_PASSAGE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
RE_CLE_RAPPORT = re.compile(r"(s-[A-Za-z0-9._:-]{1,128}|[0-9a-f]{64})")

DEFAUTS = {
    "actif": True,
    "nom_box": "",
    "plafonds": {"par_heure": 6, "par_jour": 20, "dedup_minutes": 30},
    "banc": {"actif": True},
    "bans": {"actif": True, "seuil": 50, "fenetre_minutes": 10, "waf": True, "sas_telnet": True},
    "unites": {"actif": True, "liste": ["haproxy.service", "nginx.service", "secubox-waf-ng.service",
                                        "unbound.service", "secubox-aggregator.service"]},
}

_RE_IPV4 = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
_RE_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
_RE_IPV6C = re.compile(r"[0-9A-Fa-f]{0,4}::[0-9A-Fa-f:]*")  # forme compressée courte (fe80::1)
_RE_HEX = re.compile(r"[0-9A-Fa-f]{32,}")


class ErreurSecret(Exception):
    """Fichier d'identifiants absent, illisible ou mal formé (le motif ne contient jamais la clé)."""


def borner(v, bas: int, haut: int, defaut: int) -> int:
    """Entier du TOML ramené dans [bas, haut] ; valeur absente ou non entière : défaut."""
    if type(v) is not int:
        return defaut
    return max(bas, min(haut, v))


def maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ── configuration ────────────────────────────────────────────────────────────────────────────────────────────────

def lire_config(chemin: Path | None = None) -> dict:
    """Configuration fusionnée aux défauts ; fichier absent ou invalide : défauts (journalisé)."""
    cfg = json.loads(json.dumps(DEFAUTS))
    try:
        with open(chemin or CONFIG, "rb") as f:
            lu = tomllib.load(f)
    except FileNotFoundError:
        return cfg
    except (OSError, tomllib.TOMLDecodeError) as e:
        journal(f"configuration illisible ({e.__class__.__name__}) : défauts appliqués")
        return cfg
    for k, v in lu.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        elif k in cfg:
            cfg[k] = v
    return cfg


def nom_box(cfg: dict) -> str:
    n = str(cfg.get("nom_box") or "") or socket.gethostname().split(".")[0]
    return re.sub(r"[^A-Za-z0-9._-]", "", n)[:32] or "box"


def journal(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ── secret ───────────────────────────────────────────────────────────────────────────────────────────────────────

def lire_secret(chemin: Path | None = None) -> tuple[str, str]:
    """(utilisateur, clé) lus au moment de l'envoi, jamais gardés ni copiés. Refuse un lien symbolique, un fichier
    lisible par tous ou trop gros. Les motifs d'erreur ne citent jamais le contenu."""
    p = chemin or SECRET
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ErreurSecret("fichier d'identifiants absent") from None
    except OSError as e:
        raise ErreurSecret(f"fichier d'identifiants illisible ({e.__class__.__name__})") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != UID_SECRET:
            raise ErreurSecret("fichier d'identifiants hors de root : refusé")
        if st.st_mode & 0o026:
            raise ErreurSecret("fichier d'identifiants inscriptible ou lisible au-delà de root : refusé")
        if st.st_size > 4096:
            raise ErreurSecret("fichier d'identifiants trop gros")
        brut = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        d = tomllib.loads(brut.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ErreurSecret("fichier d'identifiants mal formé") from None
    u, c = d.get("utilisateur"), d.get("cle")
    if not (isinstance(u, str) and u.strip() and isinstance(c, str) and c.strip()):
        raise ErreurSecret("clés « utilisateur » et « cle » attendues")
    return u.strip(), c.strip()


# ── texte ────────────────────────────────────────────────────────────────────────────────────────────────────────

def assainir(texte: str) -> str:
    """Masque adresses IPv4/IPv6 et empreintes hexadécimales ; une ligne, bornée."""
    t = " ".join(str(texte).split())
    t = _RE_IPV4.sub("[masqué]", t)
    t = _RE_IPV6.sub("[masqué]", t)
    t = _RE_IPV6C.sub("[masqué]", t)
    t = _RE_HEX.sub("[masqué]", t)
    return t[:SMS_MAX]


def texte_sur(texte: str) -> bool:
    return not (_RE_IPV4.search(texte) or _RE_IPV6.search(texte) or _RE_IPV6C.search(texte)
                or _RE_HEX.search(texte))


# ── envoi ────────────────────────────────────────────────────────────────────────────────────────────────────────

def envoyer_sms(texte: str, secret: Path | None = None, ouvrir=None) -> tuple[bool, str]:
    """(envoyé, motif). L'URL porte les identifiants : elle n'est jamais journalisée ni rendue."""
    if not texte_sur(texte):
        return False, "texte_refuse"
    try:
        u, c = lire_secret(secret)
    except ErreurSecret as e:
        return False, f"secret : {e}"
    url = API + "?" + urllib.parse.urlencode({"user": u, "pass": c, "msg": texte})
    del u, c
    ouvrir = ouvrir or ouvreur().open
    try:
        with ouvrir(url, timeout=DELAI_HTTP) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
        e.close()
    except (urllib.error.URLError, OSError) as e:
        return False, f"reseau ({e.__class__.__name__})"
    finally:
        del url
    motif = CODES_HTTP.get(code, f"http_{code}")
    return code == 200, motif


def ouvreur() -> urllib.request.OpenerDirector:
    """HTTPS seul, contexte TLS par défaut (certificats et nom vérifiés), AUCUN suivi de redirection ni de proxy :
    une réponse 3xx reste un code, jamais une seconde requête qui emporterait les identifiants ailleurs."""
    o = urllib.request.OpenerDirector()
    o.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return o


def auditer(evenement: str, **champs) -> None:
    """Une ligne JSON en ajout seul. Jamais la clé ni l'URL : seuls type, clé d'alerte, motif, décomptes."""
    e = {"ts": maintenant(), "module": MODULE, "evenement": evenement}
    e.update({k: v for k, v in champs.items() if v is not None})
    try:
        fd = os.open(AUDIT, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as err:
        journal(f"audit.log non écrit ({err.__class__.__name__}) : {evenement}")
        return
    try:
        os.write(fd, (json.dumps(e, ensure_ascii=True) + "\n").encode())
    finally:
        os.close(fd)


# ── plafonds et déduplication ────────────────────────────────────────────────────────────────────────────────────

class Limiteur:
    """Plafond glissant par heure et par jour, déduplication par clé, compteur des retenues."""

    def __init__(self, par_heure: int, par_jour: int, dedup_s: int, etat: dict | None = None):
        self.par_heure, self.par_jour, self.dedup_s = int(par_heure), int(par_jour), int(dedup_s)
        etat = etat or {}
        self.envois: list[float] = [float(x) for x in etat.get("envois", []) if isinstance(x, (int, float))]
        self.vus: dict[str, float] = {str(k): float(v) for k, v in (etat.get("vus") or {}).items()
                                      if isinstance(v, (int, float))}
        self.retenues = int(etat.get("retenues") or 0)

    def _purger(self, t: float) -> None:
        self.envois = [x for x in self.envois if t - x < 86400]
        self.vus = {k: v for k, v in self.vus.items() if t - v < self.dedup_s}

    def capacite(self, t: float) -> bool:
        self._purger(t)
        heure = sum(1 for x in self.envois if t - x < 3600)
        return heure < self.par_heure and len(self.envois) < self.par_jour

    def decider(self, cle: str, t: float) -> str:
        """« envoyer », « doublon » ou « plafond » (ce dernier incrémente les retenues)."""
        self._purger(t)
        if cle in self.vus:
            return "doublon"
        if not self.capacite(t):
            self.retenues += 1
            self.vus[cle] = t
            return "plafond"
        return "envoyer"

    def noter_envoi(self, cle: str, t: float) -> None:
        self.envois.append(t)
        self.vus[cle] = t

    def etat(self) -> dict:
        return {"envois": self.envois, "vus": self.vus, "retenues": self.retenues}


# ── déclencheur 1 : banc ─────────────────────────────────────────────────────────────────────────────────────────

def _lire_json(p: Path) -> dict | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(LECTURE_MAX)
    try:
        v = json.loads(b)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def niveau_banc(ev: dict | None, resume: dict | None) -> tuple[str | None, list[str]]:
    """Niveau recalculé sur ce que gk2 reçoit du banc. Rouge : technique rouge prouvée (analyse_resume.techniques),
    ou C2 contacté (resume.c2 > 0) par une charge exécutée (donnees.appels > 0). La persistance, critère rouge du
    banc, n'est pas transmise à gk2 : elle n'est pas vue ici."""
    resume = resume or {}
    an = resume.get("analyse_resume") if isinstance(resume.get("analyse_resume"), dict) else {}
    raisons = [f"technique {t}" for t in TECHNIQUES_ROUGES if t in (an.get("techniques") or [])]
    d = (ev or {}).get("donnees") if isinstance((ev or {}).get("donnees"), dict) else {}
    c2 = resume.get("c2")
    appels = d.get("appels")
    if type(c2) is int and c2 > 0 and type(appels) is int and appels > 0:
        raisons.append("C2 contacté")
    return ("rouge" if raisons else None), raisons


def _cle_rapport(ligne: dict) -> str | None:
    session, sha = ligne.get("session"), ligne.get("sha256")
    cle = ("s-" + session) if isinstance(session, str) else sha
    return cle if isinstance(cle, str) and RE_CLE_RAPPORT.fullmatch(cle) else None


def rapport_illisible(ligne: dict, rapports: Path | None = None) -> bool:
    """Le rapport existe mais ce compte ne peut pas encore le lire (ACL reprise par le minuteur `acl`)."""
    cle = _cle_rapport(ligne)
    if cle is None:
        return False
    for nom in (f"{cle}.json", f"{cle}.resume.json"):
        try:
            os.close(os.open((rapports or RAPPORTS_BANC) / nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC))
        except PermissionError:
            return True
        except OSError:
            continue
    return False


def alerte_banc(ligne: dict, rapports: Path | None = None) -> dict | None:
    """Ligne d'audit sas_banc_rapport → alerte rouge {cle, texte} ou None."""
    if ligne.get("module") != "sas-analyse" or ligne.get("evenement") != "sas_banc_rapport":
        return None
    cle = _cle_rapport(ligne)
    if cle is None:
        return None
    base = rapports or RAPPORTS_BANC
    ev = _lire_json(base / f"{cle}.json")
    resume = _lire_json(base / f"{cle}.resume.json")
    niv, _raisons = niveau_banc(ev, resume)
    if niv != "rouge":
        return None
    passage = ligne.get("passage") if isinstance(ligne.get("passage"), str) else (ev or {}).get("session")
    passage = passage if isinstance(passage, str) and RE_PASSAGE.fullmatch(passage) else "?"
    an = (resume or {}).get("analyse_resume") if isinstance((resume or {}).get("analyse_resume"), dict) else {}
    verdict = assainir(str(an.get("verdict") or "rouge"))[:90]
    return {"cle": f"banc:{passage}", "type": "banc_rouge", "texte": f"alerte ROUGE du banc, passage {passage}, "
            f"verdict : {verdict}"}


# ── déclencheur 2 : bans ─────────────────────────────────────────────────────────────────────────────────────────

def ban_audit(ligne: dict) -> str | None:
    """Source du ban si la ligne d'audit en est un appliqué (sas-telnet ban_malware), sinon None."""
    if ligne.get("module") == "sas-telnet" and ligne.get("action") == "ban_malware" \
            and ligne.get("resultat") == "applique":
        return "sas"
    return None


def ban_waf(ligne: dict) -> float | None:
    """Instant (unix) d'un ban du journal du WAF ({"action": "ban", "at": …}), sinon None."""
    if ligne.get("action") == "ban" and isinstance(ligne.get("at"), (int, float)) and not isinstance(ligne["at"], bool):
        return float(ligne["at"])
    return None


class CompteurBans:
    """Fenêtre glissante : alerte dès `seuil` bans en `fenetre_s`, puis repart de zéro."""

    def __init__(self, seuil: int, fenetre_s: int):
        self.seuil, self.fenetre_s = max(1, int(seuil)), max(60, int(fenetre_s))
        self.bans: deque[tuple[float, str]] = deque()

    def ajouter(self, t: float, source: str, maintenant_s: float) -> dict | None:
        if maintenant_s - t > self.fenetre_s:
            return None  # ban ancien relu (compactage, reprise) : jamais compté
        self.bans.append((t, source))
        while self.bans and maintenant_s - self.bans[0][0] > self.fenetre_s:
            self.bans.popleft()
        if len(self.bans) < self.seuil:
            return None
        par = {}
        for _, s in self.bans:
            par[s] = par.get(s, 0) + 1
        n = len(self.bans)
        self.bans.clear()
        detail = ", ".join(f"{k} {v}" for k, v in sorted(par.items()))
        return {"cle": "ban_massif", "type": "ban_massif", "nombre": n,
                "texte": f"ban massif, {n} bans en {self.fenetre_s // 60} min ({detail})"}


# ── déclencheur 3 : unités ───────────────────────────────────────────────────────────────────────────────────────

def alerte_panne(unite: str) -> dict | None:
    if not RE_UNITE.fullmatch(unite):
        return None
    return {"cle": f"panne:{unite}", "type": "module_tombe", "texte": f"module critique en échec : {unite}"}


def dropin(unite: str) -> str:
    return ("# Posé par secubox-alertes-sms (appliquer-unites), ne pas éditer.\n[Unit]\n"
            "OnFailure=secubox-alertes-sms-panne@%n.service\n")


def appliquer_unites(cfg: dict, racine: Path | None = None) -> list[str]:
    """(root) pose le drop-in OnFailure= sur chaque unité listée, retire ceux des unités sorties de la liste.
    Rend la liste posée ; l'appelant fait daemon-reload."""
    racine = racine or DROPINS
    voulues = [u for u in cfg["unites"].get("liste") or [] if isinstance(u, str) and RE_UNITE.fullmatch(u)] \
        if cfg["unites"].get("actif") and cfg.get("actif") else []
    if racine.is_symlink():
        raise ValueError(f"{racine} est un lien : refusé")
    for d in racine.glob("*.service.d"):
        if d.is_symlink():
            continue
        f = d / DROPIN_NOM
        if f.is_file() and not f.is_symlink() and d.name[:-2] not in voulues:
            f.unlink()
    for u in voulues:
        d = racine / f"{u}.d"
        if d.is_symlink():
            raise ValueError(f"{d} est un lien : refusé")
        d.mkdir(mode=0o755, exist_ok=True)
        f = d / DROPIN_NOM
        if f.is_symlink():
            f.unlink()
        tmp = d / f".{DROPIN_NOM}.{os.getpid()}"
        tmp.write_text(dropin(u))
        tmp.chmod(0o644)
        os.replace(tmp, f)
    return voulues


def cibles_acl() -> list[Path]:
    """Fichiers que le démon lit et que d'autres comptes recréent (compactage du WAF, rapports neufs)."""
    out = [BANS_WAF]
    try:
        out += [p for p in RAPPORTS_BANC.iterdir() if p.name.endswith(".json") and not p.name.startswith(".")]
    except OSError:
        pass
    return out


def reprendre_acl(cibles: list[Path] | None = None, executer=subprocess.run) -> int:
    """(root, minuteur) ACL nommée `u:secubox-alertes-sms:r--` sur les seuls fichiers réguliers existants, jamais
    par ACL par défaut (qui changerait les droits de tout fichier futur du dossier). Liens refusés (--physical et
    lstat). Rend le nombre de fichiers traités."""
    n = 0
    for p in cibles if cibles is not None else cibles_acl():
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not (st.st_mode & 0o170000 == 0o100000) or p.parent.is_symlink():
            continue
        try:
            executer(["setfacl", "--physical", "-m", f"u:{COMPTE}:r--", "--", str(p)], check=True, timeout=10,
                     capture_output=True, text=True)
            n += 1
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
            journal(f"ACL non posée sur {p.name} ({e.__class__.__name__})")
    return n


def noter_panne(unite: str, etat: Path | None = None) -> bool:
    """(unité secubox-alertes-sms-panne@) dépose la panne dans la file du démon."""
    if not RE_UNITE.fullmatch(unite):
        return False
    d = (etat or ETAT) / "pannes"
    d.mkdir(mode=0o750, exist_ok=True)
    (d / unite).write_text(maintenant() + "\n")
    return True


# ── suivi des journaux ───────────────────────────────────────────────────────────────────────────────────────────

class Suivi:
    """Suit un fichier en ajout seul ; une rotation (inode changé) ou une troncature repart du début."""

    def __init__(self, chemin: Path, etat: dict | None = None):
        self.chemin = chemin
        etat = etat or {}
        self.inode, self.pos = etat.get("inode"), int(etat.get("pos") or 0)
        self.rotation = False
        self.illisible = False

    def lignes(self, depuis_fin: bool = False) -> list[dict]:
        try:
            fd = os.open(self.chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except PermissionError:
            if not self.illisible:  # p. ex. bans.jsonl recréé 0600 par le compactage, avant la reprise des ACL
                self.illisible = True
                journal(f"{self.chemin} illisible : déclencheur suspendu jusqu'à la reprise des ACL")
                auditer("source_illisible", source=self.chemin.name)
            return []
        except OSError:
            return []
        self.illisible = False
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            self.rotation = False
            if self.inode is None:
                self.inode, self.pos = st.st_ino, (st.st_size if depuis_fin else 0)
            elif st.st_ino != self.inode or st.st_size < self.pos:
                self.inode, self.pos, self.rotation = st.st_ino, 0, True
            f.seek(self.pos)
            brut = f.read(LECTURE_MAX)
        fin = brut.rfind(b"\n")
        if fin < 0:
            return []
        self.pos += fin + 1
        out = []
        for x in brut[:fin].splitlines():
            if len(x) > LIGNE_MAX:
                continue
            try:
                v = json.loads(x)
            except ValueError:
                continue
            if isinstance(v, dict):
                out.append(v)
        return out

    def etat(self) -> dict:
        return {"inode": self.inode, "pos": self.pos}


# ── démon ────────────────────────────────────────────────────────────────────────────────────────────────────────

class Demon:
    def __init__(self, cfg: dict, etat_dir: Path | None = None, envoyer=envoyer_sms, horloge=time.time, tourne=unite_tourne):
        self.cfg, self.etat_dir, self.envoyer, self.horloge = cfg, etat_dir or ETAT, envoyer, horloge
        self.tourne, self.delai_panne = tourne, DELAI_PANNE_S
        self.pannes_vues: dict[str, float] = {}
        e = _lire_json(self.etat_dir / "etat.json") or {}
        p = cfg["plafonds"]
        self.limiteur = Limiteur(borner(p.get("par_heure"), 1, 30, 6), borner(p.get("par_jour"), 1, 100, 20),
                                 borner(p.get("dedup_minutes"), 1, 1440, 30) * 60, e.get("limiteur"))
        self.pause_jusqua = float(e.get("pause_jusqua") or 0)
        self.pause_s = float(e.get("pause_s") or 0)
        self.attente_banc: dict[str, tuple[float, dict]] = {}
        self.premier = "audit" not in e
        self.audit = Suivi(AUDIT, e.get("audit"))
        self.waf = Suivi(BANS_WAF, e.get("waf"))
        self.waf_max = float(e.get("waf_max") or 0)
        b = cfg["bans"]
        self.bans = CompteurBans(borner(b.get("seuil"), 2, 100000, 50),
                                 borner(b.get("fenetre_minutes"), 1, 1440, 10) * 60)
        self.box = nom_box(cfg)

    def sauver(self) -> None:
        d = {"limiteur": self.limiteur.etat(), "audit": self.audit.etat(), "waf": self.waf.etat(),
             "waf_max": self.waf_max, "pause_jusqua": self.pause_jusqua, "pause_s": self.pause_s}
        tmp = self.etat_dir / f".etat.json.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        with os.fdopen(fd, "w") as f:
            json.dump(d, f)
        os.replace(tmp, self.etat_dir / "etat.json")

    def alerter(self, a: dict) -> str:
        t = self.horloge()
        decision = self.limiteur.decider(a["cle"], t)
        if decision == "envoyer" and t < self.pause_jusqua:
            decision = "pause"  # échec d'authentification, quota ou réseau récent : retenue, comptée
            self.limiteur.retenues += 1
            self.limiteur.vus[a["cle"]] = t
        if decision != "envoyer":
            auditer("sms_retenu", type=a["type"], cle=a["cle"], raison=decision, retenues=self.limiteur.retenues)
            return decision
        texte = assainir(f"SecuBox {self.box} : {a['texte']}")
        ok, motif = self.envoyer(texte)
        self.apres_envoi(ok, motif, t)
        if ok:
            self.limiteur.noter_envoi(a["cle"], t)
        else:
            self.limiteur.vus[a["cle"]] = t  # pas de nouvel essai de la même alerte avant la fenêtre de dédup
        auditer("sms_envoye" if ok else "sms_echec", type=a["type"], cle=a["cle"], resultat=motif,
                nombre=a.get("nombre"))
        return "envoye" if ok else "echec"

    def apres_envoi(self, ok: bool, motif: str, t: float) -> None:
        """Recul exponentiel (10 min → 24 h) après 402, 403, erreur serveur, réseau ou secret ; remis à zéro par un
        succès."""
        if ok:
            self.pause_s, self.pause_jusqua = 0.0, 0.0
        elif motif != "texte_refuse":
            self.pause_s = min(86400.0, max(600.0, self.pause_s * 2))
            self.pause_jusqua = t + self.pause_s

    def vider_retenues(self) -> None:
        t = self.horloge()
        if self.limiteur.retenues <= 0 or t < self.pause_jusqua or not self.limiteur.capacite(t):
            return
        n = self.limiteur.retenues
        ok, motif = self.envoyer(assainir(f"SecuBox {self.box} : {n} alertes non envoyées (plafond SMS atteint)"))
        self.apres_envoi(ok, motif, t)
        if ok:
            self.limiteur.envois.append(t)
            self.limiteur.retenues = 0
        auditer("sms_envoye" if ok else "sms_echec", type="retenues", cle="retenues", resultat=motif, nombre=n)

    def tour(self) -> list[str]:
        """Une passe : audit, bans du WAF, pannes, retenues. Rend les décisions (tests)."""
        if not self.cfg.get("actif"):
            return []
        out, t = [], self.horloge()
        b = self.cfg["bans"]
        for ligne in self.audit.lignes(depuis_fin=self.premier):
            if ligne.get("module") == MODULE:
                continue
            a = None
            if self.cfg["banc"].get("actif") and ligne.get("evenement") == "sas_banc_rapport":
                a = alerte_banc(ligne)
                if a is None and rapport_illisible(ligne):
                    self.attente_banc[str(ligne.get("session") or ligne.get("sha256"))] = (t, ligne)
            if a is None and b.get("actif") and b.get("sas_telnet") and ban_audit(ligne):
                a = self.bans.ajouter(t, "sas", t)
            if a:
                out.append(self.alerter(a))
        if b.get("actif") and b.get("waf"):
            avant = self.waf_max
            for ligne in self.waf.lignes(depuis_fin=self.premier):
                at = ban_waf(ligne)
                if at is None or (self.waf.rotation and at <= avant):
                    continue
                self.waf_max = max(self.waf_max, at)
                a = self.bans.ajouter(at, "waf", t)
                if a:
                    out.append(self.alerter(a))
        self.premier = False
        for k, (t0, ligne) in list(self.attente_banc.items()):
            a = alerte_banc(ligne)
            if a or not rapport_illisible(ligne) or t - t0 > ATTENTE_BANC_S:
                del self.attente_banc[k]
            if a:
                out.append(self.alerter(a))
        d = self.etat_dir / "pannes"
        if d.is_dir():
            for f in sorted(d.iterdir()):
                t0 = self.pannes_vues.setdefault(f.name, t)
                if t - t0 < self.delai_panne:
                    continue  # laisser Restart= agir avant de juger
                del self.pannes_vues[f.name]
                f.unlink(missing_ok=True)
                a = alerte_panne(f.name) if self.cfg["unites"].get("actif") else None
                if a and self.tourne(f.name):
                    auditer("panne_reprise", type="module_tombe", cle=a["cle"], resultat="sans_sms")
                    out.append("reprise")
                elif a:
                    out.append(self.alerter(a))
        self.vider_retenues()
        self.sauver()
        return out


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else ""
    if cmd == "demon":
        cfg = lire_config()
        dm = Demon(cfg)
        journal(f"secubox-alertes-sms : démarré (actif={bool(cfg.get('actif'))})")
        while True:
            dm.tour()
            time.sleep(5)
    if cmd == "panne" and len(argv) == 2:
        return 0 if noter_panne(argv[1]) else 2
    if cmd in ("test", "appliquer-unites", "acl"):
        if os.geteuid() != 0:
            journal("réservé à root")
            return 1
        cfg = lire_config()
        if cmd == "acl":
            n = reprendre_acl()
            journal(f"ACL nommées reprises : {n} fichier(s)")
            return 0
        if cmd == "appliquer-unites":
            posees = appliquer_unites(cfg)
            journal("drop-ins OnFailure= : " + (", ".join(posees) or "aucun") + " (faire systemctl daemon-reload)")
            return 0
        ok, motif = envoyer_sms(assainir(f"SecuBox {nom_box(cfg)} : SMS de test des alertes"))
        auditer("sms_envoye" if ok else "sms_echec", type="test", cle="test", resultat=motif)
        journal(f"test : {motif}")
        return 0 if ok else 1
    journal("usage : secubox-alertes-sms demon | test | appliquer-unites | panne <unité>")
    return 2
