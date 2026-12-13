# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Alertes SMS Free Mobile de la box maître (#4626), UN SEUL SMS de résumé par jour (#4696). Bibliothèque standard seule.

Plus aucun envoi immédiat. Les sources n'écrivent qu'un événement dans un journal local borné
(`/var/lib/secubox-alertes-sms/journal.json`, sans secret, avec compteurs) :
1. alerte ROUGE du banc d'analyse : ligne d'audit `sas-analyse` / `sas_banc_rapport`, niveau recalculé sur le rapport
   rangé par secubox-sas-analyse ;
2. bans : journal des bans du WAF et audit `sas-telnet ban_malware` (comptés par source) ;
3. module critique tombé : unité de la liste entrée en échec (drop-in OnFailure= posé par `appliquer-unites`,
   unité `secubox-alertes-sms-panne@`), jugé après `DELAI_PANNE_S` (relance prévue = « reprise », pas une panne).

`collecte` (minuteur, toutes les 5 min, sans réseau) suit les journaux ; `quotidien` (minuteur 20:00) envoie UN SMS de
résumé si la journée n'est pas vide, au plus `PAR_JOUR` = 1 par jour civil local, appliqué en dur. Le journal n'est
vidé qu'après un envoi réussi. Chaque envoi, échec ou refus laisse une ligne `alertes-sms` dans audit.log, sans la clé.
Un SMS ne porte jamais d'adresse IP ni d'empreinte : `assainir` les masque, `envoyer_sms` refuse un texte qui en garderait.
"""
from __future__ import annotations

import fcntl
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
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

MODULE = "alertes-sms"
CONFIG = Path(os.environ.get("SBX_ALERTES_SMS_CONFIG", "/etc/secubox/alertes-sms.toml"))
SECRET = Path(os.environ.get("SBX_ALERTES_SMS_SECRET", "/etc/secubox/secrets/free-sms.toml"))
AUDIT = Path(os.environ.get("SBX_AUDIT", "/var/log/secubox/audit.log"))
ETAT = Path(os.environ.get("SBX_ALERTES_SMS_ETAT", "/var/lib/secubox-alertes-sms"))
BANS_WAF = Path(os.environ.get("SBX_WAF_BANS", "/var/lib/secubox/waf/bans.jsonl"))
RAPPORTS_BANC = Path(os.environ.get("SBX_SAS_BANC_RAPPORTS", "/var/lib/secubox-sas-analyse/banc/rapports"))
DROPINS = Path(os.environ.get("SBX_ALERTES_SMS_DROPINS", "/etc/systemd/system"))
API = "https://smsapi.free-mobile.fr/sendmsg"
DELAI_HTTP = 15
SMS_MAX = 300
#: Longueur du résumé quotidien : un seul SMS de 160 caractères, jamais découpé (un découpage ferait plusieurs SMS).
RESUME_MAX = 160
#: Un SMS par jour civil local, appliqué en dur : la configuration ne peut pas le relever.
PAR_JOUR = 1
LIGNE_MAX = 64 * 1024
LECTURE_MAX = 4 << 20
LECTURES_PAR_TOUR = 16
#: Bornes du journal : événements détaillés, unités listées, pannes en attente de jugement, clés du banc déjà vues.
EVENEMENTS_MAX = 200
UNITES_MAX = 32
ATTENTE_MAX = 32
VUS_MAX = 256
CATEGORIES = ("ban_waf", "ban_sas", "banc_rouge", "panne", "panne_reprise")

#: Mêmes techniques « rouges » que secubox-sas-banc/sas_banc/alerte.py (TECHNIQUES_ROUGES).
TECHNIQUES_ROUGES = ("T1036.005", "T1053.003", "T1037.004")
CODES_HTTP = {200: "envoye", 400: "parametre_manquant", 402: "trop_de_sms", 403: "service_inactif_ou_identifiants",
              500: "erreur_serveur"}
DROPIN_NOM = "50-secubox-alertes-sms.conf"
ATTENTE_BANC_S = 1200
# Une panne n'est comptée que si l'unité ne tourne toujours pas après ce délai : RuntimeMaxSec= (recyclage prévu de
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
    "plafonds": {"par_jour": PAR_JOUR},
    "banc": {"actif": True},
    "bans": {"actif": True, "waf": True, "sas_telnet": True},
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


# ── journal local borné (#4696) ──────────────────────────────────────────────────────────────────────────────────

def journal_vide() -> dict:
    return {"version": 1, "depuis": None, "compteurs": {c: 0 for c in CATEGORIES}, "unites": {},
            "evenements": [], "perdus": 0, "attente": []}


def _entier(v) -> int:
    return v if type(v) is int and v >= 0 else 0


def lire_journal(d: Path) -> dict:
    """Journal relu et normalisé (clés connues seulement, bornes réappliquées) ; absent ou invalide : vide."""
    j, lu = journal_vide(), _lire_json(d / "journal.json") or {}
    if isinstance(lu.get("depuis"), str):
        j["depuis"] = lu["depuis"][:40]
    c = lu.get("compteurs") if isinstance(lu.get("compteurs"), dict) else {}
    j["compteurs"] = {k: _entier(c.get(k)) for k in CATEGORIES}
    u = lu.get("unites") if isinstance(lu.get("unites"), dict) else {}
    j["unites"] = {k: _entier(v) for k, v in list(u.items())[:UNITES_MAX] if RE_UNITE.fullmatch(str(k))}
    ev = lu.get("evenements") if isinstance(lu.get("evenements"), list) else []
    j["evenements"] = [e for e in ev if isinstance(e, dict)][-EVENEMENTS_MAX:]
    j["perdus"] = _entier(lu.get("perdus"))
    at = lu.get("attente") if isinstance(lu.get("attente"), list) else []
    j["attente"] = [a for a in at if isinstance(a, dict) and RE_UNITE.fullmatch(str(a.get("unite")))
                    and isinstance(a.get("t"), (int, float))][:ATTENTE_MAX]
    return j


def _ecrire_json(chemin: Path, d: dict) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, ensure_ascii=True)
    os.replace(tmp, chemin)


@contextmanager
def verrou(d: Path):
    """Verrou exclusif du journal (collecte, panne@, quotidien) : jamais deux écrivains à la fois."""
    fd = os.open(d / "journal.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _appliquer(j: dict, ev: dict) -> None:
    """Ajoute un événement {type, cle?, unite?} : compteur, unité listée, détail borné (le plus ancien sort)."""
    typ = ev["type"]
    if typ not in CATEGORIES:
        return
    j["compteurs"][typ] += 1
    j["depuis"] = j["depuis"] or maintenant()
    u = ev.get("unite")
    if typ == "panne" and isinstance(u, str) and RE_UNITE.fullmatch(u):
        if u in j["unites"] or len(j["unites"]) < UNITES_MAX:
            j["unites"][u] = j["unites"].get(u, 0) + 1
    if typ in ("ban_waf", "ban_sas"):
        return  # compteur seul : un ban n'a rien à ajouter au résumé (et jamais d'adresse IP)
    det = {"ts": maintenant(), "type": typ}
    for k in ("cle", "unite"):
        if isinstance(ev.get(k), str):
            det[k] = assainir(ev[k])[:140]
    j["evenements"].append(det)
    while len(j["evenements"]) > EVENEMENTS_MAX:
        j["evenements"].pop(0)
        j["perdus"] += 1


def noter(d: Path, evenements: list[dict]) -> None:
    """Écrit un lot d'événements dans le journal, sous verrou, en une seule réécriture atomique."""
    if not evenements:
        return
    with verrou(d):
        j = lire_journal(d)
        for ev in evenements:
            _appliquer(j, ev)
        _ecrire_json(d / "journal.json", j)


def noter_panne(unite: str, etat: Path | None = None, horloge=time.time) -> bool:
    """(unité secubox-alertes-sms-panne@) met la panne en attente de jugement dans le journal. Aucun envoi."""
    if not RE_UNITE.fullmatch(unite):
        return False
    d = etat or ETAT
    with verrou(d):
        j = lire_journal(d)
        if len(j["attente"]) < ATTENTE_MAX:
            j["attente"].append({"unite": unite, "t": float(horloge())})
        else:
            _appliquer(j, {"type": "panne", "unite": unite})  # file pleine : comptée tout de suite
        _ecrire_json(d / "journal.json", j)
    return True


def juger_pannes(j: dict, t: float, tourne=unite_tourne, delai: float = DELAI_PANNE_S, tout: bool = False) -> None:
    """Pannes en attente depuis `delai` (ou toutes si `tout`) : l'unité tourne de nouveau → reprise, sinon panne."""
    reste = []
    for a in j["attente"]:
        if not tout and t - float(a["t"]) < delai:
            reste.append(a)
            continue
        u = a["unite"]
        _appliquer(j, {"type": "panne_reprise" if tourne(u) else "panne", "unite": u})
    j["attente"] = reste


def journee_vide(j: dict) -> bool:
    """Rien à dire : ni ban, ni banc rouge, ni panne (une reprise seule, recyclage prévu, ne fait pas un SMS)."""
    c = j["compteurs"]
    return not (c["ban_waf"] or c["ban_sas"] or c["banc_rouge"] or c["panne"])


def _jour(iso: str | None) -> str | None:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m") if iso else None
    except ValueError:
        return None


def resume(j: dict, box: str, aujourdhui: datetime) -> str:
    """Texte du SMS quotidien, ASCII, au plus RESUME_MAX caractères ; unités tronquées en « +N »."""
    c, jour = j["compteurs"], aujourdhui.strftime("%d/%m")
    debut = _jour(j["depuis"])
    periode = f"{debut}-{jour}" if debut and debut != jour else jour
    parts = []
    if c["ban_waf"] or c["ban_sas"]:
        parts.append(f"bans waf {c['ban_waf']} sas {c['ban_sas']}")
    if c["banc_rouge"]:
        parts.append(f"banc rouge {c['banc_rouge']}")
    if c["panne"]:
        parts.append(f"pannes {c['panne']}")
    tete = f"SecuBox {box} {periode}: " + "; ".join(parts)
    noms = [u.removesuffix(".service") for u, _ in sorted(j["unites"].items(), key=lambda x: (-x[1], x[0]))]
    if noms:
        pris = []
        for i, n in enumerate(noms):
            reste = len(noms) - i - 1
            essai = tete + " (" + ", ".join(pris + [n]) + (f", +{reste}" if reste else "") + ")"
            if len(essai) > RESUME_MAX:
                break
            pris.append(n)
        manque = len(noms) - len(pris)
        liste = ", ".join(pris + ([f"+{manque}"] if manque else []))
        tete += f" ({liste})"
    return assainir(tete)[:RESUME_MAX]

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


# ── collecte (minuteur, sans réseau) ─────────────────────────────────────────────────────────────────────────────

class Collecteur:
    """Une passe : audit.log (banc rouge, bans sas-telnet), bans du WAF, pannes à juger. N'envoie JAMAIS rien."""

    def __init__(self, cfg: dict, etat_dir: Path | None = None, horloge=time.time, tourne=unite_tourne):
        self.cfg, self.etat_dir, self.horloge, self.tourne = cfg, etat_dir or ETAT, horloge, tourne
        self.delai_panne = DELAI_PANNE_S
        e = _lire_json(self.etat_dir / "etat.json") or {}
        self.premier = "audit" not in e
        self.audit = Suivi(AUDIT, e.get("audit"))
        self.waf = Suivi(BANS_WAF, e.get("waf"))
        self.waf_max = float(e.get("waf_max") or 0)
        at = e.get("attente_banc") if isinstance(e.get("attente_banc"), dict) else {}
        self.attente_banc = {str(k): v for k, v in list(at.items())[:VUS_MAX]
                             if isinstance(v, list) and len(v) == 2 and isinstance(v[1], dict)}
        vus = e.get("banc_vus") if isinstance(e.get("banc_vus"), list) else []
        self.banc_vus = [str(x) for x in vus][-VUS_MAX:]

    def sauver(self) -> None:
        _ecrire_json(self.etat_dir / "etat.json",
                     {"audit": self.audit.etat(), "waf": self.waf.etat(), "waf_max": self.waf_max,
                      "attente_banc": self.attente_banc, "banc_vus": self.banc_vus})

    def _banc(self, a: dict | None, out: list) -> None:
        if a and a["cle"] not in self.banc_vus:
            self.banc_vus = (self.banc_vus + [a["cle"]])[-VUS_MAX:]
            out.append({"type": "banc_rouge", "cle": a["cle"]})

    @staticmethod
    def _tout_lire(suivi: Suivi, depuis_fin: bool) -> list[dict]:
        """Lit jusqu'à LECTURES_PAR_TOUR blocs ; `suivi.rotation` reste vrai si une lecture du tour l'a vue."""
        out, rotation = [], False
        for _ in range(LECTURES_PAR_TOUR):
            avant = (suivi.inode, suivi.pos)
            out += suivi.lignes(depuis_fin=depuis_fin)
            rotation = rotation or suivi.rotation
            depuis_fin = False
            if (suivi.inode, suivi.pos) == avant:
                break
        suivi.rotation = rotation
        return out

    def tour(self) -> list[dict]:
        """Rend les événements écrits dans le journal (tests)."""
        out: list[dict] = []
        t = self.horloge()
        if self.cfg.get("actif"):
            b = self.cfg["bans"]
            for ligne in self._tout_lire(self.audit, self.premier):
                if ligne.get("module") == MODULE:
                    continue
                if self.cfg["banc"].get("actif") and ligne.get("evenement") == "sas_banc_rapport":
                    a = alerte_banc(ligne)
                    if a is None and rapport_illisible(ligne):
                        cle = str(ligne.get("session") or ligne.get("sha256"))[:140]
                        if len(self.attente_banc) < VUS_MAX:
                            self.attente_banc[cle] = [t, ligne]
                    self._banc(a, out)
                if b.get("actif") and b.get("sas_telnet") and ban_audit(ligne):
                    out.append({"type": "ban_sas"})
            if b.get("actif") and b.get("waf"):
                avant = self.waf_max
                for ligne in self._tout_lire(self.waf, self.premier):
                    at = ban_waf(ligne)
                    if at is None or (self.waf.rotation and at <= avant):
                        continue  # compactage : bans anciens repris dans le nouveau fichier, jamais recomptés
                    self.waf_max = max(self.waf_max, at)
                    out.append({"type": "ban_waf"})
            for k, (t0, ligne) in list(self.attente_banc.items()):
                a = alerte_banc(ligne)
                if a or not rapport_illisible(ligne) or t - float(t0) > ATTENTE_BANC_S:
                    del self.attente_banc[k]
                self._banc(a, out)
        self.premier = False
        with verrou(self.etat_dir):
            j = lire_journal(self.etat_dir)
            for ev in out:
                _appliquer(j, ev)
            if self.cfg.get("actif") and self.cfg["unites"].get("actif"):
                juger_pannes(j, t, self.tourne, self.delai_panne)
            else:
                j["attente"] = []
            _ecrire_json(self.etat_dir / "journal.json", j)
        self.sauver()
        return out


# ── envoi quotidien (minuteur 20:00) ─────────────────────────────────────────────────────────────────────────────

def _lire_envois(d: Path) -> dict:
    e = _lire_json(d / "envois.json") or {}
    return {"jour": e["jour"]} if isinstance(e.get("jour"), str) else {}


def quotidien(cfg: dict, etat_dir: Path | None = None, envoyer=envoyer_sms, horloge=time.time,
              tourne=unite_tourne, aujourdhui=None) -> str:
    """UN SMS de résumé. Rend « vide », « envoye », « echec » ou « refuse_<raison> ». Le journal n'est vidé qu'après
    un envoi réussi. Plafond PAR_JOUR = 1 en dur : le jour est noté AVANT l'appel réseau, un second essai le même jour
    (Persistent=, relance à la main) est refusé et audité. Le verrou est tenu pendant l'envoi (15 s au plus) : une
    panne qui arrive alors attend et n'est jamais effacée sans avoir été comptée."""
    d = etat_dir or ETAT
    maintenant_local = aujourdhui or datetime.now().astimezone()
    jour = maintenant_local.strftime("%Y-%m-%d")
    with verrou(d):
        j = lire_journal(d)
        if cfg.get("unites", {}).get("actif"):
            juger_pannes(j, horloge(), tourne)
        _ecrire_json(d / "journal.json", j)
        if journee_vide(j):
            return "vide"
        c = dict(j["compteurs"])
        if not cfg.get("actif"):
            auditer("sms_refuse", type="quotidien", raison="inactif", compteurs=c)
            return "refuse_inactif"
        if str(_lire_envois(d).get("jour") or "") >= jour:  # horloge reculée : jamais un 2e SMS
            auditer("sms_refuse", type="quotidien", raison="par_jour", par_jour=PAR_JOUR, compteurs=c)
            return "refuse_par_jour"
        texte = resume(j, nom_box(cfg), maintenant_local)
        if not texte_sur(texte):
            auditer("sms_refuse", type="quotidien", raison="texte_refuse", compteurs=c)
            return "refuse_texte"
        _ecrire_json(d / "envois.json", {"jour": jour})
        ok, motif = envoyer(texte)
        if ok:
            vide = journal_vide()
            vide["attente"] = j["attente"]  # pannes pas encore jugées : gardées pour demain
            _ecrire_json(d / "journal.json", vide)
        auditer("sms_envoye" if ok else "sms_echec", type="quotidien", resultat=motif, compteurs=c,
                unites=len(j["unites"]), longueur=len(texte))
        return "envoye" if ok else "echec"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else ""
    if cmd == "panne" and len(argv) == 2:
        if os.geteuid() == 0:
            journal("panne : à lancer par son unité systemd, jamais en root")
            return 1
        return 0 if noter_panne(argv[1]) else 2
    if cmd in ("collecte", "quotidien"):
        if os.geteuid() == 0:
            journal("à lancer par son unité systemd (compte secubox-alertes-sms), jamais en root")
            return 1
        cfg = lire_config()
        if (cfg.get("plafonds") or {}).get("par_jour") != PAR_JOUR:
            journal(f"plafonds.par_jour ignoré : {PAR_JOUR} SMS par jour, appliqué en dur")
        if cmd == "collecte":
            n = len(Collecteur(cfg).tour())
            journal(f"collecte : {n} événement(s) noté(s)")
            return 0
        Collecteur(cfg).tour()  # le résumé porte aussi les dernières minutes
        r = quotidien(cfg)
        journal(f"quotidien : {r}")
        return 1 if r == "echec" else 0
    if cmd == "apercu":
        cfg = lire_config()
        j = lire_journal(ETAT)
        print("journée vide : aucun SMS" if journee_vide(j)
              else resume(j, nom_box(cfg), datetime.now().astimezone()))
        return 0
    if cmd in ("appliquer-unites", "acl"):
        if os.geteuid() != 0:
            journal("réservé à root")
            return 1
        if cmd == "acl":
            n = reprendre_acl()
            journal(f"ACL nommées reprises : {n} fichier(s)")
            return 0
        posees = appliquer_unites(lire_config())
        journal("drop-ins OnFailure= : " + (", ".join(posees) or "aucun") + " (faire systemctl daemon-reload)")
        return 0
    journal("usage : secubox-alertes-sms collecte | quotidien | apercu | panne <unité> | appliquer-unites | acl")
    return 2
