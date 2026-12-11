# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Couche analyste du banc (#4574) : ce que la charge a FAIT, mesuré, jamais deviné.

Entrées : rapport.json d'un passage (c2_groupes, contacts_groupes, totaux, fichiers, sortie, rejeu, chronologie pcap),
scenario.json et strace.txt (lus bornés). Base de connaissance : exploits.json (versionnée dans le paquet ; chaque CVE
y est fondée et sourcée, sinon « à confirmer »). Statut KEV : seulement d'une copie locale du catalogue CISA
(SBX_SAS_BANC_KEV, /var/lib/secubox-sas-banc/kev.json), jamais supposé.

Sortie `analyse` : exploits reconnus (flux, ports, destinations, premier vu), signatures inconnues (« à identifier »),
part non identifiée, catégories d'équipements visés, techniques ATT&CK avec leurs preuves, comportements, mesures
d'impact, score d'agressivité 0-100 (formule SCORE_FORMULE), verdict d'une ligne bâti sur les seules mesures,
chronologie par seconde. Aucune adresse IP n'en sort (signatures déjà nettoyées, preuves masquées).

Recalcul des passages existants : `sbx-banc-analyser [--tous | ID...]` sous secubox-sas-banc.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

FORMAT = "secubox-sas-banc/analyse/1"
KB = Path(__file__).with_name("exploits.json")
KEV = Path(os.environ.get("SBX_SAS_BANC_KEV", "/var/lib/secubox-sas-banc/kev.json"))
RELANCES_LUES = 2
FENETRE_MIN = 60            # s : sous CONTACTS_DEBIT contacts, débit /min jamais extrapolé d'une fenêtre plus courte
CONTACTS_DEBIT = 10        # (0.9.2 : 1 contact en 1 s affichait « 60 cibles/min »)
_SYSTEME = re.compile(r"/(?:usr/)?(?:s?bin|lib(?:exec)?)/")
STRACE_LU = 4 << 20        # octets de strace.txt lus (début du fichier : installation, démonisation)
KEV_MAX = 32 << 20
PREUVES_MAX = 5
PREUVE_CAR = 200
INCONNUES_MAX = 10
CHRONO_MAX = 600
ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")

# Noms officiels ATT&CK (Enterprise) des seules techniques que l'analyste sait prouver.
TECHNIQUES = {
    "T1190": ("Exploit Public-Facing Application", "Accès initial", "exploitation d'un service exposé"),
    "T1210": ("Exploitation of Remote Services", "Mouvement latéral", "propagation en ver vers d'autres équipements"),
    "T1595": ("Active Scanning", "Reconnaissance", "balayage actif d'adresses"),
    "T1046": ("Network Service Discovery", "Découverte", "découverte de services réseau"),
    "T1110": ("Brute Force", "Accès aux identifiants", "essais d'identifiants répétés"),
    "T1105": ("Ingress Tool Transfer", "Commande et contrôle", "téléchargement d'outils"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Exécution", "commandes shell"),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification",
                  "Évasion", "droits d'exécution posés"),
    "T1070.004": ("Indicator Removal: File Deletion", "Évasion", "effacement de fichiers"),
    "T1489": ("Service Stop", "Impact", "arrêt de services"),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", "Évasion", "fichiers cachés"),
    "T1036.005": ("Masquerading: Match Legitimate Name or Location", "Évasion",
                  "copie déposée sous un nom ou un chemin du système"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistance", "tâche cron"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "Persistance", "unité systemd"),
    "T1037.004": ("Boot or Logon Initialization Scripts: RC Scripts", "Persistance", "script de démarrage"),
}
RE_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")

SCORE_FORMULE = ("score = 35·min(1, cibles/min ÷ 1000) + 25·min(1, familles d'exploits ÷ 5) "
                 "+ 10·min(1, ports distincts ÷ 10) + 15·min(1, techniques prouvées ÷ 6) + 15·[propagation T1210], arrondi")

CATEGORIES_PLURIEL = {"routeur": "routeurs", "caméra": "caméras", "passerelle FAI": "passerelles FAI", "NAS": "NAS",
                      "IoT": "objets connectés"}
EMOJI_CATEGORIE = {"routeur": "📡", "caméra": "📹", "passerelle FAI": "🌐", "NAS": "🗄️", "IoT": "🔌"}

_IPV4 = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")
# IPv6 non compressée : au moins trois « : » (une heure hh:mm:ss n'en a que deux et reste lisible).
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
# IPv6 COMPRESSÉE (« :: », ex. ::1, fe80::1, 2a01:e0a::1), zone facultative (%eth0), aussi entre crochets d'URL
# ([2a01::1]) : bornée au contexte d'une adresse (groupes hex autour d'un « :: »), un mot hex sans « :: » (deadbeef,
# un sha) ou une heure (hh:mm:ss) n'est jamais touché (#4677, relecture sécurité).
_IPV6_COMP = re.compile(
    r"(?<![0-9A-Za-z:.%])"
    r"(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"
    r"(?:%[0-9A-Za-z._-]{1,16})?"
    r"(?![0-9A-Za-z.%])")


def masquer(t) -> str:
    s = "".join(c for c in str(t if t is not None else "") if c.isprintable())
    return _IPV6_COMP.sub("<ip>", _IPV6.sub("<ip>", _IPV4.sub("<ip>", s)))[:PREUVE_CAR]


def url_technique(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


# ---------------------------------------------------------------------------------------------------------------- base
def charger_kb(chemin: Path = KB) -> dict:
    """Base versionnée, revalidée : motif compilable, CVE au bon format ET sourcée, techniques connues."""
    d = json.loads(Path(chemin).read_text(encoding="utf-8"))
    entrees = []
    for e in d.get("entrees") or []:
        cves = [c for c in e.get("cve") or [] if RE_CVE.fullmatch(c)]
        if len(cves) != len(e.get("cve") or []) or (cves and not str(e.get("source") or "").strip()):
            raise ValueError(f"entrée {e.get('id')} : CVE mal formée ou sans source")
        entrees.append(dict(e, _re=re.compile(e["motif"]), cve=cves,
                            attck=[t for t in e.get("attck") or [] if t in TECHNIQUES]))
    return {"version": d.get("version"), "entrees": entrees}


def identifier(kb: dict, signature: str, port: int | None = None) -> dict | None:
    """Entrée de la base qui reconnaît la signature (méthode + chemin), le port seulement s'il est exigé ; sinon None :
    une signature inconnue reste inconnue, jamais devinée."""
    for e in kb["entrees"]:
        if e.get("ports") and port not in e["ports"]:
            continue
        if e["_re"].search(str(signature or "")):
            return e
    return None


def charger_kev(chemin: Path = KEV) -> set[str] | None:
    """CVE du catalogue KEV de la CISA si une copie locale existe (format CISA : vulnerabilities[].cveID) ; None sinon."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(KEV_MAX + 1)
    try:
        d = json.loads(b) if len(b) <= KEV_MAX else None
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("vulnerabilities"), list):
        return None
    return {v["cveID"] for v in d["vulnerabilities"] if isinstance(v, dict) and RE_CVE.fullmatch(str(v.get("cveID")))}


# ------------------------------------------------------------------------------------------------------------- lecture
def _lire_texte(p: Path, maxi: int) -> str:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return ""
    with os.fdopen(fd, "rb") as f:
        return f.read(maxi).decode("utf-8", "replace")


def _instant(s) -> float | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _entier(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


# ------------------------------------------------------------------------------------------------------------- preuves
_TELECHARGE = re.compile(r"\b(wget|tftp|ftpget|curl)\b")
_STRACE_EXEC = re.compile(r'execve\("([^"]*)"')
_STRACE_CHMOD = re.compile(r'\b(chmod|fchmodat|fchmod)\(')
_STRACE_UNLINK = re.compile(r'\bunlink(?:at)?\((?:[^,]*,\s*)?"([^"]+)"')
_STRACE_CREE = re.compile(r'\bopen(?:at)?\((?:[^,]*,\s*)?"([^"]+)",[^)]*O_CREAT')
_STRACE_BIND = re.compile(r'\bbind\(.*?htons\((\d+)\)')
_CACHE = re.compile(r"/(?:tmp|var|dev/shm|var/tmp|var/run)/(?:[^/\"]+/)*\.[^/\"./][^/\"]*$")
_PERSISTANCE_CRON = re.compile(r"/(?:etc/crontab|etc/cron\.[a-z]+/|var/spool/cron)")
_PERSISTANCE_RC = re.compile(r"/etc/(?:rc\.local|init\.d/|rc\d\.d/)")
_ARRET = re.compile(r"\b(?:killall|pkill|kill)\b[^;|&]*\b(telnetd|sshd|dropbear|httpd|watchdog|utelnetd)\b")
_REJEU = "/tmp/.rejeu"


def _ajouter(preuves: dict, tid: str, texte: str) -> None:
    lst = preuves.setdefault(tid, [])
    t = masquer(texte)
    if t and t not in lst and len(lst) < PREUVES_MAX:
        lst.append(t)


def _preuves_commandes(cmds: list[str], preuves: dict) -> None:
    for c in cmds:
        if not isinstance(c, str):
            continue
        if _TELECHARGE.search(c):
            _ajouter(preuves, "T1105", "commande : " + c)
        if re.search(r"\bchmod\b", c):
            _ajouter(preuves, "T1222.002", "commande : " + c)
        if re.search(r"\brm\b", c):
            _ajouter(preuves, "T1070.004", "commande : " + c)
        if _ARRET.search(c):
            _ajouter(preuves, "T1489", "commande : " + c)
        if _PERSISTANCE_CRON.search(c) or re.search(r"\bcrontab\b", c):
            _ajouter(preuves, "T1053.003", "commande : " + c)
        if _PERSISTANCE_RC.search(c):
            _ajouter(preuves, "T1037.004", "commande : " + c)
        if re.search(r"(?:^|[\s;/])\.[A-Za-z0-9_]", c) and re.search(r"/(?:tmp|var|dev/shm)/\.[^/\s.]", c):
            _ajouter(preuves, "T1564.001", "commande : " + c)


def _preuves_strace(texte: str, preuves: dict, comportements: list) -> None:
    binds, forks, setsid, watchdog = set(), 0, False, False
    for ligne in texte.splitlines():
        m = _STRACE_EXEC.search(ligne)
        if m:
            prog = m.group(1)
            if _TELECHARGE.search(prog) or _TELECHARGE.search(ligne):
                _ajouter(preuves, "T1105", "strace : " + ligne.strip())
            if prog.endswith("/sh") or ('"-c"' in ligne and "busybox" in prog):
                _ajouter(preuves, "T1059.004", "strace : " + ligne.strip())
            if _ARRET.search(ligne.replace('","', " ")):
                _ajouter(preuves, "T1489", "strace : " + ligne.strip())
        if _STRACE_CHMOD.search(ligne) and _REJEU not in ligne:
            _ajouter(preuves, "T1222.002", "strace : " + ligne.strip())
        m = _STRACE_UNLINK.search(ligne)
        if m and not m.group(1).startswith(_REJEU) and "= 0" in ligne:
            _ajouter(preuves, "T1070.004", "strace : " + ligne.strip())
        m = _STRACE_CREE.search(ligne)
        if m:
            chemin = m.group(1)
            if _CACHE.search(chemin) and not chemin.startswith(_REJEU):
                _ajouter(preuves, "T1564.001", "strace : " + ligne.strip())
            if _PERSISTANCE_CRON.search(chemin):
                _ajouter(preuves, "T1053.003", "strace : " + ligne.strip())
            if _PERSISTANCE_RC.search(chemin):
                _ajouter(preuves, "T1037.004", "strace : " + ligne.strip())
        m = _STRACE_BIND.search(ligne)
        if m and len(binds) < 10:
            binds.add(int(m.group(1)))
        if re.search(r"\b(fork|vfork)\(\)|\bclone\(", ligne):
            forks += 1
        if re.search(r"\bsetsid\(\)", ligne):
            setsid = True
        if "/dev/watchdog" in ligne:
            watchdog = True
    if binds:
        comportements.append({"cle": "ecoute", "texte": "écoute ouverte sur " + ", ".join(
            f"port {p}" for p in sorted(binds)), "ports": sorted(binds)})
    if setsid:
        comportements.append({"cle": "demon", "texte": f"se détache en démon (setsid, {forks} fork/clone)"})
    elif forks:
        comportements.append({"cle": "fork", "texte": f"{forks} fork/clone"})
    if watchdog:
        comportements.append({"cle": "watchdog", "texte": "ouvre /dev/watchdog (empêche le redémarrage de l'équipement)"})


# ------------------------------------------------------------------------------------------------------------ analyse
def _chronologie(r: dict, groupes: list[dict]) -> dict | None:
    """Par seconde : depuis le pcap (exacte) si le rapport la porte, sinon estimée des groupes c2 (flux de chaque
    groupe répartis uniformément entre son premier et son dernier instant)."""
    ch = r.get("chronologie")
    if isinstance(ch, dict) and isinstance(ch.get("paquets"), list):
        out = {"source": "pcap", "debut": ch.get("debut"), "pas_s": 1}
        for k in ("paquets", "syn", "contacts"):
            out[k] = [_entier(x) for x in (ch.get(k) or [])[:CHRONO_MAX]]
        return out
    tps = [(_instant(g.get("premier")), _instant(g.get("dernier")), _entier(g.get("flux"))) for g in groupes]
    tps = [(a, b if b is not None else a, n) for a, b, n in tps if a is not None and n]
    if not tps:
        return None
    t0 = min(a for a, _, _ in tps)
    n = min(CHRONO_MAX, int(max(b for _, b, _ in tps) - t0) + 1)
    flux = [0.0] * n
    for a, b, k in tps:
        i, j = int(a - t0), min(n - 1, int(b - t0))
        for s in range(i, j + 1):
            flux[s] += k / (j - i + 1)
    return {"source": "estimee", "debut": datetime.fromtimestamp(t0).astimezone().isoformat(), "pas_s": 1,
            "flux": [round(x) for x in flux]}


def analyser(r: dict, dossier: Path | None = None, kb: dict | None = None, kev: set[str] | None | bool = False) -> dict:
    """Analyse d'un rapport (dict de rapport.json) ; dossier = passages/<id> pour scenario.json et strace.txt."""
    kb = kb or charger_kb()
    if kev is False:
        kev = charger_kev()
    groupes = [g for g in r.get("c2_groupes") or [] if isinstance(g, dict)]
    contacts = [g for g in r.get("contacts_groupes") or [] if isinstance(g, dict)]
    preuves: dict[str, list[str]] = {}
    comportements: list[dict] = []

    # #4631 : lignes cron déposées (contenu relevé) et contexte des fichiers persistants
    for c in r.get("cron") or []:
        if isinstance(c, dict):
            _ajouter(preuves, "T1053.003", f"ligne cron dans {c.get('fichier')} : {c.get('ligne')} — {c.get('frequence')}"
                     + ("" if c.get("installee") else " (déposée hors des répertoires cron : crontab à charger)"))
    for p in r.get("persistance_contexte") or []:
        if isinstance(p, dict) and p.get("technique") in TECHNIQUES:
            _ajouter(preuves, p["technique"], f"{p.get('chemin')} : {p.get('nature')}"
                     + (f" ; copies : {', '.join(p.get('copies') or [])}" if p.get("copies") else ""))

    # Exploits reconnus et signatures inconnues
    trouves: dict[str, dict] = {}
    inconnues: list[dict] = []
    flux_total = flux_id = 0
    for g in groupes:
        n = _entier(g.get("flux"))
        flux_total += n
        sig = str(g.get("signature") or "")
        e = identifier(kb, sig, g.get("port"))
        if e is None:
            inconnues.append({"proto": g.get("proto"), "port": g.get("port"), "signature": masquer(sig), "flux": n,
                              "statut": "signature inconnue — à identifier"})
            continue
        flux_id += n
        x = trouves.get(e["id"])
        if x is None:
            x = trouves[e["id"]] = {k: e.get(k) for k in ("id", "nature", "nom", "description", "cve", "vendeur",
                                                         "equipement", "categorie", "emoji", "attck", "confiance",
                                                         "source", "references")}
            x.update(flux=0, destinations=0, ports=[], premier=None, kev=[])
        x["flux"] += n
        x["destinations"] += _entier(g.get("destinations"))
        if g.get("port") not in x["ports"]:
            x["ports"].append(g.get("port"))
        p = g.get("premier")
        if p and (x["premier"] is None or str(p) < x["premier"]):
            x["premier"] = str(p)[:40]
        if e["nature"] == "exploit":
            _ajouter(preuves, "T1190", f"{n} flux {g.get('proto')}/{g.get('port')} : {sig}")
            if _TELECHARGE.search(sig):
                _ajouter(preuves, "T1105", f"charge d'exploit qui télécharge : {sig}")
        for t in e["attck"]:
            if t != "T1190":
                _ajouter(preuves, t, f"{n} flux {g.get('proto')}/{g.get('port')} : {sig}")
    for x in trouves.values():
        x["ports"].sort(key=lambda p: (p is None, p))
        x["kev"] = sorted(c for c in x["cve"] if kev and c in kev)
    exploits = sorted(trouves.values(), key=lambda x: (-x["flux"], x["id"]))
    familles = [x for x in exploits if x["nature"] == "exploit"]
    inconnues.sort(key=lambda g: -g["flux"])

    # Catégories d'équipements visés (exploits seulement)
    cats: dict[str, dict] = {}
    for x in familles:
        c = cats.setdefault(x["categorie"], {"categorie": x["categorie"],
                                            "emoji": EMOJI_CATEGORIE.get(x["categorie"], x["emoji"]),
                                            "exploits": 0, "flux": 0})
        c["exploits"] += 1
        c["flux"] += x["flux"]
    categories = sorted(cats.values(), key=lambda c: (-c["flux"], c["categorie"]))

    # Balayage, propagation
    contacts_total = _entier(r.get("contacts_total"))
    syn = sum(_entier(g.get("syn")) for g in contacts)
    ports = sorted({(g.get("proto"), g.get("port")) for g in contacts if _entier(g.get("port"))},
                   key=lambda k: (str(k[0]), k[1]))
    if contacts_total >= 100 and syn:
        top = sorted(contacts, key=lambda g: -_entier(g.get("destinations")))[:3]
        _ajouter(preuves, "T1595", f"{contacts_total} contacts distincts, {syn} SYN sur {len(ports)} ports")
        for g in top:
            _ajouter(preuves, "T1595", f"{g.get('proto')}/{g.get('port')} : {_entier(g.get('destinations'))} destinations")
    dest_exploit = sum(x["destinations"] for x in familles)
    if familles and dest_exploit >= 10:
        _ajouter(preuves, "T1210", f"{len(familles)} exploits envoyés à {dest_exploit} destinations distinctes "
                                   "depuis l'équipement infecté (comportement de ver)")

    # Session rejouée : identifiants, commandes, sortie
    rejeu = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else {}
    logins = _entier(rejeu.get("logins"))
    if logins >= 2:
        _ajouter(preuves, "T1110", f"{logins} tentatives d'identification dans la session telnet du sas")
    cmds = [c for c in rejeu.get("commandes") or [] if isinstance(c, str)]
    if dossier is not None:
        try:
            sc = json.loads(_lire_texte(Path(dossier) / "scenario.json", 8 << 20) or "{}")
            cmds += [str(e.get("commande") or "") for e in sc.get("etapes") or [] if isinstance(e, dict)]
        except (ValueError, AttributeError):
            pass
    cmds = list(dict.fromkeys(cmds))
    if cmds:
        _ajouter(preuves, "T1059.004", f"{len(cmds)} commandes shell rejouées, dont : {cmds[0]}")
    _preuves_commandes(cmds, preuves)
    if dossier is not None:
        _preuves_strace(_lire_texte(Path(dossier) / "strace.txt", STRACE_LU), preuves, comportements)
        for rel in sorted((Path(dossier) / "relances").glob("*.txt"))[:RELANCES_LUES]:  # 0.9.2 : copies déposées
            _preuves_strace(_lire_texte(rel, STRACE_LU), preuves, comportements)
        # #4631 : traces hôte (charges natives, démons) ; comportements déjà comptés par la trace qemu
        for h in [Path(dossier) / "hote.txt"] + sorted((Path(dossier) / "relances").glob("*.hote"))[:RELANCES_LUES]:
            _preuves_strace(_lire_texte(h, STRACE_LU), preuves, [])
    for f in r.get("fichiers") or []:
        ch = str(f.get("chemin") or "") if isinstance(f, dict) else ""
        if _CACHE.search(ch) and not ch.startswith(_REJEU):
            _ajouter(preuves, "T1564.001", "fichier déposé : " + ch)
        if f.get("zone") == "rootfs" and _SYSTEME.match(ch):
            _ajouter(preuves, "T1036.005", "fichier déposé : " + ch)
    if any(e["id"] == "upnp-m-search" for e in exploits):
        comportements.append({"cle": "upnp", "texte": "diffuse des M-SEARCH UPnP (découverte des équipements voisins)"})

    techniques = [{"id": t, "nom": TECHNIQUES[t][0], "tactique": TECHNIQUES[t][1], "resume": TECHNIQUES[t][2],
                   "url": url_technique(t), "preuves": p} for t, p in preuves.items() if p and t in TECHNIQUES]
    ordre = list(TECHNIQUES)
    techniques.sort(key=lambda t: ordre.index(t["id"]))

    # Mesures d'impact
    duree = _entier(r.get("duree")) or 90
    ch = _chronologie(r, groupes)
    actif = len(ch.get("paquets") or ch.get("flux") or []) if ch else 0
    fenetre = max(1, min(duree, actif) if actif else duree)
    if contacts_total < CONTACTS_DEBIT:
        fenetre = max(FENETRE_MIN, fenetre)
    cibles_min = round(contacts_total * 60 / fenetre)
    cves = sorted({c for x in familles for c in x["cve"]})
    kev_n = len({c for x in familles for c in x["kev"]}) if kev is not None else None
    propagation = any(t["id"] == "T1210" for t in techniques)
    score = round(35 * min(1, cibles_min / 1000) + 25 * min(1, len(familles) / 5) + 10 * min(1, len(ports) / 10)
                  + 15 * min(1, len(techniques) / 6) + 15 * propagation)
    premiers = [x for x in (str(g.get("premier") or "") for g in groupes + contacts) if x]
    derniers = [x for x in (str(g.get("dernier") or "") for g in groupes + contacts) if x]
    mesures = {"cibles_min": cibles_min, "contacts_total": contacts_total, "flux_total": max(flux_total,
               _entier(r.get("c2_total"))), "ports_distincts": len(ports), "familles": len(familles),
               "categories": len(categories), "techniques": len(techniques), "cves": len(cves), "kev": kev_n,
               "fenetre_s": fenetre, "premier": min(premiers)[:40] if premiers else None,
               "dernier": max(derniers)[:40] if derniers else None}
    v, vc = verdict(mesures, categories, propagation, any(t["id"] == "T1595" for t in techniques),
                    any(t["id"] == "T1105" for t in techniques))
    return {"format": FORMAT, "kb_version": kb.get("version"), "exploits": exploits,
            "inconnues": inconnues[:INCONNUES_MAX], "inconnues_total": len(inconnues),
            "flux_identifies": flux_id, "part_inconnue": round(1 - flux_id / flux_total, 3) if flux_total else None,
            "categories": categories, "techniques": techniques, "comportements": comportements, "mesures": mesures,
            "cves": cves, "kev_connu": kev is not None, "score": max(0, min(100, score)),
            "score_formule": SCORE_FORMULE, "verdict": v, "verdict_cles": vc, "chronologie": ch}


def _n(v: int) -> str:
    return f"{v:,}".replace(",", " ")


def verdict(m: dict, categories: list, propagation: bool, balayage: bool, telechargement: bool) -> tuple[str, dict]:
    """Une ligne bâtie sur les SEULES mesures ; la nature découle des techniques prouvées."""
    cat = categories[0]["categorie"] if categories else None
    if propagation:
        nature, emoji = "ver", "🦠"
        nom = "ver de " + CATEGORIES_PLURIEL.get(cat, "équipements") if cat else "ver"
    elif m["familles"]:
        nature, emoji, nom = "exploitation", "💥", "exploitation de " + CATEGORIES_PLURIEL.get(cat, "équipements")
    elif balayage:
        nature, emoji, nom = "scanner", "🔭", "balayage réseau"
    elif telechargement:
        nature, emoji, nom = "telechargeur", "📥", "téléchargeur"
    elif m["contacts_total"]:
        nature, emoji, nom = "bavard", "📶", "charge qui parle au réseau"
    else:
        nature, emoji, nom = "muet", "💤", "aucune activité réseau mesurée"
    parts = []
    if m["contacts_total"]:
        parts.append(f"{_n(m['cibles_min'])} cibles/min")
    if m["familles"]:
        parts.append(f"{m['familles']} exploit" + ("s" if m["familles"] > 1 else ""))
    if m["categories"]:
        parts.append(f"{m['categories']} type" + ("s" if m["categories"] > 1 else "") + " d'équipements visés")
    if m.get("kev"):
        parts.append(f"{m['kev']} CVE au catalogue KEV")
    texte = f"{emoji} {nom}" + (" : " + ", ".join(parts) if parts else "")
    return texte[:160], {"nature": nature, "emoji": emoji, "categorie": cat, "cibles_min": m["cibles_min"],
                         "exploits": m["familles"], "categories": m["categories"], "kev": m.get("kev")}


# ------------------------------------------------------------------------------------------ résumé pour la box gk2
ANALYSE_RESUME_CLES = ("verdict", "score", "techniques", "categories", "cves", "kev", "passage", "premier", "dernier")


def resume_compact(a: dict | None, passage: str | None = None) -> dict | None:
    """analyse_resume envoyé à gk2 : identifiants seulement (gk2 bâtit les liens), aucune adresse, borné."""
    if not isinstance(a, dict) or a.get("format") != FORMAT:
        return None
    v = masquer(a.get("verdict") or "")[:160]
    if not v or "<ip>" in v:
        return None
    out = {"verdict": v, "score": max(0, min(100, int(a.get("score") or 0))),
           "techniques": [t["id"] for t in a.get("techniques") or [] if RE_TECHNIQUE.fullmatch(str(t.get("id")))][:20],
           "categories": {str(c["categorie"])[:32]: min(_entier(c.get("flux")), 2**31 - 1)
                          for c in (a.get("categories") or [])[:10]},
           "cves": [c for c in a.get("cves") or [] if RE_CVE.fullmatch(str(c))][:20]}
    m = a.get("mesures") or {}
    if isinstance(m.get("kev"), int):
        out["kev"] = max(0, min(20, m["kev"]))
    if passage and ID.fullmatch(passage):
        out["passage"] = passage
    for k in ("premier", "dernier"):
        t = str(m.get(k) or "")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z?", t[:40]):
            out[k] = t[:40]
    return out


# ------------------------------------------------------------------------------------------------------------- recalcul
def _ecrire_atomique(chemin: Path, texte: str) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(texte)
    os.replace(tmp, chemin)


def recalculer(dossier: Path, kb: dict | None = None, kev=False) -> dict:
    """Recalcule l'analyse d'un passage fini et la réécrit dans rapport.json (atomique)."""
    p = Path(dossier) / "rapport.json"
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        r = json.loads(f.read(8 << 20))
    r["analyse"] = analyser(r, Path(dossier), kb, kev)
    r.pop("analyse_erreur", None)
    _ecrire_atomique(p, json.dumps(r, ensure_ascii=False, indent=1) + "\n")
    return r["analyse"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbx-banc-analyser", description="Recalcule l'analyse des passages du banc.")
    ap.add_argument("ids", nargs="*", help="identifiants AAAAMMJJhhmmss-<8 hex>")
    ap.add_argument("--tous", action="store_true", help="tous les passages finis")
    ap.add_argument("--passages", type=Path, default=Path("/var/lib/secubox-sas-banc/passages"))
    a = ap.parse_args(argv)
    if bool(a.ids) == a.tous:
        print("refus : des identifiants OU --tous", file=sys.stderr)
        return 2
    if any(not ID.fullmatch(i) for i in a.ids):
        print("refus : identifiant invalide", file=sys.stderr)
        return 2
    noms = sorted(n for n in os.listdir(a.passages) if ID.fullmatch(n)) if a.tous else a.ids
    kb, kev, rc = charger_kb(), charger_kev(), 0
    for n in noms:
        try:
            an = recalculer(a.passages / n, kb, kev)
            print(f"{n} {an['score']:3d} {an['verdict']}")
        except (OSError, ValueError) as e:
            print(f"{n} ignoré : {type(e).__name__}", file=sys.stderr)
            rc = 1
    return rc
