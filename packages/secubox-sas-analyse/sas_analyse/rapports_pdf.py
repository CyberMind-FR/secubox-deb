# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rapports PDF du sas (#4574) : fiche du jour, fiche de la semaine, rapport d'acteur menaçant.

  fiche(periode="jour"|"semaine", fin=date) -> bytes   attaques de la période, comparées à la période précédente
  acteur(cle) -> bytes                                  un échantillon (sha256) ou une campagne (16 hex)

Règles : chaque phrase est bâtie par un gabarit à partir d'une MESURE (sessions des leurres, historique des charges,
résumés du banc isolé) ou d'une RÉFÉRENCE citée (NVD, cve.org, MITRE ATT&CK, base d'exploits versionnée). Une
signature absente de la base reste « à identifier » ; le statut KEV n'est écrit que si le banc l'a mesuré. Aucune
adresse IP (attaquant ou victime) n'est écrite : tout texte passe par `masquer` au point unique d'écriture de fpdf.

Rendu : fpdf2 seul (pas de matplotlib : le générateur tourne dans une unité bornée en mémoire), langage visuel
Aurora sombre des rapports de secubox-metrics (pdf_aurora.py, #2390 : mêmes jetons de couleur), polices DejaVu
(Unicode, accents) et emoji en couleur par la police Noto Color Emoji en repli quand elle est installée (sinon les
emoji sont retirés, le libellé reste)."""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, time as dtime, timedelta, timezone
from pathlib import Path

from . import banc_auto

ECHANTILLONS = Path(os.environ.get("SBX_SAS_ECHANTILLONS", "/data/secubox/sas/echantillons"))
SITES = Path(os.environ.get("SBX_SAS_SITES", "/data/secubox/sas/sites"))
ANALYSE = Path(os.environ.get("SBX_SAS_ANALYSE", "/data/secubox/sas/analyse"))
ETAT = Path(os.environ.get("SBX_SAS_ETAT", "/var/lib/secubox-sas-analyse"))
HOTE = Path(os.environ.get("SBX_SAS_HOTE", "/var/lib/secubox-sas-telnet/hote"))
KB = Path(__file__).with_name("exploits.json")
POLICES = Path(os.environ.get("SBX_SAS_POLICES", "/usr/share/fonts/truetype"))
NOM_SITE_LOCAL = os.environ.get("SBX_SAS_SITE_LOCAL") or os.uname().nodename.split(".")[0] or "local"

SHA = re.compile(r"[0-9a-f]{64}")
CAMPAGNE = re.compile(r"[0-9a-f]{16}")
NOM_SITE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_IPV4 = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
ARRET_H = 72          # une campagne est « arrêtée » si sa dernière session date de plus de 72 h avant la fin

# Noms officiels ATT&CK (Enterprise) des techniques que le banc sait prouver : copie de sas_banc/analyste.py
# (TECHNIQUES), tenue identique par test. (nom officiel, tactique, ce que cela veut dire)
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
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistance", "tâche cron"),
    "T1037.004": ("Boot or Logon Initialization Scripts: RC Scripts", "Persistance", "script de démarrage"),
}
EMOJI_CATEGORIE = {"routeur": "📡", "caméra": "📹", "passerelle FAI": "🌐", "NAS": "🗄️", "IoT": "🔌"}
PLURIEL_CATEGORIE = {"routeur": "routeurs", "caméra": "caméras", "passerelle FAI": "passerelles FAI", "NAS": "NAS",
                     "IoT": "objets connectés"}
# Rôle des ports visés : sert aux conseils de protection (seulement pour un port réellement mesuré).
PORTS = {23: "telnet", 2323: "telnet", 22: "SSH", 37215: "UPnP des routeurs Huawei", 52869: "UPnP du SDK Realtek",
         7547: "TR-069 (gestion à distance par le FAI)", 7574: "TR-064", 5555: "TR-064 / ADB", 1900: "SSDP (UPnP)",
         80: "interface web", 81: "interface web", 8080: "interface web", 8443: "interface web (HTTPS)",
         443: "interface web (HTTPS)", 49152: "UPnP", 5000: "UPnP"}
JOURS = ("lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche")
MOIS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre",
        "décembre")


# ─────────────────────────────────────────────────────────────────────────────────────────────── outils
def masquer(t) -> str:
    """Texte imprimable sans adresse IPv4/IPv6 (remplacée par « <ip> »)."""
    s = "".join(c for c in str(t if t is not None else "") if c.isprintable() or c in "\n")
    return _IPV6.sub("<ip>", _IPV4.sub("<ip>", s))


def lire_json(p: Path, defaut, maxi: int = 16 << 20):
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return defaut
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    if len(b) > maxi:
        return defaut
    try:
        return json.loads(b)
    except ValueError:
        return defaut


def instant(x) -> datetime | None:
    """Instant RFC 3339 (nanosecondes tolérées) en UTC ; None si illisible."""
    if not isinstance(x, str):
        return None
    s = re.sub(r"(\.\d{6})\d+", r"\1", x.strip()).replace("Z", "+00:00")
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def fuseau():
    return datetime.now().astimezone().tzinfo


def nb(v) -> str:
    """Entier groupé par milliers (espace fine insécable) ; absent = « — », jamais 0."""
    if v is None:
        return "—"
    try:
        return f"{int(round(float(v))):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "—"


def pluriel(n, sing: str, plur: str | None = None) -> str:
    return f"{nb(n)} {sing if (n or 0) <= 1 else (plur or sing + 's')}"


def date_longue(d: date) -> str:
    return f"{JOURS[d.weekday()]} {d.day}{'er' if d.day == 1 else ''} {MOIS[d.month - 1]} {d.year}"


def date_courte(d: date) -> str:
    return f"{d.day:02d}/{d.month:02d}"


def evolution(n, avant) -> str:
    """« ▲ 12 % » par rapport à la période précédente ; rien si la référence manque ou vaut 0."""
    if not isinstance(n, (int, float)) or not isinstance(avant, (int, float)) or avant <= 0:
        return "nouveau" if avant == 0 and n else ""
    p = round((n - avant) * 100 / avant)
    return "stable" if p == 0 else f"{'▲' if p > 0 else '▼'} {abs(p)} %"


def lien_cve(c: str) -> str:
    return banc_auto.lien_cve(c) or ""


def lien_technique(t: str) -> str:
    return banc_auto.lien_technique(t) or ""


def charger_kb(chemin: Path = KB) -> dict:
    """Base d'exploits versionnée (copie de secubox-sas-banc, tenue identique par test) ; motifs compilés."""
    d = lire_json(chemin, {}, 1 << 20) or {}
    out = []
    for e in d.get("entrees") or []:
        try:
            out.append(dict(e, _re=re.compile(e["motif"])))
        except (KeyError, re.error, TypeError):
            continue
    return {"version": d.get("version"), "entrees": out}


def identifier(kb: dict, signature: str, port: int | None = None) -> dict | None:
    """Entrée de la base qui reconnaît la première ligne de requête ; None = signature à identifier."""
    for e in kb["entrees"]:
        if e.get("ports") and port not in e["ports"]:
            continue
        if e["_re"].search(str(signature or "")):
            return e
    return None


# ─────────────────────────────────────────────────────────────────────────────────────────────── données
def sessions() -> tuple[list[dict], dict]:
    """Sessions des leurres : locales (index de l'hôte) et remontées des sites. Jamais de session de test."""
    out, couverture = [], {}
    sources = [(NOM_SITE_LOCAL, HOTE / "analyse.json")]
    try:
        for p in sorted(SITES.iterdir()):
            if NOM_SITE.fullmatch(p.name) and p.is_dir():
                sources.append((p.name, p / "sessions.json"))
    except OSError:
        pass
    for site, chemin in sources:
        d = lire_json(chemin, {}, 32 << 20) or {}
        ts = []
        for s in (d.get("sessions") or []) if isinstance(d, dict) else []:
            if not isinstance(s, dict) or s.get("test"):
                continue
            t = instant(s.get("debut"))
            if t is None:
                continue
            ts.append(t)
            out.append({"t": t, "site": site, "accepte": s.get("accepte") is True,
                        "commandes": len([c for c in s.get("commandes") or [] if isinstance(c, str) and c.strip()]),
                        "campagne": s.get("campagne") if isinstance(s.get("campagne"), str) else None,
                        "protocole": s.get("protocole") if s.get("protocole") in ("telnet", "ssh") else "telnet",
                        "essais": len(s.get("essais") or [])})
        if ts:
            couverture[site] = min(ts)
    return out, couverture


def historique() -> list[dict]:
    out = []
    try:
        with (ECHANTILLONS / "historique.jsonl").open("rb") as f:
            for i, brut in enumerate(f):
                if i >= 50000:
                    break
                try:
                    d = json.loads(brut)
                except ValueError:
                    continue
                if isinstance(d, dict) and instant(d.get("t")):
                    out.append(d)
    except OSError:
        pass
    return out


def index_echantillons() -> dict:
    d = lire_json(ECHANTILLONS / "index.json", {}, 32 << 20) or {}
    e = d.get("echantillons") if isinstance(d, dict) else None
    return {k: v for k, v in (e or {}).items() if SHA.fullmatch(k) and isinstance(v, dict)}


def campagnes() -> list[dict]:
    d = lire_json(ANALYSE / "campagnes.json", {}, 32 << 20) or {}
    return [c for c in (d.get("campagnes") or []) if isinstance(c, dict) and isinstance(c.get("id"), str)
            and CAMPAGNE.fullmatch(c["id"])]


def analyse_echantillon(sha: str) -> dict:
    return (lire_json(ANALYSE / f"{sha}.json", {}, 4 << 20) or {}) if SHA.fullmatch(sha) else {}


def passages_banc() -> list[dict]:
    """Résumés des rapports reçus du banc (revalidés par banc_auto.resume), avec leur clé."""
    banc, out = ETAT / "banc", []
    try:
        noms = sorted(p.name for p in (banc / "rapports").iterdir())
    except OSError:
        return out
    for n in noms:
        if not n.endswith(".json") or n.endswith(".resume.json"):
            continue
        cle = n[:-5]
        if not (SHA.fullmatch(cle) or (cle.startswith(banc_auto.PREFIXE_SESSION)
                                        and banc_auto.RE_SESSION.fullmatch(cle[len(banc_auto.PREFIXE_SESSION):]))):
            continue
        r = banc_auto.resume(banc, cle, lire_json)
        if r and instant(r.get("t")):
            out.append(dict(r, cle=cle))
    return out


# ─────────────────────────────────────────────────────────────────────────────────── matière d'un acteur
def attaques_identifiees(attaques, kb: dict) -> list[dict]:
    """Chaque groupe d'attaque du banc, rapproché de la base (ou « à identifier »)."""
    out = []
    for a in attaques or []:
        e = identifier(kb, a.get("signature"), a.get("port"))
        out.append(dict(a, entree=e))
    return out


def matiere(banc: dict | None, kb: dict, campagne: bool = False) -> bool:
    """Assez à dire pour un rapport d'acteur : analyse du banc avec techniques ou CVE, ou exploits reconnus par la
    base ; pour une campagne, un agrégat du banc qui porte une analyse ou des attaques."""
    if not isinstance(banc, dict):
        return False
    an = banc.get("analyse") if isinstance(banc.get("analyse"), dict) else {}
    if an.get("techniques") or an.get("cves"):
        return True
    if any(x["entree"] for x in attaques_identifiees(banc.get("attaques"), kb)):
        return True
    return bool(campagne and (an or banc.get("attaques")) and (banc.get("passages") or 0) >= 1)


def source_acteur(cle: str, kb: dict | None = None) -> dict | None:
    """Données d'un acteur et sa nature ; None si la clé est inconnue ou sans matière suffisante."""
    kb = kb or charger_kb()
    if SHA.fullmatch(cle or ""):
        r = analyse_echantillon(cle)
        if r and matiere(r.get("banc"), kb):
            return {"nature": "echantillon", "cle": cle, "banc": r["banc"], "analyse": r,
                    "fiche": index_echantillons().get(cle, {})}
        return None
    if CAMPAGNE.fullmatch(cle or ""):
        c = next((x for x in campagnes() if x["id"] == cle), None)
        if c and matiere(c.get("banc"), kb, campagne=True):
            return {"nature": "campagne", "cle": cle, "banc": c["banc"], "campagne": c}
    return None


def acteurs_eligibles(kb: dict | None = None) -> list[str]:
    kb = kb or charger_kb()
    out = [c["id"] for c in campagnes() if matiere(c.get("banc"), kb, campagne=True)]
    try:
        for p in sorted(ANALYSE.glob("*.json")):
            if SHA.fullmatch(p.stem) and matiere((lire_json(p, {}, 4 << 20) or {}).get("banc"), kb):
                out.append(p.stem)
    except OSError:
        pass
    return out


def nom_acteur(src: dict) -> str:
    if src["nature"] == "echantillon":
        fam = (src["analyse"].get("famille") or {}).get("nom")
        return f"{fam} — échantillon {src['cle'][:12]}" if fam else f"Échantillon {src['cle'][:12]}"
    c = src["campagne"]
    return f"{c['famille']} — campagne {c['id']}" if c.get("famille") else f"Campagne {c['id']}"


# ─────────────────────────────────────────────────────────────────────────────────── mesures d'une période
def bornes(periode: str, fin: date) -> tuple[datetime, datetime]:
    tz = fuseau()
    jours = 1 if periode == "jour" else 7
    debut = datetime.combine(fin - timedelta(days=jours - 1), dtime(0), tz)
    return debut, datetime.combine(fin + timedelta(days=1), dtime(0), tz)


def mesurer(debut: datetime, fin: datetime, donnees: dict, kb: dict) -> dict:
    """Décomptes de [debut, fin) : sessions, charges, passages au banc, cibles, exploits, techniques, acteurs."""
    def dans(t) -> bool:
        return t is not None and debut <= t < fin

    ses = [s for s in donnees["sessions"] if dans(s["t"])]
    m = {"connexions": len(ses), "shell": sum(1 for s in ses if s["accepte"] and s["commandes"]),
         "acceptees": sum(1 for s in ses if s["accepte"]), "sites": sorted({s["site"] for s in ses}),
         "ssh": sum(1 for s in ses if s["protocole"] == "ssh"), "essais": sum(s["essais"] for s in ses)}
    tz = fuseau()
    jours = max(1, round((fin - debut).total_seconds() / 86400))
    if jours == 1:
        m["rythme"] = [0] * 24
        for s in ses:
            m["rythme"][s["t"].astimezone(tz).hour] += 1
        m["rythme_etiquettes"] = [f"{h:02d}h" for h in range(24)]
    else:
        m["rythme"] = [0] * jours
        for s in ses:
            i = (s["t"].astimezone(tz).date() - debut.date()).days
            if 0 <= i < jours:
                m["rythme"][i] += 1
        m["rythme_etiquettes"] = [JOURS[(debut.date() + timedelta(days=i)).weekday()][:3] + " " +
                                  str((debut.date() + timedelta(days=i)).day) for i in range(jours)]
    # Couverture : l'index de l'hôte est borné ; une période plus ancienne que sa première session est partielle.
    m["partiel"] = [site for site, t0 in donnees["couverture"].items() if t0 > debut and site in m["sites"]]
    hist = [h for h in donnees["historique"] if dans(instant(h.get("t")))]
    m["telechargements"] = len(hist)
    charges = {h["sha256"] for h in hist if isinstance(h.get("sha256"), str) and SHA.fullmatch(h["sha256"])}
    m["charges"] = len(charges)
    m["nouvelles"] = sum(1 for s, f in donnees["index"].items() if dans(instant(f.get("premiere"))))
    ban = [b for b in donnees["banc"] if dans(instant(b.get("t")))]
    m["banc"] = len(ban)
    m["actives"] = sum(1 for b in ban if (b.get("contacts") or 0) > 0)
    cats: dict[str, int] = {}
    att: dict[tuple, int] = {}
    tech: dict[str, int] = {}
    cves: set[str] = set()
    kev = None
    pire = None
    for b in ban:
        an = b.get("analyse") or {}
        for k, n in (an.get("categories") or {}).items():
            cats[k] = cats.get(k, 0) + n
        for t in an.get("techniques") or []:
            tech[t] = tech.get(t, 0) + 1
        cves |= set(an.get("cves") or [])
        if isinstance(an.get("kev"), int):
            kev = max(kev or 0, an["kev"])
        if an and (pire is None or an["score"] > pire["score"]):
            pire = an
        for a in b.get("attaques") or []:
            k = (a["proto"], a["port"], a["signature"])
            att[k] = att.get(k, 0) + a["flux"]
    m["categories"] = dict(sorted(cats.items(), key=lambda kv: (-kv[1], kv[0])))
    m["techniques"] = dict(sorted(tech.items(), key=lambda kv: (-kv[1], kv[0])))
    m["cves"] = sorted(cves)
    m["kev"] = kev
    m["pire"] = pire
    m["exploits"] = regrouper_exploits(
        [{"proto": k[0], "port": k[1], "signature": k[2], "flux": n} for k, n in att.items()], kb)
    # Acteurs : campagnes actives dans la période (sessions comptées ici), puis charges captées hors campagne.
    par_camp: dict[str, dict] = {}
    for s in ses:
        if s["campagne"]:
            x = par_camp.setdefault(s["campagne"], {"sessions": 0, "sites": set()})
            x["sessions"] += 1
            x["sites"].add(s["site"])
    camps = {c["id"]: c for c in donnees["campagnes"]}
    acteurs = []
    for cid, x in sorted(par_camp.items(), key=lambda kv: (-kv[1]["sessions"], kv[0])):
        c = camps.get(cid, {})
        an = (c.get("banc") or {}).get("analyse") or {}
        acteurs.append({"cle": cid, "nature": "campagne", "nom": c.get("famille") or "famille inconnue",
                        "sessions": x["sessions"], "sites": sorted(x["sites"]), "verdict": an.get("verdict"),
                        "score": an.get("score"), "rapport": matiere(c.get("banc"), kb, campagne=True),
                        "objectif": objectif_campagne(c)})
    vus = {s for c in donnees["campagnes"] if c["id"] in par_camp for s in c.get("sha256") or []}
    for sha in sorted(charges - vus):
        r = donnees["analyses"].get(sha) or {}
        an = (r.get("banc") or {}).get("analyse") or {}
        f = donnees["index"].get(sha, {})
        acteurs.append({"cle": sha, "nature": "echantillon", "nom": (r.get("famille") or {}).get("nom") or
                        f"charge {sha[:8]}", "sessions": None, "sites": [f["site"]] if isinstance(f.get("site"), str)
                        else [NOM_SITE_LOCAL], "verdict": an.get("verdict"), "score": an.get("score"),
                        "rapport": matiere(r.get("banc"), kb), "objectif": objectif_charge(r, f)})
    m["acteurs"] = acteurs
    m["apparues"] = [c for c in donnees["campagnes"] if dans(instant(c.get("premiere")))]
    m["arretees"] = [c for c in donnees["campagnes"] if dans(instant(c.get("derniere")))
                     and instant(c.get("derniere")) < fin - timedelta(hours=ARRET_H)]
    return m


def regrouper_exploits(attaques: list[dict], kb: dict) -> list[dict]:
    """Groupes du banc rapprochés de la base et fusionnés par entrée ; les inconnus restent par signature."""
    par: dict[str, dict] = {}
    for a in attaques_identifiees(attaques, kb):
        e = a["entree"]
        k = e["id"] if e else f"?{a['signature'][:40]}"
        x = par.setdefault(k, {"entree": e, "signature": masquer(a["signature"]), "ports": set(), "flux": 0})
        x["ports"].add(f"{a['proto']}/{a['port']}")
        x["flux"] += a["flux"]
    return sorted(par.values(), key=lambda x: (-x["flux"], x["signature"]))


def objectif_campagne(c: dict) -> str:
    an = (c.get("banc") or {}).get("analyse") or {}
    if an.get("verdict"):
        return an["verdict"]
    b = c.get("banc") or {}
    if b:
        return f"rejouée {pluriel(b.get('passages'), 'fois', 'fois')} au banc, {pluriel(b.get('contacts') or 0, 'cible contactée', 'cibles contactées')}"
    if c.get("sha256"):
        return f"{pluriel(len(c['sha256']), 'charge téléchargée', 'charges téléchargées')}, pas encore rejouée"
    return "commandes sans charge collectée"


def objectif_charge(r: dict, f: dict) -> str:
    an = (r.get("banc") or {}).get("analyse") or {}
    if an.get("verdict"):
        return an["verdict"]
    elf = (r.get("local") or {}).get("elf") or {}
    t = f"binaire ELF {elf.get('arch')}" if elf.get("elf") and elf.get("arch") else (f.get("type") or "charge")
    return f"{t}, {'rejoué au banc' if r.get('banc') else 'pas encore rejoué au banc'}"


def donnees() -> dict:
    ses, couv = sessions()
    analyses = {}
    try:
        for p in ANALYSE.glob("*.json"):
            if SHA.fullmatch(p.stem):
                analyses[p.stem] = lire_json(p, {}, 4 << 20) or {}
    except OSError:
        pass
    return {"sessions": ses, "couverture": couv, "historique": historique(), "index": index_echantillons(),
            "banc": passages_banc(), "campagnes": campagnes(), "analyses": analyses}


# ─────────────────────────────────────────────────────────────────────────────────────────────── textes
def en_bref_fiche(periode: str, m: dict, avant: dict) -> str:
    """Résumé de la période, phrase par phrase, chacune adossée à un décompte."""
    quand = "Aujourd'hui" if periode == "jour" else "Cette semaine"
    p = [f"{quand}, les leurres ({', '.join(m['sites']) or 'aucun site'}) ont reçu "
         f"{pluriel(m['connexions'], 'connexion')}"]
    if m["connexions"]:
        p[0] += (f", dont {pluriel(m['shell'], 'session', 'sessions')} où le robot a tapé des commandes"
                 + (f" ({evolution(m['connexions'], avant['connexions'])} de connexions par rapport à "
                    f"{'la veille' if periode == 'jour' else 'la semaine précédente'})"
                    if evolution(m['connexions'], avant['connexions']) else "") + ".")
    else:
        p[0] += "."
    if m["acteurs"] and m["acteurs"][0]["nature"] == "campagne":
        a = m["acteurs"][0]
        p.append(f"La campagne la plus active ({a['nom']}, {a['cle']}) compte {pluriel(a['sessions'], 'session')}"
                 + (f" ; au banc, son verdict est : « {a['verdict']} »." if a.get("verdict") else "."))
    if m["telechargements"]:
        p.append(f"Les robots ont tenté {pluriel(m['telechargements'], 'téléchargement')} ; "
                 f"{pluriel(m['charges'], 'charge distincte a été captée', 'charges distinctes ont été captées')}"
                 + (f", dont {pluriel(m['nouvelles'], 'nouvelle', 'nouvelles')}." if m["nouvelles"] else "."))
    else:
        p.append("Aucune tentative de téléchargement n'a été relevée.")
    if m["banc"]:
        p.append(f"Le banc isolé a rejoué {pluriel(m['banc'], 'attaque')} ; "
                 + (f"{pluriel(m['actives'], 'charge a', 'charges ont')} réellement contacté des cibles (toutes "
                    f"captées par le puits du banc)." if m["actives"] else "aucune charge n'a contacté de cible."))
        if m["pire"]:
            p.append(f"Le comportement le plus agressif mesuré : « {m['pire']['verdict']} » "
                     f"({m['pire']['score']}/100).")
    if periode == "semaine" and (m["apparues"] or m["arretees"]):
        p.append(f"{pluriel(len(m['apparues']), 'campagne est apparue', 'campagnes sont apparues')} et "
                 f"{pluriel(len(m['arretees']), 's’est arrêtée', 'se sont arrêtées')}.")
    return " ".join(p)


def duree_s(an: dict) -> float | None:
    a, b = instant(an.get("premier")), instant(an.get("dernier"))
    return (b - a).total_seconds() if a and b and b > a else None


def en_bref_acteur(src: dict, exploits: list[dict]) -> str:
    b = src["banc"]
    an = b.get("analyse") or {}
    sujet = "Cette charge" if src["nature"] == "echantillon" else "Les charges de cette campagne"
    n = b.get("passages") or 1
    p = [f"{sujet} {'a été rejouée' if src['nature'] == 'echantillon' else 'ont été rejouées'} "
         f"{'' if n == 1 else f'{nb(n)} fois '}au banc isolé."]
    d = duree_s(an)
    if isinstance(b.get("contacts"), int):
        s = (f"Elle a tenté de joindre {pluriel(b['contacts'], 'cible')}" if n == 1 else
             f"Au total, elles ont tenté de joindre {pluriel(b['contacts'], 'cible')}")
        if d and d >= 1 and b["contacts"] and n == 1:
            s += f" en {nb(d)} secondes (environ {nb(b['contacts'] * 60 / d)} par minute)"
        p.append(s + ".")
    flux = sum(x["flux"] for x in exploits)
    if exploits:
        connus = [x for x in exploits if x["entree"] and x["entree"].get("nature") == "exploit"]
        ports = sorted({q for x in exploits for q in x["ports"]})
        p.append(f"Le banc a relevé {pluriel(flux, 'requête d’attaque', 'requêtes d’attaque')} sur "
                 f"{pluriel(len(ports), 'port')}"
                 + (f", dont {pluriel(len(connus), 'exploit reconnu', 'exploits reconnus')} par la base" if connus
                    else "") + ".")
    cats = an.get("categories") or {}
    if cats:
        noms = [PLURIEL_CATEGORIE.get(k, k) for k in cats]
        p.append(f"Équipements visés : {', '.join(noms[:-1]) + ' et ' + noms[-1] if len(noms) > 1 else noms[0]}.")
    if isinstance(b.get("c2"), int) and b["c2"]:
        p.append(f"{pluriel(b['c2'], 'flux de commande et contrôle', 'flux de commande et contrôle')} ont été tentés.")
    if isinstance(b.get("sortie_octets"), int):
        p.append(f"Le banc a compté {pluriel(b['sortie_octets'], 'octet')} en sortie, reçus par son puits "
                 f"(le banc n'a pas d'accès à Internet).")
    return " ".join(p)


def conseils(exploits: list[dict], techniques: list[str], cats: dict) -> list[str]:
    """Conseils dérivés des seuls ports, équipements et techniques mesurés."""
    out = []
    ports = sorted({int(q.split("/")[1]) for x in exploits for q in x["ports"]})
    roles = [f"{p} ({PORTS[p]})" for p in ports if p in PORTS] + [str(p) for p in ports if p not in PORTS]
    if roles:
        out.append(f"Ne pas exposer sur Internet les ports visés : {', '.join(roles[:10])}.")
    vus = set()
    for x in exploits:
        e = x["entree"]
        if e and e.get("cve") and e["id"] not in vus:
            vus.add(e["id"])
            out.append(f"Mettre à jour ou remplacer : {e['equipement']} ({e['vendeur']}), {', '.join(e['cve'])}.")
    if any(x["entree"] and not x["entree"].get("cve") and x["entree"].get("nature") == "exploit" for x in exploits):
        out.append("Pour les exploits sans CVE : vérifier auprès du constructeur que le micrologiciel est à jour.")
    if any(p in ports for p in (80, 81, 8080, 8443, 443)):
        out.append("Réserver l'interface d'administration web au réseau local.")
    if any(p in ports for p in (37215, 52869, 1900, 49152, 5000)) or "routeur" in cats:
        out.append("Désactiver UPnP côté Internet sur la box et les routeurs.")
    if "T1110" in techniques or any(p in ports for p in (23, 2323)):
        out.append("Changer les mots de passe d'usine et couper telnet sur les équipements.")
    if any(p in ports for p in (7547, 7574, 5555)):
        out.append("Laisser la gestion à distance (TR-069/TR-064) au seul fournisseur d'accès, jamais ouverte à tous.")
    return out


# ─────────────────────────────────────────────────────────────────────────────────────────────── rendu
FOND, PANNEAU, TRAIT = (11, 16, 32), (18, 26, 51), (36, 48, 79)
TEXTE, DOUX, FAIBLE = (230, 235, 245), (154, 166, 194), (111, 124, 155)
CYAN, BLEU, VERT, ROUGE, ORANGE, VIOLET, JAUNE = ((124, 196, 255), (59, 130, 246), (46, 204, 113), (255, 77, 109),
                                                   (255, 159, 28), (167, 139, 250), (255, 210, 63))
PALETTE = [ROUGE, ORANGE, VIOLET, CYAN, VERT, JAUNE, BLEU, DOUX]
VERDICT_FOND, VERDICT_TRAIT, VERDICT_TEXTE = (26, 19, 48), (75, 42, 102), (214, 200, 234)
RAIL = (40, 52, 88)
_EMOJI_HORS_POLICE = re.compile("[\U0001F000-\U0001FFFF☀-➿️‍]")


def _polices() -> dict:
    dv = POLICES / "dejavu"
    p = {"": dv / "DejaVuSans.ttf", "B": dv / "DejaVuSans-Bold.ttf", "I": dv / "DejaVuSans-Oblique.ttf",
         "mono": dv / "DejaVuSansMono.ttf"}
    em = POLICES / "noto" / "NotoColorEmoji.ttf"
    return {"base": p, "emoji": em if em.is_file() else None}


def _classe():
    from fpdf import FPDF

    class Doc(FPDF):
        """Page A4 sombre. Tout texte passe par normalize_text : masquage des adresses et relevé (tests)."""
        capture: list

        def normalize_text(self, text):
            t = masquer(text)
            if not self.emoji:
                t = _EMOJI_HORS_POLICE.sub("", t)
            self.capture.append(t)
            return super().normalize_text(t)

        def header(self):
            self.set_fill_color(*FOND)
            self.rect(0, 0, 210, 297, "F")

        def footer(self):
            self.set_y(-10)
            self.police("", 6.5)
            self.set_text_color(*FAIBLE)
            self.cell(0, 4, f"{self.pied} · page {self.page_no()}/{{nb}}", align="C")

        def police(self, style="", taille=8.5, mono=False):
            # fpdf2 2.8 garde la police de repli (emoji) comme police courante après un texte qui l'a utilisée, et
            # set_font ne change rien si famille, style et taille sont inchangés : la famille est oubliée d'abord.
            self.font_family = ""
            self.set_font("mono" if mono else "dv", "" if mono else style, taille)

    return Doc


def _doc(pied: str):
    Doc = _classe()
    pdf = Doc(format="A4", unit="mm")
    pdf.capture = []
    pdf.pied = pied
    pol = _polices()
    for st, ch in pol["base"].items():
        if st == "mono":
            pdf.add_font("mono", "", str(ch))
        else:
            pdf.add_font("dv", st, str(ch))
    pdf.emoji = pol["emoji"] is not None
    if pdf.emoji:
        pdf.add_font("emoji", "", str(pol["emoji"]))
        pdf.set_fallback_fonts(["emoji"], exact_match=False)
    pdf.set_auto_page_break(True, 14)
    pdf.set_margins(12, 12, 12)
    pdf.alias_nb_pages()
    pdf.set_title(masquer(pied))
    pdf.set_author("SecuBox")
    pdf.set_creator("secubox-sas-analyse")
    pdf.add_page()
    return pdf


def _texte(pdf, x, y, w, h, t, taille=8.5, style="", couleur=TEXTE, align="L", lien=""):
    pdf.set_xy(x, y)
    pdf.police(style, taille)
    pdf.set_text_color(*couleur)
    pdf.cell(w, h, t, align=align, link=lien)


def _para(pdf, x, y, w, t, taille=8.5, style="", couleur=TEXTE, h=4.2):
    pdf.set_xy(x, y)
    pdf.police(style, taille)
    pdf.set_text_color(*couleur)
    pdf.multi_cell(w, h, t, new_x="LMARGIN", new_y="NEXT")
    return pdf.get_y()


def _panneau(pdf, x, y, w, h, fond=PANNEAU, trait=TRAIT):
    pdf.set_fill_color(*fond)
    pdf.set_draw_color(*trait)
    pdf.set_line_width(0.25)
    pdf.rect(x, y, w, h, "DF", round_corners=True, corner_radius=2.2)


def _titre_section(pdf, y, t):
    _texte(pdf, 12, y, 186, 6, t, 10.5, "B")
    return y + 7


def _entete(pdf, surtitre, titre, sous, droite):
    _texte(pdf, 12, 11, 130, 4, surtitre, 7, "B", CYAN)
    _texte(pdf, 12, 16, 186, 9, titre, 18, "B")
    y = _para(pdf, 12, 26, 140, sous, 7.5, couleur=DOUX, h=3.6)
    for i, ligne in enumerate(droite):
        _texte(pdf, 140, 11 + i * 4, 58, 4, ligne, 7, couleur=DOUX, align="R")
    y = max(y, 11 + 4 * len(droite)) + 2
    pdf.set_draw_color(*TRAIT)
    pdf.line(12, y, 198, y)
    return y + 4


def _tuiles(pdf, y, cases, h=17):
    w = (186 - 3 * (len(cases) - 1)) / len(cases)
    for i, (lib, val, sous, acc) in enumerate(cases):
        x = 12 + i * (w + 3)
        _panneau(pdf, x, y, w, h)
        pdf.set_fill_color(*acc)
        pdf.rect(x + 0.6, y + 3, 1, h - 6, "F")
        _texte(pdf, x + 3.5, y + 2, w - 5, 4, lib, 6.8, couleur=DOUX)
        _texte(pdf, x + 3.5, y + 6.5, w - 5, 6, val, 13, "B")
        if sous:
            _texte(pdf, x + 3.5, y + 12.3, w - 5, 3.5, sous, 6.2, couleur=FAIBLE)
    return y + h + 4


def _anneau(pdf, cx, cy, r, part, couleur, epaisseur=3.2, fond=RAIL):
    pdf.set_line_width(epaisseur)
    pdf.set_draw_color(*fond)
    pdf.ellipse(cx - r, cy - r, 2 * r, 2 * r, "D")
    if part > 0:
        pdf.set_draw_color(*couleur)
        if part >= 0.999:
            pdf.ellipse(cx - r, cy - r, 2 * r, 2 * r, "D")
        else:
            pdf.arc(cx - r, cy - r, 2 * r, 90 - 360 * part, 90, style="D")
    pdf.set_line_width(0.25)


def _donut(pdf, cx, cy, r, parts):
    total = sum(v for _, v in parts) or 1
    pdf.set_line_width(4.2)
    pdf.set_draw_color(*RAIL)
    pdf.ellipse(cx - r, cy - r, 2 * r, 2 * r, "D")
    debut = 90.0
    for i, (_, v) in enumerate(parts):
        a = 360 * v / total
        pdf.set_draw_color(*PALETTE[i % len(PALETTE)])
        if a >= 359.9:
            pdf.ellipse(cx - r, cy - r, 2 * r, 2 * r, "D")
        elif a > 0.5:
            pdf.arc(cx - r, cy - r, 2 * r, debut - a, debut, style="D")
        debut -= a
    pdf.set_line_width(0.25)


def _histogramme(pdf, x, y, w, h, vals, etiquettes, pas_etiquette=1):
    fort = max(vals) if vals and max(vals) > 0 else 1
    n = len(vals) or 1
    bw = w / n
    pic = vals.index(max(vals)) if vals and max(vals) > 0 else -1
    for i, v in enumerate(vals):
        hb = (h - 5) * v / fort
        pdf.set_fill_color(*(ROUGE if i == pic else CYAN))
        if v:
            pdf.rect(x + i * bw + bw * 0.15, y + h - 5 - hb, bw * 0.7, max(hb, 0.3), "F")
        if i % pas_etiquette == 0:
            _texte(pdf, x + i * bw - 2, y + h - 4.5, bw + 4, 4, etiquettes[i], 5.6, couleur=FAIBLE, align="C")
    return pic


def _barres(pdf, x, y, w, lignes, lib_w=None, pas=5.6):
    """(libellé, valeur, texte de valeur, couleur, lien)."""
    lib_w = lib_w or w * 0.5
    fort = max([lg[1] for lg in lignes] + [1])
    vw = 18
    bw = w - lib_w - vw - 2
    for lg in lignes:
        lib, v, tv, c = lg[:4]
        _texte(pdf, x, y, lib_w, 4.4, lib, 7.2, lien=lg[4] if len(lg) > 4 else "")
        pdf.set_fill_color(*RAIL)
        pdf.rect(x + lib_w, y + 1.2, bw, 2.2, "F")
        pdf.set_fill_color(*c)
        pdf.rect(x + lib_w, y + 1.2, max(0.6, bw * v / fort), 2.2, "F")
        _texte(pdf, x + lib_w + bw + 1, y, vw, 4.4, tv, 7, couleur=DOUX, align="R")
        y += pas
    return y


def _tableau(pdf, y, colonnes, lignes, h=5.6, taille=7.2):
    """colonnes : [(titre, largeur, align)] ; lignes : [[texte | (texte, couleur, lien)]]."""
    x0 = 12
    total = h * (len(lignes) + 1)
    if y + total > 283 and total < 110:  # un tableau court n'est jamais coupé
        pdf.add_page()
        y = 14
    pdf.set_fill_color(*PANNEAU)
    pdf.rect(x0, y, 186, h, "F")
    x = x0
    for t, w, al in colonnes:
        _texte(pdf, x + 1.5, y + 0.6, w - 3, h - 1, t, 6.6, "B", DOUX, al)
        x += w
    y += h
    for ln in lignes:
        if y + h > 283:
            pdf.add_page()
            y = 14
        x = x0
        for (t, w, al), v in zip(colonnes, ln):
            txt, coul, lien = (v if isinstance(v, tuple) else (v, TEXTE, ""))
            _texte(pdf, x + 1.5, y + 0.6, w - 3, h - 1, _court(pdf, txt, w - 3, taille), taille, couleur=coul,
                   align=al, lien=lien)
            x += w
        pdf.set_draw_color(*TRAIT)
        pdf.line(x0, y + h, x0 + 186, y + h)
        y += h
    return y + 2


def _court(pdf, t, w, taille) -> str:
    """Coupe un texte trop long pour sa colonne (points de suspension)."""
    pdf.police("", taille)
    t = masquer(t)
    if pdf.get_string_width(t) <= w:
        return t
    while t and pdf.get_string_width(t + "…") > w:
        t = t[:-1]
    return t + "…"


def _couleur_score(s) -> tuple:
    return ROUGE if (s or 0) >= 70 else ORANGE if (s or 0) >= 40 else VERT


def _ref_ligne(pdf, y, texte, lien):
    _texte(pdf, 14, y, 182, 3.6, texte, 6.5, couleur=CYAN if lien else DOUX, lien=lien)
    return y + 3.6


def _references(pdf, y, cves, techniques, kb_sources, autres):
    if y > 240:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "📚 Références")
    for c in cves:
        y = _ref_ligne(pdf, y, f"{c} — NVD : {lien_cve(c)}", lien_cve(c))
        y = _ref_ligne(pdf, y, f"{c} — cve.org : https://www.cve.org/CVERecord?id={c}",
                       f"https://www.cve.org/CVERecord?id={c}")
    for t in techniques:
        nom = TECHNIQUES.get(t, ("technique ATT&CK",))[0]
        y = _ref_ligne(pdf, y, f"{t} {nom} — MITRE ATT&CK : {lien_technique(t)}", lien_technique(t))
    for s in kb_sources:
        y = _para(pdf, 14, y, 182, s, 6.3, couleur=FAIBLE, h=3.2)
    for a in autres:
        y = _para(pdf, 14, y, 182, a, 6.3, couleur=FAIBLE, h=3.2)
    return y


# ─────────────────────────────────────────────────────────────────────────────────────────────── fiches
def _tableau_exploits(pdf, y, exploits, limite=8):
    lignes = []
    for x in exploits[:limite]:
        e = x["entree"]
        if e:
            emo = EMOJI_CATEGORIE.get(e.get("categorie"), e.get("emoji") or "")
            cve = ", ".join(e["cve"]) if e.get("cve") else ("sans CVE · " + e.get("confiance", "à confirmer")
                                                           if e.get("nature") == "exploit" else "découverte")
            lignes.append([f"{emo} {e['nom']}", (cve, CYAN if e.get("cve") else DOUX,
                                                 lien_cve(e["cve"][0]) if e.get("cve") else ""),
                           " · ".join(sorted(x["ports"])), nb(x["flux"])])
        else:
            lignes.append([(f"❔ {x['signature']}", DOUX, ""), ("signature à identifier", ORANGE, ""),
                           " · ".join(sorted(x["ports"])), nb(x["flux"])])
    return _tableau(pdf, y, [("Équipement visé / exploit", 92, "L"), ("Référence", 50, "L"), ("Port", 28, "L"),
                             ("Requêtes", 16, "R")], lignes)


def _techniques(pdf, y, techs: dict | list, comptes=True):
    lignes = []
    for t in techs:
        nom, tac, sens = TECHNIQUES.get(t, ("technique ATT&CK", "—", "—"))
        lignes.append([(t, CYAN, lien_technique(t)), f"{sens} — {nom}", tac]
                      + ([nb(techs[t])] if comptes else []))
    cols = [("Technique", 22, "L"), ("Ce que cela signifie", 116 if comptes else 134, "L"), ("Tactique", 30, "L")]
    if comptes:
        cols.append(("Passages", 18, "R"))
    return _tableau(pdf, y, cols, lignes)


def _rendu_fiche(periode: str, fin: date, d: dict, kb: dict):
    debut, fin_dt = bornes(periode, fin)
    m = mesurer(debut, fin_dt, d, kb)
    av_deb, av_fin = bornes(periode, fin - timedelta(days=1 if periode == "jour" else 7))
    avant = mesurer(av_deb, av_fin, d, kb)
    if periode == "jour":
        surtitre, titre = "SECUBOX · FICHE DU JOUR", f"📰 Attaques du {date_longue(fin)}"
        sous = f"Semaine {fin.isocalendar()[1]} · comparé à la veille"
    else:
        surtitre = "SECUBOX · FICHE DE LA SEMAINE"
        titre = f"📰 Attaques du {date_courte(debut.date())} au {date_courte(fin)}"
        sous = f"Semaine {fin.isocalendar()[1]} · 7 jours se terminant le {date_longue(fin)} · comparé à la semaine précédente"
    if m["partiel"]:
        sous += f" · couverture partielle ({', '.join(m['partiel'])} : index des sessions plus récent que le début)"
    pdf = _doc(f"SecuBox · {surtitre.split('· ')[1].lower()} · {fin.isoformat()}")
    maint = datetime.now(fuseau())
    y = _entete(pdf, surtitre + " · " + " + ".join(m["sites"] or [NOM_SITE_LOCAL]), titre, sous,
                [f"Généré le {maint:%d/%m/%Y à %H:%M}", "TLP:AMBER"])
    y = _tuiles(pdf, y, [
        ("🚪 Connexions", nb(m["connexions"]), evolution(m["connexions"], avant["connexions"]), CYAN),
        ("💻 Sessions shell", nb(m["shell"]), evolution(m["shell"], avant["shell"]), VIOLET),
        ("📦 Charges captées", nb(m["charges"]), pluriel(m["nouvelles"], "nouvelle", "nouvelles"), ORANGE),
        ("🧪 Rejouées au banc", nb(m["banc"]), pluriel(m["actives"], "charge active", "charges actives"), VERT),
        ("⚠️ CVE KEV visées", nb(m["kev"]) if m["kev"] is not None else "—",
         "selon le banc" if m["kev"] is not None else "non mesuré", ROUGE)])
    texte = en_bref_fiche(periode, m, avant)
    pdf.police("", 8.5)
    h = len(pdf.multi_cell(180, 4.3, "En bref. " + texte, dry_run=True, output="LINES")) * 4.3 + 6
    _panneau(pdf, 12, y, 186, h)
    _texte(pdf, 15, y + 3, 20, 4.3, "En bref.", 8.5, "B")
    y = _para(pdf, 15, y + 3, 180, "            " + texte, 8.5, h=4.3) + 5
    # Cibles et rythme, côte à côte.
    _panneau(pdf, 12, y, 90, 58)
    _texte(pdf, 15, y + 2, 80, 5, "🎯 Ce qu'ils visent", 9.5, "B")
    if m["categories"]:
        tot = sum(m["categories"].values()) or 1
        parts = list(m["categories"].items())[:6]
        _donut(pdf, 33, y + 32, 13, parts)
        yy = y + 14
        for i, (k, v) in enumerate(parts):
            pdf.set_fill_color(*PALETTE[i % len(PALETTE)])
            pdf.rect(53, yy + 1.2, 2.2, 2.2, "F")
            _texte(pdf, 56.5, yy, 44, 4.4, f"{EMOJI_CATEGORIE.get(k, '')} {PLURIEL_CATEGORIE.get(k, k)} "
                   f"{round(v * 100 / tot)} %", 7)
            yy += 5.4
        _texte(pdf, 15, y + 51, 85, 4, "Part des requêtes d'attaque mesurées au banc, par équipement.", 5.8,
               couleur=FAIBLE)
    else:
        _para(pdf, 15, y + 12, 84, "Aucune attaque d'équipement mesurée au banc sur la période : les cibles ne "
              "sont pas encore connues.", 7.5, couleur=DOUX, h=3.8)
    _panneau(pdf, 105, y, 93, 58)
    _texte(pdf, 108, y + 2, 85, 5, "⏱️ Heure par heure" if periode == "jour" else "📅 Jour par jour", 9.5, "B")
    pic = _histogramme(pdf, 108, y + 9, 87, 40, m["rythme"], m["rythme_etiquettes"],
                       3 if periode == "jour" else 1)
    if pic >= 0:
        _texte(pdf, 108, y + 51, 87, 4, f"Pic : {m['rythme_etiquettes'][pic]} ({pluriel(m['rythme'][pic], 'connexion')}, "
               "en rouge).", 6.2, couleur=FAIBLE)
    y += 62
    # Acteurs.
    y = _titre_section(pdf, y, "🦠 Acteurs " + ("du jour" if periode == "jour" else "de la semaine"))
    lignes = []
    for a in m["acteurs"][:12]:
        ic = "🎯" if a["nature"] == "campagne" else "📦"
        nom = f"{ic} {a['nom']} · {a['cle'][:16] if a['nature'] == 'campagne' else a['cle'][:12]}"
        lignes.append([nom, nb(a["sessions"]) if a["sessions"] is not None else "—", " ".join(a["sites"]),
                       (a["objectif"], _couleur_score(a["score"]) if a["score"] is not None else TEXTE, ""),
                       ("📄 rapport" if a["rapport"] else "—", CYAN if a["rapport"] else FAIBLE, "")])
    if not lignes:
        lignes = [["Aucun acteur sur la période.", "", "", "", ""]]
    y = _tableau(pdf, y, [("Acteur / campagne", 58, "L"), ("Sessions", 16, "R"), ("Sites", 22, "L"),
                          ("Objectif observé", 70, "L"), ("Rapport", 20, "L")], lignes)
    if any(a["rapport"] for a in m["acteurs"]):
        _texte(pdf, 12, y - 1, 186, 3.5, "📄 : un rapport d'acteur détaillé existe (bouton « Rapport PDF » de la vue "
               "Captures). « — » : pas assez de matière mesurée pour un rapport.", 6, couleur=FAIBLE)
        y += 4
    if periode == "semaine":
        y = _tendances(pdf, y, m, avant)
    # Exploits et techniques.
    if y > 215:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "💥 Exploits les plus envoyés")
    if m["exploits"]:
        y = _tableau_exploits(pdf, y, m["exploits"])
    else:
        y = _para(pdf, 12, y, 186, "Aucune requête d'exploit relevée au banc sur la période.", 7.5, couleur=DOUX) + 2
    if y > 240:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "🧭 Techniques MITRE ATT&CK " + ("du jour" if periode == "jour" else "de la semaine"))
    if m["techniques"]:
        y = _techniques(pdf, y, m["techniques"])
    else:
        y = _para(pdf, 12, y, 186, "Aucune technique prouvée par le banc sur la période.", 7.5, couleur=DOUX) + 2
    kb_src = sorted({x["entree"]["source"] for x in m["exploits"] if x["entree"] and x["entree"].get("source")})
    cves = sorted(set(m["cves"]) | {c for x in m["exploits"] if x["entree"] for c in x["entree"].get("cve") or []})
    _references(pdf, y + 2, cves, list(m["techniques"]), [f"Base d'exploits {kb.get('version')} : " + s
                                                                 for s in kb_src[:6]],
                ["Sources des mesures : sessions des leurres (" + ", ".join(m["sites"] or [NOM_SITE_LOCAL]) + "), "
                 "historique des charges, rapports du banc isolé. KEV : nombre de CVE au catalogue CISA KEV mesuré "
                 "par le banc (jamais déduit ici). Aucune adresse IP n'est publiée.",
                 f"Une campagne est dite arrêtée quand sa dernière session date de plus de {ARRET_H} h avant la fin de "
                 "la période."])
    return pdf, m


def _tendances(pdf, y, m, avant):
    if y > 200:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "📈 Tendances sur la semaine précédente")
    lignes = []
    for lib, k in (("Connexions", "connexions"), ("Sessions shell", "shell"), ("Identifiants essayés", "essais"),
                   ("Téléchargements tentés", "telechargements"), ("Charges captées", "charges"),
                   ("Passages au banc", "banc"), ("Charges actives au banc", "actives")):
        lignes.append([lib, nb(avant[k]), nb(m[k]), evolution(m[k], avant[k]) or "—"])
    y = _tableau(pdf, y, [("Mesure", 80, "L"), ("Semaine précédente", 40, "R"), ("Cette semaine", 36, "R"),
                          ("Évolution", 30, "R")], lignes)
    for titre, liste in (("🆕 Campagnes apparues", m["apparues"]), ("💤 Campagnes arrêtées", m["arretees"])):
        if y > 265:
            pdf.add_page()
            y = 14
        _texte(pdf, 12, y, 186, 5, f"{titre} : {len(liste)}", 8.5, "B")
        y += 5.5
        if liste:
            y = _tableau(pdf, y, [("Campagne", 40, "L"), ("Famille", 52, "L"), ("Sessions (total)", 28, "R"),
                                  ("Première", 33, "L"), ("Dernière", 33, "L")],
                         [[c["id"], c.get("famille") or "inconnue", nb(c.get("sessions")),
                           _date_heure(c.get("premiere")), _date_heure(c.get("derniere"))] for c in liste[:10]])
    return y


def _date_heure(x) -> str:
    t = instant(x)
    return t.astimezone(fuseau()).strftime("%d/%m %H:%M") if t else "—"


# ─────────────────────────────────────────────────────────────────────────────────────────────── acteur
def _rendu_acteur(src: dict, kb: dict):
    b = src["banc"]
    an = b.get("analyse") or {}
    exploits = regrouper_exploits(b.get("attaques") or [], kb)
    nom = nom_acteur(src)
    pdf = _doc(f"SecuBox · rapport d'acteur · {src['cle'][:16]}")
    maint = datetime.now(fuseau())
    if src["nature"] == "echantillon":
        f, r = src["fiche"], src["analyse"]
        elf = (r.get("local") or {}).get("elf") or {}
        desc = [f"Échantillon {src['cle'][:16]}…"]
        if elf.get("elf"):
            desc.append(f"ELF {elf.get('arch') or '?'} {elf.get('bits') or '?'} bits")
        if isinstance(f.get("taille"), int):
            desc.append(f"{nb(f['taille'])} o")
        if instant(f.get("premiere")):
            desc.append(f"capté le {_date_heure(f['premiere'])}")
        if instant(b.get("t")):
            desc.append(f"rejoué au banc le {_date_heure(b['t'])}")
    else:
        c = src["campagne"]
        desc = [f"Campagne {c['id']}", pluriel(c.get("sessions"), "session"),
                pluriel(c.get("sources"), "source"), f"du {_date_heure(c.get('premiere'))} au "
                f"{_date_heure(c.get('derniere'))}", pluriel(b.get("passages"), "passage au banc", "passages au banc")]
    y = _entete(pdf, "SECUBOX · RAPPORT D'ACTEUR MENAÇANT · TLP:AMBER", f"🦠 {nom}", " · ".join(desc),
                [f"Rapport {maint:%Y-%m-%d}-{src['cle'][:8]}", f"Généré le {maint:%d/%m/%Y à %H:%M}"])
    # Verdict.
    texte = en_bref_acteur(src, exploits)
    pdf.police("", 8.3)
    lignes = len(pdf.multi_cell(150, 4.1, texte, dry_run=True, output="LINES"))
    h = max(30, 13 + lignes * 4.1)
    _panneau(pdf, 12, y, 186, h, VERDICT_FOND, VERDICT_TRAIT)
    sc = an.get("score")
    if isinstance(sc, int):
        _anneau(pdf, 27, y + h / 2, 10, sc / 100, _couleur_score(sc))
        _texte(pdf, 17, y + h / 2 - 4, 20, 6, str(sc), 13, "B", align="C")
        _texte(pdf, 17, y + h / 2 + 1.5, 20, 3, "/100", 6, couleur=VERDICT_TEXTE, align="C")
    else:
        _texte(pdf, 17, y + h / 2 - 3, 20, 6, "—", 13, "B", align="C")
    _texte(pdf, 42, y + 3, 152, 6, "Verdict : " + (an.get("verdict") or "comportement à qualifier (pas d'analyse du banc)"),
           11, "B")
    _para(pdf, 42, y + 10, 150, texte, 8.3, couleur=VERDICT_TEXTE, h=4.1)
    y += h + 4
    flux = sum(x["flux"] for x in exploits)
    d = duree_s(an)
    un = (b.get("passages") or 1) == 1  # un débit n'a de sens que pour un seul passage
    cmin = round(b["contacts"] * 60 / d) if un and d and d >= 1 and isinstance(b.get("contacts"), int) else None
    y = _tuiles(pdf, y, [
        ("🎯 Cibles contactées", nb(b.get("contacts")), f"≈ {nb(cmin)}/min" if cmin is not None else ("débit non mesuré" if un else
                                                     pluriel(b.get("passages"), "passage", "passages") + " cumulés"), CYAN),
        ("💥 Requêtes d'attaque", nb(flux) if exploits else "—", pluriel(len(exploits), "type", "types"), ORANGE),
        ("📡 Équipements visés", nb(len(an.get("categories") or {})), "catégories d'équipements", VIOLET),
        ("⚠️ CVE CISA KEV", nb(an["kev"]) if isinstance(an.get("kev"), int) else "—",
         "selon le banc" if isinstance(an.get("kev"), int) else "non mesuré", ROUGE)])
    y = _titre_section(pdf, y, "🎯 Ce qu'il attaque")
    if exploits:
        y = _tableau_exploits(pdf, y, exploits, 10)
    else:
        y = _para(pdf, 12, y, 186, "Le banc n'a relevé aucune requête d'attaque pour cet acteur.", 7.5, couleur=DOUX) + 2
    cats = an.get("categories") or {}
    if cats:
        if y > 235:
            pdf.add_page()
            y = 14
        y = _titre_section(pdf, y, "📊 Requêtes par équipement visé")
        y = _barres(pdf, 14, y, 182, [(f"{EMOJI_CATEGORIE.get(k, '')} {PLURIEL_CATEGORIE.get(k, k)}", v, nb(v),
                                        PALETTE[i % len(PALETTE)]) for i, (k, v) in enumerate(cats.items())]) + 2
    techs = an.get("techniques") or []
    if y > 225:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "🧭 Techniques MITRE ATT&CK observées")
    if techs:
        y = _techniques(pdf, y, techs, comptes=False)
    else:
        y = _para(pdf, 12, y, 186, "Aucune technique prouvée par le banc.", 7.5, couleur=DOUX) + 2
    if src["nature"] == "campagne":
        y = _bloc_campagne(pdf, y, src)
    cs = conseils(exploits, techs, cats)
    if cs:
        if y > 240:
            pdf.add_page()
            y = 14
        pdf.police("", 8)
        hh = sum(len(pdf.multi_cell(176, 4, "• " + c, dry_run=True, output="LINES")) for c in cs) * 4 + 10
        _panneau(pdf, 12, y, 186, hh, (13, 36, 32), (30, 96, 74))
        _texte(pdf, 15, y + 2, 180, 5, "🛡️ Se protéger", 9.5, "B")
        yy = y + 8
        for c in cs:
            yy = _para(pdf, 16, yy, 178, "• " + c, 8, h=4)
        y += hh + 4
    cves = sorted(set(an.get("cves") or []) | {c for x in exploits if x["entree"] for c in x["entree"].get("cve") or []})
    kb_src = sorted({x["entree"]["source"] for x in exploits if x["entree"] and x["entree"].get("source")})
    autres = [f"Passage du banc : {an.get('passage') or b.get('passage') or '—'}"
              + (f" · zip scellé {b['zip_sha256'][:16]}…" if isinstance(b.get("zip_sha256"), str) else "")
              + f" · base d'exploits {kb.get('version')}.",
              "Toutes les mesures proviennent du banc isolé (sans accès à Internet) et des leurres ; aucune adresse "
              "d'attaquant ni de victime n'est publiée. KEV : décompte mesuré par le banc d'après sa copie du "
              "catalogue CISA (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)."]
    _references(pdf, y, cves, techs, kb_src[:8], autres)
    return pdf


def _bloc_campagne(pdf, y, src):
    c = src["campagne"]
    if y > 250:
        pdf.add_page()
        y = 14
    y = _titre_section(pdf, y, "🗂️ La campagne")
    lignes = [["État", c.get("etat") or "—"], ["Famille", (c.get("famille") or "inconnue")
                                               + (f" ({c['famille_statut']})" if c.get("famille_statut") else "")],
              ["Sessions · sources", f"{nb(c.get('sessions'))} · {nb(c.get('sources'))}"],
              ["Charges liées", ", ".join(s[:12] for s in (c.get("sha256") or [])[:6]) or "aucune"],
              ["Issues au banc", ", ".join(f"{k} ×{n}" for k, n in (src["banc"].get("issues") or {}).items()) or "—"]]
    return _tableau(pdf, y, [("Élément", 40, "L"), ("Mesure", 146, "L")], lignes)


# ─────────────────────────────────────────────────────────────────────────────────────────────── API publique
def fiche(periode: str = "jour", fin: date | None = None) -> bytes:
    if periode not in ("jour", "semaine"):
        raise ValueError("période inconnue")
    fin = fin or datetime.now(fuseau()).date()
    pdf, _ = _rendu_fiche(periode, fin, donnees(), charger_kb())
    return bytes(pdf.output())


def acteur(cle: str) -> bytes:
    kb = charger_kb()
    src = source_acteur(cle, kb)
    if src is None:
        raise LookupError("acteur inconnu ou sans matière suffisante")
    return bytes(_rendu_acteur(src, kb).output())
