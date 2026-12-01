# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Visibilité des sites publics (#4160) : ce que les moteurs de référence voient de nos sites, en auto-évaluation.

Passe de fond (`secubox-waf-visibilite`, oneshot, minuterie hebdomadaire + bouton « relancer » de l'API) :

1. Sites publics : clés FQDN publiques de la table de routes du WAF (`haproxy-routes.json`), moins les vhosts
   `waf_bypass` ou désactivés de `/etc/secubox/haproxy.toml`, moins les hôtes jamais publics (`admin.*`, `.local`,
   `.onion`, adresses IP).
2. Fichiers servis : requêtes LOCALES à sbxwaf (127.0.0.1:8085, en-tête `Host:`), SANS X-Forwarded-For. Choix voulu :
   l'adresse vue par sbxwaf est alors 127.0.0.1, réseau local, que le WAF ne bannit ni ne trace comme robot (une
   adresse de documentation, elle, se fait bannir : #4149). Aucun chemin ne vise un motif du WAF. Vérifiés :
   robots.txt (Content-Signal conforme aux réglages de publics.toml), /.well-known/tdmrep.json (IA refusées),
   /.well-known/security.txt (si un contact est configuré), en-tête `tdm-reservation` d'une page HTML (HEAD /),
   plan du site (ligne `Sitemap:` du robots.txt, sinon /sitemap.xml).
3. Indexation : UNE requête `site:<domaine public>` par site au SearXNG local (moteurs google, bing, duckduckgo, qwant,
   brave). Rien d'autre n'est envoyé. Cadence basse : `pause_s` (3 s au moins) entre deux requêtes, délai par requête,
   plafond de requêtes par passe. #4163 : rotation (les moins récemment interrogés d'abord) ; un site non interrogé
   reprend ses dernières valeurs datées (`reprise_du`), sinon il est « non testé » et la passe est partielle.
   Moteur muet (`unresponsive_engines`) ou SearXNG injoignable : `None` (« — » à l'écran), jamais 0.
4. Fuites : un résultat sur un hôte du domaine qui n'est pas public, ou sur un chemin /api/, /login, /admin.
5. Score (0–100) et recommandations en phrases claires (voir `score`).

Écriture : `/var/lib/secubox/waf/visibilite.json` en double tampon (fichier temporaire, fsync, rename) ; une passe
dégradée ou partielle n'écrase jamais un relevé complet (patron #3011) : elle n'y ajoute que sa trace
(`tentative`). Historique hebdomadaire borné (`visibilite-historique.json`, 12 à 104 semaines, 26 par défaut).
Un seul exemplaire à la fois (verrou `flock`). Les compteurs d'IA viennent du relevé stats7j déjà calculé (#4157) :
le journal n'est jamais rebalayé ici.

Ce module n'importe ni FastAPI ni secubox_core : la passe tourne sous le compte `secubox` (groupe secubox-waf),
sans privilège. Les routes sont dans `publics.py`.
"""
from __future__ import annotations

import contextlib
import fcntl
import http.client
import json
import logging
import os
import re
import sys
import tempfile
import time
import tomllib
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

log = logging.getLogger("secubox.waf.visibilite")

# Chemins (surchargés par variables d'environnement pour les tests ; rien n'est créé à l'import).
DOSSIER = Path(os.environ.get("SECUBOX_WAF_VISIBILITE_DOSSIER", "/var/lib/secubox/waf"))
RELEVE = DOSSIER / "visibilite.json"
HISTORIQUE = DOSSIER / "visibilite-historique.json"
VERROU = DOSSIER / ".visibilite.verrou"
ROUTES = Path("/etc/secubox/waf/haproxy-routes.json")
HAPROXY_TOML = Path("/etc/secubox/haproxy.toml")
PUBLICS_TOML = Path("/etc/secubox/waf/publics.toml")
SEARXNG_TOML = Path("/etc/secubox/searxng.toml")
CONFIG = Path("/etc/secubox/waf/visibilite.toml")
STATS7J = DOSSIER / "stats7j-categories.json"

UNITE = "secubox-waf-visibilite.service"
WAF = ("127.0.0.1", 8085)
UA = "SecuBox-Visibilite/1 (auto-evaluation #4160)"
MOTEURS = ("google", "bing", "duckduckgo", "qwant", "brave")
CHEMINS_FUITE = ("/api/", "/login", "/admin")
PREFIXES_PRIVES = ("admin.",)
SUFFIXES_PRIVES = (".local", ".lan", ".internal", ".onion", ".localhost")
HOTE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
CONTENT_SIGNAL = re.compile(r"^\s*content-signal\s*:\s*(.+)$", re.I | re.M)
SITEMAP = re.compile(r"^\s*sitemap\s*:\s*\S+", re.I | re.M)
TITRE_MAX, EXTRAIT_MAX, RESULTATS_MAX = 160, 300, 30
LECTURE_MAX = 512 << 10

DEFAUTS = {"pause_s": 5.0, "delai_s": 20.0, "plafond": 40, "historique_semaines": 26, "searxng_url": ""}

#: Barème du score (somme 100). Une composante non mesurée (« — ») sort du calcul : le score est ramené sur 100 à
#: partir des seules composantes mesurées et dit « partiel ».
BAREME = {"indexation": 40, "fichiers": 30, "fuites": 20, "plan": 10}

Obtenir = Callable[..., Tuple[int, Dict[str, str], bytes]]


def maintenant() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


# ── configuration ─────────────────────────────────────────────────────────

def _toml(p: Path) -> dict:
    try:
        with open(p, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as e:
        log.warning("visibilite : %s illisible : %s", p, e)
        return {}


def _nombre(v, defaut: float, mini: float, maxi: float) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return defaut
    return float(min(maxi, max(mini, v)))


def config() -> dict:
    """Réglages de la passe : /etc/secubox/waf/visibilite.toml (facultatif) sur les défauts, bornés."""
    brut = _toml(CONFIG)
    c = dict(DEFAUTS)
    c["pause_s"] = _nombre(brut.get("pause_s"), DEFAUTS["pause_s"], 3.0, 120.0)        # ≥ 3 s, toujours
    c["delai_s"] = _nombre(brut.get("delai_s"), DEFAUTS["delai_s"], 3.0, 60.0)
    c["plafond"] = int(_nombre(brut.get("plafond"), DEFAUTS["plafond"], 1, 200))
    c["historique_semaines"] = int(_nombre(brut.get("historique_semaines"), DEFAUTS["historique_semaines"], 12, 104))
    c["searxng_url"] = url_searxng(brut.get("searxng_url"))
    return c


def url_searxng(surcharge=None) -> str:
    """Adresse du SearXNG local : surcharge de visibilite.toml, sinon `[lxc].ip` et `[searxng].port` du composant
    searxng (/etc/secubox/searxng.toml). Rien de codé en dur : sans configuration, la passe dit « SearXNG non
    configuré » et l'indexation reste « — »."""
    if isinstance(surcharge, str) and surcharge:
        u = urllib.parse.urlsplit(surcharge)
        return surcharge.rstrip("/") if u.scheme in ("http", "https") and u.hostname else ""
    s = _toml(SEARXNG_TOML)
    ip = str((s.get("lxc") or {}).get("ip") or "")
    port = (s.get("searxng") or {}).get("port")
    if not IPV4.match(ip) or isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        return ""
    return f"http://{ip}:{port}"


def _reglages_publics() -> dict:
    """publics.toml (#4159), lu directement (0640 root:secubox-waf) ; défauts de wafctl si absent."""
    d = _toml(PUBLICS_TOML)
    contacts = d.get("contact", [])
    contacts = [contacts] if isinstance(contacts, str) else contacts if isinstance(contacts, list) else []
    vh = d.get("vhosts", d.get("vhost", {}))
    return {"ia": d.get("ia", "refuser") if d.get("ia") in ("refuser", "admettre") else "refuser",
            "moteurs": d.get("moteurs", "admettre") if d.get("moteurs") in ("refuser", "admettre") else "admettre",
            "contact": [c for c in contacts if isinstance(c, str)],
            "vhosts": {str(h).lower(): e for h, e in vh.items() if isinstance(e, dict)} if isinstance(vh, dict) else {}}


def reglage_site(r: dict, hote: str) -> Tuple[str, str]:
    e = r["vhosts"].get(hote, {})
    ia = e.get("ia") if e.get("ia") in ("refuser", "admettre") else r["ia"]
    mo = e.get("moteurs") if e.get("moteurs") in ("refuser", "admettre") else r["moteurs"]
    return ia, mo


# ── sites publics ─────────────────────────────────────────────────────────

def est_public(h: str) -> bool:
    h = (h or "").strip().lower()
    return bool(HOTE.match(h)) and not IPV4.match(h) and not h.startswith(PREFIXES_PRIVES) \
        and not h.endswith(SUFFIXES_PRIVES)


def sites_publics(routes: dict, haproxy: dict) -> Tuple[List[str], List[str]]:
    """(sites publics triés, hôtes connus non publics). Un vhost `waf_bypass` ou désactivé n'est pas « public »."""
    exclus = set()
    for nom, v in (haproxy.get("vhosts") or {}).items():
        if not isinstance(v, dict):
            continue
        if "true" in str(v.get("waf_bypass", False)).lower() or v.get("enabled", True) is False:
            exclus.add(str(v.get("domain", nom)).lower())
    publics, prives = set(), set()
    for h in routes:
        h = str(h).strip().lower()
        (publics if est_public(h) and h not in exclus else prives).add(h)
    return sorted(publics), sorted(prives)


def parents(h: str) -> List[str]:
    """Domaines parents de `h` d'au moins deux labels : hall.gk2.secubox.in → gk2.secubox.in, secubox.in."""
    lab = h.split(".")
    return [".".join(lab[i:]) for i in range(1, len(lab) - 1)]


def hote_concerne(h: str, site: str, prives: set) -> bool:
    """Un résultat compte s'il vise le site, un sous-domaine du site, un hôte non public connu (table de routes) ou
    l'administration d'un domaine parent (admin.gk2.secubox.in pour hall.gk2.secubox.in). Le reste (le moteur a
    ignoré `site:`, ou un autre site du même domaine hébergé ailleurs) n'est pas compté."""
    return h == site or h.endswith("." + site) or h in prives or \
        (h.startswith(PREFIXES_PRIVES) and h.split(".", 1)[1] in parents(site))


# ── requêtes ──────────────────────────────────────────────────────────────

def obtenir_http(hote: str, port: int, chemin: str, *, host: str, methode: str = "GET",
                 delai: float = 10.0) -> Tuple[int, Dict[str, str], bytes]:
    """Requête HTTP simple (http.client), lecture bornée ; lève OSError / HTTPException si injoignable."""
    c = http.client.HTTPConnection(hote, port, timeout=delai)
    try:
        c.request(methode, chemin, headers={"Host": host, "User-Agent": UA, "Accept": "*/*"})
        r = c.getresponse()
        corps = r.read(LECTURE_MAX) if methode != "HEAD" else b""
        return r.status, {k.lower(): v for k, v in r.getheaders()}, corps
    finally:
        c.close()


def _texte(corps: bytes) -> str:
    return corps.decode("utf-8", "replace")


def _html(r: Tuple[int, Dict[str, str], bytes]) -> bool:
    """Réponse HTML (page d'accueil d'une application à repli « tout chemin → index.html », #4163)."""
    if "text/html" in r[1].get("content-type", "").lower():
        return True
    debut = r[2][:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return debut.startswith(b"<!doctype") or debut.startswith(b"<html")


def _source(r: Tuple[int, Dict[str, str], bytes]) -> str:
    """Qui a servi le fichier : le défaut du WAF (en-tête X-SecuBox-Public), ou le site."""
    return "le défaut du WAF" if r[1].get("x-secubox-public") == "defaut" else "le site lui-même"


def verifier_fichiers(site: str, ia: str, moteurs: str, contacts: bool, obtenir: Obtenir,
                      etat: Optional[dict] = None) -> dict:
    """Fichiers servis pour `site`, vérifiés contre les réglages. Chaque entrée : etat ok | ecart | sans_objet | None
    (non vérifiable ou injoignable), et un motif en clair.

    #4163 : au premier délai dépassé (exception de délai, ou 504 du WAF), `etat["delai"]` passe à vrai et les
    fichiers suivants du site ne sont plus demandés (« délai dépassé ») : un amont éteint ne coûte qu'un délai."""
    etat = etat if etat is not None else {}
    etat.setdefault("delai", False)
    ctx = {"motif": "WAF injoignable"}

    def get(chemin, methode="GET"):
        if etat["delai"]:
            return None
        try:
            r = obtenir(WAF[0], WAF[1], chemin, host=site, methode=methode, delai=10.0)
        except TimeoutError:
            log.info("visibilite : %s%s délai dépassé", site, chemin)
            etat["delai"], ctx["motif"] = True, "délai dépassé (amont lent ou éteint)"
            return None
        except (OSError, http.client.HTTPException) as e:
            log.info("visibilite : %s%s injoignable (%s)", site, chemin, type(e).__name__)
            ctx["motif"] = "WAF injoignable"
            return None
        if r[0] == 504:
            etat["delai"], ctx["motif"] = True, "délai dépassé (HTTP 504 : amont lent ou éteint)"
            return None
        return r

    def ko() -> dict:
        return {"etat": None, "motif": ctx["motif"]}

    out: Dict[str, dict] = {}
    attendu = {"search": "yes" if moteurs == "admettre" else "no",
               "ai-train": "yes" if ia == "admettre" else "no"}
    r = get("/robots.txt")
    robots = ""
    if r is None:
        out["robots"] = ko()
    elif r[0] != 200:
        out["robots"] = {"etat": "ecart", "motif": f"robots.txt absent (HTTP {r[0]})"}
    elif _html(r):
        out["robots"] = {"etat": "ecart", "motif": "robots.txt remplacé par une page HTML (repli de l'application) : "
                         "le WAF à jour sert alors le défaut, mettez secubox-waf-ng à jour (≥ 1.74.0)"}
    else:
        robots = _texte(r[2])
        m = CONTENT_SIGNAL.search(robots)
        if not m:
            out["robots"] = {"etat": "ecart", "motif": "robots.txt servi sans ligne Content-Signal (le site sert le sien ?)"}
        else:
            vu = dict(p.strip().split("=", 1) for p in m.group(1).split(",") if "=" in p)
            vu = {k.strip().lower(): v.strip().lower() for k, v in vu.items()}
            diff = [k for k, v in attendu.items() if vu.get(k) != v]
            out["robots"] = ({"etat": "ok", "motif": "Content-Signal conforme aux réglages"} if not diff else
                             {"etat": "ecart", "motif": "Content-Signal différent des réglages : " + ", ".join(
                                 f"{k}={vu.get(k, '?')} (attendu {attendu[k]})" for k in diff)})
    if ia == "refuser":
        r = get("/.well-known/tdmrep.json")
        if r is None:
            out["tdmrep"] = ko()
        else:
            try:
                ok = r[0] == 200 and any(isinstance(x, dict) and x.get("tdm-reservation") == 1 for x in json.loads(r[2]))
            except (ValueError, TypeError):
                ok = False
            if ok:
                motif = "réserve TDMRep servie"
            elif r[0] != 200:
                motif = f"tdmrep.json absent (HTTP {r[0]})"
            elif _html(r):
                motif = "tdmrep.json remplacé par une page HTML (repli de l'application) : mettez secubox-waf-ng à jour (≥ 1.74.0)"
            else:
                motif = (f"tdmrep.json sans réserve, servi par {_source(r)} : à corriger là "
                         "(ou retirer le fichier pour que le WAF serve le défaut)")
            out["tdmrep"] = {"etat": "ok" if ok else "ecart", "motif": motif}
        r = get("/", "HEAD")
        if r is None:
            out["entete_tdm"] = ko()
        elif r[0] != 200 or "text/html" not in r[1].get("content-type", ""):
            out["entete_tdm"] = {"etat": None, "motif": f"page d'accueil non HTML (HTTP {r[0]}) : non vérifiable"}
        else:
            ok = r[1].get("tdm-reservation", "").strip() == "1"
            out["entete_tdm"] = {"etat": "ok" if ok else "ecart",
                                 "motif": "en-tête tdm-reservation: 1" if ok else "en-tête tdm-reservation absent"}
    else:
        out["tdmrep"] = {"etat": "sans_objet", "motif": "IA admises : pas de réserve à déclarer"}
        out["entete_tdm"] = {"etat": "sans_objet", "motif": "IA admises"}
    if contacts:
        r = get("/.well-known/security.txt")
        if r is None:
            out["security"] = ko()
        else:
            ok = r[0] == 200 and re.search(r"^Contact:", _texte(r[2]), re.M) is not None
            out["security"] = {"etat": "ok" if ok else "ecart",
                               "motif": "security.txt avec contact" if ok else f"security.txt absent (HTTP {r[0]})"}
    else:
        out["security"] = {"etat": "sans_objet", "motif": "aucun contact configuré (Annonce publique)"}
    if moteurs == "refuser":
        out["plan"] = {"etat": "sans_objet", "motif": "moteurs refusés : pas de plan attendu"}
    elif robots and SITEMAP.search(robots):
        out["plan"] = {"etat": "ok", "motif": "ligne Sitemap: dans robots.txt"}
    else:
        r = get("/sitemap.xml", "HEAD")
        if r is None:
            out["plan"] = ko()
        else:
            ok = r[0] == 200
            out["plan"] = {"etat": "ok" if ok else "ecart",
                           "motif": "/sitemap.xml servi" if ok else "aucun plan du site (ni Sitemap: ni /sitemap.xml)"}
    return out


def interroger_searxng(base: str, site: str, delai: float, obtenir: Obtenir) -> Optional[dict]:
    """Réponse JSON de SearXNG pour `site:<site>`, ou None (injoignable, statut ou JSON invalide)."""
    u = urllib.parse.urlsplit(base)
    q = urllib.parse.urlencode({"q": f"site:{site}", "format": "json", "engines": ",".join(MOTEURS)})
    chemin = (u.path.rstrip("/") or "") + "/search?" + q
    try:
        st, _, corps = obtenir(u.hostname, u.port or (443 if u.scheme == "https" else 80), chemin,
                               host=u.netloc, methode="GET", delai=delai)
    except (OSError, http.client.HTTPException) as e:
        log.info("visibilite : SearXNG injoignable pour %s (%s)", site, type(e).__name__)
        return None
    if st != 200:
        log.info("visibilite : SearXNG HTTP %s pour %s", st, site)
        return None
    try:
        d = json.loads(corps)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _engines(r: dict) -> List[str]:
    e = r.get("engines")
    if isinstance(e, list):
        return [str(x).lower() for x in e]
    return [str(r.get("engine") or "").lower()]


def analyser(reponse: Optional[dict], site: str, publics: List[str], prives: List[str]) -> dict:
    """Résultats SearXNG → par moteur (nombre ou None), pages vues, fuites. `reponse` None : tout est « — »."""
    if reponse is None:
        return {"moteurs": {m: None for m in MOTEURS}, "pages": None, "fuites": None, "resultats": [],
                "muets": list(MOTEURS), "raisons_muets": {}, "joignable": False}
    muets, raisons = set(), {}
    for x in reponse.get("unresponsive_engines") or []:
        nom = x[0] if isinstance(x, (list, tuple)) and x else x
        if isinstance(nom, str) and nom.lower() in MOTEURS:
            muets.add(nom.lower())
            # #4163 : raison telle que SearXNG la donne (captcha, accès refusé, délai…), rien d'inventé.
            if isinstance(x, (list, tuple)) and len(x) > 1 and isinstance(x[1], str) and x[1].strip():
                raisons[nom.lower()] = x[1].strip()[:120]
    par = {m: (None if m in muets else 0) for m in MOTEURS}
    publics_set, prives_set = set(publics), set(prives)
    pages, fuites, resultats = set(), [], []
    for r in reponse.get("results") or []:
        if not isinstance(r, dict):
            continue
        url = str(r.get("url") or "")
        try:
            p = urllib.parse.urlsplit(url)
        except ValueError:
            continue
        h = (p.hostname or "").lower()
        if not hote_concerne(h, site, prives_set):
            continue
        eng = [e for e in _engines(r) if e in MOTEURS]
        if h == site:
            for e in eng:
                if par[e] is not None:
                    par[e] += 1
        chemin = (p.path or "/").lower()
        motif = None
        if h in prives_set or not est_public(h) or (h not in publics_set and h != site):
            motif = "hôte non public"
        elif any(chemin == c.rstrip("/") or chemin.startswith(c) for c in CHEMINS_FUITE):
            motif = "chemin privé (" + next(c for c in CHEMINS_FUITE if chemin.startswith(c.rstrip("/"))) + ")"
        if motif:
            fuites.append({"url": url[:300], "motif": motif, "moteurs": eng})
        elif h == site:
            pages.add(url)
        if len(resultats) < RESULTATS_MAX:
            resultats.append({"url": url[:300], "titre": str(r.get("title") or "")[:TITRE_MAX],
                              "extrait": str(r.get("content") or "")[:EXTRAIT_MAX], "moteurs": eng})
    return {"moteurs": par, "pages": len(pages), "fuites": fuites, "resultats": resultats, "muets": sorted(muets),
            "raisons_muets": raisons, "joignable": True}


#: Champs SearXNG d'un site, repris tels quels d'un relevé précédent quand le site n'est pas interrogé (#4163).
CLES_SEARX = ("moteurs", "pages", "fuites", "resultats", "muets", "raisons_muets")


def derniers_resultats(releve) -> Dict[str, dict]:
    """Dernières valeurs SearXNG connues par site (relevé précédent) : seulement celles qui ont une date
    d'interrogation et des moteurs mesurés. Un relevé d'avant #4163 (sans `interroge_le`) ne fournit rien."""
    out: Dict[str, dict] = {}
    for x in (releve or {}).get("sites") or [] if isinstance(releve, dict) else []:
        if not isinstance(x, dict) or not isinstance(x.get("interroge_le"), str) or not isinstance(x.get("moteurs"), dict):
            continue
        out[str(x.get("site"))] = {"interroge_le": x["interroge_le"], "moteurs": x["moteurs"], "pages": x.get("pages"),
                                   "fuites": x.get("fuites"), "resultats": x.get("resultats") or [],
                                   "muets": x.get("muets") or [], "raisons_muets": x.get("raisons_muets") or {}}
    return out


def amont_de(route) -> Optional[str]:
    """Amont d'un site dans la table de routes du WAF ([ip, port]) → « ip:port » ; None si illisible."""
    if isinstance(route, (list, tuple)) and len(route) >= 2:
        return f"{route[0]}:{route[1]}"
    return None


# ── score et recommandations ─────────────────────────────────────────────

def score(site: dict) -> dict:
    """Score 0–100 d'un site (formule documentée dans la page et le README) :

    - indexation (40) : moteurs admis → 40 × (moteurs qui montrent le site / moteurs qui ont répondu) ;
      moteurs refusés → 40 × (moteurs qui NE le montrent PAS / moteurs qui ont répondu) ;
    - fichiers (30) : robots.txt 15, tdmrep.json 5, security.txt 5, en-tête tdm-reservation 5 ; « sans objet » =
      points acquis, « — » = composante non mesurée ;
    - fuites (20) : 20 − 10 par fuite, 0 au plus bas ;
    - plan du site (10) : présent ou sans objet.
    Une composante non mesurée sort du calcul ; le total est ramené sur 100 et dit « partiel »."""
    acquis, possible, manque = 0.0, 0.0, []
    rep = [v for v in site["moteurs"].values() if v is not None]
    if rep:
        vus = sum(1 for v in rep if v > 0)
        part = vus / len(rep) if site.get("reglage_moteurs") != "refuser" else (len(rep) - vus) / len(rep)
        acquis += BAREME["indexation"] * part
        possible += BAREME["indexation"]
    else:
        manque.append("indexation")
    poids = {"robots": 15, "tdmrep": 5, "security": 5, "entete_tdm": 5}
    for cle, pts in poids.items():
        e = (site["fichiers"].get(cle) or {}).get("etat")
        if e is None:
            manque.append(cle)
            continue
        possible += pts
        acquis += pts if e in ("ok", "sans_objet") else 0
    if site["fuites"] is None:
        manque.append("fuites")
    else:
        possible += BAREME["fuites"]
        acquis += max(0, BAREME["fuites"] - 10 * len(site["fuites"]))
    e = (site["fichiers"].get("plan") or {}).get("etat")
    if e is None:
        manque.append("plan")
    else:
        possible += BAREME["plan"]
        acquis += BAREME["plan"] if e in ("ok", "sans_objet") else 0
    return {"score": round(100 * acquis / possible) if possible else None, "partiel": bool(manque), "non_mesure": manque}


NOMS = {"google": "Google", "bing": "Bing", "duckduckgo": "DuckDuckGo", "qwant": "Qwant", "brave": "Brave"}


def recommandations(site: dict, contournements: Optional[int]) -> List[dict]:
    """Phrases claires, de la plus urgente à la moins urgente. niveau : alerte | conseil | info."""
    out = []
    for f in site["fuites"] or []:
        out.append({"niveau": "alerte", "texte": f"Fuite : {f['url']} ({f['motif']}) apparaît dans un moteur. "
                    "Fermez l'accès public de cette adresse ou demandez son retrait au moteur."})
    for cle, f in site["fichiers"].items():
        if (f or {}).get("etat") == "ecart":
            if cle == "plan":
                out.append({"niveau": "conseil", "texte": "Plan du site absent : ajoutez /sitemap.xml ou une ligne "
                            "« Sitemap: » dans robots.txt pour aider les moteurs à trouver vos pages."})
            else:
                out.append({"niveau": "alerte", "texte": f"Fichier non conforme ({cle}) : {f['motif']}."})
    if site.get("reglage_moteurs") != "refuser":
        ignorent = [NOMS[m] for m, v in site["moteurs"].items() if v == 0]
        if ignorent:
            out.append({"niveau": "conseil", "texte": "Moteur(s) qui ignorent le site : " + ", ".join(ignorent)
                        + ". Vérifiez robots.txt et le plan du site, puis soumettez le site à ces moteurs."})
    else:
        montrent = [NOMS[m] for m, v in site["moteurs"].items() if v]
        if montrent:
            out.append({"niveau": "alerte", "texte": "Moteurs refusés, mais le site apparaît encore dans : "
                        + ", ".join(montrent) + ". Le retrait prend du temps ; demandez-le si c'est urgent."})
    if site.get("noeud_injoignable"):
        out.insert(0, {"niveau": "alerte", "texte": f"Nœud injoignable ({site['noeud_injoignable']}) : l'amont de ce "
                       "site n'a pas répondu dans le délai à deux reprises, ses fichiers n'ont pas été vérifiés cette "
                       "passe. Vérifiez que le nœud est allumé et joignable, ou retirez le site s'il n'est plus servi."})
    raisons = site.get("raisons_muets") or {}
    muets = [NOMS[m] + (f" ({raisons[m]})" if raisons.get(m) else "") for m, v in site["moteurs"].items() if v is None]
    if muets and len(muets) < len(MOTEURS):
        quand = "cette semaine" if not site.get("reprise_du") else "lors de l'interrogation du " + site["reprise_du"][:10]
        out.append({"niveau": "info", "texte": f"Sans réponse {quand} : " + ", ".join(muets)
                    + " (résultat partiel, pas un zéro)."})
    if site.get("reglage_ia") == "refuser" and contournements:
        out.append({"niveau": "alerte", "texte": f"{contournements} passage(s) de robots qui contournent robots.txt "
                    "en 7 jours sur la box : voir l'onglet Annonce publique et le WAF (observation, jamais un ban)."})
    return out


def compteurs_ia() -> dict:
    """Compteurs IA du relevé stats7j (calculé par l'API du WAF, #4157) : lus, jamais recalculés. Absent = None."""
    try:
        s = json.loads(STATS7J.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ia_vues_7j": None, "contournements_7j": None}
    cats = s.get("categories")
    if not isinstance(cats, dict):
        return {"ia_vues_7j": None, "contournements_7j": None}
    return {"ia_vues_7j": int((cats.get("ai_crawler") or {}).get("touches") or 0),
            "contournements_7j": int((cats.get("robots_contournement") or {}).get("touches") or 0)}


# ── passe ─────────────────────────────────────────────────────────────────

def passe(*, obtenir: Obtenir = obtenir_http, dormir: Callable[[float], None] = time.sleep,
          horloge: Callable[[], datetime] = maintenant, cfg: Optional[dict] = None) -> dict:
    """Une passe complète ; rend le relevé (sans l'écrire). Aucune recherche SearXNG au-delà du plafond, et
    `pause_s` d'attente avant chaque requête SearXNG sauf la première."""
    cfg = cfg or config()
    try:
        routes = json.loads(ROUTES.read_text(encoding="utf-8"))
        routes = routes if isinstance(routes, dict) else {}
    except (OSError, ValueError) as e:
        log.warning("visibilite : table de routes illisible : %s", e)
        routes = None
    publics, prives = sites_publics(routes or {}, _toml(HAPROXY_TOML))
    reglages = _reglages_publics()
    ia = compteurs_ia()
    base = cfg["searxng_url"]
    debut = horloge()
    sites, requetes, motifs = [], 0, []
    if routes is None:
        motifs.append("table de routes du WAF illisible")
    if not base:
        motifs.append("SearXNG non configuré (/etc/secubox/searxng.toml)")
    searx_ko = 0
    # #4163 rotation : les sites les moins récemment interrogés passent d'abord (jamais interrogé = premier), de
    # sorte que chacun le soit au moins une fois en ceil(N / plafond) passes. Un site non interrogé reprend ses
    # dernières valeurs connues, datées (`reprise_du`), jamais présentées comme fraîches.
    connus = derniers_resultats(lire(RELEVE))
    elus = set(sorted(publics, key=lambda h: ((connus.get(h) or {}).get("interroge_le") or "", h))[:cfg["plafond"]]) \
        if base else set()
    # #4163 nœuds injoignables : 2 délais consécutifs sur un même amont (ip:port de la table de routes) → les
    # autres sites de cet amont sont sautés pour la passe et marqués « nœud injoignable ».
    delais: Dict[str, int] = {}
    for s in publics:
        ria, rmo = reglage_site(reglages, s)
        cle_amont = amont_de((routes or {}).get(s))
        if cle_amont and delais.get(cle_amont, 0) >= 2:
            fichiers = {k: {"etat": None, "motif": "nœud injoignable : non vérifié cette passe"}
                        for k in ("robots", "tdmrep", "entete_tdm", "security", "plan")}
            noeud = cle_amont
        else:
            et: dict = {}
            fichiers = verifier_fichiers(s, ria, rmo, bool(reglages["contact"]), obtenir, et)
            if cle_amont:
                delais[cle_amont] = delais.get(cle_amont, 0) + 1 if et["delai"] else 0
            noeud = cle_amont if et["delai"] and delais.get(cle_amont, 0) >= 2 else None
        reponse, teste = None, False
        if s in elus:
            if requetes:
                dormir(cfg["pause_s"])
            requetes += 1
            teste = True
            reponse = interroger_searxng(base, s, cfg["delai_s"], obtenir)
            searx_ko += reponse is None
        a = analyser(reponse, s, publics, prives)
        precedent = connus.get(s) if not a["joignable"] else None
        if precedent:
            a = {**a, **{k: precedent[k] for k in CLES_SEARX}, "joignable": True}
        site = {"site": s, "reglage_ia": ria, "reglage_moteurs": rmo, "fichiers": fichiers,
                "teste": teste, **{k: a[k] for k in CLES_SEARX},
                "interroge_le": horloge().isoformat() if teste and reponse is not None else
                (precedent or {}).get("interroge_le"),
                "reprise_du": precedent["interroge_le"] if precedent else None,
                "noeud_injoignable": noeud,
                "searxng": ("ok" if not precedent else f"reprise du {precedent['interroge_le'][:10]}"
                            + (" (injoignable cette passe)" if teste else " (rotation)")) if a["joignable"] else
                           ("non testé (plafond)" if base and not teste else "injoignable" if teste else "non configuré")}
        site["indexes"] = sum(1 for v in a["moteurs"].values() if v is not None and v > 0) if a["joignable"] else None
        site.update(score(site))
        site["recommandations"] = recommandations(site, ia["contournements_7j"])
        sites.append(site)
    non_testes = sum(1 for x in sites if not x["teste"] and not x["reprise_du"])
    if non_testes and base:
        motifs.append(f"{non_testes} site(s) non testé(s) : plafond de {cfg['plafond']} requêtes par passe")
    if searx_ko:
        motifs.append(f"SearXNG sans réponse pour {searx_ko} site(s)")
    reprises = sum(1 for x in sites if x["reprise_du"])
    if reprises:
        motifs.append(f"{reprises} site(s) non interrogé(s) cette passe : dernières valeurs connues reprises, datées "
                      f"(rotation, plafond de {cfg['plafond']} requêtes par passe)")
    noeuds = sorted({x["noeud_injoignable"] for x in sites if x["noeud_injoignable"]})
    if noeuds:
        motifs.append(f"{sum(1 for x in sites if x['noeud_injoignable'])} site(s) sur nœud injoignable "
                      f"({', '.join(noeuds)}) : fichiers non vérifiés")
    waf_ko = sum(1 for x in sites if (x["fichiers"].get("robots") or {}).get("etat") is None
                 and not x["noeud_injoignable"])
    if waf_ko:
        motifs.append(f"WAF injoignable ou délai dépassé pour {waf_ko} site(s)")
    if routes is None or (publics and (not base or searx_ko == requetes and requetes)) or (sites and waf_ko == len(sites)):
        etat = "degradee"
    elif motifs or any(x["partiel"] for x in sites):
        etat = "partielle"
    else:
        etat = "complete"
    return {"version": 1, "genere_le": horloge().isoformat(), "debut": debut.isoformat(), "etat": etat,
            "motifs": motifs, "requetes_searxng": requetes, "plafond": cfg["plafond"], "pause_s": cfg["pause_s"],
            "moteurs": list(MOTEURS), "ia": ia, "sites": sites, "bareme": BAREME}


# ── écriture : double tampon, passe dégradée, historique ─────────────────

def _ecrire_json(chemin: Path, donnees) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=chemin.parent, prefix="." + chemin.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(donnees, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, chemin)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def lire(chemin: Path):
    try:
        return json.loads(chemin.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        log.warning("visibilite : %s illisible : %s", chemin, e)
        return None


def semaine(quand: str) -> str:
    a, s, _ = datetime.fromisoformat(quand).isocalendar()
    return f"{a}-S{s:02d}"


def enregistrer(releve: dict, semaines: int = DEFAUTS["historique_semaines"]) -> str:
    """Écrit le relevé et l'historique. Rend « ecrit » ou « garde » (le complet précédent est conservé)."""
    precedent = lire(RELEVE)
    if releve["etat"] != "complete" and isinstance(precedent, dict) and precedent.get("etat") == "complete":
        precedent["tentative"] = {"genere_le": releve["genere_le"], "etat": releve["etat"], "motifs": releve["motifs"]}
        _ecrire_json(RELEVE, precedent)
        return "garde"
    _ecrire_json(RELEVE, releve)
    hist = lire(HISTORIQUE)
    hist = hist if isinstance(hist, list) else []
    cle = semaine(releve["genere_le"])
    entree = {"semaine": cle, "genere_le": releve["genere_le"], "etat": releve["etat"], **releve["ia"],
              "sites": {s["site"]: {"score": s["score"], "indexes": s["indexes"], "pages": s["pages"],
                                    "fuites": None if s["fuites"] is None else len(s["fuites"])}
                        for s in releve["sites"]}}
    ancienne = next((h for h in hist if h.get("semaine") == cle), None)
    if not (ancienne and ancienne.get("etat") == "complete" and releve["etat"] != "complete"):
        hist = [h for h in hist if h.get("semaine") != cle] + [entree]
    hist.sort(key=lambda h: h.get("semaine", ""))
    _ecrire_json(HISTORIQUE, hist[-max(12, min(104, semaines)):])
    return "ecrit"


@contextlib.contextmanager
def verrou():
    """Un seul exemplaire : flock non bloquant. Lève BlockingIOError si une passe tourne déjà."""
    DOSSIER.mkdir(parents=True, exist_ok=True)
    # Lecture seule (#4165) : flock n'a pas besoin d'écrire, et le fichier peut appartenir à un autre compte du
    # groupe secubox-waf (créé par une passe précédente en 0640) : O_RDWR y était refusé.
    fd = os.open(VERROU, os.O_RDONLY | os.O_CREAT, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def en_cours() -> bool:
    """Vrai si une passe tient le verrou (lu par l'API pour l'état « en cours »)."""
    try:
        fd = os.open(VERROU, os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    cfg = config()
    try:
        with verrou():
            r = passe(cfg=cfg)
            issue = enregistrer(r, cfg["historique_semaines"])
    except BlockingIOError:
        log.info("visibilite : une passe tourne déjà, rien à faire")
        return 0
    log.info("visibilite : passe %s (%d site(s), %d requête(s) SearXNG), relevé %s",
             r["etat"], len(r["sites"]), r["requetes_searxng"], issue)
    return 0
