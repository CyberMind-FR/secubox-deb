#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox-Deb :: Metrics — statistiques par vhost

Ce que les gens font sur chaque vhost : visites, visiteurs, navigateurs — et
accessoirement les sondes qui viennent taper aux portes qui n'existent pas.

Nginx tient deja un journal par vhost (`/var/log/nginx/<nom>_access.log`), on
n'ajoute donc aucune collecte : on lit ce qui est ecrit de toute facon.

Deux regimes de lecture, parce qu'ils repondent a deux besoins opposes :

  - le suivi courant est *incremental* — on ne relit que ce qui s'est ajoute
    depuis le passage precedent, en suivant l'inode pour voir les rotations.
    Un rescan complet couterait 50 Mo toutes les deux minutes, ce qui est
    exactement le gaspillage qui a fait monter la charge de cette boite ;

  - le rafraichissement d'un vhost est *complet* — il relit ses journaux
    tournes, gzip compris, et rebatit son historique. C'est cher, donc c'est
    a la demande et pour un seul vhost a la fois.

Les compteurs sont ranges par jour, ce qui permet de repondre sur une journee
comme sur un mois sans garder chaque requete.
"""

import asyncio
import gzip
import hashlib
import hmac
import json
import ipaddress
import os
import re
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Tuple, Iterable, Optional

REP_LOGS = Path("/var/log/nginx")
CACHE = Path("/var/cache/secubox/metrics/vhost_stats.json")
# #3970 : résumé léger par jour (sans adresse), à côté du cache complet.
RESUME_JOURS = "vhost-jours.json"
SUFFIXE = "_access.log"

RETENTION = 30          # jours conserves
PLAFOND_IP = 20000      # IP distinctes memorisees par vhost et par jour
# #3217 — seaux (sites) par jour : au-dela, un seul seau « (autres) ». Sans borne, un flot de noms (les origines
# surf-*, un scanner qui invente des en-tetes Host) ouvrait un seau chacun : 152 878 seaux, 1,4 Go sur gk2.
PLAFOND_SEAUX_JOUR = 2000
AUTRES = "(autres)"
# #4642 — visiteurs uniques (humains) : EMPREINTE HMAC-SHA256 tronquée (16 hex) d'un sel local, jamais l'adresse.
# Le sel vit à côté du cache (0600, propriétaire secubox), n'est pas versionné ni servi.
SEL_FICHIER = "sel-visiteurs"
_SEL: Optional[bytes] = None
# Surf sert chaque site distant sous sa propre origine `surf-<hote-aplati>.<box>` (cookies cloisonnes) : c'est UN site.
_SURF = re.compile(r"surf-[a-z0-9_-]+\.(.+)")

# Deux garde-fous contre la famine de la boucle. Le parsing est du Python pur :
# meme lance dans un thread il garde le GIL, et un gros volume affame la boucle
# asyncio — dans un groupe, cela veut dire les 82 modules qui la partagent.
#
#   AMORCE  : a la premiere rencontre d'un journal, on ne remonte pas a son
#             debut. Relire 22 Mo d'historique au demarrage bloquait tout ;
#             l'historique se recupere a la demande, par vhost.
#   PLAFOND : volume maximal traite par passage, tous journaux confondus. Le
#             reste attend le tour suivant plutot que de monopoliser le GIL.
AMORCE = 512 * 1024
PLAFOND_CYCLE = 4 * 1024 * 1024

PERIODES = {"jour": 1, "semaine": 7, "mois": 30}

# DOUBLE TAMPON DES VUES (#3011). Les vues de base sont rebâties à chaque collecte, demandées
# ou non (la page vhosts ouvre sur « jour », la vue d'ensemble demande « semaine ») ; toute
# autre vue l'est tant qu'elle a été demandée depuis moins de VUE_OUBLI secondes.
VUES_SOCLE = (("jour", False), ("jour", True), ("semaine", False))
VUE_OUBLI = 3600

# Journal commun porte par le domaine demande (format `sbx_host`, pose par
# secubox-metrics dans /etc/nginx/conf.d/). Quand il existe on ne lit que lui :
# c'est le SEUL qui permette de distinguer des domaines servis par un meme
# bloc server — « anibal-amiot.com », « .fr » et « .net » ecrivent sinon dans
# un unique fichier nomme d'apres le site, et rien ne les separe.
JOURNAL_HOTES = REP_LOGS / "secubox-hosts.log"

# #4529 — vhosts relayes par sbxwaf DIRECTEMENT vers leur amont (DMZ : kforum,
# lgm…), sans passer par nginx : sbxwaf ecrit leurs requetes dans ce journal, au
# meme format que JOURNAL_HOTES. Source « par hote » SUPPLEMENTAIRE, lue en plus
# des journaux nginx : aucun vhost n'est dans les deux (sbxwaf n'y ecrit pas ce
# qu'il confie au nginx local). Lisible par `secubox` (groupe secubox-waf).
JOURNAL_DIRECT = Path("/var/log/secubox/waf/direct-access.log")

# Meme format que « combined », precede du domaine.
LIGNE_HOTE = re.compile(
    r'^(?P<hote>[A-Za-z0-9._:-]+) '
    r'(?P<ip>\S+) \S+ \S+ \[(?P<date>[^\]]+)\] '
    r'"(?P<methode>[A-Z]+) (?P<chemin>[^" ]*)[^"]*" '
    r'(?P<statut>\d{3}) (?P<octets>\d+|-) '
    r'"(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

# Format « combined » : IP - - [date] "METHODE chemin PROTO" statut octets "ref" "UA"
LIGNE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<date>[^\]]+)\] '
    r'"(?P<methode>[A-Z]+) (?P<chemin>[^" ]*)[^"]*" '
    r'(?P<statut>\d{3}) (?P<octets>\d+|-) '
    r'"(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

# Chemins que personne de legitime ne demande : leur presence signe un scan.
SONDES = re.compile(
    r'(wp-admin|wp-login|wp-content|xmlrpc\.php|phpmyadmin|/\.env|/\.git|'
    r'/\.aws|/\.ssh|/vendor/|/cgi-bin/|\.php$|/actuator|/solr/|/boaform|'
    r'/HNAP1|/shell|eval\(|/config\.json|/backup|\.sql$)',
    re.IGNORECASE,
)

# L'ordre compte : Edge se declare Chrome, Chrome se declare Safari.
NAVIGATEURS = [
    # #4017 : ce qui tombait dans « Autre » (16 % sur gk2) est nommé, avant les robots génériques.
    ("Sans UA", re.compile(r'^-?$')),
    ("Agent SecuBox", re.compile(r'secubox|sbx[-_]', re.I)),
    ("Aperçu de lien", re.compile(r'facebookexternalhit|facebookcatalog|meta-externalagent|Twitterbot|'
                                  r'LinkedInBot|Slackbot|Discordbot|TelegramBot|WhatsApp|SkypeUriPreview|'
                                  r'redditbot|Pinterest|Embedly|Iframely|vkShare|Mastodon|Pleroma|Misskey|Bluesky', re.I)),
    ("Gestionnaire de paquets", re.compile(r'APT-HTTP|apt-|Debian APT|pip/|npm/|yarn/|Go-module|cargo/|'
                                           r'Homebrew|composer/|dnf|yum|apk-tools|conda/', re.I)),
    ("Scanner", re.compile(r'Palo Alto|Cortex|Xpanse|Censys|Shodan|zgrab|masscan|nmap|Nuclei|'
                           r'Expanse|InternetMeasurement|ModatScanner|LeakIX|Onyphe|BinaryEdge|'
                           r'Netcraft|Qualys|Nessus|OpenVAS|ZoomEye|fofa', re.I)),
    ("Robot", re.compile(r'bot|crawl|spider|slurp|curl|wget|python-|go-http|'
                         r'okhttp|libwww|scrapy|headless|monitoring', re.I)),
    ("Edge", re.compile(r'Edg[e/]', re.I)),
    ("Opera", re.compile(r'OPR/|Opera', re.I)),
    ("Firefox", re.compile(r'Firefox/', re.I)),
    ("Chrome", re.compile(r'Chrome/|Chromium/', re.I)),
    ("Safari", re.compile(r'Safari/', re.I)),
]

PLATEFORMES = [
    ("Android", re.compile(r'Android', re.I)),
    ("iOS", re.compile(r'iPhone|iPad|iPod', re.I)),
    ("Windows", re.compile(r'Windows NT', re.I)),
    ("macOS", re.compile(r'Macintosh|Mac OS X', re.I)),
    ("Linux", re.compile(r'Linux|X11', re.I)),
]

# Un visiteur qui charge une page tire 40 fichiers derriere lui ; les compter
# comme des visites gonflerait les chiffres d'un facteur 40.
ACCESSOIRE = re.compile(
    r'\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|map|'
    r'mp4|webm|m4s|ts|vtt)(\?|$)', re.I
)

# strptime lirait « Aug » selon la locale du processus ; une table ne ment pas.
MOIS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


# Suffixes publics a deux etiquettes. Sans eux, « exemple.co.uk » serait
# reduit a « exemple.co » et ne rejoindrait pas « exemple.fr ».
SUFFIXES_DOUBLES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au",
    "org.au", "co.nz", "co.jp", "com.br", "com.mx", "com.ar", "co.za",
    "com.tr", "co.in", "com.cn", "com.sg", "com.pl",
}


def famille(vhost: str) -> str:
    """Le domaine prive du suffixe public.

    La regle est volontairement etroite : seuls fusionnent les domaines qui ne
    different QUE par l'extension — « anibal-amiot.com », « .fr » et « .net »
    deviennent « anibal-amiot ». En revanche « apt.secubox.in » et
    « gitea.gk2.secubox.in » restent distincts, alors qu'une regle plus large
    les aurait tous ecrases sous « secubox ».
    """
    nom = vhost.lower().removeprefix("www.")
    parts = nom.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SUFFIXES_DOUBLES:
        parts = parts[:-2]
    elif len(parts) >= 2:
        parts = parts[:-1]
    return ".".join(parts) or nom


def _classe(ua: str, table) -> str:
    for nom, motif in table:
        if motif.search(ua):
            return nom
    return "Autre"


# Familles qui ne sont pas des personnes : comptées avec les robots (#4017). Sans cela, aperçus de lien, agents
# internes et scanners gonflaient les « humains ».
NON_HUMAINS = {"Robot", "Sans UA", "Agent SecuBox", "Aperçu de lien", "Gestionnaire de paquets", "Scanner"}
_PRODUIT = re.compile(r'^\s*([A-Za-z][A-Za-z0-9._+-]{1,31})')


def navigateur(ua: str) -> Tuple[str, bool]:
    """Famille du user-agent et « humain ? » (#4017). Jamais « Autre » seul : un navigateur inconnu (Mozilla/…) devient
    « Autre navigateur » ; un client qui n'imite pas un navigateur prend le nom du produit qu'il déclare (premier jeton,
    32 caractères au plus), et n'est pas compté comme humain."""
    nom = _classe(ua or "", NAVIGATEURS)
    if nom != "Autre":
        return nom, nom not in NON_HUMAINS
    if (ua or "").startswith("Mozilla/"):
        return "Autre navigateur", True
    m = _PRODUIT.match(ua or "")
    return (m.group(1) if m else "Autre"), False


def _jour_de(horodatage: str) -> Optional[str]:
    """« 17/Aug/2026:14:54:13 +0200 » -> « 2026-08-17 »."""
    try:
        j, m, reste = horodatage.split("/", 2)
        return f"{reste[:4]}-{MOIS[m]:02d}-{int(j):02d}"
    except (ValueError, KeyError, IndexError):
        return None


# ── GeoIP : pays du visiteur, avec drapeau ───────────────────────────────────
# La base GeoLite2-Country est deja sur la board (secubox-geoip). On
# resout le pays par IP avec un CACHE : une meme IP revient des centaines de fois
# dans un journal. Le geoip est un BONUS — une base absente ou une IP inconnue
# n'interrompt jamais le calcul des stats.
_GEOIP_MMDB = (
    "/var/lib/secubox/geoip/GeoLite2-Country.mmdb",
    "/usr/share/GeoIP/GeoLite2-Country.mmdb",
    "/var/lib/GeoIP/GeoLite2-Country.mmdb",
)
_geo_reader = None
_geo_essaye = False
# FUITE #allègement : ce cache mappait IP->pays SANS PLAFOND — une entree par IP
# publique inedite, gardee A VIE. Sur une box scannee en permanence par Internet,
# c'est un flux continu d'IP jamais revues => croissance lineaire de la RSS
# (~40 Mo/h constate). Borne en LRU : on garde les IP recurrentes (evite de
# reinterroger GeoIP) et on evince la plus ancienne au-dela du plafond.
_geo_cache: "OrderedDict[str, Optional[str]]" = OrderedDict()
_GEO_CACHE_MAX = 16384


# Noms qui ne designent AUCUN site : la box qui se parle a elle-meme.
_HOTES_FANTOMES = {"localhost", "localhost.localdomain", "ip6-localhost", "_"}


def _hote_reel(hote: str) -> bool:
    """Vrai si `hote` designe un site qu'on peut visiter (#1191).

    Un rapport d'audience compte des VISITES A UN SITE. Or le journal enregistre
    aussi ce que la box s'adresse a elle-meme : sondes de sante et appels
    inter-modules sur la boucle locale (`localhost`), requetes visant l'IP nue
    de la machine, et le serveur par defaut de nginx (`_`) ou atterrit tout ce
    qui ne correspond a aucun vhost — sur ce nœud, 1346 requetes sur l'IP LAN,
    92 sur l'IP publique, 32 sur `_`.

    Ces entrees ne sont pas masquees a l'affichage : elles n'entrent JAMAIS
    dans les compteurs. Un faux positif qu'on cache reste dans les totaux, les
    classements et les graphiques — et fausse silencieusement les chiffres
    qu'on croit lire.

    Une ADRESSE n'est pas un nom de site : personne n'arrive sur un site en
    tapant son IP, sinon un scanner. Elles sont donc ecartees comme telles.
    """
    h = (hote or "").strip().lower().rstrip(".")
    if not h or h in _HOTES_FANTOMES:
        return False
    try:                              # `[::1]` autant que `127.0.0.1`
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        return True


def _publique(ip: str) -> bool:
    """Vrai si l'IP est un VRAI visiteur externe (ni privee, ni loopback…).

    #1176 : sans ce filtre, `visiteurs = len(ips)` comptait 127.0.0.1 (sondes
    de sante, boucle locale) et l'IP de la board / du bridge LXC (aggregateur,
    modules internes) comme des visiteurs — « 1 visiteur unique » sur des sites
    qui n'en avaient aucun. Un rapport d'audience compte les visiteurs PUBLICS,
    cohérent avec le pays (lui aussi public-only, cf. _pays)."""
    try:
        adr = ipaddress.ip_address(ip)
        return not (adr.is_private or adr.is_loopback
                    or adr.is_link_local or adr.is_reserved or adr.is_multicast)
    except ValueError:
        return False


_PROPRES = None


def _adresses_propres() -> set:
    """Adresses de la box elle-meme (nginx `set_real_ip_from`, engendrees par
    secubox-realip) : ce sont les appels internes des modules, pas des visiteurs."""
    global _PROPRES
    if _PROPRES is None:
        propres = {"127.0.0.1", "::1"}
        try:
            for ligne in Path("/etc/nginx/conf.d/secubox-real-ip-local.conf").read_text().splitlines():
                m = re.match(r"\s*set_real_ip_from\s+([0-9a-fA-F:.]+)\s*;", ligne)
                if m:
                    propres.add(m.group(1))
        except OSError:
            pass
        _PROPRES = propres
    return _PROPRES


def _lan(ip: str) -> bool:
    """Vrai pour un poste du reseau local : adresse privee, hors boucle locale,
    hors adresses propres de la box. Compte a part des visiteurs publics (#2404)."""
    try:
        adr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not adr.is_private or adr.is_loopback or adr.is_link_local:
        return False
    return ip not in _adresses_propres()


def _pays(ip: str) -> Optional[str]:
    """Code pays ISO-2 d'une IP PUBLIQUE, ou None (privee/inconnue/base absente)."""
    global _geo_reader, _geo_essaye
    if ip in _geo_cache:
        _geo_cache.move_to_end(ip)   # LRU : marque comme recemment utilisee
        return _geo_cache[ip]
    cc = None
    try:
        if _publique(ip):
            if not _geo_essaye:
                _geo_essaye = True
                try:
                    import geoip2.database  # noqa: PLC0415
                    for chemin in _GEOIP_MMDB:
                        if os.path.exists(chemin):
                            _geo_reader = geoip2.database.Reader(chemin)
                            break
                except Exception:  # noqa: BLE001
                    _geo_reader = None
            if _geo_reader is not None:
                cc = _geo_reader.country(ip).country.iso_code
    except Exception:  # noqa: BLE001
        cc = None
    _geo_cache[ip] = cc
    if len(_geo_cache) > _GEO_CACHE_MAX:
        _geo_cache.popitem(last=False)   # evince l'IP la moins recemment vue
    return cc


def _drapeau(cc: Optional[str]) -> str:
    """Emoji drapeau depuis un code pays ISO-2 (indicateurs regionaux)."""
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "\U0001F3F3"  # drapeau blanc = inconnu
    return chr(0x1F1E6 + ord(cc[0].upper()) - 65) + chr(0x1F1E6 + ord(cc[1].upper()) - 65)


def _sel() -> bytes:
    """Sel local des empreintes : lu, ou créé une fois (0600). Illisible et non créable : sel de processus."""
    global _SEL
    if _SEL is None:
        f = CACHE.with_name(SEL_FICHIER)
        try:
            _SEL = bytes.fromhex(f.read_text().strip())
        except (OSError, ValueError):
            sel = os.urandom(32)
            try:
                f.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write(sel.hex())
            except FileExistsError:
                try:
                    sel = bytes.fromhex(f.read_text().strip())
                except (OSError, ValueError):
                    pass
            except OSError:
                pass
            _SEL = sel
    return _SEL


def empreinte(ip: str) -> str:
    """Empreinte non réversible d'une source (#4642) : sert à dédoublonner, jamais à afficher."""
    return hmac.new(_sel(), ip.encode(), hashlib.sha256).hexdigest()[:16]


def cle_seau(hote: str) -> str:
    """Le site auquel une requete est imputee : toutes les origines Surf d'une box sont « surf.<box> » (#3217)."""
    m = _SURF.fullmatch(hote)
    return f"surf.{m.group(1)}" if m else hote


def _ajouter(t: dict, s: dict, plafond_ip: Optional[int] = None) -> None:
    """Verse le seau `s` dans `t`. Avec `plafond_ip` (seau CONSERVE, pas une vue), les IP restent bornees."""
    for c in ("visites", "requetes", "octets", "sondes", "erreurs", "robots", "sans_ref"):
        t[c] += s.get(c, 0)
    for c in ("navigateurs", "plateformes", "statuts", "chemins", "referents", "pays"):
        t[c].update(s.get(c, {}))
    # Union et non somme : un visiteur qui passe sur deux origines est une personne, pas deux.
    t["ips"].update(s.get("ips", ()))
    t["ips_debordees"] |= bool(s.get("ips_debordees", False))
    t["ips_lan"].update(s.get("ips_lan", ()))
    t["vu"].update(s.get("vu", ()))
    t["vu_lan"].update(s.get("vu_lan", ()))
    if plafond_ip is not None:
        for c in ("ips", "ips_lan", "vu", "vu_lan"):
            if len(t[c]) > plafond_ip:
                t[c] = set(sorted(t[c])[:plafond_ip])
                if c == "ips":
                    t["ips_debordees"] = True


def _vierge() -> dict:
    return {
        "visites": 0, "requetes": 0, "octets": 0,
        "ips": set(), "ips_debordees": False, "ips_lan": set(),
        # #4642 — empreintes des sources HUMAINES (robots exclus), publiques et locales.
        "vu": set(), "vu_lan": set(),
        "navigateurs": Counter(), "plateformes": Counter(),
        "statuts": Counter(), "chemins": Counter(), "referents": Counter(),
        "sondes": 0, "erreurs": 0, "robots": 0,
        # #1059 ② — visites de page SANS référent valide (accès direct) : le
        # complément des `referents`, pour calculer la part de trafic direct.
        "sans_ref": 0,
        "pays": Counter(),  # #geoip — visites par pays
    }


def _referents_synthese(referents: Counter, sans_ref: int, visites: int,
                        top_n: Optional[int] = None) -> dict:
    """① Référents regroupés (top des domaines référents) + ② part d'accès DIRECT.

    `directs_pct` = visites sans référent / total des visites — sur un domaine ou
    sur une famille regroupée (l'appelant passe des compteurs déjà fusionnés).
    """
    top = [{"hote": h, "n": n} for h, n in referents.most_common(top_n)]
    directs_pct = round(100.0 * sans_ref / visites, 1) if visites else 0.0
    return {"top": top, "directs_pct": directs_pct}


def _compter(s: dict, m: re.Match) -> None:
    """Impute une ligne deja reconnue dans le seau `s`."""
    g = m.groupdict()
    ua, chemin = g["ua"], g["chemin"]
    statut = int(g["statut"])

    s["requetes"] += 1
    if g["octets"].isdigit():
        s["octets"] += int(g["octets"])
    s["statuts"][f"{statut // 100}xx"] += 1

    # #1176 : seuls les visiteurs PUBLICS comptent. 127.0.0.1 (sondes/boucle
    # locale) et les IP privees internes (board, bridge LXC, aggregateur) ne
    # sont pas des visiteurs — les compter gonflait « visiteurs unique ».
    if _publique(g["ip"]):
        if len(s["ips"]) < PLAFOND_IP:
            s["ips"].add(g["ip"])
        else:
            s["ips_debordees"] = True
    elif _lan(g["ip"]) and len(s["ips_lan"]) < PLAFOND_IP:
        s["ips_lan"].add(g["ip"])

    nav, humain = navigateur(ua)
    s["navigateurs"][nav] += 1
    if humain:
        if _publique(g["ip"]):
            if len(s["vu"]) < PLAFOND_IP:
                s["vu"].add(empreinte(g["ip"]))
        elif _lan(g["ip"]) and len(s["vu_lan"]) < PLAFOND_IP:
            s["vu_lan"].add(empreinte(g["ip"]))
    if not humain:
        s["robots"] += 1
    else:
        s["plateformes"][_classe(ua, PLATEFORMES)] += 1

    if statut >= 400:
        s["erreurs"] += 1
    if SONDES.search(chemin):
        s["sondes"] += 1

    # Une « visite » = une vraie page, pas ses accessoires.
    if not ACCESSOIRE.search(chemin):
        s["visites"] += 1
        s["chemins"][chemin[:120]] += 1
        cc = _pays(g["ip"])  # #geoip — pays de cette visite
        if cc:
            s["pays"][cc] += 1
        ref = g["ref"]
        if ref and ref != "-" and "://" in ref:
            s["referents"][ref.split("://", 1)[1].split("/", 1)[0][:80]] += 1
        else:
            s["sans_ref"] += 1  # #1059 ② — page sans référent = accès direct


class VhostStatsAggregator:
    """Compte par vhost et par jour, en relisant le moins possible."""

    def __init__(self, cfg: Optional[dict] = None):
        cfg = cfg or {}
        self.intervalle = int(cfg.get("interval", 120))
        self.actif = bool(cfg.get("enabled", True))
        self.max_chemins = int(cfg.get("top_paths", 10))
        self.retention = int(cfg.get("retention_days", RETENTION))
        # inode+offset par fichier, pour ne relire que la queue
        self._suivi: dict[str, tuple[int, int]] = {}
        # jour -> vhost -> compteurs
        self._jours: dict[str, dict[str, dict]] = defaultdict(
            lambda: defaultdict(_vierge))
        # vhost -> total des jours DEJA purges (+ date de premiere visite)
        self._cumul: dict[str, dict] = {}
        self._maj: Optional[str] = None
        # DOUBLE TAMPON RÉEL (#3011, après #2993). `current()` fusionne et trie toute la
        # fenêtre (7-8 s sur gk2, 100 000 entrées) : jamais sur le chemin de la requête.
        # `_vues` est le tampon ACTIF : des instantanés complets, servis tels quels. La
        # collecte rebâtit les vues demandées récemment dans un tampon neuf puis bascule
        # d'un coup ; une vue jamais demandée se fabrique une fois (file unique, `_calcul`)
        # puis vit dans le tampon. Plus de TTL : la vue ne change qu'avec les données.
        # `_verrou` : la collecte modifiait `_jours` EN PLACE pendant qu'une requête le
        # parcourait (« dictionary changed size during iteration » → 500 → page vide).
        self._vues: dict[tuple[str, bool], dict] = {}
        self._demandees: dict[tuple[str, bool], float] = {}
        self._verrou = threading.RLock()
        self._calcul = threading.Lock()
        self._charger()

    # ── lecture incrementale ─────────────────────────────────────────────
    def _seau(self, jour: str, hote: str) -> dict:
        """Le seau du site `hote` ce jour-la (origines Surf regroupees, plafond de seaux par jour, #3217)."""
        seaux = self._jours[jour]
        cle = cle_seau(hote)
        if cle not in seaux and len(seaux) >= PLAFOND_SEAUX_JOUR:
            cle = AUTRES
        return seaux[cle]

    def _journaux(self) -> list[Path]:
        return sorted(REP_LOGS.glob(f"*{SUFFIXE}")) if REP_LOGS.is_dir() else []

    def _queue(self, f: Path, budget: int) -> list[str]:
        """Rend les lignes ajoutees depuis le dernier passage, dans le budget."""
        try:
            st = f.stat()
        except OSError:
            return []
        cle = str(f)
        connu = cle in self._suivi
        inode, offset = self._suivi.get(cle, (0, 0))
        # Rotation : l'inode change, ou le fichier a retreci sous notre marque.
        if st.st_ino != inode or st.st_size < offset:
            offset = 0
            connu = False
        if not connu:
            # Premiere rencontre : on se pose pres de la fin. Remonter au debut
            # d'un journal de 22 Mo bloquait la boucle plusieurs minutes.
            offset = max(0, st.st_size - AMORCE)
        if st.st_size <= offset or budget <= 0:
            return []
        # Lecture en binaire, et non en texte : le `tell()` d'un fichier texte
        # rend un jeton opaque, pas une position en octets. Reculer dessus pour
        # laisser une ligne partielle donnait une marque fausse, et la ligne
        # n'etait jamais recomptee une fois completee.
        try:
            with f.open("rb") as fh:
                fh.seek(offset)
                donnees = fh.read(budget)
        except OSError:
            return []
        fin = offset + len(donnees)
        if not connu and donnees:
            # On est tombe au milieu d'une ligne : on jette ce debut tronque
            # plutot que de compter une requete a moitie lue.
            saut = donnees.find(b"\n")
            if saut >= 0 and offset > 0:
                fin_debut = saut + 1
                offset += fin_debut
                donnees = donnees[fin_debut:]
        # Une derniere ligne encore en cours d'ecriture serait tronquee : on la
        # laisse pour le prochain tour plutot que de la compter a moitie.
        if donnees and not donnees.endswith(b"\n"):
            coupe = donnees.rfind(b"\n")
            fin -= len(donnees) - (coupe + 1)
            donnees = donnees[:coupe + 1]
        self._suivi[cle] = (st.st_ino, fin)
        return [l.decode("utf-8", "replace") for l in donnees.splitlines()]

    def _reste_tourne(self, f: Path, budget: int) -> list[str]:
        """Fin du journal tourne `<f>.1` lue depuis notre marque (#4529).

        Appele AVANT `_queue` : si le fichier courant a change d'inode et que
        `.1` porte l'ancien, les lignes ecrites entre notre dernier passage et
        la rotation y sont encore ; sans cela elles seraient perdues.
        """
        cle = str(f)
        if cle not in self._suivi or budget <= 0:
            return []
        inode, offset = self._suivi[cle]
        try:
            if f.stat().st_ino == inode:
                return []
        except OSError:
            pass
        tourne = f.with_name(f.name + ".1")
        try:
            st = tourne.stat()
            if st.st_ino != inode or st.st_size <= offset:
                return []
            with tourne.open("rb") as fh:
                fh.seek(offset)
                donnees = fh.read(budget)
        except OSError:
            return []
        coupe = donnees.rfind(b"\n")
        donnees = donnees[:coupe + 1] if coupe >= 0 else b""
        return [l.decode("utf-8", "replace") for l in donnees.splitlines()]

    def _compter_par_hote(self, lignes: list[str]) -> None:
        """Compte des lignes « hote + combined » (secubox-hosts.log, direct-access.log)."""
        for ligne in lignes:
            m = LIGNE_HOTE.match(ligne)
            if not m:
                continue
            jour = _jour_de(m.group("date"))
            if jour:
                hote = m.group("hote").split(":")[0].lower()
                if not _hote_reel(hote):
                    continue        # la box qui se parle : pas une visite
                _compter(self._seau(jour, hote), m)

    def collecter(self) -> None:
        if not self.actif:
            return
        with self._verrou:
            self._collecter_sous_verrou()
        self._persister()
        self._rebatir_vues()

    def _collecter_sous_verrou(self) -> None:
        budget = PLAFOND_CYCLE

        if JOURNAL_HOTES.exists():
            # Source unique : chaque ligne porte son domaine. On ne lit PAS en
            # plus les journaux par site, sans quoi tout serait compte deux
            # fois — une fois sous le domaine, une fois sous le nom du site.
            lignes = self._queue(JOURNAL_HOTES, budget)
            budget -= sum(len(l) for l in lignes)
            self._compter_par_hote(lignes)
        else:
            for f in self._journaux():
                if budget <= 0:
                    break       # le reste attend le prochain passage
                vhost = f.name[:-len(SUFFIXE)]
                if not _hote_reel(vhost):
                    continue            # `localhost_access.log` & co.
                lignes = self._queue(f, budget)
                budget -= sum(len(l) for l in lignes)
                for ligne in lignes:
                    m = LIGNE.match(ligne)
                    if not m:
                        continue
                    jour = _jour_de(m.group("date"))
                    if jour:
                        _compter(self._seau(jour, vhost), m)
        # #4529 : vhosts servis par sbxwaf sans nginx (DMZ), toujours lus en plus.
        if budget > 0 and (JOURNAL_DIRECT.exists() or str(JOURNAL_DIRECT) in self._suivi):
            lignes = self._reste_tourne(JOURNAL_DIRECT, budget)
            budget -= sum(len(l) for l in lignes)
            lignes += self._queue(JOURNAL_DIRECT, budget)
            self._compter_par_hote(lignes)
        self._tailler()
        self._elaguer()
        self._maj = datetime.now().astimezone().isoformat()

    # ── relecture complete d'un seul vhost ───────────────────────────────
    @staticmethod
    def _rotations(courant: Path) -> Iterable[Path]:
        """Un journal et ses rotations (`.1`, `.2.gz`…)."""
        base = courant.name
        rep = courant.parent
        if not rep.is_dir():
            return
        for f in sorted(rep.glob(f"{base}*")):
            if f.name == base or re.fullmatch(rf"{re.escape(base)}\.\d+(\.gz)?", f.name):
                yield f

    def _archives(self, vhost: str) -> Iterable[Path]:
        """Le journal courant et ses rotations, gzip compris."""
        base = JOURNAL_HOTES.name if JOURNAL_HOTES.exists() else f"{vhost}{SUFFIXE}"
        yield from self._rotations(REP_LOGS / base)

    def rafraichir(self, vhost: str) -> dict:
        """Rebatit l'historique d'un vhost depuis ses journaux, tout compris.

        Couteux par construction : reserve a une demande explicite depuis la
        page de detail, jamais appele par la boucle de fond.
        """
        if not re.fullmatch(r"[A-Za-z0-9._-]+", vhost):
            raise ValueError("nom de vhost invalide")
        par_hote = JOURNAL_HOTES.exists()
        # (fichier, journal commun « hote + combined » ?) ; le journal direct de
        # sbxwaf (#4529) est toujours de ce format.
        sources = [(f, par_hote) for f in self._archives(vhost)]
        sources += [(f, True) for f in self._rotations(JOURNAL_DIRECT)]
        fichiers = [f for f, _ in sources]
        if not fichiers:
            raise FileNotFoundError(f"aucun journal pour {vhost}")

        limite = (date.today() - timedelta(days=self.retention - 1)).isoformat()
        cible = vhost.lower()
        neuf: dict[str, dict] = defaultdict(_vierge)
        lues = 0
        for f, commun in sources:
            motif = LIGNE_HOTE if commun else LIGNE
            ouvre = gzip.open if f.suffix == ".gz" else open
            try:
                with ouvre(f, "rt", errors="replace") as fh:
                    for ligne in fh:
                        # Le journal commun contient TOUS les domaines : on
                        # ecarte les autres avant l'expression reguliere, qui
                        # coute bien plus cher qu'une comparaison de prefixe.
                        if commun and not ligne.lower().startswith(cible + " "):
                            continue
                        m = motif.match(ligne)
                        if not m:
                            continue
                        jour = _jour_de(m.group("date"))
                        if jour and jour >= limite:
                            _compter(neuf[jour], m)
                            lues += 1
            except OSError:
                continue

        # Substitution seulement maintenant, et sous le verrou (#3011) : si la relecture
        # avait echoue en route, les anciens compteurs seraient restes intacts.
        with self._verrou:
            for jour in list(self._jours):
                self._jours[jour].pop(vhost, None)
            for jour, s in neuf.items():
                self._jours[jour][vhost] = s

            # Le journal courant a ete lu en entier : on recale la marque dessus,
            # sinon la boucle de fond recompterait toute la queue au tour suivant.
            courant = JOURNAL_HOTES if par_hote else REP_LOGS / f"{vhost}{SUFFIXE}"
            for c in (courant, JOURNAL_DIRECT):
                try:
                    st = c.stat()
                    self._suivi[str(c)] = (st.st_ino, st.st_size)
                except OSError:
                    pass

            self._maj = datetime.now().astimezone().isoformat()
        self._persister()
        self._rebatir_vues()
        return {"vhost": vhost, "fichiers": len(fichiers), "lignes": lues,
                "jours": sorted(neuf)}

    # ── restitution ──────────────────────────────────────────────────────
    def _fusion(self, jours: list[str]) -> dict[str, dict]:
        """Additionne les seaux d'une periode, vhost par vhost."""
        total: dict[str, dict] = defaultdict(_vierge)
        for j in jours:
            for vhost, s in self._jours.get(j, {}).items():
                # Union des IP : sur plusieurs jours c'est bien un nombre de
                # visiteurs distincts, pas une somme de journees.
                _ajouter(total[vhost], s)
        return total

    def _fenetre(self, periode: str) -> list[str]:
        n = PERIODES.get(periode, 1)
        aujourdhui = date.today()
        return [(aujourdhui - timedelta(days=i)).isoformat() for i in range(n)]

    def _rendre(self, vhost: str, s: dict) -> dict:
        return {
            "vhost": vhost,
            "visites": s["visites"],
            "requetes": s["requetes"],
            "visiteurs": len(s["ips"]),
            "visiteurs_minores": s["ips_debordees"],
            "visiteurs_lan": len(s["ips_lan"]),
            # #4642 — sources HUMAINES distinctes (robots exclus) ; locales (LAN, Freebox) à part.
            "visiteurs_uniques": len(s["vu"]),
            "visiteurs_locaux": len(s["vu_lan"]),
            "octets": s["octets"],
            "robots": s["robots"],
            "humains": s["requetes"] - s["robots"],
            "part_robots": round(100 * s["robots"] / s["requetes"], 1) if s["requetes"] else 0.0,
            "erreurs": s["erreurs"],
            "sondes": s["sondes"],
            "navigateurs": dict(s["navigateurs"].most_common()),
            "plateformes": dict(s["plateformes"].most_common()),
            "statuts": dict(sorted(s["statuts"].items())),
            "top_chemins": [{"chemin": c, "n": n}
                            for c, n in s["chemins"].most_common(self.max_chemins)],
            "top_referents": [{"hote": h, "n": n}
                              for h, n in s["referents"].most_common(self.max_chemins)],
            # #1059 ② — part d'accès direct (visites sans référent) sur ce
            # domaine ou cette famille regroupée.
            "directs_pct": round(100.0 * s["sans_ref"] / s["visites"], 1)
                           if s["visites"] else 0.0,
            # #geoip — repartition des visites par pays, avec drapeau emoji.
            "pays": [{"code": cc, "drapeau": _drapeau(cc), "n": n}
                     for cc, n in s["pays"].most_common(15)],
        }

    def _regrouper(self, brut: dict[str, dict]) -> dict[str, dict]:
        """Fond les vhosts d'une meme famille en une seule entree."""
        fam: dict[str, dict] = defaultdict(_vierge)
        membres: dict[str, list[str]] = defaultdict(list)
        for vhost, s in brut.items():
            f = famille(vhost)
            membres[f].append(vhost)
            # Union et non somme : un visiteur qui passe sur le .com et le .fr
            # est une personne, pas deux.
            _ajouter(fam[f], s)
        for f, s in fam.items():
            s["membres"] = sorted(membres[f])
        return fam

    def vue(self, periode: str = "jour", grouper: bool = False) -> dict:
        """La vue SERVIE : l'instantané complet du tampon actif, jamais un calcul sur la requête (#3011).

        Une vue jamais demandée se fabrique une seule fois (file unique : un troupeau de
        requêtes n'en lance qu'un calcul), puis la collecte la tient à jour tant qu'on la
        demande (`VUE_OUBLI`).
        """
        cle = (periode, grouper)
        self._demandees[cle] = time.monotonic()
        vue = self._vues.get(cle)
        if vue is not None:
            return vue
        with self._calcul:
            vue = self._vues.get(cle)
            if vue is None:
                vue = self.current(periode, grouper)
                self._vues[cle] = vue
        return vue

    def _rebatir_vues(self) -> None:
        """Après une collecte : refabrique chaque vue demandée dans un tampon NEUF, puis bascule.

        Pendant la fabrication, `vue()` sert toujours l'ancien instantané ; la bascule est
        une affectation, donc une requête voit l'ancien tampon ou le nouveau, jamais un
        mélange. Les vues de base restent toujours prêtes ; une vue oubliée depuis
        `VUE_OUBLI` n'est plus rebâtie (elle se refera à la prochaine demande).
        """
        limite = time.monotonic() - VUE_OUBLI
        cles = set(VUES_SOCLE) | {c for c, t in self._demandees.items() if t >= limite}
        for c in [c for c in self._demandees if c not in cles]:
            del self._demandees[c]
        nouvelles: dict[tuple[str, bool], dict] = {}
        for cle in sorted(cles):
            nouvelles[cle] = self.current(*cle)
        self._vues = nouvelles

    def current(self, periode: str = "jour", grouper: bool = False) -> dict:
        if not self.actif:
            return {"actif": False, "vhosts": [], "periode": periode}
        with self._verrou:
            return self._current_sous_verrou(periode, grouper)

    def _current_sous_verrou(self, periode: str, grouper: bool) -> dict:
        fenetre = self._fenetre(periode)
        brut = {v: s for v, s in self._fusion(fenetre).items() if s["requetes"]}
        source = self._regrouper(brut) if grouper else brut
        vhosts = []
        for nom, s in source.items():
            d = self._rendre(nom, s)
            if grouper:
                d["membres"] = s.get("membres", [nom])
            vhosts.append(d)
        vhosts.sort(key=lambda x: x["visites"], reverse=True)
        nav, plat = Counter(), Counter()
        for v in vhosts:
            nav.update(v["navigateurs"])
            plat.update(v["plateformes"])
        # #1059 ①② — référents et accès directs remontés au total, depuis les
        # seaux bruts (les vues rendues n'ont que le top tronqué). `source` est
        # déjà regroupé par famille quand grouper=True.
        refs_tot, sans_ref_tot = Counter(), 0
        for s in source.values():
            refs_tot.update(s["referents"])
            sans_ref_tot += s["sans_ref"]
        synth_refs = _referents_synthese(
            refs_tot, sans_ref_tot,
            sum(v["visites"] for v in vhosts), self.max_chemins)
        # Courbe d'ensemble : tous vhosts confondus, du plus ancien au plus
        # recent. Sans elle l'histogramme de la vue liste resterait vide, et il
        # aurait fallu un appel par vhost pour la reconstituer cote navigateur.
        serie = []
        for j in reversed(fenetre):
            seaux = self._jours.get(j, {}).values()
            serie.append({
                "jour": j,
                "visites": sum(s["visites"] for s in seaux),
                "requetes": sum(s["requetes"] for s in seaux),
                "sondes": sum(s["sondes"] for s in seaux),
                "erreurs": sum(s["erreurs"] for s in seaux),
            })
        return {
            "actif": True,
            "periode": periode,
            "groupe": grouper,
            "serie": serie,
            "du": fenetre[-1], "au": fenetre[0],
            "maj": self._maj,
            "total": {
                "vhosts": len(vhosts),
                "domaines": len(brut),
                "visites": sum(v["visites"] for v in vhosts),
                "requetes": sum(v["requetes"] for v in vhosts),
                # Somme des visiteurs par vhost : une meme IP vue sur deux
                # vhosts compte deux fois. C'est voulu — dedoublonner a
                # l'echelle de la boite demanderait de garder toutes les IP.
                "visiteurs": sum(v["visiteurs"] for v in vhosts),
                "visiteurs_lan": sum(v["visiteurs_lan"] for v in vhosts),
                "sondes": sum(v["sondes"] for v in vhosts),
                "erreurs": sum(v["erreurs"] for v in vhosts),
                "top_referents": synth_refs["top"],
                "directs_pct": synth_refs["directs_pct"],
                "navigateurs": dict(nav.most_common()),
                "plateformes": dict(plat.most_common()),
            },
            "vhosts": vhosts,
        }

    def detail(self, vhost: str, periode: str = "semaine") -> dict:
        """Un vhost — ou une FAMILLE — avec sa courbe jour par jour.

        Le nom demande peut etre celui d'une famille (« anibal-amiot ») et non
        d'un domaine. Ouvrir alors le detail d'un seul de ses membres ne
        montrerait qu'une fraction du trafic : on additionne donc tous les
        domaines de la famille, exactement comme la vue d'ensemble le fait.
        """
        with self._verrou:
            return self._detail_sous_verrou(vhost, periode)

    def _detail_sous_verrou(self, vhost: str, periode: str) -> dict:
        fenetre = self._fenetre(periode)
        brut = self._fusion(fenetre)

        membres = [vhost] if vhost in brut else sorted(
            v for v in brut if famille(v) == vhost)
        if not membres:
            raise KeyError(vhost)

        if len(membres) == 1 and membres[0] == vhost:
            fondu = brut[vhost]
        else:
            fondu = self._regrouper({m: brut[m] for m in membres})[vhost]

        serie = []
        for j in reversed(fenetre):          # du plus ancien au plus recent
            seaux = [self._jours.get(j, {}).get(m) for m in membres]
            seaux = [s for s in seaux if s]
            ips: set = set()
            for s in seaux:
                ips |= s["ips"]
            serie.append({
                "jour": j,
                "visites": sum(s["visites"] for s in seaux),
                "visiteurs": len(ips),
                "requetes": sum(s["requetes"] for s in seaux),
                "sondes": sum(s["sondes"] for s in seaux),
                "erreurs": sum(s["erreurs"] for s in seaux),
            })
        d = self._rendre(vhost, fondu)
        # #1190 — le cumul DEPUIS LA PREMIERE VISITE et la geographie complete.
        # `base` = ce qui precede la fenetre detaillee : le graphique doit
        # partir de l'acquis, sinon il repart de zero tous les trente jours et
        # ne dit plus « depuis la premiere visite » mais « depuis un mois ».
        c = self.cumul_de(vhost)
        vus = sum(x["visites"] for x in serie)
        d.update({"periode": periode, "serie": serie, "maj": self._maj,
                  "membres": membres,
                  "cumul": {"depuis": c["depuis"], "visites": c["visites"],
                            "requetes": c["requetes"],
                            "base": max(0, c["visites"] - vus)},
                  "pays_cumul": c["pays"]})
        return d

    def vhosts_connus(self) -> list[str]:
        if JOURNAL_HOTES.exists():
            # Les domaines reellement vus, et non les noms de fichiers : c'est
            # tout l'interet du journal commun.
            with self._verrou:
                return sorted({h for vh in self._jours.values() for h in vh})
        noms = {f.name[:-len(SUFFIXE)] for f in self._journaux()}
        if JOURNAL_DIRECT.exists():
            # #4529 : les domaines DMZ n'ont pas de fichier nginx a leur nom.
            with self._verrou:
                noms |= {h for vh in self._jours.values() for h in vh}
        return sorted(noms)

    # ── persistance ──────────────────────────────────────────────────────
    def _tailler(self) -> None:
        """Borne les compteurs a longue traine.

        Un scanner demande des milliers de chemins tous differents : sans
        taille, `chemins` enfle indefiniment, la serialisation grossit et
        `most_common()` se met a couter cher a CHAQUE requete — sur la boucle,
        donc pour tous les modules du groupe. On ne garde que ce qu'on affiche.
        """
        for vhosts in self._jours.values():
            for s in vhosts.values():
                for cle, garde in (("chemins", 400), ("referents", 200)):
                    if len(s[cle]) > garde * 4:
                        s[cle] = Counter(dict(s[cle].most_common(garde)))

    def _elaguer(self) -> None:
        """Retire les jours hors retention — APRES les avoir versés au cumul.

        « Depuis la premiere visite » ne peut pas se lire dans `self._jours` :
        la retention n'en garde que 30. Chaque jour qui sort de la fenetre est
        donc verse dans un total permanent, une fois et une seule — c'est le
        seul endroit ou un jour disparait, donc le seul ou le total peut se
        perdre. La date de premiere visite est retenue au passage : sans elle,
        « depuis » ne veut rien dire.
        """
        limite = (date.today() - timedelta(days=self.retention - 1)).isoformat()
        for j in sorted(j for j in self._jours if j < limite):
            for v, s in self._jours[j].items():
                c = self._cumul.setdefault(
                    v, {"depuis": j, "visites": 0, "requetes": 0, "pays": Counter()})
                if j < c["depuis"]:
                    c["depuis"] = j
                c["visites"] += s["visites"]
                c["requetes"] += s["requetes"]
                c["pays"].update(s["pays"])
            del self._jours[j]

    def cumul_de(self, vhost: str) -> dict:
        """Total depuis la premiere visite : le permanent plus la fenetre."""
        with self._verrou:
            c = self._cumul.get(vhost)
            base = dict(c or {"depuis": "", "visites": 0, "requetes": 0})
            pays = Counter((c or {}).get("pays", {}))
            visites, requetes = base["visites"], base["requetes"]
            depuis = base["depuis"]
            for j in sorted(self._jours):
                s = self._jours[j].get(vhost)
                if not s:
                    continue
                if not depuis or j < depuis:
                    depuis = j
                visites += s["visites"]
                requetes += s["requetes"]
                pays.update(s["pays"])
        return {"depuis": depuis, "visites": visites, "requetes": requetes,
                "pays": dict(pays.most_common(20))}

    def _serialiser(self) -> dict:
        return {
            "version": 2,
            "suivi": {k: list(v) for k, v in self._suivi.items()},
            "cumul": {v: {"depuis": c["depuis"], "visites": c["visites"],
                          "requetes": c["requetes"], "pays": dict(c["pays"])}
                      for v, c in self._cumul.items()},
            "jours": {
                j: {v: {**{c: s[c] for c in ("visites", "requetes", "octets",
                                             "sondes", "erreurs", "robots", "sans_ref")},
                        "ips": sorted(s["ips"]),
                        "ips_debordees": s["ips_debordees"],
                        "ips_lan": sorted(s["ips_lan"]),
                        "vu": sorted(s["vu"]),
                        "vu_lan": sorted(s["vu_lan"]),
                        # `pays` A ETE OUBLIE ICI pendant que _charger le
                        # relisait : la repartition geographique repartait donc
                        # de zero a CHAQUE redemarrage, et sur ce nœud 0 des
                        # 1577 entrees en cache en portait (#1190).
                        **{c: dict(s[c]) for c in ("navigateurs", "plateformes",
                                                   "statuts", "chemins",
                                                   "referents", "pays")}}
                    for v, s in vhosts.items()}
                for j, vhosts in self._jours.items()},
        }

    def resume_jours(self) -> dict:
        """Résumé LÉGER par jour et par site, sans adresse (#3970) : ce que lisent le rapport de pilotage et le relevé quotidien,
        qui ne peuvent pas relire le cache complet (60 Mo sur gk2). `depuis` exclut le plus vieux jour de la fenêtre, qui peut
        n'avoir été lu qu'en partie ; un jour absent entre `depuis` et `maj` est un 0 réel."""
        with self._verrou:
            jours = {j: {v: {**{c: s[c] for c in ("requetes", "visites", "robots", "sondes", "erreurs")},
                             "visiteurs": len(s["vu"]), "visiteurs_locaux": len(s["vu_lan"])} for v, s in vh.items()}
                     for j, vh in self._jours.items()}
            maj = self._maj
        cles = sorted(jours)
        depuis = (date.fromisoformat(cles[0]) + timedelta(days=1)).isoformat() if cles else None
        return {"version": 1, "depuis": depuis, "maj": maj, "jours": jours}

    def _persister(self) -> None:
        # La sérialisation lit `_jours` : sous le verrou. L'écriture (60 Mo sur gk2) se fait
        # dehors, pour ne pas retenir les lectures pendant ce temps.
        with self._verrou:
            contenu = json.dumps(self._serialiser())
        try:
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            tmp = CACHE.with_suffix(".tmp")
            tmp.write_text(contenu)
            os.replace(tmp, CACHE)      # remplacement atomique
        except OSError:
            pass
        # #3970 : le résumé léger, à côté du cache complet, remplacé de la même façon.
        try:
            leger = CACHE.with_name(RESUME_JOURS)
            tmp = leger.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.resume_jours(), separators=(",", ":")))
            os.replace(tmp, leger)
        except OSError:
            pass

    def _charger(self) -> None:
        """Reprend le suivi apres redemarrage, sans relire tout l'historique."""
        try:
            d = json.loads(CACHE.read_text())
        except (OSError, ValueError):
            return
        if d.get("version") != 2:
            return          # ancien format : on repart proprement
        self._suivi = {k: tuple(v) for k, v in d.get("suivi", {}).items()}
        for v, c in d.get("cumul", {}).items():
            if not _hote_reel(v):
                continue
            # #3217 : les origines Surf du cache existant se fondent dans « surf.<box> ».
            t = self._cumul.setdefault(cle_seau(v), {"depuis": "", "visites": 0, "requetes": 0, "pays": Counter()})
            depuis = c.get("depuis", "")
            if depuis and (not t["depuis"] or depuis < t["depuis"]):
                t["depuis"] = depuis
            t["visites"] += c.get("visites", 0)
            t["requetes"] += c.get("requetes", 0)
            t["pays"].update(c.get("pays", {}))
        for j, vhosts in d.get("jours", {}).items():
            for v, s in vhosts.items():
                # #1191 — filtrer AUSSI au rechargement : le cache d'avant ce
                # correctif contient deja des hotes fantomes (sur ce nœud :
                # 127.0.0.1, l'IP LAN, l'IP publique, `_`…). Sans ce tri ils
                # survivraient a la collecte assainie, et il faudrait purger le
                # cache a la main pour que les chiffres redeviennent justes.
                if not _hote_reel(v):
                    continue
                seau = _vierge()
                for c in ("visites", "requetes", "octets", "sondes", "erreurs", "robots", "sans_ref"):
                    seau[c] = s.get(c, 0)
                seau["ips"] = set(s.get("ips", []))
                seau["ips_debordees"] = s.get("ips_debordees", False)
                seau["ips_lan"] = set(s.get("ips_lan", []))
                seau["vu"] = set(s.get("vu", []))
                seau["vu_lan"] = set(s.get("vu_lan", []))
                for c in ("navigateurs", "plateformes", "statuts", "chemins", "referents", "pays"):
                    seau[c] = Counter(s.get(c, {}))
                # #3217 : fusion des origines Surf et plafond de seaux, comme a la collecte.
                _ajouter(self._seau(j, v), seau, plafond_ip=PLAFOND_IP)
        self._elaguer()

    async def run_forever(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.collecter)
            except Exception:
                pass
            await asyncio.sleep(self.intervalle)
