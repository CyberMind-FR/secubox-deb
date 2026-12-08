# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Pièges DNS de dns-guard (#4591) : les serveurs de commande connus d'un robot répondent l'adresse LAN de la box, où un
enregistreur note chaque essai.

Trois acteurs partagent ce module (BIBLIOTHÈQUE STANDARD SEULEMENT, aucun effet de bord à l'import) :
  - l'API (compte `secubox`) lit et écrit /etc/secubox/dns-pieges.toml en double tampon, et lit ce que l'enregistreur a noté ;
  - `secubox-dns-pieges` (root, déclenché par fichier) relit le TOML comme une entrée NON FIABLE, détecte l'adresse LAN,
    pose le drop-in Unbound (`secubox_unbound.poser_vue` : unbound-checkconf, fast_reload, retour arrière) et la table nft ;
  - `secubox-dns-pieges-enregistreur` (compte dédié) écoute l'adresse du piège sur les ports déclarés et suit le journal
    d'Unbound (`log-local-actions`) pour les requêtes des noms piégés.

Rien n'est jamais répondu au robot : la connexion est acceptée, au plus `octets_max` octets sont lus en `delai_s` secondes,
puis elle est fermée. On garde l'empreinte (sha256) et les premiers octets en hexadécimal, bornés ; jamais la charge entière.
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

CONFIG = Path(os.environ.get("SECUBOX_DNS_PIEGES_TOML", "/etc/secubox/dns-pieges.toml"))
RACINE = Path(os.environ.get("SECUBOX_DNS_PIEGES_RACINE", "/var/lib/secubox-dns-pieges"))
ETAT = RACINE / "etat.json"                       # écrit par le ctl root : la seule source de vérité de l'enregistreur
JOURNAL = RACINE / "journal"                      # au compte de l'enregistreur (StateDirectory), groupe lu par l'API
EVENEMENTS = JOURNAL / "evenements.jsonl"
APPAREILS = JOURNAL / "appareils.json"
CONF_UNBOUND = Path("/etc/unbound/unbound.conf.d/91-secubox-pieges.conf")   # AVANT le 92 et les sources (première lue gagne)
NFT = Path("/etc/nftables.d/zz-secubox-pieges-dns.nft")
TABLE_NFT = "secubox_pieges_dns"
AUDIT = Path(os.environ.get("SECUBOX_DNS_PIEGES_AUDIT", "/var/log/secubox/audit.log"))

MAX_CONFIG = 64 * 1024
MAX_PIEGES = 64
MAX_PORTS = 8
MAX_TEXTE = 200
TTL = 60
REGLAGES_DEFAUT = {"ipv6": True, "octets_max": 4096, "delai_s": 5, "hex_max": 64}
BORNES = {"octets_max": (64, 65536), "delai_s": (1, 30), "hex_max": (0, 256)}
# Journal : rotation par taille, deux anciens fichiers ; agrégat par appareil plafonné.
EVENEMENTS_MAX = 4 * 1024 * 1024
EVENEMENTS_GARDES = 2
APPAREILS_MAX = 512
AUDIT_INTERVALLE_S = 3600                         # une ligne d'audit par (appareil, nom ou port, geste) et par heure
# Ports que la box sert elle-même ou que d'autres protections tiennent : un piège ne les prend jamais (sa table nft
# jetterait le trafic public de ces ports vers l'adresse de la box, qui est AUSSI la cible DMZ de la box opérateur sur gk2).
PORTS_RESERVES = frozenset({
    20, 21, 22, 25, 53, 67, 68, 69, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995,     # services et courrier
    23, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017,                                  # leurres d'authwatch (#3728)
    3483, 5353, 8085, 8798, 8799, 8888, 9000, 9043, 9080, 9443,                           # box, maillage, WAF, admin
    51820, 51821, 51822, 51825,                                                           # WireGuard
})
# Noms jamais piégés : ceux de la box et du réseau local (un piège sur un parent les détournerait tous).
NOMS_PROTEGES = ("secubox.in", "cybermind.fr", "localhost", "local", "lan", "home.arpa", "arpa", "in-addr.arpa", "ip6.arpa")
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAINE_RE = re.compile(rf"^(?:{_LABEL}\.)+[a-z][a-z0-9-]{{1,62}}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
PRIVES4 = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ULA = ipaddress.ip_network("fc00::/7")
LIEN6 = ipaddress.ip_network("fe80::/10")
# Interfaces qui ne sont PAS le LAN (même règle que secubox_core.reseau.lan_ip, recopiée : ce module ne tire pas secubox_core).
IFACES_HORS_LAN = ("lo", "veth", "docker", "lxcbr", "br-lxc", "wg", "tun", "tap", "virbr", "eye-br")

ENTETE_TOML = """# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
#
# Pièges DNS de secubox-dns-guard (#4591) : chaque domaine (et ses sous-domaines) répond l'adresse LAN de la box ; un
# enregistreur note chaque requête et chaque connexion sur les ports déclarés. Écrit par l'API (double tampon, audit) :
# préférer la page DNS Guard. Les ports réservés de la box sont refusés.
"""


class ErreurPiege(ValueError):
    """Configuration de pièges refusée ; le message est sûr à rendre à l'administrateur."""


# ── validation ──────────────────────────────────────────────────────────────────────────────────────────────────────

def normaliser_domaine(brut: object) -> str:
    if not isinstance(brut, str):
        raise ErreurPiege("domaine : texte attendu")
    d = brut.strip().lower().rstrip(".")
    if not d or len(d) > 253 or not DOMAINE_RE.fullmatch(d):
        raise ErreurPiege("domaine invalide")
    for p in NOMS_PROTEGES:
        if d == p or d.endswith("." + p) or p.endswith("." + d):
            raise ErreurPiege(f"domaine protégé : {p} et ses noms ne sont jamais piégés")
    return d


def _ports(brut: object) -> List[int]:
    if not isinstance(brut, list) or not 1 <= len(brut) <= MAX_PORTS:
        raise ErreurPiege(f"ports : liste de 1 à {MAX_PORTS} ports attendue")
    out = set()
    for p in brut:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise ErreurPiege("port invalide (1 à 65535)")
        if p in PORTS_RESERVES:
            raise ErreurPiege(f"port {p} réservé à la box")
        out.add(p)
    return sorted(out)


def _texte(brut: object, champ: str) -> str:
    if brut is None:
        return ""
    if not isinstance(brut, str) or len(brut) > MAX_TEXTE or _CONTROLE.search(brut):
        raise ErreurPiege(f"{champ} : texte d'au plus {MAX_TEXTE} caractères, sans caractère de contrôle")
    return brut.strip()


def valider_piege(brut: object) -> dict:
    if not isinstance(brut, dict):
        raise ErreurPiege("piège : table attendue")
    inconnus = set(brut) - {"domaine", "ports", "source", "raison", "ajoute"}
    if inconnus:
        raise ErreurPiege("piège : clé inconnue")
    ajoute = _texte(brut.get("ajoute"), "ajoute")
    if ajoute and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", ajoute):
        raise ErreurPiege("ajoute : date RFC 3339 UTC attendue")
    return {"domaine": normaliser_domaine(brut.get("domaine")), "ports": _ports(brut.get("ports")),
            "source": _texte(brut.get("source"), "source"), "raison": _texte(brut.get("raison"), "raison"), "ajoute": ajoute}


def valider(brut: object) -> dict:
    """Configuration complète, normalisée : {"reglages": {...}, "pieges": [triés par domaine]}. Lève ErreurPiege."""
    if not isinstance(brut, dict) or set(brut) - {"reglages", "piege"}:
        raise ErreurPiege("configuration : seules les tables [reglages] et [[piege]] sont admises")
    r = dict(REGLAGES_DEFAUT)
    rb = brut.get("reglages", {})
    if not isinstance(rb, dict) or set(rb) - set(REGLAGES_DEFAUT):
        raise ErreurPiege("reglages : clé inconnue")
    if "ipv6" in rb:
        if not isinstance(rb["ipv6"], bool):
            raise ErreurPiege("reglages.ipv6 : booléen attendu")
        r["ipv6"] = rb["ipv6"]
    for k, (lo, hi) in BORNES.items():
        if k in rb:
            v = rb[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ErreurPiege(f"reglages.{k} : entier de {lo} à {hi}")
            r[k] = v
    pb = brut.get("piege", [])
    if not isinstance(pb, list) or len(pb) > MAX_PIEGES:
        raise ErreurPiege(f"au plus {MAX_PIEGES} pièges")
    pieges = [valider_piege(p) for p in pb]
    noms = [p["domaine"] for p in pieges]
    if len(set(noms)) != len(noms):
        raise ErreurPiege("domaine en double")
    for a in noms:                         # un piège sous un autre piège : la zone parente le couvre déjà
        for b in noms:
            if a != b and a.endswith("." + b):
                raise ErreurPiege(f"{a} est déjà couvert par le piège {b}")
    return {"reglages": r, "pieges": sorted(pieges, key=lambda p: p["domaine"])}


def lire_config(chemin: Optional[Path] = None) -> dict:
    """Lit et valide le TOML par descripteur, sans suivre de lien, plafonné. Absent : aucune entrée (réglages par défaut).
    Pour root, ce fichier appartient au compte `secubox` : c'est une entrée non fiable, revalidée entièrement."""
    chemin = Path(chemin or CONFIG)
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return valider({})
    except OSError as e:
        raise ErreurPiege(f"configuration illisible ({e.strerror or e})") from e
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ErreurPiege("configuration : fichier ordinaire attendu")
        donnees = f.read(MAX_CONFIG + 1)
    if len(donnees) > MAX_CONFIG:
        raise ErreurPiege("configuration trop grande")
    try:
        return valider(tomllib.loads(donnees.decode("utf-8")))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ErreurPiege("configuration : TOML invalide") from e


def _chaine(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)        # une chaîne JSON est une chaîne de base TOML valide (\" \\ \n \uXXXX)


def rendre_toml(cfg: dict) -> str:
    cfg = valider({"reglages": cfg.get("reglages", {}), "piege": cfg.get("pieges", [])})
    r = cfg["reglages"]
    out = [ENTETE_TOML, "[reglages]", f"ipv6 = {'true' if r['ipv6'] else 'false'}"]
    out += [f"{k} = {r[k]}" for k in ("octets_max", "delai_s", "hex_max")]
    for p in cfg["pieges"]:
        out += ["", "[[piege]]", f"domaine = {_chaine(p['domaine'])}", "ports = [" + ", ".join(map(str, p["ports"])) + "]",
                f"source = {_chaine(p['source'])}", f"raison = {_chaine(p['raison'])}"]
        if p["ajoute"]:
            out.append(f"ajoute = {_chaine(p['ajoute'])}")
    return "\n".join(out) + "\n"


# ── adresses de la box ──────────────────────────────────────────────────────────────────────────────────────────────

def choisir_adresses(interfaces: list, source_defaut: Optional[str], ipv6: bool = True) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """(ip4, ip6, préfixe6) du piège, d'après `ip -j addr`. IPv4 : 192.168.255.x d'une interface réelle (mode routeur), puis
    la source de la route par défaut, puis toute adresse privée réelle ; jamais une adresse publique. IPv6 : une ULA
    (fc00::/7) de la MÊME interface, jamais une adresse globale (publique) ; sinon aucune (réponse AAAA vide)."""
    v4: List[Tuple[str, str]] = []
    for itf in interfaces or []:
        nom = str(itf.get("ifname", ""))
        if nom.startswith(IFACES_HORS_LAN):
            continue
        for a in itf.get("addr_info", []) or []:
            if a.get("family") == "inet" and a.get("local"):
                with contextlib.suppress(ValueError):
                    ip = ipaddress.ip_address(a["local"])
                    if any(ip in n for n in PRIVES4):
                        v4.append((nom, str(ip)))
    choix = next((x for x in v4 if x[1].startswith("192.168.255.")), None) \
        or next((x for x in v4 if x[1] == source_defaut), None) or (v4[0] if v4 else None)
    if not choix:
        return None, None, None
    ip6 = pref6 = None
    if ipv6:
        for itf in interfaces:
            if itf.get("ifname") != choix[0]:
                continue
            for a in itf.get("addr_info", []) or []:
                if a.get("family") != "inet6" or a.get("deprecated") or a.get("temporary") or a.get("tentative"):
                    continue
                with contextlib.suppress(ValueError, TypeError):
                    i = ipaddress.ip_interface(f"{a['local']}/{int(a.get('prefixlen', 64))}")
                    if i.ip in ULA:
                        ip6, pref6 = str(i.ip), str(i.network)
                        break
            break
    return choix[1], ip6, pref6


def detecter_adresses(ipv6: bool = True, executer=subprocess.run) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    try:
        r = executer(["ip", "-j", "addr", "show"], capture_output=True, text=True, timeout=10, check=True)
        itfs = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, None, None
    src = None
    with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError, IndexError, AttributeError):
        r = executer(["ip", "-j", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=10, check=True)
        src = (json.loads(r.stdout or "[]") or [{}])[0].get("prefsrc")
    return choisir_adresses(itfs, src, ipv6)


# ── rendus ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def rendre_unbound(cfg: dict, ip4: str, ip6: Optional[str]) -> str:
    """Drop-in Unbound DÉTERMINISTE (même entrée, mêmes octets : jamais de rechargement pour rien). Sans AAAA, un client
    qui demande l'IPv6 reçoit une réponse vide (NODATA) : la zone `redirect` répond pour le nom et tous ses sous-noms."""
    a4 = ipaddress.ip_address(ip4)
    if a4.version != 4 or not any(a4 in n for n in PRIVES4):
        raise ErreurPiege("adresse du piège : IPv4 privée attendue")
    if ip6 is not None and ipaddress.ip_address(ip6) not in ULA:
        raise ErreurPiege("adresse du piège : IPv6 ULA attendue")
    L = ["# SPDX-License-Identifier: LicenseRef-CMSD-1.0",
         "# GÉNÉRÉ par secubox-dns-pieges (secubox-dns-guard) — ne pas éditer : /etc/secubox/dns-pieges.toml (#4591).",
         "# Nommé 91- : lu AVANT les listes (92-) ; une liste qui bloque aussi un de ces noms ne le réémet pas (#4591).",
         "server:",
         "    log-local-actions: yes"]
    for p in sorted(cfg["pieges"], key=lambda x: x["domaine"]):
        d = normaliser_domaine(p["domaine"])
        L.append(f'    local-zone: "{d}." redirect')
        L.append(f'    local-data: "{d}. {TTL} IN A {a4}"')
        if ip6:
            L.append(f'    local-data: "{d}. {TTL} IN AAAA {ipaddress.ip_address(ip6)}"')
    return "\n".join(L) + "\n"


def tous_les_ports(cfg: dict) -> List[int]:
    return sorted({port for p in cfg["pieges"] for port in p["ports"]})


def rendre_nft(cfg: dict, pref6: Optional[str]) -> str:
    """Table propre, chargée seule (créer, supprimer, recréer : un rechargement ne double rien). Elle JETTE tout accès aux
    ports des pièges qui ne vient pas du LAN (adresses privées) ni du maillage (10.0.0.0/8) : jamais depuis Internet, même
    quand la box opérateur envoie tout à la box (DMZ). L'acceptation du LAN et du maillage reste celle de la base
    (interfaces de confiance, `ip saddr 10.0.0.0/8 accept`) : une table à part ne peut pas ouvrir, seulement fermer."""
    ports = tous_les_ports(cfg)
    src6 = ["fc00::/7", "fe80::/10"] + ([str(ipaddress.ip_network(pref6))] if pref6 else [])
    L = ["# SPDX-License-Identifier: LicenseRef-CMSD-1.0",
         "# GÉNÉRÉ par secubox-dns-pieges (secubox-dns-guard, #4591) — ne pas éditer.",
         f"table inet {TABLE_NFT}",
         f"delete table inet {TABLE_NFT}",
         f"table inet {TABLE_NFT} {{",
         "\tchain input {",
         "\t\ttype filter hook input priority filter - 5; policy accept;"]
    if ports:
        lp = ", ".join(map(str, ports))
        L.append(f"\t\tmeta nfproto ipv4 tcp dport {{ {lp} }} ip saddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} drop"
                 ' comment "pieges DNS : LAN et maillage seulement (#4591)"')
        L.append(f"\t\tmeta nfproto ipv6 tcp dport {{ {lp} }} ip6 saddr != {{ {', '.join(sorted(set(src6)))} }} drop"
                 ' comment "pieges DNS : LAN seulement (#4591)"')
    L += ["\t}", "}"]
    return "\n".join(L) + "\n"


# ── écritures ───────────────────────────────────────────────────────────────────────────────────────────────────────

def ecrire_atomique(chemin: Path, texte: str, mode: int = 0o644) -> None:
    chemin = Path(chemin)
    if chemin.is_symlink():
        raise ErreurPiege(f"{chemin.name} est un lien symbolique : refusé")
    fd, tmp = tempfile.mkstemp(dir=chemin.parent, prefix=f".{chemin.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, chemin)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def ecrire_config(cfg: dict, chemin: Optional[Path] = None) -> str:
    """DOUBLE TAMPON : rendu → relu et revalidé (le texte exact qui sera posé) → copie `.precedent` → remplacement atomique.
    Rend le texte posé. Refus : rien n'a changé."""
    chemin = Path(chemin or CONFIG)
    texte = rendre_toml(cfg)
    valider(tomllib.loads(texte))                                  # l'ombre : ce qui sera lu, pas ce qu'on croit avoir écrit
    with contextlib.suppress(FileNotFoundError):
        ancien = chemin.read_bytes() if not chemin.is_symlink() else None
        if ancien is not None:
            ecrire_atomique(chemin.with_name(chemin.name + ".precedent"), ancien.decode("utf-8", "replace"), 0o644)
    ecrire_atomique(chemin, texte, 0o644)
    return texte


def retablir_config(chemin: Optional[Path] = None) -> dict:
    """Remet `.precedent` (validé) à la place de la configuration courante. Lève ErreurPiege s'il manque ou est refusé."""
    chemin = Path(chemin or CONFIG)
    prec = chemin.with_name(chemin.name + ".precedent")
    if not prec.is_file() or prec.is_symlink():
        raise ErreurPiege("aucune configuration précédente")
    cfg = lire_config(prec)
    ecrire_config(cfg, chemin)
    return cfg


def audit(action: str, detail: str = "", chemin: Optional[Path] = None, flux=None) -> None:
    """Une ligne JSON dans audit.log (ajout seul). `flux` : un fichier déjà ouvert (l'enregistreur écrit sur sa sortie
    standard, que systemd ouvre en ajout sur audit.log : le compte dédié n'a aucun droit sur le fichier lui-même)."""
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "module": "dns-pieges",
                        "action": action, "detail": detail[:300]}, ensure_ascii=False) + "\n"
    if flux is not None:
        flux.write(ligne)
        flux.flush()
        return
    with open(chemin or AUDIT, "a", encoding="utf-8") as f:
        f.write(ligne)


def lire_json(chemin: Path, maxi: int = 4 * 1024 * 1024):
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        donnees = f.read(maxi + 1)
    if len(donnees) > maxi:
        return None
    try:
        return json.loads(donnees)
    except ValueError:
        return None


# ── enregistrement (enregistreur) et lecture (API) ──────────────────────────────────────────────────────────────────

def empreinte(donnees: bytes, hex_max: int) -> dict:
    return {"octets": len(donnees), "sha256": hashlib.sha256(donnees).hexdigest() if donnees else None,
            "debut_hex": donnees[:hex_max].hex()}


class Registre:
    """Journal JSONL (rotation par taille) + agrégat par appareil (appareils.json, plafonné, écrit atomiquement)."""

    def __init__(self, dossier: Path = JOURNAL, maintenant=time.time):
        self.dossier = Path(dossier)
        self.maintenant = maintenant
        self.evenements = self.dossier / EVENEMENTS.name
        self.fichier_appareils = self.dossier / APPAREILS.name
        a = lire_json(self.fichier_appareils)
        self.appareils: Dict[str, dict] = a.get("appareils", {}) if isinstance(a, dict) and isinstance(a.get("appareils"), dict) else {}
        self.sale = False
        self._audits: Dict[tuple, float] = {}

    def _tourner(self) -> None:
        try:
            if self.evenements.stat().st_size < EVENEMENTS_MAX:
                return
        except FileNotFoundError:
            return
        for i in range(EVENEMENTS_GARDES, 0, -1):
            src = self.evenements if i == 1 else self.evenements.with_name(f"{self.evenements.name}.{i - 1}")
            with contextlib.suppress(FileNotFoundError):
                os.replace(src, self.evenements.with_name(f"{self.evenements.name}.{i}"))

    def noter(self, ev: dict) -> bool:
        """Ajoute l'événement au journal et à l'agrégat. Rend True s'il mérite une ligne d'audit (première fois de l'heure)."""
        ts = self.maintenant()
        ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)), **ev}
        self._tourner()
        with open(self.evenements, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
        client = ev.get("client") or "?"
        a = self.appareils.get(client)
        if a is None:
            if len(self.appareils) >= APPAREILS_MAX:              # le plus ancien laisse sa place
                del self.appareils[min(self.appareils, key=lambda k: self.appareils[k].get("dernier", ""))]
            a = self.appareils[client] = {"client": client, "mac": None, "premier": ev["ts"], "dernier": ev["ts"],
                                          "requetes_dns": 0, "essais_tcp": 0, "octets": 0, "domaines": {}, "ports": {}}
        a["dernier"] = ev["ts"]
        if ev.get("mac"):
            a["mac"] = ev["mac"]
        if ev.get("type") == "dns":
            a["requetes_dns"] += 1
        else:
            a["essais_tcp"] += 1
            a["octets"] += int(ev.get("octets") or 0)
            p = str(ev.get("port"))
            a["ports"][p] = a["ports"].get(p, 0) + 1
        d = ev.get("domaine")
        if d:
            a["domaines"][d] = a["domaines"].get(d, 0) + 1
        self.sale = True
        cle = (ev.get("type"), client, d, ev.get("port"))
        if ts - self._audits.get(cle, 0) >= AUDIT_INTERVALLE_S:
            self._audits[cle] = ts
            if len(self._audits) > 4 * APPAREILS_MAX:
                self._audits = {k: v for k, v in self._audits.items() if ts - v < AUDIT_INTERVALLE_S}
            return True
        return False

    def sauver(self) -> None:
        if not self.sale:
            return
        ecrire_atomique(self.fichier_appareils, json.dumps({"version": 1, "appareils": self.appareils},
                                                           ensure_ascii=False, sort_keys=True), 0o640)
        self.sale = False


def niveau(a: dict) -> str:
    """« infection » : l'appareil a tenté de joindre le serveur de commande (connexion TCP) ; « suspect » : il n'a fait que
    résoudre son nom (un navigateur, un antivirus ou un outil d'analyse peut le faire)."""
    return "infection" if a.get("essais_tcp") else "suspect"


def lire_appareils(chemin: Optional[Path] = None) -> List[dict]:
    a = lire_json(Path(chemin or APPAREILS))
    if not isinstance(a, dict) or not isinstance(a.get("appareils"), dict):
        return []
    out = []
    for v in a["appareils"].values():
        if not isinstance(v, dict):
            continue
        out.append({"client": v.get("client"), "mac": v.get("mac"), "niveau": niveau(v), "premier": v.get("premier"),
                    "dernier": v.get("dernier"), "requetes_dns": int(v.get("requetes_dns") or 0),
                    "essais_tcp": int(v.get("essais_tcp") or 0), "octets": int(v.get("octets") or 0),
                    "domaines": sorted((v.get("domaines") or {}).items(), key=lambda x: -x[1])[:8],
                    "ports": sorted(((int(k), n) for k, n in (v.get("ports") or {}).items() if str(k).isdigit()),
                                    key=lambda x: -x[1])[:8]})
    out.sort(key=lambda x: str(x["dernier"] or ""), reverse=True)          # le plus récent d'abord…
    out.sort(key=lambda x: x["niveau"] != "infection")                      # …les infections probables en tête (tri stable)
    return out


def lire_evenements(limite: int = 100, chemin: Optional[Path] = None) -> List[dict]:
    """Les `limite` derniers événements (fin du fichier courant seulement, 256 Kio au plus)."""
    p = Path(chemin or EVENEMENTS)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return []
    with os.fdopen(fd, "rb") as f:
        f.seek(0, os.SEEK_END)
        taille = f.tell()
        f.seek(max(0, taille - 256 * 1024))
        lignes = f.read().splitlines()
    out = []
    for brut in reversed(lignes[1:] if taille > 256 * 1024 else lignes):
        with contextlib.suppress(ValueError):
            ev = json.loads(brut)
            if isinstance(ev, dict):
                out.append(ev)
        if len(out) >= limite:
            break
    return out


def domaine_du_port(pieges: Iterable[dict], port: int, recents: Optional[Dict[str, str]] = None, client: str = "") -> Optional[str]:
    """Le nom piégé visé par une connexion sur `port` : le seul piège qui déclare ce port, sinon le dernier nom piégé que ce
    client a résolu parmi ceux qui le déclarent ; inconnu sinon."""
    candidats = [p["domaine"] for p in pieges if port in p["ports"]]
    if len(candidats) == 1:
        return candidats[0]
    vu = (recents or {}).get(client)
    return vu if vu in candidats else None
