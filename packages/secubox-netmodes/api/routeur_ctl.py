# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Contrôleur root du mode routeur (#3189) : sauvegarde → rendu → validation → bascule → retour automatique sous 180 s.

Aucune commande ne nomme eth* : le WAN mvpp2 bloque son comphy si on le relance à distance (redémarrage à froid).
Seule exception : `nft -c -f` / `nft -f` du fichier généré, qui lit le nom du WAN dans ses règles (NAT, transit).
Tout chemin absolu est préfixé par `ctx.racine`, toute commande passe par `ctx.executer` (faux en test).
L'état, les sauvegardes et lan-dhcp.conf vivent dans un arbre root seul (/var/lib/secubox-netmodes, 0700) vérifié à
chaque usage : /var/lib/secubox appartient à secubox, qui pourrait sinon substituer un retour piégé."""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path
from typing import Callable, Generator

import yaml

from . import baux_fixes, isolement
from . import routeur_fichiers as fichiers
from .routeur_config import (
    PORTS_LAN, ConfigRouteur, ErreurConfig, charger, depuis_dict, en_toml, verifier_reseaux,
)
from .routeur_rendu import CHEMINS, COMMENTAIRE_NFT, MARQUE, TABLE_NFT, rendre

VERROU = "/run/lock/secubox-netmodes.lock"
VERROU_UNBOUND = "/run/lock/secubox-dns-lan.lock"           # partagé avec secubox-dns-lan
DELAI_VERROU_UNBOUND = 30.0
DELAI_VERROU_RETOUR = 60.0                                  # minuteur et démarrage : une seule chance, ils attendent
# Un humain (appliquer, confirmer, retour, port) attend 2 s : une lecture d'état (essai LOCK_SH de bascule_en_cours)
# peut tenir le verrou un instant ; une confirmation perdue ainsi laisserait le minuteur défaire la bascule (#3190)
DELAI_VERROU_ACTION = 2.0
PAUSE_VERROU = 0.05
ARBRE = "/var/lib/secubox-netmodes"                         # root seul, 0700
ETAT = f"{ARBRE}/routeur-etat.json"
SAUVEGARDES = f"{ARBRE}/sauvegardes"
STRICTS = frozenset({CHEMINS["dhcp"]})                      # gérés ET dans l'arbre root : contrôle strict
# secubox-hub inclut ce fichier nommément dans son bloc geo (nginx refuse un joker) : absent, `nginx -t` échoue.
# Jamais supprimé : un retour le remet neutre (commentaires seuls), s'il a un dossier où vivre.
NEUTRES = {CHEMINS["geo"]: ("# SPDX-License-Identifier: LicenseRef-CMSD-1.0\n"
                            f"# {MARQUE}\n# mode routeur inactif : aucun réseau LAN ajouté\n")}
TOML = "/etc/secubox/netmodes/routeur.toml"
ANCIEN_PONT = "/etc/systemd/network/10-br-lan.network"      # pont fait main de gk2 : mis de côté, remis au retour
DOSSIERS_NETWORKD = ("/etc/systemd/network", "/run/systemd/network")
DOSSIER_GEO = "/etc/nginx/secubox-lan-geo.d"
NETPLAN = "/etc/netplan"
# nftables.service ne recharge au démarrage le fragment du LAN (CHEMINS["nft"]) que par cette inclusion
NFTABLES_CONF = "/etc/nftables.conf"
_INCLUSION_NFT = re.compile(r"""include\s+(["']?)/etc/nftables\.d/\*(?:\.nft)?\1\s*;?""")
IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"
BAUX = "/var/lib/misc/dnsmasq.leases"                       # déjà lu par le NAC
AUDIT = "/var/log/secubox/audit.log"
NETMODESCTL = "/usr/sbin/netmodesctl"
MINUTEUR = "secubox-netmodes-retour"
DELAI_RETOUR = 180
DHCP = "secubox-lan-dhcp.service"
RELEVES_DHCP = 6                                            # relevés `is-active` après la relance du DHCP…
PAUSE_DHCP = 1.0                                            # … espacés d'une seconde : 5 s au plus
# Unbound de gk2 : arrêt 115 s, démarrage 38 à 112 s (zones locales énormes, carte chargée). Le client `systemctl
# restart` tué à 120 s déclarait en échec un redémarrage qui aboutissait : il part sans bloquer et son issue est relevée
# toutes les PAUSE_UNBOUND s, jusqu'à arrêt + démarrage bornés par l'unité + MARGE_UNBOUND, dans [MIN, MAX].
UNBOUND = "unbound.service"
PAUSE_UNBOUND = 5.0
MARGE_UNBOUND = 30.0
DELAI_UNBOUND_MIN = 180.0
DELAI_UNBOUND_MAX = 900.0
# Délai de toute commande ; unbound-checkconf relit tout unbound.conf.d (101 Mo de listes de blocage sur gk2) : à froid,
# sur une box saturée, plus de 120 s (#3201, 2026-10-27 : l'application du panneau a échoué ainsi, rien n'a changé).
DELAI_COMMANDE = 120.0
DELAIS_COMMANDES = {"unbound-checkconf": DELAI_UNBOUND_MAX}
PREFIXE_TEMPORAIRE = "sbx-lan-temporaire"
# networkd ne crée, puis n'asservit ses ports, qu'à un netdev qu'il a créé lui-même : un br-lan déjà là (pont fait main,
# ou netdev d'avant) donne « br-lan: Failed to create netdev: File exists », ports « configuring » à jamais (gk2,
# 2026-10-26). br-lan, et lui seul, est supprimé avant `networkctl reload` quand les fichiers du pont changent ; jamais
# `networkctl reconfigure br-lan`. Le résultat est relu toutes les PAUSE_PONT s, DELAI_PONT s au plus.
PONT = ("netdev", "pont", "ports")                         # clés de CHEMINS lues par networkd pour br-lan
SUPPRIMER_PONT = ["ip", "link", "delete", "br-lan"]
DELAI_PONT = 30.0
PAUSE_PONT = 2.0
# Port coupé (#3190) : un .network de préfixe plus bas gagne pour un même lien (premier trouvé dans l'ordre lexical) ;
# celui-ci sort le port du pont et le baisse, en lieu et place de 05-secubox-lan-ports.network (Bridge=br-lan). Retiré,
# `networkctl reload` puis `networkctl reconfigure <port>` rendent le port au 05. Nom exact lu par reseau_api (tâche 1).
# Le résultat est relu (`ip -j link show dev <port>`) toutes les PAUSE_PORT s, DELAI_PORT s au plus.
FICHIER_COUPE = "/etc/systemd/network/04-secubox-port-{port}-coupe.network"
DELAI_PORT = 15.0
PAUSE_PORT = 1.0
ADRESSE_GESTION = IPv4Address("192.168.255.1")              # HAProxy :9443 et TURN y écoutent
ACTEUR = re.compile(r"[A-Za-z0-9._@-]{1,64}")
GERES = (*CHEMINS.values(), TOML, ANCIEN_PONT)
MODES = {TOML: 0o640}                                       # le reste en 0644 : lu par les démons
LISTE_INPUT = ["nft", "-j", "-a", "list", "chain", "inet", "filter", "input"]
# nginx -t ouvre /run/nginx.pid et ses journaux en écriture : dans l'espace de montage de l'API (ProtectSystem=strict,
# hérité par sudo) il échouerait toujours. systemd-run le lance dans le contexte de PID 1 ; --pipe rend sa sortie.
NGINX_T = ["systemd-run", "--wait", "--pipe", "--collect", "--quiet", "/usr/sbin/nginx", "-t"]
_ETATS = ("inactif", "en_attente", "actif")
_SIGNAUX = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
# Durées de systemd (`systemctl show` : `1min 30s`, `10min`, `600ms`, `infinity`) ; nombre seul : secondes.
_UNITES_DUREE = {
    **dict.fromkeys(("y", "year", "years"), 31_557_600.0),
    **dict.fromkeys(("M", "month", "months"), 2_629_800.0),
    **dict.fromkeys(("w", "week", "weeks"), 604_800.0),
    **dict.fromkeys(("d", "day", "days"), 86_400.0),
    **dict.fromkeys(("h", "hr", "hour", "hours"), 3_600.0),
    **dict.fromkeys(("m", "min", "minute", "minutes"), 60.0),
    **dict.fromkeys(("", "s", "sec", "second", "seconds"), 1.0),
    **dict.fromkeys(("ms", "msec"), 1e-3),
    **dict.fromkeys(("us", "usec", "µs", "μs"), 1e-6),
}
# les unités les plus longues d'abord : « min » n'est pas lu « m » suivi de « in », ni « ms » « m » suivi de « s »
_COMPOSANTE_DUREE = re.compile(r"\s*([0-9]+(?:\.[0-9]+)?)\s*("
                               + "|".join(sorted((re.escape(u) for u in _UNITES_DUREE if u), key=len, reverse=True))
                               + r")?")
# Horodatage de `systemctl show` (NextElapseUSecRealtime) : « Mon 2026-10-26 16:28:29 CET », dans le fuseau du système
_HORODATAGE_SYSTEMD = re.compile(r"[A-Za-z]{3} (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?(?: (\S+))?")
_RFC3339 = "%Y-%m-%dT%H:%M:%SZ"


class Occupe(RuntimeError):
    """Une autre opération du contrôleur tient le verrou."""


class Refus(RuntimeError):
    """Refus expliqué à l'administrateur : rien n'a été basculé."""


class CheminRefuse(Refus):
    """Un chemin de l'arbre root seul pourrait être substitué par un autre compte."""


class Echec(RuntimeError):
    """Une commande système a échoué."""


@dataclass
class Contexte:
    racine: Path
    executer: Callable[[list[str]], subprocess.CompletedProcess]
    maintenant: Callable[[], datetime]
    attendre: Callable[[float], None]                       # pause entre deux relevés (faux en test : rien n'attend)
    monotone: Callable[[], float]                           # horloge des délais d'attente (faux en test : simulée)


@dataclass
class _Suivi:
    """Ce que la bascule a réellement fait : son retour ne défait que cela (revue I2)."""
    unbound_relance: bool = False                           # `restart --no-block` accepté : nouveau drop-in chargé


def executer_systeme(argv: list[str]) -> subprocess.CompletedProcess:
    delai = DELAIS_COMMANDES.get(argv[0], DELAI_COMMANDE) if argv else DELAI_COMMANDE
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=delai, check=False)
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, "", f"{argv[0]} introuvable")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", f"délai de {delai:g} s dépassé")


def contexte_systeme() -> Contexte:
    return Contexte(Path("/"), executer_systeme, lambda: datetime.now(timezone.utc), time.sleep, time.monotonic)


# --- outils --------------------------------------------------------------------------------------------------------------

def _p(ctx: Contexte, chemin: str) -> Path:
    return ctx.racine / chemin.lstrip("/")


def _geres(ctx: Contexte) -> dict[str, Path]:
    return {c: _p(ctx, c) for c in GERES}


def _utc(ctx: Contexte) -> datetime:
    return ctx.maintenant().astimezone(timezone.utc)


def _auditer(ctx: Contexte, action: str, acteur: str, detail: str) -> None:
    ligne = json.dumps({"ts": _utc(ctx).strftime("%Y-%m-%dT%H:%M:%SZ"), "module": "netmodes", "action": action,
                        "acteur": acteur, "detail": detail[:1000]}, ensure_ascii=False) + "\n"
    try:
        fd = os.open(_p(ctx, AUDIT), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, ligne.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:                                  # ne bloque pas l'action, mais ne se tait pas
        print(f"netmodesctl : audit non écrit ({action}) : {exc}", file=sys.stderr)


def _sortie(r: subprocess.CompletedProcess) -> str:
    return " ".join(f"{r.stderr or ''} {r.stdout or ''}".split())[-400:] or "sans message"


def _exiger(ctx: Contexte, argv: list[str]) -> subprocess.CompletedProcess:
    r = ctx.executer(argv)
    if r.returncode != 0:
        raise Echec(f"« {' '.join(argv)} » a échoué (code {r.returncode}) : {_sortie(r)}")
    return r


def _actif(ctx: Contexte, unite: str) -> bool:
    return ctx.executer(["systemctl", "is-active", "--quiet", unite]).returncode == 0


def _attendre_dhcp_actif(ctx: Contexte) -> None:
    """Type=exec : `systemctl restart` rend la main dès l'exec de dnsmasq, qui peut encore échouer (refus AppArmor,
    port 67 pris) puis boucler en auto-restart sans bruit. Il doit être vu actif à deux relevés consécutifs, à
    PAUSE_DHCP d'écart, dans les RELEVES_DHCP relevés : sinon c'est un échec d'étape."""
    suite = 0
    for i in range(RELEVES_DHCP):
        if i:
            ctx.attendre(PAUSE_DHCP)
        suite = suite + 1 if _actif(ctx, DHCP) else 0
        if suite == 2:
            return
    raise Echec(f"{DHCP} n'est pas resté actif après sa relance ({(RELEVES_DHCP - 1) * PAUSE_DHCP:g} s) : dnsmasq "
                f"refusé (AppArmor ?) ou port 67 déjà pris ; voir journalctl -u {DHCP}")


def _verifier_acteur(acteur) -> None:
    if not isinstance(acteur, str) or not ACTEUR.fullmatch(acteur):
        raise Refus("acteur invalide : lettres, chiffres et . _ @ - (64 au plus)")


def _ouvrir_verrou(chemin: Path) -> int:
    fichiers.creer_dossiers(chemin.parent, 0o755)
    return os.open(chemin, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)


_horloge_verrou = time.monotonic                            # attente des verrous : horloge et pause réelles,
_dormir_verrou = time.sleep                                 # remplacées en test (ctx.attendre est simulé ailleurs)


def _prendre(fd: int, attente: float) -> bool:
    """LOCK_EX par essais LOCK_NB espacés de PAUSE_VERROU, `attente` secondes au plus."""
    limite = _horloge_verrou() + attente
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if _horloge_verrou() >= limite:
                return False
            _dormir_verrou(PAUSE_VERROU)


@contextlib.contextmanager
def _verrou(ctx: Contexte, attente: float | None = None) -> Generator[None, None, None]:
    """Verrou du contrôleur ; `attente` None : celle d'une action humaine (DELAI_VERROU_ACTION)."""
    attente = DELAI_VERROU_ACTION if attente is None else attente
    fd = _ouvrir_verrou(_p(ctx, VERROU))
    try:
        if not _prendre(fd, attente):
            raise Occupe("une autre opération du mode routeur est en cours : réessayer dans un instant")
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _verrou_unbound(ctx: Contexte) -> Generator[None, None, None]:
    fd = _ouvrir_verrou(_p(ctx, VERROU_UNBOUND))
    try:
        if not _prendre(fd, DELAI_VERROU_UNBOUND):
            raise Refus(f"Unbound est tenu par secubox-dns-lan depuis {DELAI_VERROU_UNBOUND:g} s : "
                        "réessayer dans un instant")
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _sans_interruption() -> Generator[None, None, None]:
    """Un arrêt au milieu laisserait le réseau à moitié basculé : TERM, HUP et INT sont ignorés le temps de finir."""
    if threading.current_thread() is not threading.main_thread():   # signal.signal n'existe que là (CLI : toujours)
        yield
        return
    anciens = [(s, signal.signal(s, signal.SIG_IGN)) for s in _SIGNAUX]
    try:
        yield
    finally:
        for s, ancien in anciens:
            signal.signal(s, ancien if ancien is not None else signal.SIG_DFL)


def _chemin_sur(ctx: Contexte, chemin: str) -> Path:
    p = _p(ctx, chemin)
    try:
        fichiers.verifier_sur(ctx.racine, p)
    except fichiers.CheminNonSur as exc:
        raise CheminRefuse(f"{exc} : un autre compte pourrait y substituer son contenu ; corriger propriétaire "
                           "et droits avant toute opération") from exc
    return p


def _verifier_arbre(ctx: Contexte) -> None:
    for chemin in (ETAT, SAUVEGARDES, *sorted(STRICTS)):
        _chemin_sur(ctx, chemin)


@contextlib.contextmanager
def _auditer_chemins(ctx: Contexte, acteur: str) -> Generator[None, None, None]:
    try:
        yield
    except CheminRefuse as exc:
        _auditer(ctx, "chemin-refuse", acteur, str(exc))
        raise


def _adresses(ctx: Contexte, dev: str | None = None) -> dict[str, list[IPv4Interface]]:
    argv = ["ip", "-j", "-4", "addr"] + (["show", "dev", dev] if dev else [])
    r = _exiger(ctx, argv)
    sortie: dict[str, list[IPv4Interface]] = {}
    try:
        for lien in json.loads(r.stdout or "[]"):
            if not lien:                                    # `ip -4` rend {} pour un lien sans IPv4
                continue
            for a in lien.get("addr_info", []):
                if a.get("family") == "inet":
                    sortie.setdefault(lien["ifname"], []).append(IPv4Interface(f"{a['local']}/{a['prefixlen']}"))
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise Echec(f"sortie de « {' '.join(argv)} » illisible : {exc}") from exc
    return sortie


def _adresses_pont(ctx: Contexte) -> list[IPv4Interface]:
    try:
        return _adresses(ctx, "br-lan").get("br-lan", [])
    except Echec:                                           # pont absent : mode routeur jamais appliqué
        return []


def _network_de_br_lan(texte: str, visee: str = "Match") -> bool:
    """`Name=` de la section visée ([Match] d'un .network, [NetDev] d'un .netdev) nomme br-lan."""
    section = None
    for brute in texte.splitlines():
        ligne = brute.strip()
        if not ligne or ligne[0] in "#;":
            continue
        if ligne.startswith("[") and ligne.endswith("]"):
            section = ligne[1:-1].strip()
        elif section == visee and "=" in ligne:
            cle, valeur = ligne.split("=", 1)
            if cle.strip() == "Name" and "br-lan" in valeur.split():
                return True
    return False


def _match_br_lan_seul(texte: str) -> bool:
    """[Match] réduit à une seule ligne `Name=br-lan` : mettre ce fichier de côté (puis `networkctl reload`) ne touche
    aucune autre interface. `Name=br-lan eth2`, un joker, une seconde ligne ou une autre clé ne le sont pas."""
    section, cles = None, []
    for brute in texte.splitlines():
        ligne = brute.strip()
        if not ligne or ligne[0] in "#;":
            continue
        if ligne.startswith("[") and ligne.endswith("]"):
            section = ligne[1:-1].strip()
        elif section == "Match":
            cle, _, valeur = ligne.partition("=")
            cles.append((cle.strip(), valeur.strip()))
    return cles == [("Name", "br-lan")]


def _refus_ancien_pont(texte: str) -> Refus | None:
    if _match_br_lan_seul(texte):
        return None
    return Refus(f"{ANCIEN_PONT} ne vise pas br-lan seul ([Match] attendu : la seule ligne Name=br-lan) : le mettre de "
                 "côté puis recharger networkd reconfigurerait d'autres interfaces, le WAN compris ; le corriger ou "
                 "le retirer d'abord")


def _pont_declare(ctx: Contexte, extension: str = "network") -> bool:
    """Un .network (ou, extension="netdev", un .netdev) de networkd vise br-lan."""
    for dossier in DOSSIERS_NETWORKD:
        d = _p(ctx, dossier)
        for f in sorted(d.glob(f"*.{extension}")) if d.is_dir() else []:
            if _network_de_br_lan(f.read_text(encoding="utf-8", errors="replace"),
                                  "NetDev" if extension == "netdev" else "Match"):
                return True
    return False


def _pont_existe(ctx: Contexte) -> bool:
    return ctx.executer(["ip", "link", "show", "dev", "br-lan"]).returncode == 0


def ports_coupes(ctx: Contexte) -> set[str]:
    """Ports du LAN dont le fichier de coupure existe (nom exact, ports de PORTS_LAN seuls) ; aucune commande."""
    return {p for p in PORTS_LAN if os.path.lexists(_p(ctx, FICHIER_COUPE.format(port=p)))}


def ports_isoles(ctx: Contexte) -> set[str]:
    """Ports du LAN dont le .network d'isolement existe (#3201 ; nom exact, ports de PORTS_LAN seuls) ; aucune
    commande. Un fragment DHCP ou un .nft resté seul n'isole rien : « Rendre au LAN » le retire quand même."""
    return {p for p in PORTS_LAN if os.path.lexists(_p(ctx, isolement.chemins(p)["network"]))}


def _json_liens(r: subprocess.CompletedProcess) -> list[dict]:
    """Sortie de `ip -j` : les objets non vides (`ip -4` rend {} pour un lien sans IPv4) ; illisible : aucun."""
    if r.returncode != 0:
        return []
    try:
        liens = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    return [lien for lien in liens if isinstance(lien, dict) and lien] if isinstance(liens, list) else []


def _ipv4_des_liens(liens: list[dict]) -> set[IPv4Interface]:
    """Adresses IPv4 lues dans une sortie de `ip -j -4 addr` ; une entrée illisible est ignorée, jamais levée."""
    adresses = set()
    for lien in liens:
        for a in lien.get("addr_info") or []:
            if isinstance(a, dict) and a.get("family") == "inet":
                try:
                    adresses.add(IPv4Interface(f"{a['local']}/{a['prefixlen']}"))
                except (KeyError, ValueError):
                    continue
    return adresses


def _manque_au_pont(ctx: Contexte, cfg: ConfigRouteur) -> list[str]:
    """Ce qui manque encore au pont, relu (jamais déduit des codes de retour de networkctl) ; vide : prêt. Chaque port
    doit avoir br-lan pour maître, porteuse ou non ; br-lan doit être UP et porter l'adresse configurée."""
    manque = []
    pont = _json_liens(ctx.executer(["ip", "-j", "-4", "addr", "show", "dev", "br-lan"]))
    if not pont and not _pont_existe(ctx):
        return ["br-lan absent"]
    adresses = _ipv4_des_liens(pont)
    if cfg.adresse not in adresses:
        manque.append(f"{cfg.adresse} absente de br-lan")
    elif not any("UP" in (lien.get("flags") or []) for lien in pont):
        manque.append("br-lan n'est pas UP")
    return manque + _ports_non_asservis(ctx, cfg.ports)


def _ports_non_asservis(ctx: Contexte, ports: tuple[str, ...]) -> list[str]:
    """Ports qui n'ont pas br-lan pour maître, porteuse ou non ; vide : tous asservis. Un port coupé (#3190) ou isolé
    (#3201) n'est jamais attendu : sans cela chaque application échouait puis revenait en arrière, et le pont était
    recréé (coupure du LAN) à chaque application ou retour, même sur des fichiers du pont inchangés (Review Focus 4 de
    #3190, 1 de #3201)."""
    hors_pont = ports_coupes(ctx) | ports_isoles(ctx)
    asservis = {lien.get("ifname") for lien in _json_liens(ctx.executer(["ip", "-j", "link", "show", "master", "br-lan"]))
                if lien.get("master") == "br-lan"}
    manque = []
    for port in ports:
        if port in asservis or port in hors_pont:
            continue
        lien = next(iter(_json_liens(ctx.executer(["ip", "-j", "link", "show", "dev", port]))), {})
        if lien.get("master") == "br-lan":                  # asservi entre les deux relevés
            continue
        porteuse = "LOWER_UP" in (lien.get("flags") or [])
        manque.append(f"{port} non asservi à br-lan ({'porteuse présente' if porteuse else 'sans porteuse'})")
    return manque


def _pont_a_recreer(ctx: Contexte, pont_change: bool, ports: tuple[str, ...] | None) -> bool:
    """br-lan existe et doit être supprimé avant `networkctl reload` : ses fichiers changent, ou ses ports n'ont pas
    br-lan pour maître (revue I1 : netdev de networkd en échec, pont fait main) ; sinon une réapplication du seul bail
    échouait à chaque fois, et le retour vers des fichiers identiques laissait le LAN mort."""
    if not _pont_existe(ctx):
        return False
    return pont_change or (ports is not None and bool(_ports_non_asservis(ctx, ports)))


def _attendre_pont(ctx: Contexte, cfg: ConfigRouteur) -> None:
    limite = ctx.monotone() + DELAI_PONT
    while True:
        manque = _manque_au_pont(ctx, cfg)
        if not manque:
            return
        if ctx.monotone() >= limite:
            raise Echec(f"br-lan n'est pas prêt après {DELAI_PONT:g} s : {' ; '.join(manque)} ; networkd n'a pas créé "
                        f"son pont ou pas asservi ses ports (networkctl status br-lan {' '.join(cfg.ports)})")
        ctx.attendre(PAUSE_PONT)


def _supprimer_regles(ctx: Contexte, prefixe: str) -> None:
    """Règles de `inet filter input` retrouvées par leur commentaire et supprimées par handle (idempotence)."""
    r = _exiger(ctx, LISTE_INPUT)
    try:
        handles = [o["rule"]["handle"] for o in json.loads(r.stdout)["nftables"]
                   if isinstance(o, dict) and isinstance(o.get("rule"), dict)
                   and str(o["rule"].get("comment", "")).startswith(prefixe)]
    except (ValueError, TypeError, KeyError) as exc:
        raise Echec(f"liste des règles d'entrée illisible : {exc}") from exc
    for h in handles:
        if not isinstance(h, int) or isinstance(h, bool):
            raise Echec(f"handle nft inattendu : {h!r}")
        _exiger(ctx, ["nft", "delete", "rule", "inet", "filter", "input", "handle", str(h)])


def _ports(ctx: Contexte) -> tuple[str, ...]:
    """Ports du TOML ; absent : aucun ; illisible ou invalide : tous ceux du LAN. Ne lève pas : le retour s'en sert
    pour savoir quels ports reconfigurer et ne doit jamais dépendre d'un TOML édité à la main (relecture finale I1)."""
    if not os.path.lexists(_p(ctx, TOML)):
        return ()
    try:
        return charger(_p(ctx, TOML)).ports
    except (ErreurConfig, OSError, ValueError, TypeError, RecursionError):   # charger les convertit ; filet du retour
        return PORTS_LAN


def _en_dict(cfg: ConfigRouteur) -> dict:
    return {"adresse": str(cfg.adresse), "dhcp_debut": str(cfg.dhcp_debut), "dhcp_fin": str(cfg.dhcp_fin),
            "bail": cfg.bail, "ports": list(cfg.ports), "wan": cfg.wan}


# --- état --------------------------------------------------------------------------------------------------------------

def _lire_etat(ctx: Contexte) -> dict:
    vide = {"etat": "inactif", "depuis": None, "acteur": None, "sauvegarde": None}
    chemin = _chemin_sur(ctx, ETAT)                         # CheminRefuse : l'appelant décide (refus ou affichage)
    try:
        brut = fichiers.lire(chemin)
        d = json.loads(brut) if brut is not None else vide
    except (OSError, ValueError) as exc:
        return {**vide, "erreur": f"fichier d'état {ETAT} illisible ({exc.__class__.__name__})"}
    if not isinstance(d, dict) or d.get("etat") not in _ETATS:
        return {**vide, "erreur": f"fichier d'état {ETAT} incohérent"}
    return {"etat": d["etat"], **{k: d[k] if isinstance(d.get(k), str) else None
                                  for k in ("depuis", "acteur", "sauvegarde")}}


def _ecrire_etat(ctx: Contexte, valeur: str, acteur: str, sauvegarde: str | None) -> None:
    contenu = {"etat": valeur, "depuis": _utc(ctx).strftime("%Y-%m-%dT%H:%M:%SZ"), "acteur": acteur,
               "sauvegarde": sauvegarde}
    fichiers.ecrire(_p(ctx, ETAT), json.dumps(contenu, ensure_ascii=False) + "\n", 0o640, ctx.racine)


def _remettre_etat(ctx: Contexte, brut: bytes | None) -> list[str]:
    """Remet le fichier d'état tel qu'il était avant l'application (absent compris)."""
    try:
        if brut is None:
            _p(ctx, ETAT).unlink(missing_ok=True)
        else:
            fichiers.ecrire(_p(ctx, ETAT), brut, 0o640, ctx.racine)
    except OSError as exc:
        return [f"état : {exc}"]
    return []


def etat(ctx: Contexte) -> dict:
    try:
        sortie = _lire_etat(ctx)
    except CheminRefuse as exc:                             # lecture seule et interrogée en boucle : affiché, pas audité
        sortie = {"etat": "inactif", "depuis": None, "acteur": None, "sauvegarde": None, "erreur": str(exc)}
    erreur = sortie.pop("erreur", None)
    config = None
    if os.path.lexists(_p(ctx, TOML)):
        try:
            config = _en_dict(charger(_p(ctx, TOML)))
        except ErreurConfig as exc:
            erreur = erreur or str(exc)
    if erreur:
        sortie["etat"], sortie["erreur"] = "config_invalide", erreur
    sortie["config"] = config
    sortie["minuteur_actif"] = _actif(ctx, f"{MINUTEUR}.timer")
    sortie["echeance"] = _echeance(ctx) if sortie["minuteur_actif"] else None      # #3190 : jamais `depuis` + 180
    sortie["bascule_en_cours"] = _bascule_en_cours(ctx)
    sortie["dhcp_actif"] = _actif(ctx, DHCP)
    sortie["adresses_pont"] = [str(a) for a in _adresses_pont(ctx)]
    sortie["ports_coupes"] = sorted(ports_coupes(ctx))
    sortie["ports_isoles"] = sorted(ports_isoles(ctx))
    return sortie


def _horodatage_systemd(texte: str) -> datetime | None:
    """« Mon 2026-10-26 16:28:29 CET » : UTC/GMT tel quel, toute autre zone lue dans le fuseau du système (celui
    dans lequel systemctl, lancé par ce même processus, l'a écrit) ; vide, `n/a` ou illisible : None."""
    m = _HORODATAGE_SYSTEMD.fullmatch(texte.strip())
    if m is None:
        return None
    try:
        naif = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    if m.group(2) in ("UTC", "GMT"):
        return naif.replace(tzinfo=timezone.utc)
    return naif.astimezone(timezone.utc)                    # heure naïve : prise comme heure locale


def _echeance(ctx: Contexte) -> str | None:
    """Échéance du retour automatique (RFC 3339 UTC), relue sur le minuteur. `systemd-run --on-active` pose un
    minuteur MONOTONE : NextElapseUSecRealtime y reste vide et NextElapseUSecMonotonic donne l'instant sur l'horloge
    monotone (depuis le démarrage, ex. « 11h 21min 21.304385s »), ramené à l'heure par ctx.monotone (CLOCK_MONOTONIC,
    la même horloge). Les deux propriétés sont lues ; la plus proche fait foi. Rien de lisible : None."""
    r = ctx.executer(["systemctl", "show", "-p", "NextElapseUSecRealtime", "-p", "NextElapseUSecMonotonic",
                      f"{MINUTEUR}.timer"])
    if r.returncode != 0:
        return None
    proprietes = dict(ligne.split("=", 1) for ligne in (r.stdout or "").splitlines() if "=" in ligne)
    candidats = []
    reel = _horodatage_systemd(proprietes.get("NextElapseUSecRealtime", ""))
    if reel is not None:
        candidats.append(reel)
    monotone = _duree_systemd(proprietes.get("NextElapseUSecMonotonic", ""))
    if monotone is not None and 0 < monotone < math.inf:    # 0 : aucun déclencheur monotone ; infinity : unité absente
        try:
            candidats.append(_utc(ctx) + timedelta(seconds=monotone - ctx.monotone()))
        except OverflowError:                               # valeur aberrante : pas d'échéance plutôt qu'un état en échec
            pass
    return min(candidats).strftime(_RFC3339) if candidats else None


def _bascule_en_cours(ctx: Contexte) -> bool | None:
    """Le verrou du contrôleur est-il tenu (appliquer, retour, port) ? Essai LOCK_SH | LOCK_NB sur un descripteur à
    part, relâché aussitôt : partagé, deux lectures simultanées ne se voient pas l'une l'autre. Le fichier n'est
    jamais créé par une lecture (absent : aucune opération depuis le démarrage) ; illisible ou lien symbolique : None.
    O_NONBLOCK : /run/lock est ouvert à tous, un tube nommé posé à ce nom ne doit pas suspendre la lecture d'état."""
    try:
        fd = os.open(_p(ctx, VERROU), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return None
    finally:
        os.close(fd)                                        # fermer relâche l'essai réussi
    return False


# --- appliquer ---------------------------------------------------------------------------------------------------------

def _verifier_inclusion_nft(ctx: Contexte) -> None:
    """Sans `include "/etc/nftables.d/*.nft"` dans nftables.conf, le pare-feu du LAN (DHCP, DNS, NAT) disparaîtrait au
    premier redémarrage. Lu comme nft le lit (lien suivi) ; commentaires ignorés, espaces et guillemets tolérés."""
    try:
        texte = _p(ctx, NFTABLES_CONF).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise Refus(f"{NFTABLES_CONF} illisible ({exc.__class__.__name__}) : impossible de vérifier que le pare-feu "
                    "du LAN y est rechargé au démarrage") from exc
    if not any(_INCLUSION_NFT.fullmatch(ligne.split("#", 1)[0].strip()) for ligne in texte.splitlines()):
        raise Refus(f"{NFTABLES_CONF} n'inclut pas /etc/nftables.d/*.nft : le pare-feu du LAN ({CHEMINS['nft']}) ne "
                    "serait pas rechargé au démarrage ; y ajouter include \"/etc/nftables.d/*.nft\" "
                    "(base de secubox-hardening) d'abord")


def _verifier_ancien_pont(ctx: Contexte) -> None:
    try:
        contenu = fichiers.lire(_p(ctx, ANCIEN_PONT))
    except OSError as exc:
        raise Refus(f"{ANCIEN_PONT} illisible ({exc.__class__.__name__}) : impossible de vérifier qu'il ne vise que "
                    "br-lan ; le corriger d'abord") from exc
    refus = _refus_ancien_pont(contenu.decode("utf-8", "replace")) if contenu is not None else None
    if refus is not None:
        raise refus


def _refus_prealables(ctx: Contexte, liens: dict[str, list[IPv4Interface]]) -> None:
    _verifier_inclusion_nft(ctx)
    _verifier_ancien_pont(ctx)
    for f in sorted(_p(ctx, NETPLAN).glob("*.yaml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise Refus(f"{NETPLAN}/{f.name} est illisible ({exc.__class__.__name__}) : impossible de vérifier "
                        "qu'il ne déclare pas br-lan ; le corriger d'abord") from exc
        reseau = doc.get("network") if isinstance(doc, dict) else None
        ponts = reseau.get("bridges") if isinstance(reseau, dict) else None
        if isinstance(ponts, dict) and "br-lan" in ponts:
            raise Refus(f"{NETPLAN}/{f.name} déclare déjà br-lan : le pont aurait deux propriétaires ; "
                        "retirer br-lan de netplan d'abord")
    if _actif(ctx, "pseudo-routeur-sonde.timer"):
        raise Refus("le pseudo-routeur (#2940) est actif : sa chaîne forward ne doit pas coexister avec le mode "
                    "routeur ; le désactiver d'abord")
    try:
        forward = (fichiers.lire(_p(ctx, IP_FORWARD)) or b"").decode("ascii", "replace").strip()
    except OSError:
        forward = ""
    if forward != "1":
        raise Refus(f"net.ipv4.ip_forward vaut « {forward or 'illisible'} » : le LAN ne sortirait pas "
                    "(secubox-core le met à 1)")
    if _actif(ctx, "dnsmasq.service"):
        raise Refus(f"dnsmasq.service est actif : il écrirait le même fichier de baux ({BAUX}) ; l'arrêter d'abord")
    if any(a.ip == ADRESSE_GESTION for a in liens.get("br-lan", [])):
        lo = _adresses(ctx, "lo").get("lo", [])
        if IPv4Interface(f"{ADRESSE_GESTION}/32") not in lo:
            raise Refus(f"br-lan porte {ADRESSE_GESTION} mais lo ne la porte pas en /32 : la retirer du pont "
                        "couperait HAProxy :9443 et TURN ; installer d'abord secubox-core 1.7.16 (lo en /32)")


def _restaurer(ctx: Contexte, nom: str) -> tuple[list[str], list[str]]:
    return fichiers.restaurer(_p(ctx, SAUVEGARDES) / nom, _geres(ctx), MODES, ctx.racine, STRICTS, NEUTRES)


def _contenu(ctx: Contexte, cle: str) -> object:
    """Fichier rendu `cle` tel que posé (None : absent). Illisible : une sentinelle neuve, jamais égale, qui force le
    redémarrage d'Unbound ou la recréation du pont."""
    try:
        return fichiers.lire(_p(ctx, CHEMINS[cle]))
    except OSError:
        return object()


def _contenus_pont(ctx: Contexte) -> list[object]:
    return [_contenu(ctx, cle) for cle in PONT]


def _poser(ctx: Contexte, cfg: ConfigRouteur, rendu: dict[str, str], geo: bool) -> tuple[bool, bool]:
    """Pose les fichiers rendus. Renvoie (unbound_change, pont_change) : Unbound ne redémarre (coupure du DNS de toute
    la box) que si son drop-in change ; br-lan n'est supprimé puis recréé par networkd (coupure du LAN) que si les
    fichiers du pont changent ou si l'ancien pont fait main était déclaré."""
    unbound_change = _contenu(ctx, "unbound") != rendu["unbound"].encode("utf-8")
    pont_change = _contenus_pont(ctx) != [rendu[cle].encode("utf-8") for cle in PONT]
    for cle, chemin in CHEMINS.items():
        if cle != "geo" or geo:
            fichiers.ecrire(_p(ctx, chemin), rendu[cle], 0o644, ctx.racine if chemin in STRICTS else None)
    fichiers.ecrire(_p(ctx, TOML), en_toml(cfg), 0o640)
    ancien = _p(ctx, ANCIEN_PONT)
    contenu = fichiers.lire(ancien)
    if contenu is not None:
        refus = _refus_ancien_pont(contenu.decode("utf-8", "replace"))
        if refus is not None:                               # vérifié aux refus préalables : changé depuis
            raise refus
        ancien.unlink()                                     # sa copie est dans la sauvegarde
        pont_change = True                                  # pont fait main : networkd doit créer le sien
    return unbound_change, pont_change


def _valider(ctx: Contexte, geo: bool) -> None:
    controles = [(["nft", "-c", "-f", str(_p(ctx, CHEMINS["nft"]))], "nft refuse le pare-feu généré"),
                 (["unbound-checkconf"], "unbound-checkconf refuse la configuration DNS")]
    if geo:
        controles.append((NGINX_T, "nginx -t refuse la configuration"))
    for argv, motif in controles:
        r = ctx.executer(argv)
        if r.returncode == 124:                             # délai dépassé : rien n'est refusé, rien n'est appliqué
            raise Refus(f"{argv[0]} n'a pas fini à temps ({_sortie(r)}) : configuration non vérifiée, rien n'est "
                        "appliqué ; la box est peut-être saturée, réessayer")
        if r.returncode != 0:
            raise Refus(f"{motif} : {_sortie(r)}")


def _reprendre_lan_temporaire(ctx: Contexte, cfg: ConfigRouteur) -> None:
    """LAN fait main de gk2 : son dnsmasq s'arrête, ses baux sont repris, ses règles et 192.168.255.1/24 partent."""
    if _actif(ctx, "sbx-lan-dhcp.service"):
        _exiger(ctx, ["systemctl", "stop", "sbx-lan-dhcp.service"])
    baux = _p(ctx, BAUX)
    if not fichiers.lire(baux):                             # absent ou vide : les clients gardent leur adresse
        sources = sorted(p for p in _p(ctx, "/run").glob("sbx-lan-dhcp-*.leases")
                         if p.is_file() and not p.is_symlink())
        if sources:
            fichiers.ecrire(baux, b"".join(fichiers.lire(p) or b"" for p in sources), 0o644)
    _supprimer_regles(ctx, PREFIXE_TEMPORAIRE)
    for a in _adresses(ctx, "br-lan").get("br-lan", []):
        if a == cfg.adresse:
            continue
        argv = ["ip", "addr", "del", str(a), "dev", "br-lan"]
        r = ctx.executer(argv)
        # networkd retire lui-même ce que le nouveau .network ne déclare plus : course bénigne si l'adresse a disparu
        if r.returncode == 0 or (r.returncode == 2 and "Cannot assign requested address" in (r.stderr or "")
                                 and a not in _adresses(ctx, "br-lan").get("br-lan", [])):
            continue
        raise Echec(f"« {' '.join(argv)} » a échoué (code {r.returncode}) : {_sortie(r)}")


def _basculer(ctx: Contexte, cfg: ConfigRouteur, geo: bool, unbound_change: bool, pont_change: bool, suivi: _Suivi,
              liberer_unbound: Callable[[], None]) -> None:
    """Étapes 7 à 13, verrou Unbound tenu par l'appelant depuis la pose (5) : libéré après l'étape 10."""
    nft = str(_p(ctx, CHEMINS["nft"]))
    if _pont_a_recreer(ctx, pont_change, cfg.ports):                             # 7 : networkd n'asservit qu'à
        _exiger(ctx, SUPPRIMER_PONT)                                             # son propre netdev (br-lan seul)
    _exiger(ctx, ["networkctl", "reload"])                                       # crée br-lan depuis notre .netdev
    _exiger(ctx, ["networkctl", "reconfigure", *cfg.ports])                      # les ports, jamais br-lan
    _attendre_pont(ctx, cfg)                                                     # résultat relu, pas supposé
    _reprendre_lan_temporaire(ctx, cfg)                                          # 8
    _supprimer_regles(ctx, COMMENTAIRE_NFT)                                      # 9
    _exiger(ctx, ["nft", "-f", nft])
    if unbound_change:                                                           # 10 : nouvelle écoute
        _relancer_unbound(ctx, suivi)                                            # attendu jusqu'à sa vraie issue
    liberer_unbound()                                                            # la suite ne touche plus Unbound
    _exiger(ctx, ["systemctl", "enable", DHCP])                                  # 11
    _exiger(ctx, ["systemctl", "restart", DHCP])
    _attendre_dhcp_actif(ctx)
    if geo:                                                                      # 12
        _exiger(ctx, ["systemctl", "reload", "nginx.service"])
    ctx.executer(["systemctl", "stop", f"{MINUTEUR}.timer"])                     # 13 : code ignoré (souvent absent)
    # --collect : un retour en échec ne laisse pas l'unité chargée, le nom reste réutilisable
    _exiger(ctx, ["systemd-run", f"--unit={MINUTEUR}", f"--on-active={DELAI_RETOUR}", "--collect",
                  "--description=Retour automatique du mode routeur SecuBox sauf confirmation",
                  NETMODESCTL, "routeur-retour", "minuteur"])


def _connue(exc: BaseException) -> bool:
    return isinstance(exc, (Refus, Echec, OSError))


def _texte(exc: BaseException) -> str:
    return str(exc) if _connue(exc) else f"{exc.__class__.__name__} : {exc}"


def _appliquer(ctx: Contexte, cfg_dict: dict, acteur: str) -> None:
    try:
        _verifier_arbre(ctx)
        courant = _lire_etat(ctx)
        if courant["etat"] == "en_attente":
            raise Refus("une application attend déjà sa confirmation : confirmer ou revenir en arrière d'abord")
        cfg = depuis_dict(cfg_dict)                                              # 2
        liens = _adresses(ctx)
        verifier_reseaux(cfg, [a.network for nom_lien, adresses in liens.items()
                               if nom_lien not in ("br-lan", "lo") for a in adresses])
        _refus_prealables(ctx, liens)                                            # 3
    except (ErreurConfig, Refus) as exc:
        if not isinstance(exc, CheminRefuse):              # audité par _auditer_chemins
            _auditer(ctx, "appliquer-refus", acteur, str(exc))
        raise
    geo = _p(ctx, DOSSIER_GEO).is_dir()
    rendu = rendre(cfg)
    with _sans_interruption():                          # de la première écriture à la fin de la bascule
        etat_avant = fichiers.lire(_p(ctx, ETAT))           # remis tel quel si la validation refuse
        try:                                                                     # 4
            nom = fichiers.sauvegarder(_p(ctx, SAUVEGARDES), _utc(ctx).strftime("%Y%m%dT%H%M%SZ"), _geres(ctx),
                                       ctx.racine, STRICTS, proteger=courant["sauvegarde"])
        except fichiers.LienSymbolique as exc:
            refus = Refus(f"{exc.filename} est un lien symbolique : sauvegarde et écriture refusées")
            _auditer(ctx, "appliquer-refus", acteur, str(refus))
            raise refus from exc
        if not geo:
            _auditer(ctx, "geo-absente", acteur, f"{DOSSIER_GEO} absent : fragment géo non posé, nginx inchangé")
        erreurs: list[str] = []
        unbound_change = pont_change = True
        suivi = _Suivi()
        # verrou Unbound tenu sans trou de la pose (5) à la relance d'Unbound (10) : secubox-dns-lan ne relance pas
        # Unbound sur le nouveau drop-in à l'insu de la bascule, dont le retour se fie à `suivi` (revue I2)
        with contextlib.ExitStack() as verrou_unbound:
            try:
                # garde armée avant le premier fichier géré : une coupure d'ici à la fin revient au démarrage
                _ecrire_etat(ctx, "en_attente", acteur, nom)
                verrou_unbound.enter_context(_verrou_unbound(ctx))
                try:
                    unbound_change, pont_change = _poser(ctx, cfg, rendu, geo)   # 5
                    _valider(ctx, geo)                                           # 6
                except BaseException:
                    erreurs += _restaurer(ctx, nom)[1]                           # encore sous le verrou Unbound
                    raise
            except BaseException as exc:
                verrou_unbound.close()
                erreurs += _remettre_etat(ctx, etat_avant)
                suite = "fichiers et état d'avant remis" if not erreurs else "remise INCOMPLÈTE : " + " ; ".join(erreurs)
                _auditer(ctx, "appliquer-echec", acteur, f"{_texte(exc)} ; {suite}")
                if isinstance(exc, fichiers.LienSymbolique):
                    raise Refus(f"{exc.filename} est un lien symbolique ; {suite}") from exc
                if isinstance(exc, Refus):
                    raise Refus(f"{exc} ; {suite}") from exc
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
            try:
                _basculer(ctx, cfg, geo, unbound_change, pont_change, suivi, verrou_unbound.close)   # 7 à 13
            except BaseException as exc:                # même une exception imprévue défait la bascule
                verrou_unbound.close()                  # le retour reprend lui-même le verrou s'il relance Unbound
                _auditer(ctx, "appliquer-echec", acteur, f"{_texte(exc)} ; retour à la sauvegarde {nom}")
                erreurs = _retour(ctx, "echec", nom, unbound_relance=suivi.unbound_relance)
                suite = ("configuration précédente restaurée" if not erreurs
                         else "retour INCOMPLET : " + " ; ".join(erreurs))
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
    _auditer(ctx, "appliquer", acteur,
             f"pont {cfg.adresse}, DHCP {cfg.dhcp_debut}-{cfg.dhcp_fin} ({cfg.bail}), ports {' '.join(cfg.ports)} ; "
             f"{'Unbound redémarré' if unbound_change else 'Unbound inchangé, non redémarré'} ; "
             f"sauvegarde {nom} ; retour automatique dans {DELAI_RETOUR} s sauf confirmation")


def appliquer(ctx: Contexte, cfg_dict: dict, acteur: str) -> dict:
    _verifier_acteur(acteur)
    with _verrou(ctx), _auditer_chemins(ctx, acteur):                            # 1
        _appliquer(ctx, cfg_dict, acteur)
    return {**etat(ctx), "delai_confirmation": DELAI_RETOUR}


# --- confirmer, retour -------------------------------------------------------------------------------------------------

def confirmer(ctx: Contexte, acteur: str) -> dict:
    _verifier_acteur(acteur)
    with _verrou(ctx), _auditer_chemins(ctx, acteur):
        _verifier_arbre(ctx)
        courant = _lire_etat(ctx)
        if courant["etat"] != "en_attente":
            raise Refus(f"rien à confirmer : le mode routeur est « {courant['etat']} »")
        r = ctx.executer(["systemctl", "stop", f"{MINUTEUR}.timer"])
        _ecrire_etat(ctx, "actif", acteur, courant["sauvegarde"])
        detail = "mode routeur confirmé, retour automatique annulé"
        if r.returncode != 0:                               # sans danger : le minuteur ne revient plus hors attente
            detail += f" (arrêt du minuteur : code {r.returncode}, {_sortie(r)})"
        _auditer(ctx, "confirmer", acteur, detail)
    return etat(ctx)


def _retour_reseau(ctx: Contexte, ports: tuple[str, ...], pont_change: bool, cfg: ConfigRouteur | None) -> None:
    """Jamais `networkctl reconfigure br-lan`. Un .netdev déclare encore br-lan et ses fichiers ont changé : br-lan est
    supprimé avant reload, networkd le recrée et y asservit les ports. Seul un .network le vise (pont fait main
    d'origine) : gardé, networkd ne saurait pas le recréer ; reload le reconfigure (networkctl(1) : tout lien dont le
    .network change). Plus rien ne le déclare : supprimé (networkd ne supprime jamais un netdev dont le .netdev a
    disparu). Un routeur.toml restauré (`cfg`) : ses ports sans br-lan pour maître font aussi recréer le pont (revue
    I1), et le pont est relu ensuite comme à la bascule (revue I3 : jamais un retour réussi sur un LAN mort)."""
    netdev = _pont_declare(ctx, "netdev")
    if netdev and _pont_a_recreer(ctx, pont_change, cfg.ports if cfg is not None else None):
        _exiger(ctx, SUPPRIMER_PONT)
    _exiger(ctx, ["networkctl", "reload"])
    if netdev or _pont_declare(ctx):
        _exiger(ctx, ["networkctl", "reconfigure", *ports])
        if not netdev and not _pont_existe(ctx):            # pont fait main supprimé à la bascule, jamais recréé
            raise Echec("br-lan absent : seul un .network le déclare (pont fait main d'origine), networkd ne le "
                        "recrée pas ; le recréer à la main ou réappliquer le mode routeur")
    elif _pont_existe(ctx):
        _exiger(ctx, SUPPRIMER_PONT)
    if cfg is not None:
        _attendre_pont(ctx, cfg)


def _retour_pare_feu(ctx: Contexte) -> None:
    _supprimer_regles(ctx, COMMENTAIRE_NFT)
    fichier = _p(ctx, CHEMINS["nft"])
    if fichier.is_file():
        _exiger(ctx, ["nft", "-f", str(fichier)])
    elif ctx.executer(["nft", "list", "table", "inet", TABLE_NFT]).returncode == 0:
        _exiger(ctx, ["nft", "delete", "table", "inet", TABLE_NFT])


def _duree_systemd(texte: str) -> float | None:
    """Durée au format de systemd, en secondes (`infinity` : math.inf) ; illisible : None."""
    texte = texte.strip()
    if texte == "infinity":
        return math.inf
    total, pos = 0.0, 0
    while pos < len(texte):
        m = _COMPOSANTE_DUREE.match(texte, pos)
        if m is None:
            return None
        total += float(m.group(1)) * _UNITES_DUREE[m.group(2) or ""]
        pos = m.end()
    return total if pos else None


def _delai_unbound(ctx: Contexte) -> float:
    """Arrêt + démarrage tels que l'unité les borne, + MARGE_UNBOUND, dans [DELAI_UNBOUND_MIN, DELAI_UNBOUND_MAX].
    Les deux valeurs sont additionnées : leur ordre de sortie (celui du bus) est indifférent. Illisible : le plafond,
    mieux vaut attendre un Unbound lent que déclarer en échec un redémarrage qui aboutit."""
    r = ctx.executer(["systemctl", "show", "-p", "TimeoutStopUSec", "-p", "TimeoutStartUSec", "--value", UNBOUND])
    durees = [_duree_systemd(ligne) for ligne in (r.stdout or "").splitlines()] if r.returncode == 0 else []
    if len(durees) != 2 or any(d is None for d in durees):
        return DELAI_UNBOUND_MAX
    return min(max(sum(d for d in durees if d is not None) + MARGE_UNBOUND, DELAI_UNBOUND_MIN), DELAI_UNBOUND_MAX)


def _horodatage_unbound(ctx: Contexte, propriete: str) -> int | None:
    """Horodatage monotone (µs) d'Unbound ; illisible : None."""
    r = ctx.executer(["systemctl", "show", "-p", propriete, "--value", UNBOUND])
    valeur = (r.stdout or "").strip()
    return int(valeur) if r.returncode == 0 and valeur.isascii() and valeur.isdigit() else None


def _redemarrer_unbound(ctx: Contexte) -> None:
    """Retour : relance Unbound sous le verrou partagé avec secubox-dns-lan (la bascule le tient déjà)."""
    with _verrou_unbound(ctx):
        _relancer_unbound(ctx)


def _relancer_unbound(ctx: Contexte, suivi: _Suivi | None = None) -> None:
    """Relance Unbound sans bloquer et attend sa vraie issue ; l'appelant tient le verrou Unbound.

    Succès : actif ET entré dans cet état après la relance (ActiveEnterTimestampMonotonic plus récent) ; tant que le
    travail attend dans la file de PID 1, `is-active` rend encore l'état d'avant. Échec : « failed » APRÈS le début du
    nouveau démarrage (InactiveExitTimestampMonotonic plus récent ; un Unbound déjà en échec ne compte pas), ou délai
    déduit de l'unité dépassé. `suivi.unbound_relance` dès que la relance est acceptée : le nouveau drop-in sera
    chargé, le retour d'une bascule en échec devra relancer Unbound sur l'ancien."""
    delai = _delai_unbound(ctx)
    entree = _horodatage_unbound(ctx, "ActiveEnterTimestampMonotonic")
    sortie = _horodatage_unbound(ctx, "InactiveExitTimestampMonotonic")
    if entree is None or sortie is None:
        raise Echec(f"horodatages de {UNBOUND} illisibles : son nouveau démarrage ne pourrait pas être reconnu ; "
                    "non redémarré")
    limite = ctx.monotone() + delai
    _exiger(ctx, ["systemctl", "restart", "--no-block", UNBOUND])
    if suivi is not None:
        suivi.unbound_relance = True
    while True:
        etat_unbound = (ctx.executer(["systemctl", "is-active", UNBOUND]).stdout or "").strip()
        if etat_unbound == "active" and (_horodatage_unbound(ctx, "ActiveEnterTimestampMonotonic") or 0) > entree:
            return
        if etat_unbound == "failed" and (_horodatage_unbound(ctx, "InactiveExitTimestampMonotonic") or 0) > sortie:
            raise Echec(f"{UNBOUND} a échoué à son redémarrage ; voir journalctl -u {UNBOUND}")
        if ctx.monotone() >= limite:
            raise Echec(f"{UNBOUND} n'est pas redevenu actif en {delai:g} s (arrêt et démarrage bornés par "
                        f"l'unité, + {MARGE_UNBOUND:g} s) ; dernier état : {etat_unbound or 'inconnu'} ; "
                        f"voir journalctl -u {UNBOUND}")
        ctx.attendre(PAUSE_UNBOUND)


def _sans_attente(bloquer: bool) -> list[str]:
    """Au démarrage, secubox-netmodes-retour-boot est ordonné AVANT secubox-lan-dhcp (et nginx attend le réseau) :
    attendre leur relance bloquerait jusqu'au délai. La relance part alors sans attendre et s'exécute après."""
    return [] if bloquer else ["--no-block"]


def _retour_dhcp(ctx: Contexte, bloquer: bool = True) -> None:
    if _p(ctx, CHEMINS["dhcp"]).is_file():
        _exiger(ctx, ["systemctl", "restart", *_sans_attente(bloquer), DHCP])
        if bloquer:                                         # au démarrage il part après nous : rien à attendre
            _attendre_dhcp_actif(ctx)
    else:                                                   # un arrêt n'attend jamais un démarrage ordonné après lui
        _exiger(ctx, ["systemctl", "disable", "--now", DHCP])


def _recharger_nginx(ctx: Contexte, bloquer: bool = True) -> None:
    if _p(ctx, DOSSIER_GEO).is_dir():
        _exiger(ctx, ["systemctl", "reload", *_sans_attente(bloquer), "nginx.service"])


def _retour(ctx: Contexte, acteur: str, nom: str | None = None, unbound_relance: bool | None = None) -> list[str]:
    with _sans_interruption():
        _verifier_arbre(ctx)
        return _restaurer_et_relancer(ctx, acteur, nom, unbound_relance)


def _config_restauree(ctx: Contexte) -> ConfigRouteur | None:
    """routeur.toml remis par le retour ; absent ou illisible : None (le retour n'en dépend jamais, relecture I1)."""
    if not os.path.lexists(_p(ctx, TOML)):
        return None
    try:
        return charger(_p(ctx, TOML))
    except (ErreurConfig, OSError, ValueError, TypeError, RecursionError):
        return None


def _restaurer_et_relancer(ctx: Contexte, acteur: str, nom: str | None, unbound_relance: bool | None) -> list[str]:
    """Restaure une sauvegarde et la remet en service ; continue après une erreur et les renvoie toutes.
    Sans `nom` : celle de la dernière application réussie (fichier d'état), sinon la plus récente — une application
    refusée à la validation laisse une sauvegarde identique à l'état courant, qui ne doit pas masquer la bonne.
    `unbound_relance` (retour d'une bascule en échec) : Unbound n'est relancé que si la bascule l'a relancé ; sinon
    (minuteur, démarrage, administrateur : la bascule avait abouti) si le drop-in restauré diffère de celui en place."""
    noms = fichiers.sauvegardes(_p(ctx, SAUVEGARDES), ctx.racine)
    if nom is None:
        reference = _lire_etat(ctx)["sauvegarde"]           # fichier non fiable : seul un nom listé est retenu
        nom = reference if reference in noms else (noms[-1] if noms else None)
    if nom is None or nom not in noms:
        raise Refus("aucune sauvegarde du mode routeur : rien à restaurer")
    ports_avant = _ports(ctx)
    unbound_avant = _contenu(ctx, "unbound")
    pont_avant = _contenus_pont(ctx)
    try:
        absents, erreurs = _restaurer(ctx, nom)
    except OSError as exc:
        raise Echec(f"sauvegarde {nom} inutilisable : {exc}") from exc
    ports = tuple(p for p in PORTS_LAN if p in {*ports_avant, *_ports(ctx)}) or PORTS_LAN
    if unbound_relance is None:
        unbound_change = _contenu(ctx, "unbound") != unbound_avant  # identique : le DNS de la box n'est pas coupé
        pas_relance = ", Unbound inchangé, non redémarré"
    else:                                                       # revue I2 : 2,5 à 5 min sans DNS sur gk2 sinon
        unbound_change = unbound_relance
        pas_relance = ", Unbound jamais relancé par la bascule, non redémarré"
    pont_change = _contenus_pont(ctx) != pont_avant             # identiques : le LAN n'est pas coupé
    cfg = _config_restauree(ctx)
    bloquer = acteur != "demarrage"
    etapes = [("réseau", lambda: _retour_reseau(ctx, ports, pont_change, cfg)),
              ("pare-feu", lambda: _retour_pare_feu(ctx))]
    if unbound_change:
        etapes.append(("Unbound", lambda: _redemarrer_unbound(ctx)))
    etapes += [("DHCP", lambda: _retour_dhcp(ctx, bloquer)), ("nginx", lambda: _recharger_nginx(ctx, bloquer))]
    for nom_etape, etape in etapes:
        try:
            etape()
        except (Echec, Refus, OSError) as exc:              # chaque étape remise compte : on poursuit
            erreurs.append(f"{nom_etape} : {exc}")
    ctx.executer(["systemctl", "stop", f"{MINUTEUR}.timer"])  # code ignoré : absent après échéance ou confirmation
    nouvel = "inactif" if TOML in absents else "actif"
    try:
        _ecrire_etat(ctx, nouvel, acteur, nom)
    except OSError as exc:
        erreurs.append(f"état : {exc}")
    _auditer(ctx, "retour", acteur, f"sauvegarde {nom} restaurée, état {nouvel}"
             + ("" if unbound_change else pas_relance)
             + (f" ; INCOMPLET : {' ; '.join(erreurs)}" if erreurs else ""))
    return erreurs


def retour(ctx: Contexte, acteur: str) -> dict:
    _verifier_acteur(acteur)
    # le minuteur n'a qu'une chance : il attend le verrou au lieu de laisser la config non gardée
    attente = DELAI_VERROU_RETOUR if acteur in ("minuteur", "demarrage") else DELAI_VERROU_ACTION
    with _verrou(ctx, attente), _auditer_chemins(ctx, acteur):
        _verifier_arbre(ctx)
        courant = _lire_etat(ctx)["etat"]
        if acteur == "minuteur" and courant != "en_attente":   # échu après une confirmation : ne rien défaire
            _auditer(ctx, "retour-ignore", acteur, f"minuteur échu hors attente (état {courant}) : rien à faire")
            return etat(ctx)
        erreurs = _retour(ctx, acteur)
    if erreurs:
        raise Echec("retour incomplet : " + " ; ".join(erreurs))
    return etat(ctx)


def retour_si_en_attente(ctx: Contexte) -> dict:
    """Au démarrage : le minuteur transitoire a disparu avec le redémarrage, l'attente non confirmée est défaite."""
    with _verrou(ctx, DELAI_VERROU_RETOUR), _auditer_chemins(ctx, "demarrage"):
        _verifier_arbre(ctx)
        courant = _lire_etat(ctx)["etat"]
        if courant != "en_attente":
            return {"etat": courant}
        erreurs = _retour(ctx, "demarrage")
    if erreurs:
        raise Echec("retour incomplet : " + " ; ".join(erreurs))
    return etat(ctx)


# --- ports du switch (#3190) -------------------------------------------------------------------------------------------

def _verifier_port(port) -> None:
    if not isinstance(port, str) or port not in PORTS_LAN:
        raise Refus(f"port refusé : seuls {', '.join(PORTS_LAN)} sont actionnables")


def _rendu_coupe(port: str) -> str:
    return (f"# SPDX-License-Identifier: LicenseRef-CMSD-1.0\n# {MARQUE}\n"
            f"# {port} coupé (netmodesctl port-couper) : hors du pont et baissé ; netmodesctl port-retablir le rétablit\n"
            f"[Match]\nName={port}\n\n[Link]\nActivationPolicy=down\n")


# Ce que la vérification attend du port : coupé ; rétabli au pont (mode routeur actif et port du pont configuré) ;
# rétabli hors du pont (sinon : décision prise hors du mode routeur, ni br-lan ni .network du 05 n'attendent le port) ;
# isolé (#3201 : hors du pont, UP, sa passerelle portée).
COUPE, AU_PONT, LEVE, ISOLE = "coupé", "au pont", "levé", "isolé"
_ATTENDUS = {COUPE: "hors de br-lan et baissé", AU_PONT: "br-lan pour maître", LEVE: "UP",
             ISOLE: "hors de br-lan, UP et sa passerelle portée"}
_DITS = {COUPE: "coupé", AU_PONT: "rétabli", LEVE: "rétabli", ISOLE: "isolé"}


def _lien_port(ctx: Contexte, port: str) -> dict:
    return next(iter(_json_liens(ctx.executer(["ip", "-j", "link", "show", "dev", port]))), {})


def _constat_port(lien: dict, attendu: str, passerelle: IPv4Interface | None = None,
                  adresses: set[IPv4Interface] | None = None) -> str | None:
    """None : l'état voulu est constaté ; sinon ce qui est vu. COUPE : sans br-lan pour maître ET baissé (ni drapeau UP,
    état DOWN : sans câble, un port UP est aussi DOWN) ; AU_PONT : br-lan pour maître, porteuse ou non ; LEVE :
    drapeau UP, maître ou non ; ISOLE : sans br-lan pour maître, drapeau UP (porteuse ou non) et `passerelle` parmi
    les `adresses` du port. Un port illisible n'est jamais constaté."""
    maitre = lien.get("master")
    drapeaux = lien.get("flags") or []
    operstate = str(lien.get("operstate") or "")
    portee = passerelle is not None and passerelle in (adresses or set())
    if attendu == COUPE:
        constate = maitre != "br-lan" and "UP" not in drapeaux and operstate.upper() == "DOWN"
    elif attendu == AU_PONT:
        constate = maitre == "br-lan"
    elif attendu == ISOLE:
        constate = maitre != "br-lan" and "UP" in drapeaux and portee
    else:
        constate = "UP" in drapeaux
    if constate:
        return None
    if not lien:
        return "état illisible"
    vu = f"maître {maitre or 'aucun'}, {'UP' if 'UP' in drapeaux else 'baissé'}, état {operstate or 'inconnu'}"
    return vu + (f", {passerelle} {'portée' if portee else 'absente'}" if attendu == ISOLE else "")


def _adresses_port(ctx: Contexte, port: str) -> set[IPv4Interface]:
    """IPv4 relues sur le port seul (`ip -j -4 addr show dev <port>`) ; port absent ou sortie illisible : aucune."""
    return _ipv4_des_liens(_json_liens(ctx.executer(["ip", "-j", "-4", "addr", "show", "dev", port])))


def _attendre_port(ctx: Contexte, port: str, attendu: str, dit: str | None = None) -> None:
    """Le résultat est relu (`ip -j link show dev <port>`, et pour ISOLE `ip -j -4 addr show dev <port>` ; jamais
    br-lan nommé), pas déduit des codes de networkctl. `dit` : ce que l'échec dit du port (« rendu au LAN »)."""
    limite = ctx.monotone() + DELAI_PORT
    passerelle = isolement.passerelle(port) if attendu == ISOLE else None
    while True:
        lien = _lien_port(ctx, port)
        adresses = _adresses_port(ctx, port) if attendu == ISOLE else None
        constat = _constat_port(lien, attendu, passerelle, adresses)
        if constat is None:
            return
        if ctx.monotone() >= limite:
            raise Echec(f"{port} n'est pas {dit or _DITS[attendu]} après {DELAI_PORT:g} s : "
                        f"{constat} ; attendu : {_ATTENDUS[attendu]} (networkctl status {port})")
        ctx.attendre(PAUSE_PORT)


def _lever_port(ctx: Contexte, port: str) -> bool:
    """Rétabli hors du pont : le fichier de coupure retiré, plus aucun .network ne vise peut-être le port (netplan en
    pose un sur gk2, pas forcément ailleurs) et networkd le laisse baissé. Toujours pas UP après reload et reconfigure :
    `ip link set dev <port> up` (le port seul, jamais eth* ni br-lan). Renvoie vrai s'il a fallu le lever."""
    if _constat_port(_lien_port(ctx, port), LEVE) is None:
        return False
    _exiger(ctx, ["ip", "link", "set", "dev", port, "up"])
    return True


def _preparer_port(ctx: Contexte, port: str, chemin: Path, coupe: bool) -> tuple[bytes | None, str]:
    """Gardes, sans aucune commande. Couper : mode routeur actif et port du pont configuré. Rétablir : en tout mode
    (une coupure est une décision de l'administrateur, indépendante du mode routeur, qui survit à tout retour).
    Renvoie le fichier de coupure tel qu'il est (None : absent ; remis tel quel en cas d'échec) et l'état attendu.
    Un port isolé (#3201) n'est ni coupé ni rétabli : son .network d'isolement le tient hors du pont, seul « Rendre au
    LAN » l'en retire (rétablir laisserait le port isolé en se disant réussi, ou échouerait sur le pont attendu)."""
    _verifier_arbre(ctx)
    if port in ports_isoles(ctx):
        raise Refus(f"{port} est isolé : le rendre au LAN d'abord" if coupe
                    else f"{port} est isolé, pas coupé : « Rendre au LAN » le rattache au pont")
    courant = _lire_etat(ctx)["etat"]
    if coupe and courant != "actif":
        raise Refus(f"le mode routeur est « {courant} » : un port ne se coupe qu'en mode routeur actif (appliqué puis "
                    "confirmé) ; il se rétablit en tout mode")
    try:
        cfg = charger(_p(ctx, TOML)) if os.path.lexists(_p(ctx, TOML)) else None
    except ErreurConfig as exc:
        if coupe:
            raise Refus(f"configuration du mode routeur illisible ({exc}) : ports du pont inconnus") from exc
        cfg = None                                          # rétablir : vérifié levé, sans le pont
    au_pont = courant == "actif" and cfg is not None and port in cfg.ports
    if coupe and not au_pont:
        raise Refus(f"{port} n'est pas un port du pont (ports configurés : "
                    f"{' '.join(cfg.ports) if cfg is not None else 'aucun'}) : rien à couper")
    try:
        avant = fichiers.lire(chemin)
    except fichiers.LienSymbolique as exc:
        raise Refus(f"{exc.filename} est un lien symbolique : ni suivi, ni remplacé") from exc
    except OSError as exc:
        raise Refus(f"{chemin} illisible ({exc.__class__.__name__}) : le corriger d'abord") from exc
    return avant, COUPE if coupe else AU_PONT if au_pont else LEVE


def _remettre_port(ctx: Contexte, chemin: Path, avant: bytes | None, port: str) -> list[str]:
    """Remet le fichier de coupure tel qu'il était (absent compris), puis le fait relire par networkd (le port seul) ;
    continue après une erreur et les renvoie toutes. Aucune nouvelle attente : l'échec est déjà rendu."""
    erreurs: list[str] = []
    try:
        if avant is None:
            chemin.unlink(missing_ok=True)
        else:
            fichiers.ecrire(chemin, avant, 0o644)
    except OSError as exc:
        erreurs.append(f"fichier : {exc}")
    for argv in (["networkctl", "reload"], ["networkctl", "reconfigure", port]):
        try:
            _exiger(ctx, argv)
        except Echec as exc:
            erreurs.append(str(exc))
    return erreurs


def _agir_port(ctx: Contexte, port: str, acteur: str, coupe: bool) -> dict:
    _verifier_acteur(acteur)
    _verifier_port(port)                                    # liste blanche, avant tout (jamais eth*, jamais br-lan)
    action = "port-couper" if coupe else "port-retablir"
    chemin = _p(ctx, FICHIER_COUPE.format(port=port))
    with _verrou(ctx), _auditer_chemins(ctx, acteur):
        try:
            avant, attendu = _preparer_port(ctx, port, chemin, coupe)
        except Refus as exc:
            if not isinstance(exc, CheminRefuse):          # audité par _auditer_chemins
                _auditer(ctx, f"{action}-refus", acteur, str(exc))
            raise
        leve = False
        with _sans_interruption():                          # de l'écriture à la vérification (ou à la remise)
            try:
                if coupe:
                    fichiers.ecrire(chemin, _rendu_coupe(port), 0o644)
                else:
                    chemin.unlink(missing_ok=True)
                _exiger(ctx, ["networkctl", "reload"])
                _exiger(ctx, ["networkctl", "reconfigure", port])           # le port seul, jamais br-lan
                if attendu == LEVE:
                    leve = _lever_port(ctx, port)
                _attendre_port(ctx, port, attendu)
            except BaseException as exc:                    # même une exception imprévue remet l'état d'avant
                erreurs = _remettre_port(ctx, chemin, avant, port)
                suite = ("fichier d'avant remis, networkd rechargé" if not erreurs
                         else "remise INCOMPLÈTE : " + " ; ".join(erreurs))
                _auditer(ctx, f"{action}-echec", acteur, f"{_texte(exc)} ; {suite}")
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
        fichier = FICHIER_COUPE.format(port=port)
        _auditer(ctx, action, acteur,
                 f"{port} coupé : hors du pont et baissé ({fichier})" if coupe
                 else f"{port} rétabli : br-lan pour maître ({fichier} retiré)" if attendu == AU_PONT
                 else f"{port} rétabli hors du pont : UP{' (ip link set up)' if leve else ''} ({fichier} retiré)")
    return etat(ctx)


def port_couper(ctx: Contexte, port: str, acteur: str) -> dict:
    return _agir_port(ctx, port, acteur, coupe=True)


def port_retablir(ctx: Contexte, port: str, acteur: str) -> dict:
    return _agir_port(ctx, port, acteur, coupe=False)


# --- isoler un port, le rendre au LAN (#3201) --------------------------------------------------------------------------
# Un port isolé sort du pont par 04-secubox-port-<port>-isole.network (le mécanisme de la coupure : premier .network
# trouvé dans l'ordre lexical, avant le 05 qui le met au pont) et porte son /24 de la réserve 192.168.248.0/22. Le DHCP
# de la box le sert par un fragment de dnsmasq (arbre root seul), Unbound y écoute d'avance (drop-in du mode routeur :
# isoler ne le redémarre jamais), la table nft du port ne lui ouvre que l'Internet. Comme une coupure, c'est une décision
# de l'administrateur qui survit à tout retour du mode routeur ; « Rendre au LAN » (rattacher) est permis en tout mode.
REFUS_UNBOUND = ("Unbound n'écoute pas encore les passerelles des ports isolés : réappliquer le mode routeur "
                 "(Unbound redémarre, 2 à 4 min sans DNS) puis isoler")


def _chemins_isolement(ctx: Contexte, port: str) -> dict[str, Path]:
    return {cle: _p(ctx, chemin) for cle, chemin in isolement.chemins(port).items()}


def _verifier_arbre_isolement(ctx: Contexte, port: str) -> None:
    """L'arbre root seul, et le fragment DHCP qui y vit : dnsmasq root le lit brut, comme lan-dhcp.conf."""
    _verifier_arbre(ctx)
    _chemin_sur(ctx, isolement.chemins(port)["dhcp"])


def _lire_isolement(chemins: dict[str, Path]) -> dict[str, bytes | None]:
    """Les trois fichiers tels qu'ils sont (None : absent), remis tels quels en cas d'échec ; jamais un lien suivi."""
    avant: dict[str, bytes | None] = {}
    for cle, chemin in chemins.items():
        try:
            avant[cle] = fichiers.lire(chemin)
        except fichiers.LienSymbolique as exc:
            raise Refus(f"{exc.filename} est un lien symbolique : ni suivi, ni remplacé") from exc
        except OSError as exc:
            raise Refus(f"{chemin} illisible ({exc.__class__.__name__}) : le corriger d'abord") from exc
    return avant


def _poser_fichier(ctx: Contexte, cle: str, chemin: Path, contenu: bytes | str | None) -> None:
    """Pose `contenu` en 0644 (None : retire le fichier). Le fragment DHCP, dans l'arbre root seul, est écrit ou retiré
    sous contrôle strict ; le .network et le .nft, lus par networkd et nft, comme le fichier de coupure."""
    strict = ctx.racine if cle == "dhcp" else None
    if contenu is not None:
        fichiers.ecrire(chemin, contenu, 0o644, strict)
        return
    if strict is not None:
        fichiers.verifier_sur(strict, chemin)
    chemin.unlink(missing_ok=True)


def _retirer_pare_feu_isole(ctx: Contexte, port: str) -> None:
    """Règles d'entrée du port, par leur préfixe (`secubox netmodes isole <port>`, jamais celui du LAN), puis sa table
    si elle existe : idempotent, sans toucher au pare-feu du LAN ni à celui des autres ports isolés."""
    _supprimer_regles(ctx, f"{isolement.COMMENTAIRE} {port}")
    table = isolement.table(port)
    if ctx.executer(["nft", "list", "table", "inet", table]).returncode == 0:
        _exiger(ctx, ["nft", "delete", "table", "inet", table])


def _relancer_dhcp(ctx: Contexte) -> None:
    """dnsmasq ne relit ses fragments qu'à son démarrage ; relancé, il est relu actif (_attendre_dhcp_actif)."""
    _exiger(ctx, ["systemctl", "restart", DHCP])
    _attendre_dhcp_actif(ctx)


def _remettre_isolement(ctx: Contexte, port: str, chemins: dict[str, Path], avant: dict[str, bytes | None],
                        dhcp: bool) -> list[str]:
    """Remet les trois fichiers tels qu'ils étaient (absents compris), puis networkd (le port seul), le pare-feu du port
    et, si `dhcp`, le DHCP du LAN sur eux ; continue après chaque erreur, même imprévue, et les renvoie toutes. Le DHCP
    relancé est relu (Review Focus 4) : un LAN laissé sans DHCP n'est jamais rendu comme une remise réussie."""
    erreurs: list[str] = []
    non_remis = set()
    for cle, chemin in chemins.items():
        try:
            _poser_fichier(ctx, cle, chemin, avant[cle])
        except OSError as exc:
            non_remis.add(cle)
            erreurs.append(f"{cle} : {exc}")
    etapes: list[tuple[str, Callable[[], object]]] = [
        ("networkd", lambda: _exiger(ctx, ["networkctl", "reload"])),
        ("networkd", lambda: _exiger(ctx, ["networkctl", "reconfigure", port])),
        ("pare-feu", lambda: _retirer_pare_feu_isole(ctx, port))]
    if avant["nft"] is not None and "nft" not in non_remis:          # .nft d'avant remis : rechargé tel quel
        etapes.append(("pare-feu", lambda: _exiger(ctx, ["nft", "-f", str(chemins["nft"])])))
    if dhcp:
        etapes.append(("DHCP", lambda: _relancer_dhcp(ctx)))
    for nom, etape in etapes:
        try:
            etape()
        except Exception as exc:                            # chaque étape remise compte, même après une imprévue
            erreurs.append(f"{nom} : {_texte(exc)}")
    return erreurs


def _auditer_echec_isolement(ctx: Contexte, action: str, acteur: str, exc: BaseException, erreurs: list[str]) -> str:
    suite = "fichiers d'avant remis et rechargés" if not erreurs else "remise INCOMPLÈTE : " + " ; ".join(erreurs)
    _auditer(ctx, f"{action}-echec", acteur, f"{_texte(exc)} ; {suite}")
    return suite


def _preparer_isoler(ctx: Contexte, port: str,
                     chemins: dict[str, Path]) -> tuple[dict[str, str], dict[str, bytes | None]]:
    """Gardes, sans aucune commande d'action (lectures seules : `systemctl is-active`, `ip -j -4 addr`). Renvoie les
    trois fichiers rendus et ceux d'avant (remis tels quels en cas d'échec)."""
    _verifier_arbre_isolement(ctx, port)
    courant = _lire_etat(ctx)["etat"]
    if courant != "actif":
        raise Refus(f"le mode routeur est « {courant} » : un port ne s'isole qu'en mode routeur actif (appliqué puis "
                    "confirmé) ; il se rend au LAN en tout mode")
    try:
        cfg = charger(_p(ctx, TOML)) if os.path.lexists(_p(ctx, TOML)) else None
    except ErreurConfig as exc:
        raise Refus(f"configuration du mode routeur illisible ({exc}) : ports du pont et WAN inconnus") from exc
    if cfg is None or port not in cfg.ports:
        raise Refus(f"{port} n'est pas un port du pont (ports configurés : "
                    f"{' '.join(cfg.ports) if cfg is not None else 'aucun'}) : rien à isoler")
    if port in ports_coupes(ctx):
        raise Refus(f"{port} est coupé : le rétablir d'abord")
    if port in ports_isoles(ctx):
        raise Refus(f"{port} est déjà isolé")
    if not _actif(ctx, DHCP):
        raise Refus(f"{DHCP} n'est pas actif : le port isolé n'aurait pas d'adresse ; réappliquer le mode routeur "
                    "d'abord")
    _verifier_inclusion_nft(ctx)                            # sinon la table du port disparaîtrait au redémarrage
    # Unbound doit déjà écouter les passerelles (drop-in de 1.6.0) : isoler ne le redémarre jamais (2 à 4 min sans DNS
    # pour toute la box sur gk2). Absent ou illisible : pas à jour (Review Focus 3).
    try:
        unbound = fichiers.lire(_p(ctx, CHEMINS["unbound"]))
    except OSError:
        unbound = None
    if unbound != rendre(cfg)["unbound"].encode("utf-8"):
        raise Refus(REFUS_UNBOUND)
    reseau = isolement.passerelle(port).network
    try:
        liens = _adresses(ctx)
    except Echec as exc:
        raise Refus(f"adresses des interfaces illisibles ({exc}) : impossible de vérifier que {reseau} est libre") \
            from exc
    for nom, adresses in sorted(liens.items()):
        for a in adresses:
            if nom != port and a.network.overlaps(reseau):
                raise Refus(f"{reseau} chevauche {a.network} porté par {nom} : {port} ne peut pas y être isolé ; "
                            "libérer ce réseau d'abord")
    return isolement.rendre(port, cfg.wan), _lire_isolement(chemins)


def port_isoler(ctx: Contexte, port: str, acteur: str) -> dict:
    """Sort `port` du pont vers son propre /24, avec le DHCP et le DNS de la box, Internet seul (mode routeur actif)."""
    _verifier_acteur(acteur)
    _verifier_port(port)                                    # liste blanche, avant tout (jamais eth*, jamais br-lan)
    chemins = _chemins_isolement(ctx, port)
    with _verrou(ctx), _auditer_chemins(ctx, acteur):
        try:
            rendu, avant = _preparer_isoler(ctx, port, chemins)
        except Refus as exc:
            if not isinstance(exc, CheminRefuse):          # audité par _auditer_chemins
                _auditer(ctx, "port-isoler-refus", acteur, str(exc))
            raise
        nft = str(chemins["nft"])
        with _sans_interruption():                          # de la première écriture à la vérification (ou à la remise)
            try:
                fichiers.creer_dossiers(_p(ctx, isolement.DOSSIER_DHCP), 0o700, ctx.racine)
                for cle in ("network", "nft", "dhcp"):
                    _poser_fichier(ctx, cle, chemins[cle], rendu[cle])
                _exiger(ctx, ["nft", "-c", "-f", nft])
                _exiger(ctx, ["networkctl", "reload"])
                _exiger(ctx, ["networkctl", "reconfigure", port])           # le port seul, jamais br-lan
                _supprimer_regles(ctx, f"{isolement.COMMENTAIRE} {port}")   # idempotence : jamais deux fois
                _exiger(ctx, ["nft", "-f", nft])
                _attendre_port(ctx, port, ISOLE)                            # adresse posée AVANT la relance du DHCP
                _relancer_dhcp(ctx)                                         # nouveau fragment lu, relu actif
            except BaseException as exc:                    # même une exception imprévue remet l'état d'avant
                # le DHCP tournait (garde) : relancé sur les fichiers d'avant, le LAN n'en reste jamais privé
                erreurs = _remettre_isolement(ctx, port, chemins, avant, dhcp=True)
                suite = _auditer_echec_isolement(ctx, "port-isoler", acteur, exc, erreurs)
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
        passerelle = isolement.passerelle(port)
        _auditer(ctx, "port-isoler", acteur,
                 f"{port} isolé : {passerelle.network}, passerelle {passerelle.ip} (DHCP et DNS de la box), Internet "
                 f"seul ({', '.join(isolement.chemins(port).values())})")
    return etat(ctx)


def _preparer_rattacher(ctx: Contexte, port: str, chemins: dict[str, Path]) -> tuple[str, dict[str, bytes | None]]:
    """Gardes, sans aucune commande. En tout mode, comme rétablir : rendu au pont si le mode routeur est actif et le
    port du pont configuré, sinon relevé. Renvoie l'état attendu et les fichiers d'avant."""
    _verifier_arbre_isolement(ctx, port)
    presents = [isolement.chemins(port)[cle] for cle, chemin in chemins.items() if os.path.lexists(chemin)]
    if not presents:
        raise Refus(f"{port} n'est pas isolé")
    if port in ports_coupes(ctx):                           # fait main : couper et isoler se refusent l'un l'autre
        raise Refus(f"{port} est à la fois coupé ({FICHIER_COUPE.format(port=port)}) et isolé ({', '.join(presents)}) "
                    ": état fait main, rien n'est deviné ; retirer l'un des deux à la main d'abord")
    courant = _lire_etat(ctx)["etat"]
    try:
        cfg = charger(_p(ctx, TOML)) if courant == "actif" and os.path.lexists(_p(ctx, TOML)) else None
    except ErreurConfig:
        cfg = None                                          # vérifié levé, sans le pont
    return AU_PONT if cfg is not None and port in cfg.ports else LEVE, _lire_isolement(chemins)


def port_rattacher(ctx: Contexte, port: str, acteur: str) -> dict:
    """« Rendre au LAN » : retire l'isolement de `port`, en tout mode."""
    _verifier_acteur(acteur)
    _verifier_port(port)                                    # liste blanche, avant tout (jamais eth*, jamais br-lan)
    chemins = _chemins_isolement(ctx, port)
    with _verrou(ctx), _auditer_chemins(ctx, acteur):
        try:
            attendu, avant = _preparer_rattacher(ctx, port, chemins)
        except Refus as exc:
            if not isinstance(exc, CheminRefuse):          # audité par _auditer_chemins
                _auditer(ctx, "port-rattacher-refus", acteur, str(exc))
            raise
        leve = dhcp_relance = False
        with _sans_interruption():                          # de la première suppression à la vérification
            try:
                # fragment DHCP d'abord : une coupure entre deux suppressions ne laisse jamais un fragment pour un
                # port sans adresse (dnsmasq en boucle, plus de DHCP du LAN)
                for cle in ("dhcp", "network", "nft"):
                    _poser_fichier(ctx, cle, chemins[cle], None)
                _exiger(ctx, ["networkctl", "reload"])
                _exiger(ctx, ["networkctl", "reconfigure", port])           # le port seul, jamais br-lan
                _retirer_pare_feu_isole(ctx, port)
                if _actif(ctx, DHCP):                       # arrêté (mode routeur inactif) : rien à relancer
                    dhcp_relance = True
                    _relancer_dhcp(ctx)
                if attendu == LEVE:
                    leve = _lever_port(ctx, port)
                _attendre_port(ctx, port, attendu, "rendu au LAN")
            except BaseException as exc:                    # même une exception imprévue remet l'état d'avant
                # DHCP relancé ici seulement s'il l'a été : sinon dnsmasq tourne encore sur les fichiers d'avant
                erreurs = _remettre_isolement(ctx, port, chemins, avant, dhcp=dhcp_relance)
                suite = _auditer_echec_isolement(ctx, "port-rattacher", acteur, exc, erreurs)
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
        _auditer(ctx, "port-rattacher", acteur,
                 f"{port} rendu au LAN : br-lan pour maître (fichiers d'isolement retirés)" if attendu == AU_PONT
                 else f"{port} rendu au LAN hors du pont : UP{' (ip link set up)' if leve else ''} "
                      "(fichiers d'isolement retirés)")
    return etat(ctx)


# --- baux DHCP fixes du LAN ------------------------------------------------------------------------------------------------
# Liste dans /etc/secubox/netmodes/baux-fixes.toml (hors routeur.toml : un retour du mode routeur ne la défait pas), rendue
# en dhcp.d/baux-fixes.conf (arbre root seul). Chaque action : verrou, ancien contenu gardé, écriture atomique,
# `dnsmasq --test`, relance du DHCP s'il tourne (relu actif) ; tout échec remet les deux fichiers d'avant et relance le
# DHCP sur eux. Une ligne d'audit par action, refus et échecs compris.
OPERATIONS_BAUX = ("ajouter", "modifier", "retirer")


def _lan_routeur(ctx: Contexte) -> IPv4Interface | None:
    """Adresse du pont du mode routeur configuré ; None si aucun mode routeur n'a été configuré ou s'il est illisible."""
    if not os.path.lexists(_p(ctx, TOML)):
        return None
    try:
        return charger(_p(ctx, TOML)).adresse
    except ErreurConfig:
        return None


def _classer(bruts: list[dict], lan: IPv4Interface | None) -> tuple[list[dict], list[baux_fixes.Bail]]:
    """(baux bruts annotés `valide`/`motif`), et les seuls valides contre le LAN actuel, sans doublon (rendus)."""
    annotes, valides, macs, ips = [], [], set(), set()
    for d in bruts:
        sortie = {k: str(d.get(k) or "") for k in baux_fixes.CLES}
        try:
            if lan is None:
                raise ErreurConfig("mode routeur non configuré : réseau du LAN inconnu")
            b = baux_fixes.bail_depuis_dict(d, lan)
            if b.mac in macs or b.ip in ips:
                raise ErreurConfig("doublon d'un bail précédent")
            macs.add(b.mac)
            ips.add(b.ip)
            valides.append(b)
            sortie.update(b.en_dict(), valide=True)
        except ErreurConfig as exc:
            sortie.update(valide=False, motif=str(exc))
        annotes.append(sortie)
    return annotes, valides


def baux_fixes_etat(ctx: Contexte) -> dict:
    lan = _lan_routeur(ctx)
    try:
        annotes, _ = _classer(baux_fixes.lire_brut(_p(ctx, baux_fixes.TOML)), lan)
        erreur = None
    except ErreurConfig as exc:
        annotes, erreur = [], str(exc)
    sortie = {"baux": annotes, "reseau": str(lan.network) if lan else None, "box": str(lan.ip) if lan else None,
              "max": baux_fixes.MAX_BAUX, "dhcp_actif": _actif(ctx, DHCP)}
    if erreur:
        sortie["erreur"] = erreur
    return sortie


def _nouvelle_liste(bruts: list[dict], operation: str, corps: dict, lan: IPv4Interface) -> tuple[list[dict], str]:
    """Liste brute après l'opération (le bail neuf ou modifié est validé contre le LAN), et le détail d'audit."""
    mac = baux_fixes.normaliser_mac(corps.get("mac"))
    autres = [d for d in bruts if str(d.get("mac", "")).lower() != mac]
    present = len(autres) != len(bruts)
    if operation == "retirer":
        if not present:
            raise ErreurConfig(f"aucun bail fixe pour {mac}")
        return autres, f"bail fixe {mac} retiré"
    if operation == "ajouter" and present:
        raise ErreurConfig(f"MAC {mac} déjà fixée : modifier son bail")
    if operation == "modifier" and not present:
        raise ErreurConfig(f"aucun bail fixe pour {mac}")
    bail = baux_fixes.bail_depuis_dict({**corps, "mac": mac}, lan)
    for d in autres:
        if str(d.get("ip", "")).strip() == str(bail.ip):
            raise ErreurConfig(f"adresse {bail.ip} déjà fixée pour {d.get('mac')}")
        if bail.nom and d.get("nom") == bail.nom:
            raise ErreurConfig(f"nom {bail.nom} déjà donné à {d.get('mac')}")
    if len(autres) + 1 > baux_fixes.MAX_BAUX:
        raise ErreurConfig(f"{baux_fixes.MAX_BAUX} baux fixes au plus")
    nom = f" ({bail.nom})" if bail.nom else ""
    return autres + [bail.en_dict()], f"bail fixe {mac} → {bail.ip}{nom} {'ajouté' if operation == 'ajouter' else 'modifié'}"


def _toml_brut(bruts: list[dict], lan: IPv4Interface) -> str:
    """Les valides par le modèle ; un bail devenu hors réseau (LAN changé) est gardé tel quel, échappé."""
    valides, restes = [], []
    for d in bruts:
        try:
            valides.append(baux_fixes.bail_depuis_dict(d, lan))
        except ErreurConfig:
            restes.append(d)
    texte = baux_fixes.en_toml(valides)
    for d in restes:
        texte += "\n[[bail]]\n" + "".join(f"{k} = {baux_fixes._chaine_toml(str(d.get(k) or '')[:100])}\n"
                                          for k in baux_fixes.CLES)
    return texte


def _dnsmasq_test(ctx: Contexte) -> None:
    conf = _p(ctx, CHEMINS["dhcp"])
    if not conf.is_file():                                  # mode routeur jamais appliqué : fragment inerte
        return
    argv = ["dnsmasq", "--test", f"--conf-file={conf}", f"--conf-dir={_p(ctx, isolement.DOSSIER_DHCP)},*.conf"]
    r = ctx.executer(argv)
    if r.returncode != 0:
        raise Refus(f"dnsmasq --test refuse la configuration DHCP : {_sortie(r)}")


def _remettre_bail(ctx: Contexte, cle: str, chemin: Path, contenu: bytes | None) -> None:
    """TOML en 0640 hors arbre root ; fragment en 0644 sous contrôle strict ; None : retiré."""
    strict = ctx.racine if cle == "conf" else None
    if contenu is None:
        if strict is not None:
            fichiers.verifier_sur(strict, chemin)
        chemin.unlink(missing_ok=True)
        return
    fichiers.ecrire(chemin, contenu, 0o644 if strict else 0o640, strict)


def baux_fixes_agir(ctx: Contexte, operation: str, corps: dict, acteur: str) -> dict:
    _verifier_acteur(acteur)
    if operation not in OPERATIONS_BAUX:
        raise Refus(f"opération « {operation} » inconnue")
    action = f"bail-fixe-{operation}"
    with _verrou(ctx), _auditer_chemins(ctx, acteur):
        _verifier_arbre(ctx)
        _chemin_sur(ctx, baux_fixes.CONF)
        try:
            if not isinstance(corps, dict):
                raise ErreurConfig("un objet JSON est attendu")
            lan = _lan_routeur(ctx)
            if lan is None:
                raise Refus("mode routeur non configuré (ou configuration illisible) : réseau du LAN inconnu")
            bruts = baux_fixes.lire_brut(_p(ctx, baux_fixes.TOML))
            liste, detail = _nouvelle_liste(bruts, operation, corps, lan)
            avant = {cle: fichiers.lire(_p(ctx, c), ctx.racine if cle == "conf" else None)
                     for cle, c in baux_fixes.CHEMINS.items()}
        except (Refus, ErreurConfig) as exc:
            if not isinstance(exc, CheminRefuse):
                _auditer(ctx, f"{action}-refus", acteur, str(exc))
            raise
        _, valides = _classer(liste, lan)
        neuf = {"toml": _toml_brut(liste, lan).encode("utf-8"), "conf": baux_fixes.rendre(valides).encode("utf-8")}
        dhcp_relance = False
        with _sans_interruption():
            try:
                fichiers.ecrire(_p(ctx, baux_fixes.TOML), neuf["toml"], 0o640)
                if neuf["conf"] != avant["conf"]:           # identique : jamais réécrit, DHCP jamais relancé
                    fichiers.creer_dossiers(_p(ctx, isolement.DOSSIER_DHCP), 0o700, ctx.racine)
                    fichiers.ecrire(_p(ctx, baux_fixes.CONF), neuf["conf"], 0o644, ctx.racine)
                    _dnsmasq_test(ctx)
                    if _actif(ctx, DHCP):
                        dhcp_relance = True
                        _relancer_dhcp(ctx)
            except BaseException as exc:                    # même une exception imprévue remet l'état d'avant
                erreurs = []
                for cle, chemin in baux_fixes.CHEMINS.items():
                    try:
                        _remettre_bail(ctx, cle, _p(ctx, chemin), avant[cle])
                    except OSError as e:
                        erreurs.append(f"{cle} : {e}")
                if dhcp_relance:
                    try:
                        _relancer_dhcp(ctx)
                    except Exception as e:                  # noqa: BLE001 — chaque remise compte
                        erreurs.append(f"DHCP : {_texte(e)}")
                suite = "fichiers d'avant remis" if not erreurs else "remise INCOMPLÈTE : " + " ; ".join(erreurs)
                _auditer(ctx, f"{action}-echec", acteur, f"{_texte(exc)} ; {suite}")
                if isinstance(exc, Refus):
                    raise Refus(f"{exc} ; {suite}") from exc
                if _connue(exc):
                    raise Echec(f"{exc} ; {suite}") from exc
                raise
        _auditer(ctx, action, acteur, f"{detail}{' (DHCP relancé)' if dhcp_relance else ''}")
    return baux_fixes_etat(ctx)

