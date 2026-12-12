# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: webos — LES HÔTES QUE CETTE BOX SERT VRAIMENT (#1670).

Le Hall d'une autre box que gk2 (hall.gk3.secubox.in, relayé par le maillage)
réécrivait TOUS les services de référence vers son domaine : radio.gk3…,
metanews.gk3… — des noms que personne ne sert. Règle : une carte vise le service
de CETTE box s'il y est servi et joignable, sinon celui de la box de référence
(gk2) en repli.

« Servi et joignable » = un server_name exact de nginx sur cette box, dans le
domaine de la box, ET une réponse non-5xx par son chemin PUBLIC (DNS public →
relais éventuel → cette box). Un vhost présent mais jamais relayé n'est pas
local : la carte retomberait dans le vide. Calcul en tâche de fond, jamais dans
la requête (le script est bloquant dans la page).

Un nom absent de la table de routes du WAF n'est pas sondé (#3174) : le WAF
répondrait 421, et chaque sonde laissait une anomalie « host_anomaly:unrouted »
dans son journal des menaces — la box devenait sa propre « dernière attaque ».
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Iterable, Optional

SITES = Path("/etc/nginx/sites-enabled")
ROUTES_WAF = Path("/etc/secubox/waf/haproxy-routes.json")
A_LA_DEMANDE = Path("/etc/secubox/waf/on-demand-vhosts.json")
PERIODE_S = 600
# #4683 : la poignée TLS passe souvent par le relais de gk2, chargé. 5 s en rafale de 5 sondes : abandon en pleine
# poignée, « SSL handshake failure » dans haproxy de gk2. Connexion 15 s, 2 sondes à la fois au plus.
DELAI_S = 20.0
DELAI_CONNEXION_S = 15.0
SONDES_SIMULTANEES = 2

_etat: dict = {"locaux": [], "t": 0.0}
_SN = re.compile(r"^\s*server_name\s+([^;]+);", re.M)


def candidats(textes: Iterable[str], domaine: str) -> list[str]:
    """server_name exacts se terminant par « .<domaine> » (ni joker ni regex)."""
    if not domaine:
        return []
    fin = "." + domaine.lower()
    vus: set[str] = set()
    for t in textes:
        for bloc in _SN.findall(t):
            for n in bloc.split():
                n = n.strip().lower()
                # « mood.* » : le service répond à tout domaine ; ici, au nôtre.
                if re.fullmatch(r"[a-z0-9-]+\.\*", n):
                    n = n[:-1] + domaine.lower()
                if n.endswith(fin) and "*" not in n and not n.startswith("~") and re.fullmatch(r"[a-z0-9.-]+", n):
                    vus.add(n)
    return sorted(vus)


def classer(noms: Iterable[str], ids: Iterable[str]) -> list[str]:
    """Les noms dont le libellé est une carte du Hall d'abord, puis les autres ; alphabétique dans chaque groupe (#3146).

    Une publication bornée (64 noms) garde ainsi les services que l'on voit dans le Hall plutôt que les premiers de l'alphabet."""
    cartes = {str(i).lower() for i in ids if i}
    return sorted(noms, key=lambda n: (n.split(".", 1)[0] not in cartes, n))


def lire_sites(dossier: Path = SITES) -> list[str]:
    out = []
    try:
        for f in sorted(dossier.iterdir()):
            try:
                out.append(f.read_text(errors="ignore"))
            except OSError:
                continue
    except OSError:
        pass
    return out


def a_la_demande(chemin: Path = None) -> set:
    """Les vhosts à la demande (sbxwaf les sert : page de réveil puis service). Illisible = aucun."""
    try:
        endormis = json.loads((chemin or A_LA_DEMANDE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {str(n).lower() for n in endormis} if isinstance(endormis, list) else set()


def noms_routes(routes: Path = None, a_la_demande: Path = None) -> Optional[set]:
    """Les noms que sbxwaf sert : les clés de sa table de routes, plus les vhosts endormis à la demande (il leur sert
    la page de réveil, pas un 421). Même règle que sbxwaf (nom exact, en minuscules). None sans table lisible — une box
    dont les noms sont relayés par une autre n'en a pas : rien n'est exclu, on sonde comme avant."""
    try:
        table = json.loads((routes or ROUTES_WAF).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(table, dict):
        return None
    noms = {str(k).lower() for k in table}
    try:
        endormis = json.loads((a_la_demande or A_LA_DEMANDE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        endormis = []
    if isinstance(endormis, list):
        noms |= {str(n).lower() for n in endormis}
    return noms


def repond(code: int) -> bool:
    """Un code HTTP dit-il que le service est servi par son chemin public ?

    421 NE COMPTE PAS (#1714). C'est la réponse d'un frontal qui ne route pas ce
    nom — le relais de gk2 pour un service de gk3 jamais relayé, parce qu'à
    l'arrêt. Il était « < 500 », donc compté local : le Hall de gk3 envoyait
    peertube, photoprism, jellyfin, gitea, meet et ytsas vers des services
    morts au lieu de leur équivalent sur un autre nœud du maillage."""
    return code < 500 and code != 421


async def _joignable(nom: str) -> bool:
    import httpx
    try:
        delai = httpx.Timeout(DELAI_S, connect=DELAI_CONNEXION_S)
        async with httpx.AsyncClient(timeout=delai, verify=False, follow_redirects=False) as cli:
            r = await cli.get(f"https://{nom}/", headers={"User-Agent": "secubox-webos-hotes"})
            return repond(r.status_code)
    except Exception:
        return False


async def _vrai() -> bool:
    return True


async def recalculer(domaine: str) -> list[str]:
    noms = candidats(lire_sites(), domaine)
    servis = noms_routes()
    if servis is not None:
        noms = [n for n in noms if n in servis]                 # #3174 : non routé = 421 d'avance, aucune requête
    # #4258 : un vhost à la demande n'est JAMAIS sondé. La sonde (toutes les 600 s, sous le seuil de sommeil de 900 s)
    # réveillait le module endormi par le 502 → waker et rafraîchissait son signal sbxwaf : gitea ne dormait plus sur gk2.
    # Il est servi par cette box (sbxwaf rend la page de réveil puis le service) : compté local sans requête.
    dormeurs = a_la_demande()
    borne = asyncio.Semaphore(SONDES_SIMULTANEES)                # #4683 : jamais de rafale vers le relais

    async def sonder(n: str) -> bool:
        async with borne:
            return await _joignable(n)
    oks = await asyncio.gather(*(_vrai() if n in dormeurs else sonder(n) for n in noms))
    _etat["locaux"] = [n for n, ok in zip(noms, oks) if ok]
    _etat["t"] = time.time()
    return _etat["locaux"]


async def boucle(domaine_fn) -> None:
    while True:
        try:
            await recalculer(domaine_fn() or "")
        except Exception:
            pass
        await asyncio.sleep(PERIODE_S)


def locaux() -> list[str]:
    return list(_etat["locaux"])


def nom_noeud() -> str:
    """Le nom court de cette box : [global] hostname, sinon le nom d'hôte."""
    try:
        from secubox_core.config import get_config
        n = str(get_config("global").get("hostname", "") or "")
    except Exception:
        n = ""
    if not n:
        import socket
        n = socket.gethostname()
    n = n.split(".")[0].lower()
    return n if re.fullmatch(r"[a-z0-9-]{1,63}", n) else ""
