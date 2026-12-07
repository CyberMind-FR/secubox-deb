# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Liens WireGuard directs entre pairs (#3133).

Le maître (étoile wg-mesh) publie la liste de ses pairs vivants ; chaque pair s'y connecte en direct.
Tout ce qui vient de wg_mesh.json est une donnée écrite par les flux d'enrôlement : on la valide strictement
(re.fullmatch, jamais un `$` nu) et une entrée mal typée est écartée, jamais une exception."""
import copy
import hmac
import ipaddress
import math
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import mesh, sonde

RESEAU_MAILLE = "10.10.0.0/24"
MAX_PAIRS = 32
AGE_MAX_S = 600

_NOM = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
_ENDPOINT = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})")
_PRIVES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _ipv4(valeur: Any) -> Optional[ipaddress.IPv4Address]:
    if not isinstance(valeur, str) or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", valeur):
        return None
    try:
        return ipaddress.IPv4Address(valeur)
    except ValueError:
        return None


def _ip_publique(ip: ipaddress.IPv4Address) -> bool:
    """Adresse joignable sur Internet : globale (ni privée, ni partagée CGNAT, ni réservée, ni multidiffusion)."""
    return ip.is_global and not ip.is_multicast and not any(ip in r for r in _PRIVES)


def valider_pair(p: Any, reseau: str = RESEAU_MAILLE, accepte_public: bool = False) -> Optional[Dict[str, str]]:
    """Pair normalisé {nom, mesh_ip, cle_publique, endpoint}, ou None si une seule valeur est douteuse.
    Endpoint privé (LAN) seulement ; accepte_public=True admet aussi une IPv4 publique (#4562, endpoint prouvé)."""
    if not isinstance(p, dict):
        return None
    try:
        net = ipaddress.ip_network(reseau)
    except ValueError:
        return None
    if net.version != 4:
        return None
    nom, cle, ep = p.get("name"), p.get("public_key"), p.get("endpoint")
    if not isinstance(nom, str) or not _NOM.fullmatch(nom):
        return None
    if not mesh.valid_wg_key(cle):
        return None
    ip = _ipv4(p.get("mesh_ip"))
    if ip is None or ip not in net or ip == net.network_address or ip == net.broadcast_address:
        return None
    if not isinstance(ep, str):
        return None
    m = _ENDPOINT.fullmatch(ep)
    if not m:
        return None
    hote, port = _ipv4(m.group(1)), int(m.group(2))
    if hote is None or not 1 <= port <= 65535:
        return None
    if hote in net:
        return None
    if not any(hote in r for r in _PRIVES) and not (accepte_public and _ip_publique(hote)):
        return None
    return {"nom": nom, "mesh_ip": str(ip), "cle_publique": cle, "endpoint": f"{hote}:{port}"}


def _horodatage(valeur: Any) -> Optional[float]:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not math.isfinite(valeur):
        return None
    return float(valeur)


def liste_publiable(etat: dict, poignees: dict, maintenant: float, age_max_s: int = AGE_MAX_S,
                    endpoints: Optional[dict] = None, sondes: Optional[dict] = None) -> List[Dict[str, str]]:
    """Les pairs vivants (poignée de main de moins de age_max_s), dédoublonnés par clé (la dernière entrée gagne),
    triés par IP, au plus 32. Rôle pair : allowed_ips égal exactement à <mesh_ip>/32.
    Avec endpoints (mesure `wg show endpoints`, #4562) : chaque pair porte en plus ce qui est PROUVÉ (preuve_site)."""
    if not isinstance(etat, dict) or not isinstance(poignees, dict):
        return []
    pairs = etat.get("peers")
    if not isinstance(pairs, list):
        return []
    retenus: Dict[str, Dict[str, str]] = {}
    for brut in pairs:
        if isinstance(brut, dict) and brut.get("a_valider") is True:
            continue                       # #3638 : pas de lien direct vers le parc avant « Valider »
        p = valider_pair(brut)
        if p is None:
            continue
        ai = brut.get("allowed_ips")
        if not isinstance(ai, str) or ai.strip() != p["mesh_ip"] + "/32":
            continue
        ts = _horodatage(poignees.get(p["cle_publique"]))
        if ts is None or not 0 <= maintenant - ts < age_max_s:
            continue
        if isinstance(endpoints, dict):
            p.update(preuve_site(endpoints.get(p["cle_publique"]), int(p["endpoint"].rsplit(":", 1)[1])))
            if "endpoint_public" in p:
                p["preuve"] = sonde.PREUVE_PORT
            elif p.get("site") not in (None, SITE_MAITRE):
                # #4562 : preuve ACTIVE (sonde UDP reçue par la box), indépendante du port source sortant traduit
                p.update(sonde.preuve_publiable(sondes, p["cle_publique"], maintenant))
        retenus[p["cle_publique"]] = p     # doublon de clé : la DERNIÈRE entrée (enrôlement le plus récent)
    liste = sorted(retenus.values(), key=lambda q: int(ipaddress.IPv4Address(q["mesh_ip"])))
    return liste[:MAX_PAIRS]


def pairs_vivants(etat: dict, poignees: Optional[dict], endpoints: Optional[dict] = None,
                  sondes: Optional[dict] = None) -> List[Dict[str, str]]:
    """Enveloppe pour la route (horloge réelle). La route répond 503 sans mesure ; None reste sûr ici : personne."""
    return liste_publiable(etat, poignees or {}, time.time(), endpoints=endpoints, sondes=sondes)


# --- #4562 : endpoint public constaté, site, choix d'endpoint par pair -----------------------------------------------
# Le maître voit, pour chaque pair, l'adresse source de ses paquets (`wg show wg-mesh endpoints`, écrit par le minuteur
# root sbx-mesh-liveness). C'est la seule preuve retenue :
#   - adresse vue PRIVÉE  -> le pair est sur le réseau local du maître : site « maitre », endpoint LAN = l'adresse vue ;
#   - adresse vue PUBLIQUE -> autre site, identifié par cette IP WAN ; l'endpoint public n'est PROUVÉ que si le port vu
#     est le port d'écoute wg-mesh du pair (sinon le routeur a traduit le port : rien ne garantit l'entrée sur ce port).
ENDPOINTS_CHEMIN = "/run/secubox/p2p/wg-mesh-endpoints.json"
ENDPOINTS_AGE_MAX_S = 120
SITE_MAITRE = "maitre"
MODE_OBSERVATION, MODE_ACTIF = "observation", "actif"
VOIE_LAN, VOIE_PUBLIC = "lan", "public"


def _endpoint_v4(valeur: Any) -> Optional[tuple]:
    """(IPv4Address, port) d'une chaîne « a.b.c.d:port » stricte, sinon None."""
    if not isinstance(valeur, str):
        return None
    m = _ENDPOINT.fullmatch(valeur)
    if not m:
        return None
    hote, port = _ipv4(m.group(1)), int(m.group(2))
    if hote is None or not 1 <= port <= 65535:
        return None
    return hote, port


def charger_endpoints(chemin: Any = None, maintenant: Optional[float] = None) -> Optional[Dict[str, str]]:
    """Endpoints vus par wg-mesh {clé publique: "ip:port"}, ou None si la mesure manque ou date de plus de 120 s.
    Toute entrée mal typée (clé, adresse IPv6, « (none) »…) est écartée en silence."""
    import json
    maintenant = time.time() if maintenant is None else maintenant
    try:
        doc = json.loads(Path(chemin or ENDPOINTS_CHEMIN).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    ecrit = _horodatage(doc.get("written_at"))
    if ecrit is None or not 0 <= maintenant - ecrit <= ENDPOINTS_AGE_MAX_S:
        return None
    brut = doc.get("endpoints")
    if not isinstance(brut, dict):
        return None
    return {k: v for k, v in brut.items() if mesh.valid_wg_key(k) and _endpoint_v4(v) is not None}


def preuve_site(vu: Any, port_ecoute: int) -> Dict[str, str]:
    """Ce que l'endpoint vu prouve : {} (rien), {site: maitre, endpoint_lan}, {site: <ip wan>} ou
    {site: <ip wan>, endpoint_public}."""
    ep = _endpoint_v4(vu)
    if ep is None:
        return {}
    hote, port = ep
    if hote in ipaddress.ip_network(RESEAU_MAILLE):
        return {}
    if any(hote in r for r in _PRIVES):
        return {"site": SITE_MAITRE, "endpoint_lan": f"{hote}:{port}"}
    if not _ip_publique(hote):
        return {}
    preuve = {"site": str(hote)}
    if port == port_ecoute:
        preuve["endpoint_public"] = f"{hote}:{port}"
    return preuve


def _site(valeur: Any) -> Optional[str]:
    if valeur == SITE_MAITRE:
        return SITE_MAITRE
    ip = _ipv4(valeur)
    return str(ip) if ip is not None and _ip_publique(ip) else None


def choisir_endpoints(liste: Any, moi: Any) -> Dict[str, Any]:
    """Choix d'endpoint par pair, d'après la liste du maître (entrées brutes au format de l'état : name, public_key,
    mesh_ip, site, endpoint_lan, endpoint_public).

    - même site que moi -> endpoint LAN prouvé ; autre site -> endpoint public prouvé ;
    - sinon (site inconnu, pas de preuve) -> écarté : aucun lien direct, le trafic reste au rebond par le maître.
    Rend {"mon_site": str|None, "choix": [{nom, mesh_ip, cle_publique, endpoint, voie}], "ecartes": [{nom, motif}]}.
    Mon site est celui de MA propre entrée dans la liste ; inconnu -> rien n'est choisi."""
    res: Dict[str, Any] = {"mon_site": None, "choix": [], "ecartes": []}
    if not isinstance(liste, list) or not isinstance(moi, str):
        return res
    for brut in liste:
        if isinstance(brut, dict) and brut.get("public_key") == moi:
            res["mon_site"] = _site(brut.get("site"))
    vus = set()
    for brut in liste:
        if not isinstance(brut, dict):
            continue
        nom, cle = brut.get("name"), brut.get("public_key")
        if cle == moi or not isinstance(nom, str) or not _NOM.fullmatch(nom) or not mesh.valid_wg_key(cle) or cle in vus:
            continue
        vus.add(cle)
        site = _site(brut.get("site"))
        if res["mon_site"] is None or site is None:
            res["ecartes"].append({"nom": nom, "motif": "site inconnu"})
            continue
        voie, champ = (VOIE_LAN, "endpoint_lan") if site == res["mon_site"] else (VOIE_PUBLIC, "endpoint_public")
        p = valider_pair({"name": nom, "public_key": cle, "mesh_ip": brut.get("mesh_ip"),
                          "endpoint": brut.get(champ)}, accepte_public=(voie == VOIE_PUBLIC))
        if p is None or (voie == VOIE_PUBLIC and any(_endpoint_v4(p["endpoint"])[0] in r for r in _PRIVES)):
            res["ecartes"].append({"nom": nom, "motif": "même site sans endpoint LAN prouvé" if voie == VOIE_LAN
                                   else "autre site sans endpoint public prouvé : rebond par le maître"})
            continue
        p["voie"] = voie
        res["choix"].append(p)
    return res


def endpoints_perimes(etat: Any, choix: Any) -> List[str]:
    """Clés des entrées directes dont l'endpoint diffère du choix (passage LAN <-> public) : retirées, puis réajoutées
    au cycle suivant avec le bon endpoint."""
    if not isinstance(etat, dict) or not isinstance(choix, list):
        return []
    voulu = {c.get("cle_publique"): c.get("endpoint") for c in choix if isinstance(c, dict)}
    return [e["public_key"] for e in etat.get("peers") or []
            if isinstance(e, dict) and e.get("direct") is True and isinstance(e.get("public_key"), str)
            and e["public_key"] in voulu and e.get("endpoint") != voulu[e["public_key"]]]


# --- côté pair : calcul des liens directs (logique pure : ni fichier, ni réseau, ni horloge) ------------------------

def _ips_reservees(etat: dict) -> set:
    """IP jamais attribuables à un lien direct : la première adresse hôte du réseau (le maître, même si son entrée
    n'a pas de mesh_ip : un /32 l'emporterait sur son /24), l'adresse réseau, la diffusion et la nôtre."""
    net = ipaddress.ip_network(RESEAU_MAILLE)
    res = {str(net.network_address), str(net.network_address + 1), str(net.broadcast_address)}
    adresse = etat.get("address")
    if isinstance(adresse, str):
        ip = _ipv4(adresse.split("/")[0].strip())
        if ip is not None:
            res.add(str(ip))
    return res


SONDE, ACTIF = "sonde", "actif"


def etat_direct(e: Any) -> str:
    """« actif » seulement si l'entrée le dit explicitement ; tout le reste (absent, inconnu, mal typé) est une sonde,
    qui ne prend aucun trafic : en cas de doute, le trafic reste à la route du maître."""
    return ACTIF if isinstance(e, dict) and e.get("direct_etat") == ACTIF else SONDE


def calculer(etat: Any, liste: Any, poignees: Any, maintenant: float, delai_poignee_s: int = 180,
             accepte_public: bool = False) -> Dict[str, Any]:
    """Décide des liens directs : « sonde puis promotion ».

    - ajouts : pair listé par le maître et inconnu ici -> nouvelle SONDE (clé + endpoint, sans AllowedIPs : elle ne
      prend aucun trafic au maître ; ses keepalives provoquent la poignée de main si l'autre pair a aussi notre clé) ;
    - promotions : sonde dont une poignée de main a moins de delai_poignee_s -> ACTIF (AllowedIPs = <ip>/32) ;
    - retrogradations : actif sans poignée depuis plus de delai_poignee_s ET promu depuis plus de delai_poignee_s
      -> SONDE (le /32 disparaît, le trafic revient au maître) ;
    - retraits : entrée directe dont le maître ne liste plus le pair (seul cas de suppression).

    Rend {"ajouts": [pair normalisé…], "promotions": [clé…], "retrogradations": [clé…], "retraits": [clé…]}.
    Toute entrée mal typée est écartée en silence, jamais une exception."""
    vide: Dict[str, Any] = {"ajouts": [], "promotions": [], "retrogradations": [], "retraits": []}
    if not isinstance(etat, dict) or isinstance(maintenant, bool) or _horodatage(maintenant) is None:
        return vide
    poignees = poignees if isinstance(poignees, dict) else {}
    entrees = etat.get("peers")
    entrees = [e for e in entrees if isinstance(e, dict)] if isinstance(entrees, list) else []
    moi = etat.get("public_key")
    cles_fixes, ips_prises = set(), set()           # entrées NON directes (maître compris) : jamais en double
    ips_prises.update(_ips_reservees(etat))
    directs: Dict[str, dict] = {}
    for e in entrees:
        cle = e.get("public_key")
        if e.get("direct") is True:
            if isinstance(cle, str):
                directs[cle] = e
            continue
        if isinstance(cle, str):
            cles_fixes.add(cle)
        for champ in ("mesh_ip", "allowed_ips"):
            v = e.get(champ)
            if isinstance(v, str):
                ips_prises.add(v.split("/")[0].strip())
    for e in directs.values():
        if isinstance(e.get("mesh_ip"), str):
            ips_prises.add(e["mesh_ip"])
    valides: Dict[str, Dict[str, str]] = {}
    for brut in liste if isinstance(liste, list) else []:
        p = valider_pair(brut, accepte_public=accepte_public)
        if p is None or p["cle_publique"] == moi or p["cle_publique"] in cles_fixes:
            continue
        ai = brut.get("allowed_ips")
        if isinstance(ai, str) and not ai.strip().endswith("/32"):
            continue                                # le maître (/24) ou toute route large
        valides.setdefault(p["cle_publique"], p)    # doublon de clé : la première entrée
    retraits: List[str] = []
    promotions: List[str] = []
    retrogradations: List[str] = []
    for cle, e in directs.items():
        if cle not in valides:
            retraits.append(cle)
            continue
        ts = _horodatage(poignees.get(cle))
        recente = ts is not None and 0 <= maintenant - ts < delai_poignee_s
        if etat_direct(e) == SONDE:
            if recente:
                promotions.append(cle)
            continue
        depuis = _horodatage(e.get("direct_depuis"))
        # promu depuis plus du délai ; un horodatage absent, invalide ou futur ne protège pas le /32 (côté sûr)
        ancien = depuis is None or not 0 <= maintenant - depuis <= delai_poignee_s
        if not recente and ancien:
            retrogradations.append(cle)
    ajouts: List[Dict[str, str]] = []
    ips_ajoutees = set()
    places = MAX_PAIRS - len(directs)
    for cle, p in sorted(valides.items(), key=lambda kv: int(ipaddress.IPv4Address(kv[1]["mesh_ip"]))):
        if cle in directs or p["mesh_ip"] in ips_prises or p["mesh_ip"] in ips_ajoutees:
            continue
        if len(ajouts) >= places:
            break
        ips_ajoutees.add(p["mesh_ip"])
        ajouts.append(p)
    return {"ajouts": ajouts, "promotions": promotions, "retrogradations": retrogradations, "retraits": retraits}


def _cles(calcul: dict, champ: str) -> set:
    v = calcul.get(champ)
    return {c for c in v if isinstance(c, str)} if isinstance(v, list) else set()


def appliquer(etat: Any, calcul: Any, maintenant: float) -> dict:
    """Nouvel état = copie de l'ancien, retraits, rétrogradations, promotions puis ajouts. Seules les entrées
    « direct » sont touchées. Les ajouts sont REVALIDÉS (valider_pair) puis reconstruits champ par champ, en sonde
    (aucune AllowedIPs) ; une promotion revérifie l'IP (réseau maillé, ni réservée ni tenue par une autre entrée)."""
    if not isinstance(etat, dict):
        return {}
    nouveau = copy.deepcopy(etat)
    if not isinstance(nouveau.get("peers"), list) or not isinstance(calcul, dict):
        return nouveau
    retraits, promotions = _cles(calcul, "retraits"), _cles(calcul, "promotions")
    retrogradations = _cles(calcul, "retrogradations")
    pairs = [e for e in nouveau["peers"] if not (isinstance(e, dict) and e.get("direct") is True
                                                  and e.get("public_key") in retraits)]
    net = ipaddress.ip_network(RESEAU_MAILLE)
    reservees = _ips_reservees(nouveau)
    for e in pairs:
        if not (isinstance(e, dict) and e.get("direct") is True):
            continue
        cle = e.get("public_key")
        if cle in retrogradations and etat_direct(e) == ACTIF:
            e["direct_etat"] = SONDE
            e.pop("allowed_ips", None)
            e["direct_depuis"] = int(maintenant)
        elif cle in promotions and etat_direct(e) == SONDE:
            ip = _ipv4(e.get("mesh_ip"))
            autres = set()
            for x in pairs:
                if x is e or not isinstance(x, dict):
                    continue
                for champ in ("mesh_ip", "allowed_ips"):
                    if isinstance(x.get(champ), str):
                        autres.add(x[champ].split("/")[0].strip())
            if ip is None or ip not in net or str(ip) in reservees or str(ip) in autres:
                continue
            e["direct_etat"] = ACTIF
            e["allowed_ips"] = f"{ip}/32"
            e["direct_depuis"] = int(maintenant)
    cles = {e.get("public_key") for e in pairs if isinstance(e, dict)}
    ips = {e.get("mesh_ip") for e in pairs if isinstance(e, dict)} | reservees
    for a in calcul.get("ajouts") if isinstance(calcul.get("ajouts"), list) else []:
        if not isinstance(a, dict):
            continue
        p = valider_pair({"name": a.get("nom"), "public_key": a.get("cle_publique"),
                          "mesh_ip": a.get("mesh_ip"), "endpoint": a.get("endpoint")}, accepte_public=True)
        if p is None or p["cle_publique"] in cles or p["mesh_ip"] in ips:
            continue
        cles.add(p["cle_publique"])
        ips.add(p["mesh_ip"])
        pairs.append({"public_key": p["cle_publique"], "mesh_ip": p["mesh_ip"], "name": p["nom"],
                      "endpoint": p["endpoint"], "direct": True, "direct_etat": SONDE,
                      "direct_depuis": int(maintenant)})
    nouveau["peers"] = pairs
    return nouveau


# --- jeton du listener 7331 -----------------------------------------------------------------------------------
JETON_CHEMIN = "/etc/secubox/secrets/p2p/pair.token"
_cache_jeton: Dict[str, Any] = {"chemin": None, "mtime": None, "valeur": ""}


def jeton_pair() -> str:
    """Le jeton secret (fichier, relu si son mtime change). Absent, vide ou illisible : chaîne vide (= refus)."""
    chemin = os.environ.get("SBX_P2P_PAIR_TOKEN") or JETON_CHEMIN
    try:
        mtime = os.stat(chemin).st_mtime_ns
        if _cache_jeton["chemin"] != chemin or _cache_jeton["mtime"] != mtime:
            _cache_jeton.update(chemin=chemin, mtime=mtime, valeur=Path(chemin).read_text().strip())
        return _cache_jeton["valeur"]
    except (OSError, ValueError):       # illisible ou non UTF-8 : pas de jeton
        _cache_jeton.update(chemin=None, mtime=None, valeur="")
        return ""


def en_tete_pair_valide(en_tete: Any) -> bool:
    """Vrai si l'en-tête porte exactement le jeton (comparaison à temps constant). Jamais journalisé."""
    jeton = jeton_pair()
    if not jeton or not isinstance(en_tete, str) or not en_tete:
        return False
    return hmac.compare_digest(en_tete.encode(), jeton.encode())
