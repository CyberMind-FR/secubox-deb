# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Joker DNS d'un pair du maillage (#3206) : « *.<nœud> A <ip publique du relais> » dans une zone gérée par un
fournisseur configuré ici (Gandi sur gk2).

Appelé par secubox-relais-maillage (secubox-dns-joker, root) AVANT le certificat joker du pair : son défi DNS-01 crée
_acme-challenge.<nœud>, le nœud existe alors dans la zone et le joker parent (*.secubox.in) ne couvre plus ses noms
(vécu sur gk3, puis gk4 le 2026-10-27). Idempotent ; un enregistrement existant qui pointe ailleurs n'est jamais
écrasé ; la création est relue, jamais crue sur parole (l'adaptateur Gandi rendait « succès » sur un refus)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Iterable

_NOM = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_LIBELLE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


class Refus(ValueError):
    """Demande hors du cadre (domaine, IP, zone non gérée, enregistrement étranger) : rien n'est créé."""


class Echec(RuntimeError):
    """Le fournisseur n'a pas fait ce qui était demandé."""


def _a(enregistrements: Iterable[dict], nom: str) -> set[str]:
    return {str(r.get("value")) for r in enregistrements if r.get("name") == nom and r.get("type") == "A"}


async def _choisir_zone(fournisseurs: list[tuple[str, Any]], domaine: str, forme: "re.Pattern[str]") -> tuple:
    """(id, zone, libellé, adaptateur) : la zone gérée la plus longue dont domaine = <libellé>.<zone>, le libellé suivant
    `forme`. Un fournisseur en panne n'arrête pas les autres ; aucune zone lisible = Echec, aucune zone qui porte = Refus."""
    choix = None                                            # (id, zone, libellé, adaptateur) : zone la plus longue
    pannes = []
    for fid, adaptateur in fournisseurs:
        try:
            domaines = await adaptateur.list_domains()
        except Exception as exc:                            # un fournisseur en panne n'arrête pas les autres
            pannes.append(f"{fid} : {getattr(exc, 'detail', None) or exc}")
            continue
        for d in domaines:
            zone = str(d.get("name", "")).strip().lower().rstrip(".")
            if not zone or not domaine.endswith("." + zone):
                continue
            libelle = domaine[: -len(zone) - 1]
            if forme.fullmatch(libelle) and (choix is None or len(zone) > len(choix[1])):
                choix = (fid, zone, libelle, adaptateur)
    if choix is None:
        if pannes:
            raise Echec("aucune zone lisible : " + " ; ".join(pannes))
        raise Refus(f"aucune zone gérée ici ne porte {domaine} sous la forme <nœud>.<zone>")
    return choix


async def assurer(fournisseurs: list[tuple[str, Any]], domaine: str, ip: str,
                  fabrique: Callable[[str, str], Any], zones_autorisees: Iterable[str]) -> dict:
    """fournisseurs : [(id, adaptateur)] ; domaine : domaine du pair (<nœud>.<zone>) ; ip : IPv4 publique du relais ;
    fabrique(nom, ip) : l'enregistrement que l'adaptateur sait créer ; zones_autorisees : les seules zones où écrire
    (le relais passe sa zone parente). Rend {"etat": "cree"|"inchange", …}.

    Revue #3206 : le domaine vient du pair. Un pair qui annoncerait mail.<zone> ne doit pas faire créer *.mail (le relais
    publierait ses noms sous le nom d'un autre) : le libellé doit être libre dans la zone, à son joker et à son défi
    ACME près."""
    domaine = str(domaine or "").strip().rstrip(".")
    if not _NOM.fullmatch(domaine):
        raise Refus(f"domaine invalide : « {domaine} »")
    try:
        adresse = ipaddress.ip_address(str(ip).strip())
    except ValueError as exc:
        raise Refus(f"adresse invalide : « {ip} »") from exc
    if adresse.version != 4 or not adresse.is_global:
        raise Refus(f"{adresse} n'est pas une adresse IPv4 publique")
    ip = str(adresse)
    autorisees = {str(z).strip().lower().rstrip(".") for z in zones_autorisees if str(z).strip()}

    fid, zone, libelle, adaptateur = await _choisir_zone(fournisseurs, domaine, _LIBELLE)
    if zone not in autorisees:
        raise Refus(f"zone {zone} non autorisée pour les jokers du maillage (autorisées : {', '.join(sorted(autorisees)) or 'aucune'})")
    nom = f"*.{libelle}"
    sortie = {"zone": zone, "nom": nom, "ip": ip, "fournisseur": fid}

    enregistrements = await adaptateur.list_records(zone)
    vus = _a(enregistrements, nom)
    if vus == {ip}:                                         # déjà juste (gk1 : « gk1 » et « *.gk1 ») : rien à faire
        return {"etat": "inchange", **sortie}
    if vus:
        raise Refus(f"{nom}.{zone} existe déjà vers {', '.join(sorted(vus))} : jamais écrasé")
    siens = {(nom, "A"), (f"_acme-challenge.{libelle}", "TXT")}       # son joker et son défi ACME, rien d'autre
    autres = sorted({f"{r.get('name')} {r.get('type')}" for r in enregistrements
                     if (r.get("name") == libelle or str(r.get("name", "")).endswith("." + libelle))
                     and (r.get("name"), r.get("type")) not in siens})
    if autres:
        raise Refus(f"le nom {libelle}.{zone} est déjà utilisé dans la zone ({', '.join(autres)}) : aucun joker")
    await adaptateur.create_record(zone, fabrique(nom, ip))
    if ip not in _a(await adaptateur.list_records(zone), nom):
        raise Echec(f"{nom}.{zone} absent de la zone après sa création")
    return {"etat": "cree", **sortie}


TTL_PUBLIE = 300
_SOUS_NOM = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")


def _ipv4_publiques(ips: Iterable[str]) -> list[str]:
    sortie = set()
    for ip in ips:
        try:
            adresse = ipaddress.ip_address(str(ip).strip())
        except ValueError as exc:
            raise Refus(f"adresse invalide : « {ip} »") from exc
        if adresse.version != 4 or not adresse.is_global:
            raise Refus(f"{adresse} n'est pas une adresse IPv4 publique")
        sortie.add(str(adresse))
    return sorted(sortie)


async def publier(fournisseurs: list[tuple[str, Any]], domaine: str, ips: list[str], connues: Iterable[str],
                  ecrire: Callable[..., Any], zones_autorisees: Iterable[str], exact: bool = False) -> dict:
    """HISPER (#4536) : rrsets A à plusieurs valeurs, TTL 300 (gk1 en direct, gk2 en secours).

    Sans `exact` : domaine = <libellé>.<zone>, écrit « <libellé> » et « *.<libellé> » = ips. Avec `exact` : domaine est
    un nom précis (livekit.gk1.secubox.in), seul son rrset A est écrit ; il peut vivre sous un joker qui est à nous.
    ecrire(adaptateur, zone, nom, valeurs, ttl) remplace le rrset entier. connues : IP WAN du parc.

    Adoption : un rrset existant n'est remplacé que si TOUTES ses valeurs sont connues (connues ∪ ips) ; sinon Refus
    « jamais écrasé ». Tout est vérifié avant la première écriture (rien d'écrit à moitié sur un refus), puis relu.
    Rend {"etat": "cree"|"modifie"|"inchange", "zone", "noms", "ips", "fournisseur"}."""
    domaine = str(domaine or "").strip().rstrip(".")
    if not _NOM.fullmatch(domaine):
        raise Refus(f"domaine invalide : « {domaine} »")
    ips = _ipv4_publiques(ips or [])
    if not ips:
        raise Refus("aucune adresse à publier")
    connues = {str(c).strip() for c in connues if str(c).strip()} | set(ips)
    autorisees = {str(z).strip().lower().rstrip(".") for z in zones_autorisees if str(z).strip()}

    fid, zone, libelle, adaptateur = await _choisir_zone(fournisseurs, domaine, _SOUS_NOM if exact else _LIBELLE)
    if zone not in autorisees:
        raise Refus(f"zone {zone} non autorisée (autorisées : {', '.join(sorted(autorisees)) or 'aucune'})")
    noms = [libelle] if exact else [libelle, f"*.{libelle}"]
    sortie = {"zone": zone, "noms": noms, "ips": ips, "fournisseur": fid}

    enregistrements = await adaptateur.list_records(zone)
    if exact:                                               # un autre type au même nom (CNAME…) : jamais à côté
        autres = sorted({f"{r.get('name')} {r.get('type')}" for r in enregistrements
                         if r.get("name") == libelle and r.get("type") != "A"})
    else:                                                   # sous le libellé : seulement ce qui est à nous
        siens_types = {(libelle, "A"), (f"*.{libelle}", "A"), (f"_acme-challenge.{libelle}", "TXT")}
        autres = sorted({f"{r.get('name')} {r.get('type')}" for r in enregistrements
                         if (r.get("name") == libelle or str(r.get("name", "")).endswith("." + libelle))
                         and (r.get("name"), r.get("type")) not in siens_types
                         and not (r.get("type") == "A" and str(r.get("value")) in connues)})
    if autres:
        raise Refus(f"le nom {libelle}.{zone} est déjà utilisé dans la zone ({', '.join(autres)}) : rien n'est publié")

    a_ecrire, existait = [], False
    for nom in noms:
        vus = _a(enregistrements, nom)
        if vus == set(ips):
            continue
        etrangers = vus - connues
        if etrangers:
            raise Refus(f"{nom}.{zone} existe déjà vers {', '.join(sorted(etrangers))} (inconnue du parc) : jamais écrasé")
        existait = existait or bool(vus)
        a_ecrire.append(nom)
    if not a_ecrire:
        return {"etat": "inchange", **sortie}
    for nom in a_ecrire:
        await ecrire(adaptateur, zone, nom, list(ips), TTL_PUBLIE)
    relus = await adaptateur.list_records(zone)
    for nom in a_ecrire:
        if _a(relus, nom) != set(ips):
            raise Echec(f"{nom}.{zone} ne porte pas {', '.join(ips)} après son écriture")
    return {"etat": "modifie" if existait else "cree", **sortie}
