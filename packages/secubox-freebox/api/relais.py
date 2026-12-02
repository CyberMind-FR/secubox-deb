# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: freebox :: DNS rendu à la Freebox pendant un arrêt de la box (#4230)
CyberMind — https://cybermind.fr

Une box annoncée comme seul DNS du LAN qui redémarre coupe Internet à tout le réseau. À l'arrêt (unité
secubox-freebox-dns-relais, ExecStop) : si la Freebox annonce la box, son réglage d'origine (dns-origine.json, sinon
elle-même) lui est rendu et une marque « à reposer » est écrite. Au démarrage (ExecStart) : marque présente et contrôle
actif → la box ne reprend le DNS qu'une fois sa résolution LAN prouvée (sonde UDP+TCP de `dnscontrole.poser`), sinon la
Freebox garde le sien. Rien sur une box que la Freebox n'annonce pas, ni contrôle désactivé. Chaque décision est auditée.
"""
import os
import time

from . import dnscontrole as DC

CHEMIN_MARQUE = os.path.join(DC.DOSSIER, "dns-a-reposer.json")


def _journal(svc, entree):
    j = getattr(svc, "journal", None)
    if j:
        j(entree)


def rendre(svc, ip4, ip6, reglage, origine=None, ecrire_marque=None):
    """Arrêt : rend à la Freebox le DNS de chaque famille qui annonce la box. Rend la liste des familles rendues."""
    if not reglage["actif"]:
        return []
    origine = (DC._lire_json(DC.CHEMIN_ORIGINE) or {}) if origine is None else origine
    rendues = []
    dns4 = svc.lire_dns()
    if ip4 and ip4 in dns4:
        avant = [a for a in (origine.get("ipv4") or []) if a != ip4]
        svc.regler_dns(avant)
        rendues.append({"famille": "ipv4", "ip": ip4, "rendu": avant})
    dns6 = svc.lire_dns6()
    if ip6 and dns6.get("use_custom_dns") and ip6 in (dns6.get("dns") or []):
        o6 = origine.get("ipv6") or {"use_custom_dns": False, "dns": []}
        liste = [a for a in (o6.get("dns") or []) if a != ip6]
        perso = bool(o6.get("use_custom_dns")) and bool(liste)
        svc.regler_dns6(perso, liste if perso else (dns6.get("dns") or []))   # décoché : la liste n'est plus annoncée
        rendues.append({"famille": "ipv6", "ip": ip6, "rendu": {"use_custom_dns": perso, "dns": liste if perso else []}})
    if rendues:
        (ecrire_marque or (lambda d: DC._ecrire_json(CHEMIN_MARQUE, d)))({"familles": rendues, "le": int(time.time())})
        _journal(svc, {"action": "dns_rendu_arret", "familles": rendues})
    return rendues


def reprendre(svc, marque, reglage, sonde=None, essais=10, pause=30, dormir=time.sleep, effacer=None):
    """Démarrage : marque présente → attend que la box réponde en DNS sur le LAN, puis repose par `DC.poser` (sonde avant et
    après, retour arrière). Rend {"reposees": [...], "laissees": [...]}. La marque est effacée dans tous les cas où une
    décision est prise (reposé, ou Freebox laissée et auditée), pour ne jamais retenter à l'infini."""
    res = {"reposees": [], "laissees": []}
    if not marque:
        return res
    effacer = effacer or (lambda: os.path.exists(CHEMIN_MARQUE) and os.remove(CHEMIN_MARQUE))
    if not reglage["actif"]:
        _journal(svc, {"action": "dns_reprise_abandon", "motif": "contrôle DNS désactivé"})
        effacer()
        return res
    sonde = sonde or DC.repond
    for f in marque.get("familles") or []:
        ip = f.get("ip") or ""
        for i in range(essais):
            if sonde(ip):
                break
            if i + 1 < essais:
                dormir(pause)
        refus = DC.poser(svc, f["famille"], ip, sonde)
        if refus:
            res["laissees"].append({"famille": f["famille"], "ip": ip, "motif": refus})
        else:
            res["reposees"].append(f["famille"])
    _journal(svc, {"action": "dns_reprise_demarrage", **res})
    effacer()
    return res
