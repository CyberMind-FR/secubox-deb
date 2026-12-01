# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: secubox-annuaire :: garde-fous des bans fédérés (#4093, audit #4091 : constats F2, F3, F4, F8)

Le journal accepte toute entrée dont la signature Ed25519 correspond au DID de son auteur. C'est juste pour un journal,
insuffisant pour un pare-feu : une clé créée à la volée signait un ban, un pair le relayait, et `bans-apply` jetait
l'adresse — sans durée, quelle que soit l'adresse, LAN et passerelle compris.

Ce module dit quels bans du journal ont le droit d'atteindre nftables. Il ne publie rien, ne révoque rien :

  1. AUTEUR : un membre admis et non révoqué de l'annuaire, ou cette box.
  2. ADRESSE : une adresse publique routable. Jamais une adresse privée, de boucle locale, de lien local, CGNAT,
     multicast ou réservée ; jamais une adresse de cette box, sa passerelle, ni une plage protégée déclarée
     (/etc/secubox/waf/protegees.env, la même liste que le WAF).
  3. DURÉE : un ban d'un AUTRE nœud vit au plus PLAFOND_S (7 jours) après sa RÉCEPTION ici (heure locale d'ajout au
     journal, pas la date que déclare son auteur). Sans échéance, il s'éteint à ce plafond ; une échéance illisible
     l'écarte. Un pair qui veut le garder doit le republier. Les bans de cette box gardent leur durée propre.

Un ban écarté n'est pas effacé du journal : il n'est simplement pas appliqué, et le motif est compté.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .model import Op

PLAFOND_S = 7 * 86400
PROTEGEES_ENV = Path("/etc/secubox/waf/protegees.env")
ETAT_DEFAUT = Path("/var/lib/secubox/annuaire/bans-garde.json")
AUDIT_DEFAUT = Path("/var/log/secubox/audit.log")
Reseau = ipaddress.IPv4Network | ipaddress.IPv6Network


def _date(s: Any) -> Optional[datetime]:
    """RFC 3339 → datetime UTC ; None si illisible."""
    if not isinstance(s, str) or not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def lire_protegees(chemin: Path = PROTEGEES_ENV) -> List[Reseau]:
    """Plages de `SECUBOX_WAF_PROTEGEES=cidr,cidr` ; fichier absent ou ligne illisible : liste vide, jamais d'erreur."""
    out: List[Reseau] = []
    try:
        lignes = Path(chemin).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for ligne in lignes:
        cle, sep, val = ligne.strip().partition("=")
        if not sep or cle.strip() != "SECUBOX_WAF_PROTEGEES":
            continue
        for c in val.strip().strip("\"'").split(","):
            try:
                out.append(ipaddress.ip_network(c.strip(), strict=False))
            except ValueError:
                continue
    return out


def adresses_de_la_box() -> List[Reseau]:
    """Adresses portées par la box et ses passerelles par défaut (`ip -j`) ; une commande en échec ne rend rien."""
    out: List[Reseau] = []

    def _ip(*args: str) -> list:
        try:
            r = subprocess.run(["ip", "-j", *args], capture_output=True, text=True, timeout=10)
            return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else []
        except (OSError, ValueError, subprocess.SubprocessError):
            return []

    for lien in _ip("addr", "show"):
        for a in lien.get("addr_info") or []:
            try:
                out.append(ipaddress.ip_network(a["local"]))
            except (KeyError, ValueError):
                continue
    for fam in ("-4", "-6"):
        for route in _ip(fam, "route", "show", "default"):
            try:
                out.append(ipaddress.ip_network(route["gateway"]))
            except (KeyError, ValueError):
                continue
    return out


def motif_adresse(ip: Any, interdites: Iterable[Reseau]) -> Optional[str]:
    """None si l'adresse peut être bannie ; sinon le motif du refus."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return "adresse_invalide"
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if not a.is_global or a.is_multicast:
        return "adresse_non_publique"
    for n in interdites:
        if a.version == n.version and a in n:
            return "adresse_protegee"
    return None


def bans_gardes(journal, moi: Optional[str], membres: Iterable[str], interdites: Iterable[Reseau] = (),
                maintenant: Optional[datetime] = None, plafond_s: int = PLAFOND_S
                ) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Les bans du journal qui ont le droit d'être appliqués, et le compte des écartés par motif.

    Même sémantique que `verbs._get_bans` (dernier ban par (auteur, adresse), levé par une révocation postérieure du
    même auteur), plus les trois garde-fous de l'en-tête. Rend des dictionnaires {ip, publisher, expire}.
    """
    now = maintenant or datetime.now(timezone.utc)
    membres = set(membres)
    interdites = list(interdites)
    ban_h: Dict[tuple, tuple] = {}
    rev_h: Dict[tuple, int] = {}
    for e in journal.iter_entries(ops=("ban_",)):
        if e.op == Op.BAN_PUBLISH and e.payload_type == "BanRecord":
            ip, pub = e.payload.get("ip"), e.payload.get("publisher")
            if ip and pub and e.author == pub:
                k = (pub, ip)
                if e.height > ban_h.get(k, (-1,))[0]:
                    ban_h[k] = (e.height, e.payload, e.created_at)
        elif e.op == Op.BAN_REVOKE:
            ip = e.payload.get("ip")
            if ip:
                k = (e.author, ip)
                rev_h[k] = max(rev_h.get(k, -1), e.height)
    gardes: List[Dict[str, Any]] = []
    ecartes: Dict[str, int] = {}

    def ecarter(motif: str) -> None:
        ecartes[motif] = ecartes.get(motif, 0) + 1

    for (pub, ip), (h, p, recu_le) in ban_h.items():
        if rev_h.get((pub, ip), -1) > h:
            continue
        local = bool(moi) and pub == moi
        if not local and pub not in membres:
            ecarter("auteur_non_membre")
            continue
        motif = motif_adresse(ip, interdites)
        if motif:
            ecarter(motif)
            continue
        brute = p.get("expires_at")
        echeance = _date(brute)
        if brute and echeance is None:
            if not local:
                ecarter("duree_illisible")
                continue
        if not local:
            recu = _date(recu_le) or now
            borne = recu + timedelta(seconds=plafond_s)
            if echeance is None or echeance > borne:
                echeance = borne
                ecartes["duree_plafonnee"] = ecartes.get("duree_plafonnee", 0) + 1
        if echeance is not None and echeance <= now:
            continue
        gardes.append({"ip": str(ipaddress.ip_address(str(ip))), "publisher": pub,
                       "expire": echeance.isoformat() if echeance else None})
    return gardes, ecartes


def auditer_si_change(ecartes: Dict[str, int], etat: Path = ETAT_DEFAUT, audit: Path = AUDIT_DEFAUT) -> bool:
    """Une ligne d'audit quand le compte des bans écartés CHANGE (bans-apply tourne toutes les 60 s : pas une ligne par
    passage). Rend vrai si une ligne a été écrite ; une erreur d'écriture ne bloque jamais l'application des bans."""
    try:
        ancien = json.loads(Path(etat).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        ancien = None
    if ancien == ecartes:
        return False
    try:
        Path(etat).parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(str(etat) + ".tmp")
        tmp.write_text(json.dumps(ecartes, sort_keys=True), encoding="utf-8")
        tmp.replace(etat)
        if ecartes or ancien:
            detail = " ".join(f"{k}={v}" for k, v in sorted(ecartes.items())) or "aucun"
            with open(audit, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now(timezone.utc).isoformat()} secubox-annuaire bans_federes_ecartes {detail}\n")
            return True
    except OSError:
        pass
    return False
