# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox SOC :: SBX-SIEM v1 (#4116) — ce que la box voit, et ce qu'elle ne voit pas.

Cinq missions, une seule lecture (`GET /siem`), locale et autonome (aucun appel réseau, aucun maillage requis) :
  1. OBSERVER : l'état de chaque capteur existant — vivant, muet (silencieux au-delà de son rythme), absent ;
  2. NORMALISER : les derniers événements de plusieurs sources ramenés à un format commun
     {ts (époque), source, gravite, quoi, ip_masquee} ;
  3. CORRÉLER : une même adresse vue par au moins deux capteurs dans la fenêtre devient un incident ;
  4. DIAGNOSTIQUER : les angles morts, chacun prouvé par un contrôle sur la box (fichier absent, journal jamais lu…) ;
  5. RAPPORTER : couverture par couche et liste « corrigé / à faire / à vérifier ».

Rien n'est écrit. Les adresses ne sortent que MASQUÉES (a.b.•.• ou préfixe IPv6) ; la corrélation travaille sur un condensé
salé, jamais renvoyé. Les fichiers sont lus par la FIN (quelques Mio) : le coût ne grandit pas avec l'historique.
La veille de secubox-ai (normalisation et incidents à 30 min sur gk3) reste la référence riche ; cette vue est celle que
la box sait produire seule.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from fastapi import APIRouter, Depends
from secubox_core.auth import require_jwt

router = APIRouter(prefix="/siem", dependencies=[Depends(require_jwt)])
RACINE = Path(os.environ.get("SECUBOX_SIEM_RACINE", "/"))
FENETRE_S = 2 * 3600            # événements normalisés et corrélation
OCTETS_FIN = 4 * 1024 * 1024    # fin de fichier lue par source
_SEL = secrets.token_bytes(16)  # condensé des adresses : vit le temps du processus, jamais écrit


def _p(chemin: str) -> Path:
    return RACINE / chemin.lstrip("/")


# ── 1. Sources ──────────────────────────────────────────────────────────────────────────────────────────────────────
# (id, nom, couche, chemin, rythme attendu en s : au-delà sans écriture, la source est « muette »)
SOURCES: List[Tuple[str, str, str, str, int]] = [
    ("waf", "sbxwaf — menaces", "N3", "/var/log/secubox/waf/waf-threats.log", 900),
    ("volume", "sbxwaf — volume", "N3", "/var/lib/secubox/waf/volume-etat.json", 180),
    ("bans", "Bans du pare-feu", "N1", "/var/lib/secubox/waf/bans.jsonl", 3600),
    ("mesures", "Mesures actord appliquées", "N4", "/var/lib/secubox/waf/mesures.jsonl", 3600),
    ("actord", "actord — crans", "N4", "/run/secubox/actord-mesures.json", 300),
    ("deception", "Deception — propositions", "N4", "/run/secubox/actord-leurres-propositions.json", 300),
    ("dns", "DNS — alertes", "N5", "/var/lib/secubox/dns-guard/alerts.jsonl", 86400),
    ("anomalie", "Anomalies réseau", "N5", "/var/lib/secubox/network-anomaly/alerts.jsonl", 86400),
    ("audit", "Audit CSPN", "N0", "/var/log/secubox/audit.log", 3600),
    ("antirootkit", "Antirootkit — pouls", "N0", "/var/lib/secubox/antirootkit/pouls.json", 3600),
    # #4133 : sentinel n'écrit pas verdicts.db ; sa sortie vivante est overlay/ (flux rafraîchi chaque nuit).
    ("sentinel", "sentinel — flux de menaces", "N5", "/var/lib/secubox/sentinel/overlay", 2 * 86400),
    ("netstats", "Compteurs nft (hub)", "N1", "/var/lib/secubox/hub/netstats.db", 600),
    # #4131 : status.json était écrit par la sonde des vhosts (retirée, #4129) ; modules.json = module-prober.
    ("sante", "Santé des modules", "N0", "/var/cache/secubox/health/modules.json", 900),
    ("garde", "Garde (isolements LAN)", "N5", "/var/lib/secubox/garde/garde.db", 86400),
    # #4123 : connexions anormales seulement (dontlog-normal), relevées du journal système par le collecteur.
    ("haproxy", "HAProxy — connexions anormales", "N2", "/var/lib/secubox/siem/haproxy.jsonl", 86400),
    # Collecteur N0 (#4119) : le fichier peut rester sans écriture longtemps (aucune session, aucun paquet) ;
    # c'est l'état du passage qui prouve que le collecteur tourne.
    ("collecte", "Collecteur SSH / sudo / paquets", "N0", "/var/lib/secubox/siem/collecte-etat.json", 900),
    ("ssh", "Sessions SSH ouvertes", "N0", "/var/lib/secubox/siem/ssh-sessions.jsonl", 30 * 86400),
    ("sudo", "Usage de sudo", "N0", "/var/lib/secubox/siem/sudo.jsonl", 30 * 86400),
    ("paquets", "Paquets installés / retirés", "N0", "/var/lib/secubox/siem/paquets.jsonl", 30 * 86400),
    ("drops", "Pare-feu — compteurs nommés", "N1", "/var/lib/secubox/siem/drops.jsonl", 30 * 86400),
    ("config", "Configuration (empreintes)", "N0", "/var/lib/secubox/siem/config.jsonl", 30 * 86400),
    ("integrite", "Intégrité des paquets (debsums)", "N0", "/var/lib/secubox/siem/integrite.json", 2 * 86400),
]


def _sondes() -> Dict[str, Any]:
    """Horodatages relevés par le collecteur root pour les capteurs dont le dossier est fermé au SOC (#4133)."""
    try:
        d = json.loads(_p("/var/lib/secubox/siem/sondes.json").read_text())
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _tendances(maintenant: float) -> Dict[str, Any]:
    """Résumés quotidiens du collecteur (#4139) : 30 derniers jours + cumul par mois, 2 ans au plus."""
    try:
        from . import siem_tendances as T
    except ImportError:
        import siem_tendances as T  # type: ignore[no-redef]
    try:
        d = json.loads(_p("/var/lib/secubox/siem/tendances.json").read_text())
    except (OSError, ValueError):
        return {"jours": [], "mois": [], "depuis": None}
    return T.resume(d if isinstance(d, dict) else {}, maintenant)


# #4767 : service qui écrit la source. Un journal d'événements vide ou silencieux n'est pas un capteur aveugle si son
# producteur tourne (rien à voir : « calme ») ; une source dont le producteur n'est pas installé est « non applicable »
# et sort du calcul. Producteur installé mais arrêté : la source reste absente/vide/muette (vrai angle mort).
PRODUCTEURS: Dict[str, str] = {
    "waf": "secubox-waf-ng.service",
    "mesures": "secubox-waf-ng.service",   # écrit par sbxwaf (mesures actord appliquées), pas par actord
    "dns": "secubox-dns-guard.service",
    "garde": "secubox-garde.service",
}
_UNITES = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
           "/lib/systemd/system")
CALME_MAX_S = 7 * 86400   # au-delà, une source silencieuse reste « muette » même si son producteur tourne


def _unite_active(unite: str) -> bool:
    """État réel (systemctl is-active, lecture seule) : une unité en échec ou en redémarrage n'est pas active."""
    if RACINE != Path("/"):   # tests : lien posé sous la racine factice
        return os.path.lexists(str(_p("/run/systemd/units/invocation:" + unite)))
    try:
        r = subprocess.run(["systemctl", "is-active", "--quiet", unite], timeout=3, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def _unite_installee(unite: str) -> bool:
    return any(os.path.lexists(str(_p(d + "/" + unite))) for d in _UNITES)


def _qualifier(src: Dict[str, Any]) -> Dict[str, Any]:
    u = PRODUCTEURS.get(src["id"])
    if not u:
        return src
    recent = src["etat"] == "vide" or (src.get("age_s") is not None and src["age_s"] <= CALME_MAX_S)
    if src["etat"] in ("vide", "muette") and recent and _unite_active(u):
        src["etat"] = "calme"
    elif src["etat"] == "absente" and not _unite_active(u) and not _unite_installee(u):
        src["etat"] = "non_applicable"
    if src["etat"] in ("calme", "non_applicable"):
        src["producteur"] = u
    return src


def etat_sources(maintenant: float) -> List[Dict[str, Any]]:
    out = []
    relevees = _sondes()
    for ident, nom, couche, chemin, rythme in SOURCES:
        f = _p(chemin)
        try:
            st = f.stat()
        except PermissionError:
            r = relevees.get(chemin)
            if isinstance(r, dict) and isinstance(r.get("mtime"), (int, float)):
                age = max(0, int(maintenant - r["mtime"]))
                taille = int(r.get("taille") or 0)
                etat = "vide" if taille == 0 else ("vivante" if age <= rythme else "muette")
                out.append({"id": ident, "nom": nom, "couche": couche, "chemin": chemin, "etat": etat, "age_s": age,
                            "taille": taille})
            else:                           # dossier fermé et aucun relevé : on le dit, on ne conclut pas à l'absence
                out.append({"id": ident, "nom": nom, "couche": couche, "chemin": chemin, "etat": "illisible",
                            "age_s": None, "taille": None})
            continue
        except OSError:
            out.append({"id": ident, "nom": nom, "couche": couche, "chemin": chemin, "etat": "absente", "age_s": None,
                        "taille": None})
            continue
        age = max(0, int(maintenant - st.st_mtime))
        etat = "vide" if st.st_size == 0 else ("vivante" if age <= rythme else "muette")
        out.append({"id": ident, "nom": nom, "couche": couche, "chemin": chemin, "etat": etat, "age_s": age,
                    "taille": st.st_size})
    return [_qualifier(x) for x in out]


# ── 2. Normalisation ────────────────────────────────────────────────────────────────────────────────────────────────
# Auto-test de santé du WAF (#2200, health-doctor) : adresses simulées TEST-NET-2, jamais routées. Ce ne sont ni des
# menaces ni le LAN : écartées des événements et comptées à part (#4125).
_AUTOTEST = ipaddress.ip_network("198.51.100.0/24")


def est_autotest(ip: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) in _AUTOTEST
    except ValueError:
        return False


def masquer(ip: Any) -> Optional[str]:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        # « local » : requête émise par la box elle-même (sonde interne), pas par un poste du LAN.
        return "box" if str(ip) == "local" else None
    if a.is_loopback:
        return "box"
    if a in _AUTOTEST:
        return "auto-test"
    if a.is_private or a.is_link_local:
        return "LAN"
    if not a.is_global:
        return "réservée"
    if a.version == 4:
        o = str(a).split(".")
        return f"{o[0]}.{o[1]}.•.•"
    return ":".join(a.exploded.split(":")[:2]) + ":…"


def _cle(ip: Any) -> Optional[str]:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if not a.is_global:
        return None                       # le LAN n'est jamais corrélé comme une menace
    return hashlib.sha256(_SEL + a.packed).hexdigest()[:16]


def _epoque(v: Any) -> Optional[float]:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v) if v < 1e11 else float(v) / 1000
    if isinstance(v, str) and v:
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _fin_jsonl(f: Path, octets: int = OCTETS_FIN) -> List[dict]:
    try:
        with open(f, "rb") as h:
            h.seek(0, os.SEEK_END)
            taille = h.tell()
            h.seek(max(0, taille - octets))
            brut = h.read()
    except OSError:
        return []
    lignes = brut.split(b"\n")
    if taille > octets:
        lignes = lignes[1:]
    out = []
    for ligne in lignes:
        try:
            d = json.loads(ligne)
        except ValueError:
            continue                       # une ligne illisible (octets parasites) est sautée, jamais fatale
        if isinstance(d, dict):
            out.append(d)
    return out


_GRAV = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "basse", "info": "info", "audit": "info"}


def _grav(v: Any) -> str:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return "critique" if v >= 85 else "haute" if v >= 65 else "moyenne" if v >= 40 else "basse"
    return _GRAV.get(str(v or "").lower(), "info")


def _norm_waf(d: dict) -> Optional[dict]:
    cat = str(d.get("category") or "")
    source = "authwatch" if cat.startswith(("ssh", "auth", "sasl", "imap", "leurre_mail")) else "sbxwaf"
    quoi = cat + (" · " + str(d.get("host") or "") if d.get("host") else "")
    if d.get("leurre"):
        quoi = f"{cat} · {d['leurre']}"
    return {"ts": _epoque(d.get("timestamp")), "source": source, "gravite": _grav(d.get("severity")), "quoi": quoi[:160],
            "ip": d.get("client_ip"), "action": d.get("action")}


def _norm_ban(d: dict) -> Optional[dict]:
    return {"ts": _epoque(d.get("at")), "source": "nft", "gravite": _grav(d.get("sev")),
            "quoi": f"{d.get('action') or 'ban'} · {d.get('cat') or ''}"[:160], "ip": d.get("ip")}


def _norm_dns(d: dict) -> Optional[dict]:
    return {"ts": _epoque(d.get("timestamp")), "source": "dns-guard", "gravite": _grav(d.get("severity")),
            "quoi": f"{d.get('type') or 'alerte'} · {d.get('domain') or ''}"[:160], "ip": d.get("client_ip")}


def _norm_audit(d: dict) -> Optional[dict]:
    quoi = d.get("evenement") or d.get("action") or d.get("event") or "audit"
    return {"ts": _epoque(d.get("ts")), "source": "audit", "gravite": "info",
            "quoi": f"{d.get('module') or d.get('source') or ''} · {quoi}"[:160], "ip": None}


def _norm_ssh(d: dict) -> Optional[dict]:
    hors = bool(d.get("hors_confiance"))
    return {"ts": _epoque(d.get("ts")), "source": "ssh", "gravite": "haute" if hors else "info",
            "quoi": f"session SSH {d.get('compte') or '?'} ({d.get('methode') or '?'})"
                    + (" · hors LAN et maillage" if hors else ""), "ip": d.get("ip")}


def _norm_sudo(d: dict) -> Optional[dict]:
    return {"ts": _epoque(d.get("ts")), "source": "sudo", "gravite": "info",
            "quoi": f"sudo {d.get('compte') or '?'} → {d.get('cible') or '?'} · {d.get('commande') or ''}"[:160],
            "ip": None}


def _norm_paquet(d: dict) -> Optional[dict]:
    return {"ts": _epoque(d.get("ts")), "source": "paquets", "gravite": "info",
            "quoi": f"{d.get('quoi') or 'paquet'} · {d.get('paquet') or '?'} {d.get('version') or ''}"[:160], "ip": None}


def _norm_haproxy(d: dict) -> Optional[dict]:
    st = d.get("statut")
    grav = "moyenne" if isinstance(st, int) and st >= 500 else "basse"
    return {"ts": _epoque(d.get("ts")), "source": "haproxy", "gravite": grav,
            "quoi": f"{d.get('frontal') or '?'} · {st or 'tcp'} · {d.get('etat') or ''}"[:160], "ip": d.get("ip")}


def _norm_config(d: dict) -> Optional[dict]:
    sensible = any(k in str(d.get("chemin")) for k in ("sudoers", "sshd", "authorized_keys", "nftables"))
    return {"ts": _epoque(d.get("ts")), "source": "config", "gravite": "haute" if sensible else "moyenne",
            "quoi": f"{d.get('quoi') or 'config'} · {d.get('chemin') or '?'}"[:160], "ip": None}


def _norm_drops(d: dict) -> Optional[dict]:
    n = d.get("paquets") if isinstance(d.get("paquets"), int) else 0
    return {"ts": _epoque(d.get("ts")), "source": "pare-feu", "gravite": "moyenne" if n >= 1000 else "basse",
            "quoi": f"{d.get('compteur') or '?'} · +{n} paquets ({d.get('table') or '?'})"[:160], "ip": None}


NORMALISEURS: List[Tuple[str, Callable[[dict], Optional[dict]]]] = [
    ("/var/log/secubox/waf/waf-threats.log", _norm_waf),
    ("/var/lib/secubox/waf/bans.jsonl", _norm_ban),
    ("/var/lib/secubox/dns-guard/alerts.jsonl", _norm_dns),
    ("/var/log/secubox/audit.log", _norm_audit),
    ("/var/lib/secubox/siem/ssh-sessions.jsonl", _norm_ssh),
    ("/var/lib/secubox/siem/sudo.jsonl", _norm_sudo),
    ("/var/lib/secubox/siem/paquets.jsonl", _norm_paquet),
    ("/var/lib/secubox/siem/haproxy.jsonl", _norm_haproxy),
    ("/var/lib/secubox/siem/config.jsonl", _norm_config),
    ("/var/lib/secubox/siem/drops.jsonl", _norm_drops),
]


def evenements(maintenant: float, autotest: Optional[Dict[str, int]] = None) -> List[dict]:
    out = []
    for chemin, f in NORMALISEURS:
        for d in _fin_jsonl(_p(chemin)):
            e = f(d)
            if e and e["ts"] and maintenant - FENETRE_S <= e["ts"] <= maintenant + 60:
                if est_autotest(e.get("ip")):
                    if autotest is not None:
                        autotest[e["source"]] = autotest.get(e["source"], 0) + 1
                    continue
                out.append(e)
    out.sort(key=lambda e: -e["ts"])
    return out


# ── 3. Corrélation ──────────────────────────────────────────────────────────────────────────────────────────────────
def incidents(evts: Iterable[dict]) -> List[dict]:
    par: Dict[str, Dict[str, Any]] = {}
    for e in evts:
        k = _cle(e.get("ip"))
        if not k:
            continue
        x = par.setdefault(k, {"sources": set(), "n": 0, "premier": e["ts"], "dernier": e["ts"], "ip": masquer(e["ip"]),
                               "gravite": "info", "exemples": []})
        x["sources"].add(e["source"])
        x["n"] += 1
        x["premier"], x["dernier"] = min(x["premier"], e["ts"]), max(x["dernier"], e["ts"])
        if _RANG[e["gravite"]] > _RANG[x["gravite"]]:
            x["gravite"] = e["gravite"]
        if len(x["exemples"]) < 3 and e["quoi"] not in x["exemples"]:
            x["exemples"].append(e["quoi"])
    out = [{**{k: v for k, v in x.items() if k != "sources"}, "sources": sorted(x["sources"])}
           for x in par.values() if len(x["sources"]) >= 2]
    out.sort(key=lambda x: (-len(x["sources"]), -_RANG[x["gravite"]], -x["n"]))
    return out[:30]


_RANG = {"info": 0, "basse": 1, "moyenne": 2, "haute": 3, "critique": 4}


# ── 4. Angles morts : chacun prouvé par un contrôle sur la box ──────────────────────────────────────────────────────
def _existe(chemin: str) -> Optional[bool]:
    """Vrai / faux, ou None si le SOC n'a pas le droit de regarder (dossier réservé à root) : jamais d'exception."""
    try:
        _p(chemin).stat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


def _contient(chemin: str, motif: str) -> Optional[bool]:
    try:
        return re.search(motif, _p(chemin).read_text(encoding="utf-8", errors="replace"), re.M) is not None
    except OSError:
        return None


def _lire_integrite() -> dict:
    try:
        d = json.loads(_p("/var/lib/secubox/siem/integrite.json").read_text())
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def angles_morts(sources: List[dict]) -> List[dict]:
    a: List[dict] = []

    def ajoute(ident, nom, gravite, couche, preuve, remede):
        a.append({"id": ident, "nom": nom, "gravite": gravite, "couche": couche, "preuve": preuve, "remede": remede})

    # Connexions SSH réussies : aucune source ne les compte (authwatch ne garde que les échecs).
    if not _existe("/var/lib/secubox/siem/ssh-sessions.jsonl"):
        ajoute("ssh_reussi", "Connexions SSH réussies", "haute", "N0",
               "authwatch ne retient que les échecs ; aucune trace des sessions ouvertes.",
               "compter les ouvertures de session et alerter hors LAN et maillage")
    # #4131 : les règles auditd `-w` sont inertes sur le noyau de gk2 ; le collecteur suit la configuration par
    # empreinte (config.jsonl). L'angle n'est ouvert que si ce suivi n'existe pas.
    if not _existe("/var/lib/secubox/siem/config.jsonl"):
        ajoute("auditd_conf", "Modifications de /etc/secubox, sudoers, sshd_config", "haute", "N0",
               "aucun suivi des fichiers de configuration (empreintes du collecteur absentes).",
               "activer secubox-soc-siem-collecte.timer")
    if not _existe("/var/lib/secubox/siem/sudo.jsonl"):
        ajoute("sudo", "Usage de sudo", "moyenne", "N0", "aucun lecteur de pam_unix ni des lignes COMMAND= de sudo.",
               "source journald sudo")
    if not _existe("/var/lib/secubox/siem/paquets.jsonl"):
        ajoute("paquets", "Installations et mises à jour de paquets", "moyenne", "N0",
               "dpkg.log et apt/history.log ne sont lus par aucun module.", "un événement par installation")
    if not any(_existe(c) for c in ("/var/lib/aide/aide.db", "/var/lib/secubox/siem/integrite.json")):
        ajoute("integrite", "Intégrité des fichiers", "moyenne", "N0",
               "ni AIDE ni debsums ; auditd limité à execve et aux xattr.", "debsums périodique sur les paquets secubox")
    integ = _lire_integrite()
    if integ.get("erreur"):
        ajoute("integrite_erreur", "Contrôle d'intégrité en échec", "moyenne", "N0", str(integ["erreur"])[:160],
               "vérifier debsums et le journal de secubox-soc-siem-integrite.service")
    if integ.get("ecarts"):
        e = integ["ecarts"]
        ajoute("integrite_ecart", f"{len(e)} fichier(s) de paquet secubox modifié(s) ou manquant(s)", "haute", "N0",
               ", ".join(f"{x.get('fichier')} ({x.get('motif')})" for x in e[:3])[:240],
               "comparer à la source et réinstaller le paquet ; jamais d'édition à chaud")
    h = next((s for s in sources if s["id"] == "haproxy"), None)
    if h is None or h["etat"] in ("absente", "vide"):
        ajoute("haproxy", "Journal d'accès du frontal HAProxy", "moyenne", "N2",
               "le fichier de journal HAProxy est " + ("absent" if not h or h["etat"] == "absente" else "vide") + ".",
               "log global dans defaults (secubox-haproxy) et collecteur SIEM actif")
    if not _existe("/var/lib/secubox/siem/drops.jsonl"):
        ajoute("drops_nft", "Paquets jetés par le pare-feu", "basse", "N1",
               "les compteurs nft nommés ne sont relevés par aucun passage du collecteur.",
               "activer secubox-soc-siem-collecte.timer")
    for s in sources:
        if s["etat"] == "muette":
            ajoute("muette_" + s["id"], f"{s['nom']} silencieuse", "basse", s["couche"],
                   f"aucune écriture depuis {s['age_s'] // 3600} h, au-delà de son rythme habituel.",
                   "vérifier que le capteur tourne et qu'il a quelque chose à voir")
    return a


# ── 5. Couverture et diagnostic ─────────────────────────────────────────────────────────────────────────────────────
COUCHES = [("N0", "Système"), ("N1", "Réseau / nft"), ("N2", "Frontal"), ("N3", "HTTP / WAF"), ("N4", "Acteurs"),
           ("N5", "DNS / LAN")]
_POIDS = {"haute": 3, "moyenne": 2, "basse": 1}


def couverture(sources: List[dict], angles: List[dict]) -> List[dict]:
    out = []
    for niv, nom in COUCHES:
        s = [x for x in sources if x["couche"] == niv and x["etat"] != "non_applicable"]
        vivantes = sum(1 for x in s if x["etat"] in ("vivante", "calme"))
        trous = sum(_POIDS.get(x["gravite"], 1) for x in angles if x["couche"] == niv)
        base = vivantes / len(s) if s else 0.5
        pct = max(0, min(100, round(100 * base - 12 * trous)))
        out.append({"niveau": niv, "nom": nom, "pct": pct, "sources": len(s), "vivantes": vivantes,
                    "angles": sum(1 for x in angles if x["couche"] == niv)})
    return out


def lire(maintenant: Optional[float] = None) -> Dict[str, Any]:
    now = time.time() if maintenant is None else maintenant
    src = etat_sources(now)
    autotest: Dict[str, int] = {}
    evts = evenements(now, autotest)
    inc = incidents(evts)
    ang = angles_morts(src)
    couv = couverture(src, ang)
    diag = [{"type": "À FAIRE" if x["gravite"] in ("haute", "moyenne") else "À VÉRIFIER", "gravite": x["gravite"],
             "texte": f"{x['nom']} : {x['remede']}."} for x in ang]
    return {
        "genere_le": int(now),
        "fenetre_s": FENETRE_S,
        "couverture_globale": round(sum(c["pct"] for c in couv) / len(couv)),
        "sources": src,
        "couverture": couv,
        "angles_morts": ang,
        "incidents": inc,
        "evenements": [{"ts": int(e["ts"]), "source": e["source"], "gravite": e["gravite"], "quoi": e["quoi"],
                        "ip": masquer(e["ip"]) if e.get("ip") else None} for e in evts[:200]],
        "volumes": {s: sum(1 for e in evts if e["source"] == s) for s in sorted({e["source"] for e in evts})},
        "diagnostic": diag,
        "autotest_ecarte": autotest,
        "origines": {o: sum(1 for e in evts if masquer(e.get("ip")) == o) for o in ("box", "LAN", "réservée")},
        "tendances": _tendances(now),
    }


@router.get("")
def vue() -> Dict[str, Any]:
    return lire()
