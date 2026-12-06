# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Plan de ban sur malware livré (#4466). Calculé ici, SANS privilège : une sortie tentée du sas qui a abouti à un
fichier malveillant désigne deux adresses, la source de la session et l'hôte du chargeur. Le plan est écrit dans
<ANALYSE>/bans.json ; root (secubox-sas-telnetctl bannir-malware) le revalide et l'applique par les mécanismes
existants (wafctl ban, threat_intel → secubox-blacklist-sync). Aucune règle nft ici.

Malveillant : YARA ou ClamAV « detecte », famille « confirmee », ou empreinte déjà en quarantaine au moment de la
collecte (même fichier servi une seconde fois : malveillant par principe)."""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

SHA = re.compile(r"[0-9a-f]{64}")
EVID = re.compile(r"EVID-(TEST-)?[0-9]{8}-[0-9a-f]{12}")
SESSION = re.compile(r"[0-9A-Za-z_.:-]{1,80}")
MAX_LIGNES = 20000
MAX_BANS = 200


def ip_publique(x) -> str | None:
    """Adresse unicast publique seulement (jamais privée, réservée, CGNAT, boucle, lien local)."""
    if not isinstance(x, str) or len(x) > 64:
        return None
    try:
        a = ipaddress.ip_address(x)
    except ValueError:
        return None
    if not a.is_global or a.is_multicast:
        return None
    return str(a)


def hote_litteral(url) -> str | None:
    """Hôte de l'URL s'il est une adresse IP littérale publique, sinon None."""
    if not isinstance(url, str) or len(url) > 2048:
        return None
    try:
        h = urlsplit(url).hostname
    except ValueError:
        return None
    return ip_publique(h) if h else None


def raisons_malveillant(r: dict) -> list[str]:
    """Raisons techniques tirées d'un résultat d'analyse <sha256>.json ; vide = rien de prouvé."""
    out = []
    loc = r.get("local") if isinstance(r.get("local"), dict) else {}
    dec = loc.get("decompresse") if isinstance(loc.get("decompresse"), dict) else {}
    for bloc, suffixe in ((loc, ""), (dec, "dec")):  # #4468 : le binaire décompressé compte aussi (yaradec, clamavdec)
        y = bloc.get("yara") if isinstance(bloc.get("yara"), dict) else {}
        if y.get("etat") == "detecte":
            noms = [str(m.get("regle"))[:60] for m in (y.get("regles") or []) if isinstance(m, dict)][:3]
            out.append("yara" + suffixe + ":" + ",".join(noms))
        c = bloc.get("clamav") if isinstance(bloc.get("clamav"), dict) else {}
        if c.get("etat") == "detecte":
            out.append("clamav" + suffixe + ":" + str(c.get("signature") or "")[:80])
    f = r.get("famille") if isinstance(r.get("famille"), dict) else {}
    if f.get("statut") == "confirmee":
        out.append("famille:" + str(f.get("nom") or "")[:40])
    return out


def lire_lignes(chemin: Path) -> list[dict]:
    out = []
    try:
        with chemin.open("r", encoding="utf-8", errors="replace") as f:
            for i, ligne in enumerate(f):
                if i >= MAX_LIGNES:
                    break
                try:
                    d = json.loads(ligne)
                except ValueError:
                    continue
                if isinstance(d, dict):
                    out.append(d)
    except OSError:
        return []
    return out


def sources_sessions(analyse_hote: dict) -> dict[str, str]:
    """session → source publique, sessions d'essai (#4453) écartées."""
    out = {}
    for s in (analyse_hote or {}).get("sessions") or []:
        if not isinstance(s, dict) or s.get("test"):
            continue
        sid, src = s.get("id"), ip_publique(s.get("src"))
        if isinstance(sid, str) and src:
            out[sid] = src
    return out


def plan(historique: list[dict], resultats: dict[str, dict], analyse_hote: dict) -> list[dict]:
    """Une entrée par adresse (la première preuve suffit) : {ip, role, sha256, session, evid, raisons}."""
    sessions = sources_sessions(analyse_hote)
    vus: dict[str, dict] = {}
    for d in reversed(historique):  # les plus récentes d'abord : un historique gonflé n'étouffe pas un nouveau ban
        sha = d.get("sha256")
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            continue
        evid = d.get("evid") if isinstance(d.get("evid"), str) and EVID.fullmatch(d.get("evid")) else None
        if evid and evid.startswith("EVID-TEST-"):
            continue  # essai d'administrateur : jamais de ban
        raisons = raisons_malveillant(resultats.get(sha) or {})
        if isinstance(d.get("nombre"), int) and d["nombre"] >= 2:
            raisons.append("quarantaine:deja_vu")
        if not raisons:
            continue
        sid = d.get("session") if isinstance(d.get("session"), str) and SESSION.fullmatch(d.get("session")) else None
        cibles = []
        if sid and sid in sessions:
            cibles.append((sessions[sid], "source"))
        if (ip := ip_publique(d.get("ip"))) and hote_litteral(d.get("url")) == ip:
            cibles.append((ip, "chargeur"))  # adresse écrite dans l'URL seulement : jamais un nom résolu (I6)
        for ip, role in cibles:
            e = vus.get(ip)
            if e is None:
                vus[ip] = {"ip": ip, "role": role, "sha256": sha, "session": sid, "evid": evid, "raisons": raisons}
            elif {role, e["role"]} == {"source", "chargeur"}:
                e["role"] = "source+chargeur"  # source ET chargeur : le ban le plus large l'emporte
    return list(vus.values())[:MAX_BANS]


def calculer(echantillons: Path, analyse: Path, hote: Path) -> list[dict]:
    hist = lire_lignes(echantillons / "historique.jsonl")
    resultats = {}
    for p in analyse.glob("*.json"):
        if SHA.fullmatch(p.stem):
            try:
                resultats[p.stem] = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
    try:
        h = json.loads((hote / "analyse.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        h = {}
    return plan(hist, resultats, h if isinstance(h, dict) else {})
