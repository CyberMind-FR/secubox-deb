# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rapport SOC d'un échantillon et de sa campagne, en Markdown (#4468). Destiné à être partagé : AUCUNE adresse IP
réelle (remplacée par un jeton), aucun identifiant de session ; empreintes, chemins, ports, indices et EVID seulement.
Écrit dans <ANALYSE>/rapport-<sha256>.md, servi par l'API (GET /rapport/<sha256>)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

_IP4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)")
_NOM_DNS = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.I)
_IP6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def masquer(texte: str) -> str:
    """Toute adresse IP (v4, v6) remplacée par un jeton : ce texte peut sortir de la box."""
    def v4(m):
        return "<IP>"  # tout ce qui ressemble à une IPv4, même non canonique (zéros en tête) : jamais validé ici

    def v6(m):
        try:
            ipaddress.IPv6Address(m.group(0))
        except ValueError:
            return m.group(0)
        return "<IP>"
    return _IP6.sub(v6, _IP4.sub(v4, str(texte)))


def url_masquee(u: str) -> str:
    try:
        p = urlsplit(u)
        h = p.hostname or ""
        port = p.port
        # Seul un vrai nom DNS (dernier label alphabétique) est gardé : IP, entier, hexadécimal, forme abrégée
        # (http://16843009/, 0x01020304, 1.2.3) deviennent <chargeur>.
        if _NOM_DNS.fullmatch(h) and not h.lower().startswith("0x"):
            hote = h + (f":{port}" if port else "")
        else:
            hote = "<chargeur>" + (f":{port}" if port else "")
        return masquer(urlunsplit((p.scheme, hote, p.path, "", "")))
    except ValueError:
        return "<url illisible>"


def _md(v) -> str:
    """Texte inerte en Markdown : pas de balise, pas de lien actif, pas de saut de ligne."""
    return masquer(str(v)).replace("\n", " ").replace("|", "/").replace("<", "‹").replace(">", "›") \
        .replace("[", "(").replace("]", ")").replace("`", "'")[:300]


def _lignes_historique(echantillons: Path, sha: str) -> list[dict]:
    out = []
    try:
        with (echantillons / "historique.jsonl").open(encoding="utf-8", errors="replace") as f:
            for i, ligne in enumerate(f):
                if i > 20000:
                    break
                if sha in ligne:
                    try:
                        d = json.loads(ligne)
                    except ValueError:
                        continue
                    if isinstance(d, dict) and d.get("sha256") == sha:
                        out.append(d)
    except OSError:
        pass
    return out


def construire(sha: str, r: dict, fiche: dict, hist: list[dict]) -> str:
    loc = r.get("local") if isinstance(r.get("local"), dict) else {}
    e = loc.get("elf") if isinstance(loc.get("elf"), dict) else {}
    upx = loc.get("upx") if isinstance(loc.get("upx"), dict) else {}
    dec = loc.get("decompresse") if isinstance(loc.get("decompresse"), dict) else {}
    fam = r.get("famille") if isinstance(r.get("famille"), dict) else {}
    rep = r.get("reputation") if isinstance(r.get("reputation"), dict) else {}
    liens = r.get("liens") if isinstance(r.get("liens"), dict) else {}
    L = [f"# Rapport SOC — échantillon {sha[:12]}", "",
         "> Contenu partageable : adresses IP remplacées par `<IP>` / `<chargeur>`. Analyse statique seule, "
         "aucun échantillon exécuté.", "", "## Résumé", ""]
    nom = fam.get("nom")
    st = {"confirmee": "confirmée", "a_confirmer": "à confirmer"}.get(fam.get("statut"), "inconnue")
    L.append(f"- Famille : **{_md(nom) if nom else 'non déterminée'}** ({st})")
    L.append(f"- Type : {_md(e.get('arch', '?'))} {_md(e.get('bits', '?'))} bits, boutisme {_md(e.get('boutisme', '?'))}"
             f"{', tassé UPX' if e.get('upx') else ''}")
    L.append(f"- Collectes : {_md(fiche.get('nombre', len(hist)))} ; première vue {_md(fiche.get('premiere', '?'))} ; "
             f"dernière vue {_md(fiche.get('derniere', '?'))}")
    L += ["", "## Empreintes", "", f"- sha256 : `{sha}`"]
    if fiche.get("md5"):
        L.append(f"- md5 : `{_md(fiche['md5'])}`")
    if dec.get("sha256"):
        L.append(f"- sha256 décompressé : `{_md(dec['sha256'])}` ({_md(dec.get('taille'))} octets)")
    L += ["", "## Analyse statique", ""]
    if upx:
        L.append(f"- UPX : p_info nuls = {'oui' if upx.get('pinfo_nul') else 'non'} ; réparé = "
                 f"{'oui' if upx.get('repare') else 'non'} ; décompression = {_md(upx.get('etat', '?'))}")
    for ou, bloc in (("fichier", loc), ("décompressé", dec)):
        if not bloc:
            continue
        y = bloc.get("yara") if isinstance(bloc.get("yara"), dict) else {}
        c = bloc.get("clamav") if isinstance(bloc.get("clamav"), dict) else {}
        regles = ", ".join(_md(m.get("regle")) for m in y.get("regles") or [] if isinstance(m, dict)) or "aucune"
        L.append(f"- {ou} : YARA {regles} ; ClamAV {_md(c.get('etat', '?'))}"
                 f"{' ' + _md(c.get('signature')) if c.get('signature') else ''}")
    L += ["", "## Indices de famille", ""]
    for i in fam.get("indices_techniques") or []:
        L.append(f"- technique ({_md(i.get('type'))}) : {_md(i.get('valeur'))}")
    for i in fam.get("sources_externes") or []:
        L.append(f"- externe ({_md(i.get('type'))}) : {_md(i.get('valeur'))}")
    if not fam:
        L.append("- aucun")
    L.append(f"- Règle : {_md(fam.get('regle', 'confirmée = 2 indices techniques et 1 source externe'))}")
    L += ["", "## Livraison (campagne)", ""]
    outils = sorted({_md(d.get("outil")) for d in hist if d.get("outil")})
    L.append(f"- Téléchargements observés : {len(hist)} ; outils : {', '.join(outils) or '?'}")
    for u in sorted({url_masquee(u) for u in fiche.get("urls") or [] if isinstance(u, str)})[:10]:
        L.append(f"- URL : `{_md(u).replace('‹', '<').replace('›', '>')}`")
    evids = [x for x in fiche.get("evids") or [] if isinstance(x, str) and re.fullmatch(r"EVID-[0-9]{8}-[0-9a-f]{12}", x)]
    if evids:
        L.append(f"- EVID : {', '.join(evids[:10])}{' …' if len(evids) > 10 else ''}")
    L += ["", "## Réputation", ""]
    ci = rep.get("circl") if isinstance(rep.get("circl"), dict) else {}
    L.append(f"- CIRCL hashlookup (sans clé) : {_md(ci.get('etat', 'non interrogé'))}")
    for k in ("virustotal", "malwarebazaar"):
        b = rep.get(k) if isinstance(rep.get(k), dict) else {}
        L.append(f"- {k} : {_md(b.get('etat', '?'))}{' — ' + _md(b.get('famille') or b.get('signature')) if b.get('famille') or b.get('signature') else ''}")
    for k, u in liens.items():
        if isinstance(u, str) and re.fullmatch(r"https://[a-z.]+/[\w/.?=-]{0,80}[0-9a-f]{64}/?", u):
            L.append(f"- Page {k} : {u}")
    L += ["", "## IoC partageables", "", f"- sha256 `{sha}`"]
    if dec.get("sha256"):
        L.append(f"- sha256 `{_md(dec['sha256'])}` (décompressé)")
    return "\n".join(L) + "\n"


def ecrire(analyse: Path, sha: str, r: dict, fiche: dict, echantillons: Path) -> None:
    texte = construire(sha, r, fiche or {}, _lignes_historique(echantillons, sha))
    chemin = analyse / f"rapport-{sha}.md"
    try:
        if chemin.read_text(encoding="utf-8") == texte:
            return
    except OSError:
        pass
    tmp = analyse / f".rapport-{sha}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
        os.replace(tmp, chemin)
    except OSError:
        tmp.unlink(missing_ok=True)
