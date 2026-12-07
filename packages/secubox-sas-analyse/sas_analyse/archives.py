# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Fiche de suivi RAPPORT.md jointe à chaque zip d'archive (#4519) : binaire, script, regroupement de campagne.

Reprend le rapport SOC existant (`rapport-<sha>.md`, #4468) et le complète : origine (site, sessions, protocole,
dates), campagnes et EVID, URL proposées, scripts liés, décision de ban, versions des outils. Toutes les valeurs
passent par `rapport._md` (adresses masquées, texte inerte). Le zip reste local et chiffré ; il est regénéré dès
que le texte du rapport change (empreinte du texte gardée à côté). Les compteurs qui bougent à chaque session
(nombre de sessions, dernière vue de campagne) n'y figurent pas : sinon chaque passage rechiffrerait tout."""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path
from typing import Callable

from . import rapport, regroupement, zipae

_md = rapport._md
LIBRE_MIN = 1024 * 1024 * 1024  # garde d'espace : rien n'est écrit sous 1 Gio libre


def _lire(p: Path, maxi: int) -> bytes:
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        return f.read(maxi)


def _url(u: str) -> str:
    return _md(rapport.url_masquee(u)).replace("‹", "<").replace("›", ">")


def complement(sha: str, r: dict, hist: list[dict], camps: list[dict], plan: list, scripts_camp: dict) -> str:
    L = ["", "## Origine", ""]
    sites = sorted({_md(d.get("site") or "local") for d in hist}) or ["local"]
    L.append(f"- Site(s) : {', '.join(sites)} ; protocole : "
             f"{', '.join(sorted({_md(d.get('protocole') or 'telnet') for d in hist})) or 'telnet'}")
    dates = sorted(str(d.get("t")) for d in hist if d.get("t"))
    if dates:
        L.append(f"- Première collecte : {_md(dates[0])} ; dernière : {_md(dates[-1])}")
    for d in hist[:10]:
        L.append(f"- Session {_md(d.get('session', '?'))} · {_md(d.get('t', '?'))} · "
                 f"architecture {regroupement.arch_ligne(d)} (décor {_md(d.get('arch', '?'))})")
    L += ["", "## Campagnes", ""]
    liees = [c for c in camps if sha in (c.get("sha256") or [])]
    for c in liees[:10]:
        L.append(f"- Campagne {_md(c.get('id'))} · état {_md(c.get('etat'))} · "
                 f"EVID : {', '.join(_md(e) for e in (c.get('evids') or [])[:5]) or '—'}")
        for s in (scripts_camp.get(c.get("id")) or [])[:10]:
            L.append(f"  - script lié `{_md(s)}`")
    if not liees:
        L.append("- aucune campagne liée")
    L += ["", "## Décision de ban", ""]
    bans = [b for b in plan if isinstance(b, dict) and b.get("sha256") == sha]
    L.append(f"- Ban planifié (malware livré, #4466) : {len(bans)} entrée(s)" if bans else "- aucun ban planifié")
    v = r.get("versions_locales") if isinstance(r.get("versions_locales"), dict) else {}
    L += ["", "## Versions des outils d'analyse", "",
          f"- code {_md(v.get('code', '?'))} · ClamAV {_md(v.get('clamav') or 'absent')} · "
          f"YARA {_md(v.get('yara') or 'absent')}"]
    return "\n".join(L) + "\n"


def rapport_binaire(analyse: Path, sha: str, r: dict, hist: list[dict], camps: list[dict], plan: list,
                    scripts_camp: dict) -> str:
    try:
        base = _lire(analyse / f"rapport-{sha}.md", 512 * 1024).decode("utf-8", "replace")
    except OSError:
        base = f"# Rapport — échantillon {sha[:12]}\n\n- sha256 : `{sha}`\n"
    return base + complement(sha, r, hist, camps, plan, scripts_camp)


def rapport_script(sha: str, fiche: dict, url_proposees: list[str]) -> str:
    L = [f"# Script reçu par un leurre — {sha[:12]}", "",
         "> Texte reçu d'un robot, archivé tel quel, jamais exécuté. Adresses masquées dans cette fiche.", "",
         "## Empreinte", "", f"- sha256 : `{sha}`", f"- genre : {_md(fiche.get('genre'))} ; taille : "
         f"{_md(fiche.get('taille'))} octets", f"- première vue {_md(fiche.get('premiere'))} (compteurs : index.json)",
         "", "## Origines (16 premières)", ""]
    for o in fiche.get("origines") or []:
        L.append(f"- site {_md(o.get('site'))} · {_md(o.get('protocole'))} · session {_md(o.get('session', '—'))} · "
                 f"campagne {_md(o.get('campagne', '—'))} · {_md(o.get('t', '?'))}")
    L += ["", "## URL proposées (non suivies)", ""]
    L += [f"- `{_url(u)}` · architecture {regroupement.arch_url(u)}" for u in url_proposees[:32]] or ["- aucune"]
    return "\n".join(L) + "\n"


def rapport_dossier(corps: dict, camp: dict) -> str:
    nom = corps.get("regroupement")
    L = [f"# Regroupement {_md(nom)}", "", "> Fichiers malveillants : zip chiffré (mot de passe « infected »), "
         "jamais exécutés. Adresses masquées.", ""]
    if camp:
        L += [f"- Campagne {_md(camp.get('id'))} · état {_md(camp.get('etat'))} · famille "
              f"{_md(camp.get('famille') or 'inconnue')} ({_md(camp.get('famille_statut') or '—')}, "
              f"{_md(camp.get('indices', 0))} indice(s))",
              f"- Première session : {_md(camp.get('premiere'))}",
              f"- Ban : {'planifié (protégée)' if camp.get('protegee') else 'aucun'}",
              f"- EVID : {', '.join(_md(e) for e in (camp.get('evids') or [])[:10]) or '—'}"]
    L += ["", "## Architectures proposées", ""]
    for a, v in (corps.get("archis") or {}).items():
        for c in v.get("collectes") or []:
            vd = c.get("verdict") or {}
            L.append(f"- {_md(a)} · collecté `{_md(c.get('sha256'))}` · {_md(c.get('taille'))} octets · "
                     f"famille {_md(vd.get('famille') or '—')} · URL `{_md(c.get('url'))}`")
        for n in v.get("non_collectees") or []:
            L.append(f"- {_md(a)} · non collecté · URL `{_md(n.get('url'))}`")
    L += ["", "## Scripts", ""]
    L += [f"- `{_md(s)}`" for s in corps.get("scripts") or []] or ["- aucun"]
    return "\n".join(L) + "\n"


def ecrire(dossier: Path, nom: str, entrees: Callable[[], list[tuple[str, bytes]]], md: str) -> bool:
    """Écrit `<nom>.zip` (entrées + RAPPORT.md) si le rapport a changé. Le nom est l'empreinte du contenu : le
    contenu ne change pas sans changer de nom, seul le rapport compte (pas de déchiffrement inutile à chaque
    passage). `entrees` n'est appelé que pour écrire. Rend True si écrit."""
    sig = hashlib.sha256((nom + "\n" + md).encode()).hexdigest()
    zp, sp = dossier / f"{nom}.zip", dossier / f"{nom}.sig"
    try:
        if zp.is_file() and not zp.is_symlink() and _lire(sp, 128).decode().strip() == sig:
            return False
    except (OSError, UnicodeDecodeError):
        pass
    if shutil.disk_usage(dossier).free < LIBRE_MIN:
        raise OSError("espace libre insuffisant : archive non écrite")
    regroupement.ecrire_atomique(zp, zipae.ecrire(entrees() + [("RAPPORT.md", md.encode())]))
    regroupement.ecrire_atomique(sp, sig.encode())
    return True
