# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Extrait de CHAQUE fichier déposé et contexte des lignes cron (#4631, 0.12.0).

- `extraits` : un par fichier déposé (tmpfs et couche haute, copie de l'échantillon par le banc exclue) : texte →
  premières lignes, ELF → classe, boutisme, architecture et quelques chaînes lisibles, fichier vide → « vide »,
  contenu non gardé par le banc → dit tel quel. Tout passe par l'assainissement d'`apercu` (adresses masquées hors
  puits, caractères non imprimables remplacés, lignes bornées).
- `cron` : lignes de planification trouvées dans les textes déposés (crontab utilisateur ou système, @reboot…) :
  planification, fréquence en clair, commande, cible, cible déposée par la charge ou non, installée dans un répertoire
  cron ou seulement déposée ailleurs (crontab à charger). Technique ATT&CK T1053.003.
Fonctions pures : octets lus en mémoire, jamais exécutés ni écrits en clair.
"""
from __future__ import annotations

import re

from . import apercu as ap

EXTRAITS_MAX = 32
CRON_MAX = 16
LIGNES_CRON_LUES = 64
_CHAMP = r"(?:\*|[0-9]{1,2}|[a-zA-Z]{3})(?:[-,/](?:\*|[0-9]{1,2}|[a-zA-Z]{3}))*(?:/[0-9]{1,2})?"
_CRON = re.compile(r"^\s*(" + r"\s+".join([_CHAMP] * 5) + r")\s+(\S.*)$")
_SPECIAL = re.compile(r"^\s*(@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly))\s+(\S.*)$")
_REP_CRON = re.compile(r"^/(?:etc/crontab$|etc/cron\.[a-z]+/|var/spool/cron/)")
_SYSTEME = re.compile(r"^/(?:etc/crontab$|etc/cron\.d/)")
_SPECIAUX = {"@reboot": "à chaque démarrage", "@yearly": "une fois par an", "@annually": "une fois par an",
             "@monthly": "une fois par mois", "@weekly": "une fois par semaine", "@daily": "une fois par jour",
             "@midnight": "une fois par jour (minuit)", "@hourly": "une fois par heure"}
_UTILISATEUR = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def frequence(plan: str) -> str:
    """Planification cron en clair (cas courants), sinon la planification telle quelle."""
    if plan in _SPECIAUX:
        return _SPECIAUX[plan]
    m, h, j, mo, js = plan.split()
    reste_tout = j == "*" and mo == "*" and js == "*"
    if reste_tout and h == "*":
        if m == "*":
            return "chaque minute"
        x = re.fullmatch(r"\*/([0-9]{1,2})", m)
        if x:
            return f"toutes les {int(x.group(1))} minutes"
        if m.isdigit():
            return f"chaque heure à la minute {int(m)}"
    if reste_tout and m.isdigit():
        x = re.fullmatch(r"\*/([0-9]{1,2})", h)
        if x:
            return f"toutes les {int(x.group(1))} heures à la minute {int(m)}"
        if h.isdigit():
            return f"chaque jour à {int(h):02d}:{int(m):02d}"
    return f"planification « {plan} »"


def _cible(commande: str) -> str:
    """Premier mot de la commande, redirections et affectations VAR=… écartées."""
    for mot in commande.split():
        if "=" in mot.split("/")[0] or mot[:1] in "<>|&;" or re.match(r"^[0-9]?[<>]", mot):
            continue
        return mot.strip("'\"")
    return ""


def cron(textes: dict[str, bytes], deposes: set[str]) -> list[dict]:
    """Lignes cron des textes déposés : {fichier, ligne, planification, frequence, commande, cible, cible_deposee,
    installee, technique}. Une ligne compte si elle a la forme cron ET (le fichier est un fichier cron, ou elle porte
    un « * » ou un « / » dans sa planification : écarte les nombres d'un texte quelconque)."""
    out: list[dict] = []
    for chemin in sorted(textes):
        b = textes[chemin] or b""
        nom_cron = bool(_REP_CRON.match(chemin)) or "cron" in chemin.rsplit("/", 1)[-1].lower()
        for brute in b[:65536].decode("utf-8", "replace").splitlines()[:LIGNES_CRON_LUES]:
            if brute.lstrip().startswith("#"):
                continue
            m = _SPECIAL.match(brute)
            if m:
                plan, commande = m.group(1), m.group(2)
            else:
                m = _CRON.match(brute)
                if not m:
                    continue
                plan, commande = " ".join(m.group(1).split()), m.group(2)
                if not nom_cron and not re.search(r"[*/]", plan):
                    continue
            if _SYSTEME.match(chemin):  # crontab système : 6e champ = utilisateur
                mots = commande.split(None, 1)
                if len(mots) == 2 and _UTILISATEUR.match(mots[0]):
                    commande = mots[1]
            cible = _cible(commande)
            out.append({"fichier": ap.assainir(chemin), "ligne": ap.assainir(brute.strip()),
                        "planification": plan, "frequence": frequence(plan),
                        "commande": ap.assainir(commande.strip()), "cible": ap.assainir(cible),
                        "cible_deposee": cible in deposes, "installee": bool(_REP_CRON.match(chemin)),
                        "technique": "T1053.003"})
            if len(out) >= CRON_MAX:
                return out
    return out


def extraits(deposes: list[dict], contenus: dict[str, bytes], par_sha: dict[str, bytes]) -> list[dict]:
    """Un extrait par fichier déposé (chemin unique, au plus EXTRAITS_MAX) : {chemin, zone, taille, sha256, genre,
    lignes}. genre : texte | elf | binaire | vide | non_releve."""
    out, vus = [], set()
    for f in deposes:
        ch = str(f.get("chemin") or "")
        if not ch or ch in vus or ch.startswith("/tmp/banc/") or ch.startswith("/tmp/.banc-strace"):
            continue
        vus.add(ch)
        sha = str(f.get("sha256") or "")
        taille = f.get("taille")
        b = contenus.get(ch)
        if b is None and sha:
            b = par_sha.get(sha)
        if taille == 0 or (b is not None and len(b) == 0 and not taille):
            e = {"chemin": ap.assainir(ch), "genre": "vide", "taille": 0, "lignes": ["vide"]}
        elif b is None:
            e = {"chemin": ap.assainir(ch), "genre": "non_releve", "taille": taille,
                 "lignes": ["contenu non gardé par le banc (ni texte relevé ni ELF) : empreinte seulement"]}
        else:
            e = ap.apercu(ch, b)
            if isinstance(taille, int):
                e["taille"] = taille
        e["zone"] = f.get("zone")
        e["sha256"] = sha or None
        out.append(e)
        if len(out) >= EXTRAITS_MAX:
            break
    return out


_DEGUISE = re.compile(r"^/(?:lib|usr/lib)/systemd/|^/(?:usr/)?s?bin/|^/etc/init\.d/|^/(?:usr/)?lib/[^/]+$")


def persistance(pers: list[dict], fichiers: list[dict], lignes_cron: list[dict], textes: dict[str, bytes]) -> list[dict]:
    """Contexte de chaque fichier persistant (couche haute) : nature (binaire déguisé en composant système, script de
    démarrage…), copies identiques ailleurs (même SHA-256), lignes cron ou textes (unité, init.d) qui le lancent."""
    out = []
    for p in pers[:CRON_MAX]:
        ch = str(p.get("chemin") or "")
        sha = str(p.get("sha256") or "")
        copies = sorted({str(f.get("chemin")) for f in fichiers if sha and f.get("sha256") == sha
                         and f.get("chemin") != ch and not str(f.get("chemin")).startswith("/tmp/banc/")})
        noms = {ch, *copies}
        lanceurs = [f"cron {c['fichier']} : {c['frequence']}" for c in lignes_cron if c.get("cible") in noms]
        for t, b in sorted(textes.items()):
            if t != ch and any(n.encode() in (b or b"")[:65536] for n in noms):
                lanceurs.append(f"cité par {ap.assainir(t)}")
        if ch.startswith(("/etc/systemd/", "/lib/systemd/system/", "/usr/lib/systemd/system/")):
            nature, tid = "unité systemd déposée", "T1543.002"
        elif ch.startswith(("/etc/init.d/", "/etc/rc")):
            nature, tid = "script de démarrage (init.d / rc)", "T1037.004"
        elif _REP_CRON.match(ch):
            nature, tid = "fichier cron", "T1053.003"
        elif _DEGUISE.match(ch):
            nature, tid = f"binaire déguisé en composant système ({ch.rsplit('/', 1)[-1]})", "T1036.005"
        else:
            nature, tid = "fichier persistant", None
        out.append({"chemin": ap.assainir(ch), "nature": nature, "technique": tid,
                    "copies": [ap.assainir(c) for c in copies[:8]], "lanceurs": lanceurs[:8],
                    "lance": bool(lanceurs)})
    return out
