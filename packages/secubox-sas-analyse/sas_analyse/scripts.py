# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Scripts de chargement reçus par les leurres (#4519), archivés comme les binaires.

Trois genres : « commandes » (suite des commandes d'une session, telle que reçue), « ecrit » (contenu déposé dans le
FS simulé par echo/printf ou heredoc, échappements décodés, regroupé par fichier cible), « campagne » (script
normalisé d'une campagne, tel que le rend l'hôte). Chaque script est un zip AES « infected » `<sha256>.zip` (entrée
unique `<sha256>`, comme les échantillons), mode 0640, dédoublonné par empreinte, borné en taille. Jamais exécuté,
jamais extrait sur disque : le texte n'est qu'analysé ici, en mémoire. Métadonnées dans `index.json` : genre,
taille, première et dernière vue, nombre, origines (site, session, protocole, campagne, date), jamais d'adresse."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import zipae

SHA = re.compile(r"[0-9a-f]{64}")
CAMP = re.compile(r"[0-9a-f]{16}")
SESSION = re.compile(r"[A-Za-z0-9TZ-]{1,64}")
PROTOCOLES = ("telnet", "ssh")
TAILLE_MAX = 256 * 1024      # un script plus gros est ignoré (compté, jamais tronqué : l'empreinte resterait fausse)
SCRIPTS_MAX = 5000           # scripts distincts gardés
ORIGINES_MAX = 16            # origines gardées par script
COMMANDES_MAX = 2000         # commandes lues par session
ECRITS_MAX = 64              # fichiers cibles suivis par session
OCTETS_MAX = 128 * 1024 * 1024  # contenu total archivé (somme des tailles en clair)
VUS_MAX = 50000              # couples (script, session) déjà comptés, les plus récents

_URL = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>()`]{1,2000}", re.I)
_REDIR = re.compile(r"(>>?)\s*([^\s;&|<>]{1,256})\s*$")
_ECHO = re.compile(r"^(?:/bin/busybox\s+|busybox\s+)?(echo|printf)((?:\s+-[a-zA-Z]{1,3})*)\s+(.*)$", re.S)
_HEREDOC = re.compile(r"^(?:/bin/busybox\s+)?cat\s*(>>?)\s*([^\s;&|<>]{1,256})\s*<<-?\s*['\"]?(\w{1,32})['\"]?\s*$")


def urls(texte: str) -> list[str]:
    """URL proposées dans un texte (jamais suivies, jamais contactées)."""
    return [u.rstrip(".,") for u in _URL.findall(texte or "")]


def _decoder(s: str) -> bytes:
    """Échappements de echo -e / printf : \\xNN, \\NNN (octal), \\0NNN, \\n \\r \\t \\\\ ; le reste tel quel."""
    out, i, n = bytearray(), 0, len(s)
    simples = {"n": 10, "r": 13, "t": 9, "\\": 92, "a": 7, "b": 8, "e": 27, "f": 12, "v": 11}
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            d = s[i + 1]
            m = re.match(r"x([0-9a-fA-F]{1,2})", s[i + 1:i + 4])
            if m:
                out.append(int(m.group(1), 16))
                i += 1 + len(m.group(0))
                continue
            m = re.match(r"0?([0-7]{1,3})", s[i + 1:i + 5])
            if m:
                out.append(int(m.group(1), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
            if d in simples:
                out.append(simples[d])
                i += 2
                continue
        out += c.encode("utf-8", "surrogateescape")
        i += 1
    return bytes(out)


def _argument(a: str) -> str:
    a = a.strip()
    if len(a) >= 2 and a[0] == a[-1] and a[0] in "'\"":
        return a[1:-1]
    return a


def _segments(cmd: str) -> list[str]:
    """Découpe naïve sur ; && || | hors guillemets simples ou doubles (le robot n'est jamais interprété ailleurs)."""
    segs, cur, q, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if q:
            cur.append(c)
            if c == q:
                q = None
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c in ";|&":
            segs.append("".join(cur))
            cur = []
            while i + 1 < len(cmd) and cmd[i + 1] in "|&":
                i += 1
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return [s.strip() for s in segs if s.strip()]


def extraire(commandes: list) -> list[tuple[str, bytes]]:
    """[(genre, contenu)] : la suite des commandes, puis chaque fichier écrit (echo/printf/heredoc)."""
    cmds = [c for c in (commandes or [])[:COMMANDES_MAX] if isinstance(c, str)]
    if not cmds:
        return []
    ecrits: dict[str, bytearray] = {}
    heredoc = None  # (chemin, marqueur)
    for c in cmds:
        if heredoc:
            if c.strip() == heredoc[1]:
                heredoc = None
            elif len(ecrits[heredoc[0]]) <= TAILLE_MAX:  # au-delà : ignoré à l'archivage, inutile d'accumuler
                ecrits[heredoc[0]] += c.encode("utf-8", "surrogateescape") + b"\n"
            continue
        m = _HEREDOC.match(c.strip())
        if m:
            if m.group(2) not in ecrits and len(ecrits) >= ECRITS_MAX:
                continue
            if m.group(1) == ">" or m.group(2) not in ecrits:
                ecrits[m.group(2)] = bytearray()
            heredoc = (m.group(2), m.group(3))
            continue
        for seg in _segments(c):
            r = _REDIR.search(seg)
            if not r:
                continue
            e = _ECHO.match(seg[:r.start()].strip())
            if not e:
                continue
            opts, arg = e.group(2).replace(" ", ""), _argument(e.group(3))
            donnees = _decoder(arg) if (e.group(1) == "printf" or "e" in opts) else arg.encode("utf-8", "surrogateescape")
            if e.group(1) == "echo" and "n" not in opts:
                donnees += b"\n"
            chemin = r.group(2)
            if chemin not in ecrits and len(ecrits) >= ECRITS_MAX:
                continue
            if r.group(1) == ">" or chemin not in ecrits:
                ecrits[chemin] = bytearray()
            if len(ecrits[chemin]) <= TAILLE_MAX:
                ecrits[chemin] += donnees
    out = [("commandes", "\n".join(cmds).encode("utf-8", "surrogateescape") + b"\n")]
    out += [("ecrit", bytes(v)) for v in ecrits.values() if v]
    return out



def _origine(site: str, session: str | None, protocole, campagne, t) -> dict:
    o = {"site": site, "protocole": protocole if protocole in PROTOCOLES else "telnet"}
    if isinstance(session, str) and SESSION.fullmatch(session):
        o["session"] = session
    if isinstance(campagne, str) and CAMP.fullmatch(campagne):
        o["campagne"] = campagne
    if isinstance(t, str):
        o["t"] = t[:40]
    return o


def archiver(dossier: Path, hote: dict, index: dict, site: str = "local") -> dict:
    """Archive les scripts des sessions et des campagnes de l'hôte. `index` (relu de index.json) est mis à jour et
    rendu ; une session déjà vue n'est pas recomptée (origine identique)."""
    dossier.mkdir(mode=0o750, exist_ok=True)
    scripts = index.get("scripts") if isinstance(index.get("scripts"), dict) else {}
    ignores = index.get("ignores") if isinstance(index.get("ignores"), int) else 0
    vus = [v for v in index.get("vus") or [] if isinstance(v, str)][-VUS_MAX:]
    deja = set(vus)
    changes: dict[str, bytes | None] = {}  # sha → contenu (None : à relire du zip déjà écrit)
    a_traiter = []
    for s in hote.get("sessions") or []:
        if isinstance(s, dict) and not s.get("test") and s.get("commandes"):
            a_traiter.append((s.get("commandes"), _origine(site, s.get("id"), s.get("protocole"), s.get("campagne"),
                                                           s.get("debut")), False))
    for c in hote.get("campagnes") or []:
        if isinstance(c, dict) and c.get("script"):
            a_traiter.append((c.get("script"), _origine(site, None, c.get("protocole"), c.get("id"),
                                                        c.get("premiere")), True))
    total = sum(f.get("taille", 0) for f in scripts.values() if isinstance(f, dict))
    for cmds, orig, de_campagne in a_traiter:
        if de_campagne and "campagne" not in orig:
            continue  # campagne sans identifiant valide : aucune origine sûre
        extraits = extraire(cmds)
        if de_campagne:
            extraits = [("campagne", b) for g, b in extraits if g == "commandes"]
        for genre, contenu in extraits:
            sha = hashlib.sha256(contenu).hexdigest()
            cle = f"{sha}:{orig.get('session') or 'c' + orig.get('campagne', '')}"
            if cle in deja:
                continue  # session (ou campagne) déjà comptée pour ce script
            fiche = scripts.get(sha)
            if fiche is not None:
                changes[sha] = changes.get(sha)
                fiche["nombre"] += 1
                fiche["derniere"] = orig.get("t") or fiche.get("derniere")
                if len(fiche["origines"]) < ORIGINES_MAX:
                    fiche["origines"].append(orig)
                deja.add(cle)
                vus.append(cle)
                continue
            if len(contenu) > TAILLE_MAX or len(scripts) >= SCRIPTS_MAX or total + len(contenu) > OCTETS_MAX:
                ignores += 1
                continue
            changes[sha] = contenu
            total += len(contenu)
            scripts[sha] = {"genre": genre, "taille": len(contenu), "urls": len(urls(contenu.decode("utf-8", "replace"))),
                            "premiere": orig.get("t"), "derniere": orig.get("t"), "nombre": 1, "origines": [orig]}
            deja.add(cle)
            vus.append(cle)
    for sha, contenu in changes.items():
        _archiver_un(dossier, sha, contenu, scripts[sha])
    return {"scripts": scripts, "ignores": ignores, "vus": vus[-VUS_MAX:]}


def _archiver_un(dossier: Path, sha: str, contenu: bytes | None, fiche: dict) -> None:
    """Zip AES `<sha>.zip` : le script (entrée `<sha>`) et sa fiche RAPPORT.md, regénérés si la fiche change."""
    from . import archives  # noqa: PLC0415 (import circulaire archives → regroupement → scripts)
    if contenu is None:
        try:
            fd = os.open(dossier / f"{sha}.zip", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as f:
                contenu = dict(zipae.lire_tout(f.read(zipae.ZIP_MAX + 1))).get(sha)
        except (OSError, zipae.ZipInvalide):
            contenu = None
        if contenu is None or hashlib.sha256(contenu).hexdigest() != sha:
            return  # zip absent ou altéré : jamais réparé à partir d'autre chose que le texte reçu
    md = archives.rapport_script(sha, fiche, urls(contenu.decode("utf-8", "replace")))
    archives.ecrire(dossier, sha, lambda: [(sha, contenu)], md)


def par_campagne(index: dict) -> dict[str, list[str]]:
    """{id de campagne: [sha256 des scripts]} d'après les origines."""
    out: dict[str, list[str]] = {}
    for sha, f in (index.get("scripts") or {}).items():
        for o in f.get("origines") or []:
            c = o.get("campagne")
            if c and sha not in out.setdefault(c, []):
                out[c].append(sha)
    return out
