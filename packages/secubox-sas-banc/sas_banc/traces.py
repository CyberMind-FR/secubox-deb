# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Traces par charge exécutée (#4574, 0.9.0) : sections d'un passage, une par image lancée.

Source : la trace `qemu -strace` du premier processus (strace.txt, sortie d'erreur) et, depuis 0.9.0, les traces
par processus des charges ÉTRANGÈRES lancées par binfmt : le premier qemu passe `-E QEMU_STRACE=1 -E
QEMU_LOG_FILENAME=/tmp/.banc-strace-%d` à l'environnement de l'invité, donc chaque qemu lancé par binfmt écrit sa
trace dans /tmp/.banc-strace-<pid> (relevée avec le tmpfs). Une charge de l'architecture de l'HÔTE s'exécute
nativement (ni qemu ni ptrace : `ptrace` est refusé par le seccomp du clone) : sa section dit `trace = "absente"`.

Format qemu : `<pid> appel(args) = résultat` ; le résultat peut manquer (appel bloquant, sortie entrelacée).
Rien n'est exécuté ; texte lu borné, listes bornées, chaînes assainies.
"""
from __future__ import annotations

import posixpath
import re

LISTE_MAX = 64
CHAINE_MAX = 256
SECTIONS_MAX = 32
PREFIXE_TRACE = "/tmp/.banc-strace-"

_LIGNE = re.compile(r"^\s*(\d+)\s+([a-z_0-9]+)\((.*)$")
_RES = re.compile(r"\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+)")
_CHAINE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CONNECT4 = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([0-9.]+)"\)')
_CONNECT6 = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,"([0-9a-fA-F:.]+)"')
_ECRITURE = ("O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND")
_OUVRIR = {"open", "openat", "creat"}
_SUPPR = {"unlink", "unlinkat", "rmdir"}
_RENOM = {"rename", "renameat", "renameat2"}
_FORK = {"fork", "vfork", "clone", "clone3"}


def _propre(s: str) -> str:
    return "".join(c if c.isprintable() else "_" for c in s)[:CHAINE_MAX]


def _ajouter(liste: list, v) -> None:
    if v not in liste and len(liste) < LISTE_MAX:
        liste.append(v)


def chemin_absolu(p: str, cwd: str = "/tmp") -> str:
    """Chemin d'exécution ramené à l'absolu (l'échantillon démarre dans /tmp, wrapper DANS_TMP du ctl)."""
    return posixpath.normpath(p if p.startswith("/") else posixpath.join(cwd, p))


def _vide() -> dict:
    return {"appels": 0, "ouverts": [], "crees": [], "supprimes": [], "renommes": [], "connexions": [],
            "noms": [], "memfd": [], "forks": 0, "setsid": 0, "execve": [], "fin": None}


def resumer(texte: str) -> dict[int, dict]:
    """Résumé par pid d'une trace qemu (ouvertures, créations, suppressions, renommages, connexions, PR_SET_NAME,
    memfd_create, forks, setsid, execve, fin)."""
    par: dict[int, dict] = {}
    for ligne in texte.splitlines():
        m = _LIGNE.match(ligne)
        if not m:
            continue
        pid, appel, reste = int(m.group(1)), m.group(2), m.group(3)
        if len(par) >= 4096 and pid not in par:
            continue
        s = par.setdefault(pid, _vide())
        s["appels"] += 1
        r = _RES.search(reste)
        res = r.group(1) if r else None
        echec = res is not None and res.startswith("-")
        chaines = [_propre(x) for x in _CHAINE.findall(reste)]
        if appel in _OUVRIR and chaines:
            _ajouter(s["ouverts"], chaines[0])
            if appel == "creat" or any(f in reste for f in _ECRITURE):
                _ajouter(s["crees"], chaines[0] + (" (refusé)" if echec else ""))
        elif appel in _SUPPR and chaines:
            _ajouter(s["supprimes"], chaines[0] + (" (refusé)" if echec else ""))
        elif appel in _RENOM and len(chaines) >= 2:
            _ajouter(s["renommes"], f"{chaines[0]} -> {chaines[1]}")
        elif appel == "connect":
            c = _CONNECT4.search(reste) or _CONNECT6.search(reste)
            if c:
                _ajouter(s["connexions"], f"{c.group(2)}:{c.group(1)}")
        elif appel == "prctl" and (reste.startswith("PR_SET_NAME") or reste.startswith("15,")):
            _ajouter(s["noms"], chaines[0] if chaines else "?")
        elif appel == "memfd_create":
            _ajouter(s["memfd"], chaines[0] if chaines else "?")
        elif appel in _FORK:
            s["forks"] += 1
        elif appel == "setsid":
            s["setsid"] += 1
        elif appel in ("execve", "execveat") and chaines and not echec:
            _ajouter(s["execve"], chaines[0])
        elif appel in ("exit", "exit_group"):
            s["fin"] = "sortie"
    return par


def _fusion(sections: list[dict]) -> dict:
    t = _vide()
    for s in sections:
        t["appels"] += s["appels"]
        t["forks"] += s["forks"]
        t["setsid"] += s["setsid"]
        for k in ("ouverts", "crees", "supprimes", "renommes", "connexions", "noms", "memfd", "execve"):
            for v in s[k]:
                _ajouter(t[k], v)
    t["pids"] = len(sections)
    t["sortis"] = sum(1 for s in sections if s["fin"] == "sortie")
    return t


def sections(strace: str, enfants: dict[str, bytes], empreintes: dict[str, str] | None = None) -> list[dict]:
    """Sections par charge : l'échantillon (strace.txt), puis une par execve réussi vu dans une trace.
    enfants : {chemin /tmp/.banc-strace-<pid> : contenu} ; empreintes : {chemin absolu : sha256} des ELF relevés.
    `vivants` = pids tracés sans sortie observée (démons gardés jusqu'à l'échéance, tués par le banc)."""
    empreintes = empreintes or {}
    par_pid: dict[int, str] = {}
    for nom, b in enfants.items():
        suffixe = nom[len(PREFIXE_TRACE):] if nom.startswith(PREFIXE_TRACE) else ""
        if suffixe.isdigit():
            par_pid[int(suffixe)] = b.decode("utf-8", "replace")
    racine = resumer(strace)
    out = [_section("echantillon", None, None, racine, "qemu")]
    vus = set()
    file_exec: list[tuple[int, str]] = []
    for pid, s in racine.items():
        file_exec += [(pid, x) for x in s["execve"]]
    traites = 0
    while file_exec and traites < SECTIONS_MAX:
        pid, chemin = file_exec.pop(0)
        traites += 1
        absolu = chemin_absolu(chemin)
        if (pid, absolu) in vus:
            continue
        vus.add((pid, absolu))
        texte = par_pid.get(pid)
        if texte is None:
            sec = _section("charge", absolu, pid, {}, "absente")
        else:
            r = resumer(texte)
            sec = _section("charge", absolu, pid, r, "qemu")
            for p2, s2 in r.items():
                file_exec += [(p2, x) for x in s2["execve"] if chemin_absolu(x) != absolu]
        sec["sha256"] = empreintes.get(absolu)
        sec["auto_suppression"] = any(chemin_absolu(x.split(" (")[0]) == absolu for x in sec["supprimes"])
        out.append(sec)
    return out


def _section(genre: str, chemin: str | None, pid: int | None, par: dict[int, dict], trace: str) -> dict:
    f = _fusion(list(par.values()))
    f["vivants"] = f["pids"] - f["sortis"]
    return {"genre": genre, "chemin": _propre(chemin) if chemin else None, "pid": pid, "trace": trace, **f}
