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

Depuis 0.12.0 (#4631), une trace HÔTE (strace -f lancé par le ctl hors du clone, hote.txt) complète la vue : charges
natives (busybox relancé par /proc/self/exe, ELF de l'architecture de l'hôte) et démons dont qemu perdait la trace en
fermant leur sortie d'erreur. Format strace : `<pid> <secondes.micro> appel(args) = résultat`.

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


_HOTE = re.compile(r"^\s*(\d+)\s+\d{1,12}\.\d{6}\s+(.*)$")
_REPRISE = re.compile(r"^\s*(\d+)\s+<\.\.\. ([a-z_0-9]+) resumed>(.*)$")
_INACHEVE = "<unfinished ...>"
HOTE_LIGNES_MAX = 200_000
_EMULATEUR = re.compile(r"^/usr/(?:bin/qemu-[a-z0-9_]+-static|lib/banc/[a-z0-9_]+/sh)$")
_ENVELOPPE = "cd /tmp || exit 1"


def separer(texte: str) -> tuple[str, str]:
    """Sépare la sortie d'erreur commune : lignes qemu -strace (« pid appel(… ») et lignes strace HÔTE (#4631,
    « pid secondes.micro appel(… », horodatage retiré). Rend (qemu, hôte)."""
    q, h = [], []
    for ligne in texte.splitlines():
        m = _HOTE.match(ligne)
        if m:
            h.append(f"{m.group(1)} {m.group(2)}")
        else:
            q.append(ligne)
    return "\n".join(q), "\n".join(h)


def images_hote(texte: str) -> list[dict]:
    """Images exécutées vues par strace -f côté hôte (#4631) : chaque execve réussi ouvre une image, un fork en hérite.
    Rend [{"chemin", "programme", "pids", "lignes", "role"}] ; role = lanceur (lxc-attach, enveloppe sh du ctl),
    emulateur (qemu-user : l'échantillon vu de l'hôte, démons après setsid compris) ou natif (hors émulation)."""
    images: list[dict] = [{"chemin": None, "programme": None, "pids": [], "lignes": [], "role": "lanceur"}]
    image_de: dict[int, int] = {}
    attente: dict[int, str] = {}
    n = 0
    for brute in texte.splitlines():
        m = _REPRISE.match(brute)
        if m:
            pid = int(m.group(1))
            if pid not in attente:
                continue
            ligne = attente.pop(pid) + m.group(3)
        else:
            m = _LIGNE.match(brute)
            if not m:
                continue
            pid = int(m.group(1))
            if brute.rstrip().endswith(_INACHEVE):
                attente[pid] = brute.rstrip()[:-len(_INACHEVE)].rstrip()
                if pid not in image_de:
                    image_de[pid] = 0
                continue
            ligne = brute
        m = _LIGNE.match(ligne)
        if not m:
            continue
        appel, reste = m.group(2), m.group(3)
        if pid not in image_de:
            # enfant vu avant la reprise du clone() de son parent : rattaché au parent en attente d'un fork
            parent = next((p for p, a in attente.items() if _LIGNE.match(a) and _LIGNE.match(a).group(2) in _FORK),
                          None)
            image_de[pid] = image_de.get(parent, 0) if parent is not None else 0
        r = _RES.search(reste)
        res = r.group(1) if r else None
        if appel in ("execve", "execveat") and res == "0":
            ch = [_propre(x) for x in _CHAINE.findall(reste)]
            chemin = (ch[0] if ch and ch[0] else "/proc/self/exe") if appel == "execveat" else (ch[0] if ch else "?")
            argv = ch[1:]
            prog = posixpath.basename(argv[0]) if argv and argv[0] else posixpath.basename(chemin)
            if posixpath.basename(chemin) == "lxc-attach" or _ENVELOPPE in reste:
                role = "lanceur"
            elif _EMULATEUR.match(chemin):
                role = "emulateur"
                # fichier exécuté par l'émulateur : premier argument qui n'est pas une option (après -E X=Y)
                sautes = iter(argv[1:])
                for a in sautes:
                    if a in ("-E", "-U", "-L", "-D", "-d", "-cpu", "-R", "-s", "-B"):
                        next(sautes, None)
                    elif not a.startswith("-"):
                        prog = a
                        break
            else:
                role = "natif"
            if len(images) < 4 * SECTIONS_MAX:
                images.append({"chemin": chemin, "programme": _propre(prog), "pids": [], "lignes": [], "role": role})
                image_de[pid] = len(images) - 1
        elif appel in _FORK and res and res.isdigit() and int(res) > 0:
            image_de.setdefault(int(res), image_de.get(pid, 0))  # enfant déjà vu (exec avant la reprise) : gardé
        img = images[image_de.get(pid, 0)]
        if pid not in img["pids"] and len(img["pids"]) < 4096:
            img["pids"].append(pid)
        if n < HOTE_LIGNES_MAX:
            img["lignes"].append(f"{pid} {appel}({reste}")
            n += 1
    return images


def sections_hote(texte: str, empreintes: dict[str, str] | None = None) -> list[dict]:
    """Sections tirées de la trace hôte : une par (chemin, programme) natif — busybox relancé par /proc/self/exe
    (« tr », « sleep »), charge de l'architecture de l'hôte — et une « emulateur » par fichier émulé (ce que qemu a
    fait côté hôte, démons compris). Trace = « hote »."""
    empreintes = empreintes or {}
    groupes: dict[tuple, dict] = {}
    for im in images_hote(texte):
        if im["role"] == "lanceur":
            continue
        cle = (im["role"], im["chemin"], im["programme"])
        g = groupes.setdefault(cle, {"im": im, "lignes": [], "pids": []})
        g["lignes"] += im["lignes"]
        g["pids"] += [p for p in im["pids"] if p not in g["pids"]]
    out = []
    for (role, chemin, prog), g in list(groupes.items())[:SECTIONS_MAX]:
        par = resumer("\n".join(g["lignes"]))
        for p in g["pids"]:
            par.setdefault(p, _vide())
        if role == "emulateur":
            sec = _section("emulateur", chemin_absolu(prog or "?"), g["pids"][0] if g["pids"] else None, par, "hote")
        else:
            absolu = chemin_absolu(chemin or "?")
            sec = _section("charge", absolu, g["pids"][0] if g["pids"] else None, par, "hote")
            sec["sha256"] = empreintes.get(absolu)
            sec["auto_suppression"] = any(chemin_absolu(x.split(" (")[0]) == absolu for x in sec["supprimes"])
        sec["programme"] = prog
        out.append(sec)
    return out


def sections(strace: str, enfants: dict[str, bytes], empreintes: dict[str, str] | None = None,
             hote: str = "") -> list[dict]:
    """Sections par charge : l'échantillon (strace.txt), puis une par execve réussi vu dans une trace.
    enfants : {chemin /tmp/.banc-strace-<pid> : contenu} ; empreintes : {chemin absolu : sha256} des ELF relevés.
    `vivants` = pids tracés sans sortie observée (démons gardés jusqu'à l'échéance, tués par le banc)."""
    empreintes = empreintes or {}
    par_pid: dict[int, str] = {}
    for nom, b in enfants.items():
        suffixe = nom[len(PREFIXE_TRACE):] if nom.startswith(PREFIXE_TRACE) else ""
        if suffixe.isdigit():
            par_pid[int(suffixe)] = b.decode("utf-8", "replace")
    strace, h2 = separer(strace)
    hote = "\n".join(x for x in (separer(hote)[1] if hote else "", h2) if x)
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
    if hote:
        # #4631 : la trace hôte couvre ce que qemu ne voit pas ; les charges « absentes » y sont (même chemin).
        sh = sections_hote(hote, empreintes)
        couverts = {s["chemin"] for s in sh if s["genre"] == "charge"}
        out = [s for s in out if not (s["trace"] == "absente" and s["chemin"] in couverts)] + sh
    return out


def _section(genre: str, chemin: str | None, pid: int | None, par: dict[int, dict], trace: str) -> dict:
    f = _fusion(list(par.values()))
    f["vivants"] = f["pids"] - f["sortis"]
    return {"genre": genre, "chemin": _propre(chemin) if chemin else None, "pid": pid, "trace": trace, **f}
