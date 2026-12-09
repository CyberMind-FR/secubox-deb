# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rejeu d'une session du sas telnet dans le banc (#4574).

Les commandes tapées par l'attaquant (événements « commande » de la session JSONL de sas-telnet) deviennent un script
shell exécuté par l'invité du clone, ÉTAPE PAR ÉTAPE : chaque commande est passée à `eval` (une erreur de syntaxe ne
casse que son étape), ses sorties vont dans /tmp/.rejeu/<n>.out, son début, sa fin et son code dans /tmp/.rejeu/journal.
Le répertoire courant est gardé d'une étape à l'autre (les `cd` de l'attaquant comptent).

`scenario(…)` assemble ensuite la chronologie rejouable (scenario.json) : pour chaque étape, la commande, l'instant
d'origine dans la session, l'instant rejoué, le code, la sortie, et les flux réseau (flux.jsonl du puits) survenus
pendant l'étape. C'est le format qu'une interface « lecture / pause / pas à pas » relira plus tard.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ETAPES_MAX = 400
COMMANDE_MAX = 16 << 10
SESSION_MAX = 8 << 20
REP = "/tmp/.rejeu"
# Lignes de qemu -strace mêlées à la sortie d'erreur de l'étape (« PID appel(…) », « = retour ») : séparées.
_ECRITURE = re.compile(r"^\d+ write\([12],0x[0-9a-f]+,\d+\)(.*)$")  # 0.11.3 : sortie collée à l'appel tracé
_STRACE = re.compile(r"^(\d+ [a-z_0-9]+\(.*| = .*|(\d+ )?--- .*|(\d+ )?\+\+\+ .*)$")


def separer_strace(texte: str) -> tuple[str, int]:
    """(sortie sans les lignes de strace, nombre de lignes de strace retirées)."""
    garde, n = [], 0
    for ligne in texte.splitlines(keepends=True):
        m = _ECRITURE.match(ligne.rstrip("\n"))
        reste = re.sub(r"\s=\s-?\d+(?:\s.*)?$", "", m.group(1)) if m else ""
        if m and reste:  # qemu -strace : « 5 write(1,0x…,60) » puis les octets écrits, sur la même ligne
            n += 1
            garde.append(reste + ("\n" if ligne.endswith("\n") else ""))
        elif _STRACE.match(ligne.rstrip("\n")):
            n += 1
        else:
            garde.append(ligne)
    return "".join(garde), n


class SessionInvalide(ValueError):
    pass


def lire_session(chemin: Path) -> dict:
    """{session, decor, debut, commandes: [{n, commande, t}]} depuis une session JSONL de sas-telnet."""
    return lire_bruts(Path(chemin).read_bytes())


def lire_bruts(brut: bytes) -> dict:
    """Comme lire_session, depuis les octets. Plusieurs lignes « debut » = chaîne de sessions (#4617)."""
    if len(brut) > SESSION_MAX:
        raise SessionInvalide("session trop volumineuse")
    info: dict = {"session": None, "decor": None, "debut": None, "commandes": [], "logins": 0, "chaine": []}
    nouvelle = False
    for ligne in brut.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        if e.get("type") == "debut":
            if info["session"] is None:
                info["session"], info["decor"], info["debut"] = e.get("session"), e.get("decor"), e.get("t")
                info["chaine"] = [e.get("session")]
            else:  # session suivante d'une chaîne (#4617) : la prochaine commande ouvre une nouvelle connexion
                info["chaine"].append(e.get("session"))
                nouvelle = True
        elif e.get("type") == "login":  # tentatives d'identification (analyste #4574 : T1110 si répétées)
            info["logins"] += 1
        elif e.get("type") == "commande" and isinstance(e.get("commande"), str) and e["commande"].strip():
            if len(info["commandes"]) >= ETAPES_MAX:
                break
            c = {"n": len(info["commandes"]) + 1, "commande": e["commande"][:COMMANDE_MAX], "t": e.get("t")}
            if nouvelle:
                c["session"] = len(info["chaine"])  # rang (1 = première) de la session qu'ouvre cette étape
                nouvelle = False
            info["commandes"].append(c)
    if not info["commandes"]:
        raise SessionInvalide("aucune commande dans la session")
    return info


def _quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


# Machine annoncée par `uname -m` selon le décor du sas telnet (table figée = Uname de internal/decor/decor.go de
# secubox-sas-telnet). Le rejeu tourne sous le busybox de l'HÔTE (qemu-aarch64 sur gk6) : sans cela un robot qui lit
# `uname -m` voyait aarch64 alors que la session avait vu, p. ex., m68k (#4574). Le décor vient de la session : il ne
# sert que de CLÉ dans cette table, jamais de texte écrit dans le script.
UNAME_DECOR = {"mips": "mips", "mipsel": "mips", "arm5": "armv5tejl", "arm6": "armv6l", "arm7": "armv7l",
               "armv7": "armv7l", "aarch64": "aarch64", "x86": "i686", "ppc": "ppc", "sh4": "sh4", "m68k": "m68k"}
UNAME_HOTE = ("aarch64", "x86_64", "armv7l", "armv8l")


def _fonction_uname(decor) -> list[str]:
    """Fonction shell `uname` (prioritaire sur l'applet busybox dans ash, `eval` compris) qui remplace la machine de
    l'hôte par celle du décor ; [] si le décor est inconnu."""
    m = UNAME_DECOR.get(decor) if isinstance(decor, str) else None
    if m is None:
        return []
    sed = ";".join(f"s/{h}/{m}/g" for h in UNAME_HOTE)
    return [f"uname() {{ command uname \"$@\" | sed '{sed}'; }}"]


def script(info: dict, rep: str = REP) -> bytes:
    """Script `#!/bin/sh` du rejeu (détecté « sh » par le banc). Aucune commande n'est interprétée hors du clone."""
    lignes = ["#!/bin/sh", f"# rejeu de la session {info.get('session') or '?'} (secubox-sas-banc, #4574)",
              f"R={rep}", 'mkdir -p "$R"', 't() { read u _ < /proc/uptime; echo "$u"; }',
              *_fonction_uname(info.get("decor"))]
    for c in info["commandes"]:
        n = c["n"]
        if c.get("session"):  # nouvelle connexion de la chaîne : repartir du répertoire d'accueil, comme un login
            lignes.append('cd "${HOME:-/}" 2>/dev/null || cd /')
        lignes += [f'echo "{n} debut $(t)" >> "$R/journal"',
                   f'command eval {_quote(c["commande"])} > "$R/{n}.out" 2>&1 < /dev/null',
                   f'echo "{n} fin $? $(t)" >> "$R/journal"']
    return ("\n".join(lignes) + "\n").encode()


def _horodater(uptime: float, repere: tuple[float, float]) -> str:
    mur, up = repere
    return datetime.fromtimestamp(mur + (uptime - up), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _instant(s: str | None) -> float | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s).timestamp()  # 3.11+ : « Z » et plus de 6 décimales acceptés
    except ValueError:
        return None


def scenario(info: dict, sorties: dict[str, bytes], flux: list[dict], repere: tuple[float, float]) -> dict:
    """Chronologie rejouable. sorties : contenu de /tmp/.rejeu (journal, <n>.out) ; repere : (heure murale, uptime)
    relevés ensemble sur l'hôte (le clone partage l'horloge et l'uptime du noyau)."""
    marques: dict[int, dict] = {}
    for ligne in sorties.get("journal", b"").decode("utf-8", "replace").splitlines():
        p = ligne.split()
        try:
            n = int(p[0])
            if p[1] == "debut":
                marques.setdefault(n, {})["debut"] = float(p[2])
            elif p[1] == "fin":
                marques.setdefault(n, {}).update(code=int(p[2]), fin=float(p[3]))
        except (IndexError, ValueError):
            continue
    temps_flux = [(_instant(f.get("t")), f) for f in flux]
    etapes = []
    for c in info["commandes"]:
        m = marques.get(c["n"], {})
        e = {"n": c["n"], "commande": c["commande"], "t_session": c.get("t"), "jouee": "debut" in m,
             "debut": _horodater(m["debut"], repere) if "debut" in m else None,
             "fin": _horodater(m["fin"], repere) if "fin" in m else None, "code": m.get("code"),
             "flux": []}
        e["sortie"], e["strace_lignes"] = separer_strace(sorties.get(f"{c['n']}.out", b"").decode("utf-8", "replace"))
        if "debut" in m:
            d = repere[0] + (m["debut"] - repere[1])
            f_ = repere[0] + (m.get("fin", m["debut"] + 3600) - repere[1])
            e["flux"] = [f for t, f in temps_flux if t is not None and d - 0.5 <= t <= f_ + 0.5]
        etapes.append(e)
    return {"format": "secubox-sas-banc/scenario/1", "session": info.get("session"), "decor": info.get("decor"),
            "debut_session": info.get("debut"), "etapes": etapes,
            "interrompu_a": next((e["n"] for e in etapes if not e["jouee"]), None)}
