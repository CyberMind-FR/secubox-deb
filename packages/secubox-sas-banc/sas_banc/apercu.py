# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Aperçu d'un fichier cité par un passage (#4574, 0.10.0) : premières lignes d'un texte, en-tête d'un ELF, sinon
16 premiers octets en hexadécimal. Fonction pure : lecture d'octets seulement, jamais d'exécution, entrée bornée."""
from __future__ import annotations

import re

from .rapport_pdf import masquer

LU_MAX = 1 << 20          # octets examinés au plus
LIGNES_MAX = 6
LIGNE_CAR = 120
CHAINES_MAX = 4           # lignes de chaînes lisibles d'un ELF
CHAINE_MIN = 6
_MACHINES = {3: "i386", 8: "mips", 20: "powerpc", 21: "ppc64", 40: "arm", 42: "superh", 43: "sparcv9", 62: "x86_64",
             183: "aarch64", 243: "riscv"}
_CHAINE = re.compile(rb"[\x20-\x7e]{%d,200}" % CHAINE_MIN)
_PARLANT = re.compile(r"^/(?:proc|etc|sys|tmp|dev|var|lib|usr|bin|sbin|run)/|\.(?:sh|so|log|pid|conf|txt|cache)\b")


def assainir(t: str) -> str:
    """Texte imprimable, adresses masquées (sauf le puits), ≤ LIGNE_CAR caractères."""
    s = "".join(c if c.isprintable() else "·" for c in t.replace("\t", " "))
    s = masquer(s)
    return s[:LIGNE_CAR - 1] + "…" if len(s) > LIGNE_CAR else s


def _est_texte(b: bytes) -> bool:
    if not b or b"\x00" in b[:4096]:
        return False
    try:
        b[:8192].decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start < len(b[:8192]) - 4:  # coupure d'un caractère en fin de tranche seulement tolérée
            return False
    ech = b[:4096]
    return sum(1 for x in ech if x < 9 or 13 < x < 32) <= len(ech) // 50


def _elf(b: bytes) -> list[str]:
    classe = {1: 32, 2: 64}.get(b[4] if len(b) > 4 else 0)
    bout = {1: "little", 2: "big"}.get(b[5] if len(b) > 5 else 0)
    if classe is None or bout is None or len(b) < (64 if classe == 64 else 52):
        return ["ELF tronqué ou en-tête illisible"]
    m = int.from_bytes(b[18:20], bout)
    arch = _MACHINES.get(m, "inconnue")
    if m == 8 and bout == "little":
        arch = "mipsel"
    lignes = [f"ELF {classe} bits, {'petit' if bout == 'little' else 'grand'}-boutiste, {arch} (e_machine {m})"]
    if classe == 64:
        phoff, phentsize, phnum = (int.from_bytes(b[32:40], bout), int.from_bytes(b[54:56], bout),
                                   int.from_bytes(b[56:58], bout))
    else:
        phoff, phentsize, phnum = (int.from_bytes(b[28:32], bout), int.from_bytes(b[42:44], bout),
                                   int.from_bytes(b[44:46], bout))
    interp, lu = False, False
    if phentsize >= 4 and 0 < phnum <= 128 and phoff + phentsize * phnum <= len(b):
        lu = True
        interp = any(int.from_bytes(b[phoff + i * phentsize:phoff + i * phentsize + 4], bout) == 3
                     for i in range(phnum))
    lignes.append(("lié dynamiquement (PT_INTERP)" if interp else "lié statiquement (pas de PT_INTERP)") if lu
                  else "en-têtes de programme illisibles")
    vues, parlantes = set(), []
    for x in _CHAINE.finditer(b):
        s = x.group(0).decode("ascii")
        if s not in vues and _PARLANT.search(s):
            vues.add(s)
            parlantes.append(s)
    if parlantes:
        ligne = "chaînes lisibles : "
        for s in parlantes:
            if len(lignes) >= 2 + CHAINES_MAX:
                break
            if len(ligne) + len(s) + 3 > LIGNE_CAR:
                lignes.append(ligne.rstrip(" ·"))
                ligne = ""
            ligne += s + " · "
        if ligne.strip(" ·") and len(lignes) < 2 + CHAINES_MAX:
            lignes.append(ligne.rstrip(" ·"))
    else:
        # #4631 : à défaut de chemin, quelques chaînes lisibles quelconques (bornées)
        autres = []
        for x in _CHAINE.finditer(b):
            t = x.group(0).decode("ascii").strip()
            if len(t) >= 8 and t not in autres:
                autres.append(t[:40])
            if len(autres) >= 6:
                break
        lignes.append("chaînes lisibles : " + " · ".join(autres) if autres else "aucune chaîne lisible")
    return lignes


def apercu(nom: str, b: bytes) -> dict:
    """{"chemin", "genre": texte|elf|binaire, "taille", "lignes"} ; au plus 6 lignes de 120 caractères."""
    taille = len(b)
    b = b[:LU_MAX]
    if not b:
        return {"chemin": assainir(str(nom)), "genre": "vide", "taille": 0, "lignes": ["vide"]}
    if b[:4] == b"\x7fELF":
        genre, lignes = "elf", _elf(b)
    elif _est_texte(b):
        genre = "texte"
        lignes = b[:16384].decode("utf-8", "replace").splitlines()[:LIGNES_MAX]
    else:
        genre = "binaire"
        tete = b[:16].hex(" ")
        lignes = [tete or "(vide)", "aucun texte lisible"]
    return {"chemin": assainir(str(nom)), "genre": genre, "taille": taille,
            "lignes": [assainir(x) for x in lignes[:LIGNES_MAX]]}
