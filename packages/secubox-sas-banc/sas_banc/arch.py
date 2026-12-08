# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Détection d'architecture d'un échantillon (#4574) : lecture d'octets seulement, jamais d'exécution."""
from __future__ import annotations

# (e_machine, EI_CLASS, EI_DATA) → nom qemu. EI_CLASS 1 = 32 bits, 2 = 64 bits ; EI_DATA 1 = LE, 2 = BE.
_ELF = {
    (40, 1, 1): "arm",
    (183, 2, 1): "aarch64",
    (8, 1, 2): "mips",
    (8, 1, 1): "mipsel",
    (3, 1, 1): "i386",
    (62, 2, 1): "x86_64",
}
ARCHS = frozenset(_ELF.values()) | {"sh"}


def detecter_arch(octets: bytes) -> str | None:
    """Architecture d'un échantillon d'après son en-tête ; None si inconnue (refus arch_inconnue)."""
    if octets[:2] == b"#!":
        return "sh"
    if len(octets) < 20 or octets[:4] != b"\x7fELF":
        return None
    classe, donnees = octets[4], octets[5]
    if donnees not in (1, 2):
        return None
    machine = int.from_bytes(octets[18:20], "little" if donnees == 1 else "big")
    return _ELF.get((machine, classe, donnees))
