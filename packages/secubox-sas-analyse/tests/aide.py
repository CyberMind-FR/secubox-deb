# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Écrit un zip AE-2 comme sbx-sas-collecte (zipaes.go), pour les tests."""
import hashlib
import hmac
import io
import os
import struct
import zipfile

from sas_analyse.zipae import _flux


def zip_ae(nom: str, clair: bytes, mdp: bytes = b"infected") -> bytes:
    sel = os.urandom(16)
    k = hashlib.pbkdf2_hmac("sha1", mdp, sel, 1000, 66)
    flux = _flux(k[:32], len(clair))
    chiffre = bytes(a ^ b for a, b in zip(clair, flux))
    charge = sel + k[64:66] + chiffre + hmac.new(k[32:64], chiffre, hashlib.sha1).digest()[:10]
    extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, 0)
    buf = io.BytesIO()
    zi = zipfile.ZipInfo(nom)
    zi.compress_type = zipfile.ZIP_STORED
    zi.extra = extra
    zi.flag_bits |= 1
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zi, b"\0" * len(charge))
    brut = bytearray(buf.getvalue())
    # Pose la charge chiffrée, la méthode 99, la taille réelle et un CRC nul (AE-2), en-têtes local et central.
    ln, le = struct.unpack_from("<HH", brut, 26)
    off = 30 + ln + le
    brut[off:off + len(charge)] = charge
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):
        i = brut.index(sig)
        m = 8 if sig == b"PK\x03\x04" else 10
        struct.pack_into("<H", brut, i + m, 99)
        struct.pack_into("<I", brut, i + m + 6, 0)
        struct.pack_into("<II", brut, i + m + 10, len(charge), len(clair))
    return bytes(brut)


def elf_mips_be() -> bytes:
    b = bytearray(64)
    b[:4] = b"\x7fELF"
    b[4], b[5], b[6] = 1, 2, 1
    struct.pack_into(">HH", b, 16, 2, 8)
    return bytes(b) + b"UPX!" + b"\0" * 64
