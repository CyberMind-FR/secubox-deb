# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Lecture EN MÉMOIRE d'un zip WinZip AES (AE-1/AE-2) à une seule entrée, tel que l'écrit sbx-sas-collecte.

Rien n'est extrait sur disque : le contenu déchiffré ne vit qu'en mémoire, plafonné, et n'est jamais exécuté.
Pas d'extraction de fichier, donc pas de chemin d'entrée utilisé (RULES-CODE § 1 sans objet : le nom n'est pas lu
comme chemin, seulement comparé à l'empreinte)."""
from __future__ import annotations

import hashlib
import hmac
import io
import struct
import zipfile
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MOT_DE_PASSE = b"infected"
ZIP_MAX = 64 * 1024 * 1024        # taille d'un zip lu
CLAIR_MAX = 32 * 1024 * 1024      # taille déchiffrée/décompressée admise


class ZipInvalide(ValueError):
    """Zip refusé (forme, taille, authentification)."""


def _extra_ae(extra: bytes) -> tuple[int, int, int]:
    """(version AE, force, méthode réelle) depuis le champ 0x9901."""
    i = 0
    while i + 4 <= len(extra):
        ident, taille = struct.unpack_from("<HH", extra, i)
        if ident == 0x9901 and taille >= 7:
            ver, vendeur, force, methode = struct.unpack_from("<H2sBH", extra, i + 4)
            if vendeur != b"AE":
                break
            return ver, force, methode
        i += 4 + taille
    raise ZipInvalide("champ AES absent")


def _flux(cle: bytes, n: int) -> bytes:
    """Flux CTR WinZip : compteur 128 bits petit-boutiste dès 1 (incompatible avec le CTR gros-boutiste standard)."""
    blocs = (n + 15) // 16
    compteurs = b"".join((i + 1).to_bytes(16, "little") for i in range(blocs))
    enc = Cipher(algorithms.AES(cle), modes.ECB()).encryptor()  # noqa: S305 — génère le flux CTR, pas un chiffrement ECB
    return enc.update(compteurs) + enc.finalize()


def _infos(donnees: bytes) -> list:
    if len(donnees) > ZIP_MAX:
        raise ZipInvalide("zip trop gros")
    try:
        return zipfile.ZipFile(io.BytesIO(donnees)).infolist()
    except (zipfile.BadZipFile, OSError, struct.error, ValueError) as e:
        raise ZipInvalide(f"zip illisible : {e}") from e


def lire(donnees: bytes) -> tuple[str, bytes]:
    """Rend (nom de l'entrée, contenu clair). Lève ZipInvalide."""
    infos = _infos(donnees)
    if len(infos) != 1:
        raise ZipInvalide("une seule entrée attendue")
    return infos[0].filename, _entree(donnees, infos[0])


def lire_tout(donnees: bytes, maxi: int = 64) -> list[tuple[str, bytes]]:
    """Toutes les entrées (nom, clair), en mémoire. Le nom n'est jamais utilisé comme chemin (#4481)."""
    infos = _infos(donnees)
    if len(infos) > maxi:
        raise ZipInvalide("trop d'entrées")
    return [(zi.filename, _entree(donnees, zi)) for zi in infos]


def _entree(donnees: bytes, zi) -> bytes:
    if zi.compress_type != 99:
        raise ZipInvalide("entrée non chiffrée AES")
    if zi.file_size > CLAIR_MAX or zi.compress_size > ZIP_MAX:
        raise ZipInvalide("entrée trop grosse")
    try:
        ver, force, methode = _extra_ae(zi.extra)
    except struct.error as e:
        raise ZipInvalide("champ AES tronqué") from e
    if force not in (1, 2, 3) or methode not in (0, 8):
        raise ZipInvalide("paramètres AES non pris en charge")
    off = zi.header_offset
    if donnees[off:off + 4] != b"PK\x03\x04":
        raise ZipInvalide("en-tête local absent")
    if off + 30 > len(donnees):
        raise ZipInvalide("en-tête local tronqué")
    ln, le = struct.unpack_from("<HH", donnees, off + 26)
    debut = off + 30 + ln + le
    brut = donnees[debut:debut + zi.compress_size]
    sel_n, cle_n = {1: (8, 16), 2: (12, 24), 3: (16, 32)}[force]
    if len(brut) < sel_n + 2 + 10:
        raise ZipInvalide("entrée tronquée")
    sel, pwv, chiffre, mac = brut[:sel_n], brut[sel_n:sel_n + 2], brut[sel_n + 2:-10], brut[-10:]
    k = hashlib.pbkdf2_hmac("sha1", MOT_DE_PASSE, sel, 1000, 2 * cle_n + 2)
    if not hmac.compare_digest(k[2 * cle_n:], pwv):
        raise ZipInvalide("mot de passe refusé")
    if not hmac.compare_digest(hmac.new(k[cle_n:2 * cle_n], chiffre, hashlib.sha1).digest()[:10], mac):
        raise ZipInvalide("authentification AES en échec")
    flux = _flux(k[:cle_n], len(chiffre))
    clair = bytes(a ^ b for a, b in zip(chiffre, flux)) if len(chiffre) < 4096 else \
        (int.from_bytes(chiffre, "big") ^ int.from_bytes(flux[:len(chiffre)], "big")).to_bytes(len(chiffre), "big")
    if methode == 8:
        d = zlib.decompressobj(-15)
        clair = d.decompress(clair, CLAIR_MAX + 1)
        if len(clair) > CLAIR_MAX or d.unconsumed_tail:
            raise ZipInvalide("décompression au-delà du plafond")
    if len(clair) != zi.file_size:
        raise ZipInvalide("taille incohérente")
    if ver == 1 and zi.CRC != (zlib.crc32(clair) & 0xFFFFFFFF):
        raise ZipInvalide("CRC incohérent")
    return clair


def ecrire(entrees: list[tuple[str, bytes]]) -> bytes:
    """Zip WinZip AES-256 (AE-2, entrées stockées) en mémoire, mot de passe MOT_DE_PASSE (#4481).

    AE-2 : CRC à zéro, l'intégrité repose sur le HMAC-SHA1 de chaque entrée. Rien n'est écrit sur disque ici."""
    import os as _os
    import time as _time
    lt = _time.localtime()
    dos_t = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec // 2)
    dos_d = ((max(lt.tm_year, 1980) - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
    extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, 0)
    corps, central = bytearray(), bytearray()
    for nom, clair in entrees:
        n = nom.encode("utf-8")
        sel = _os.urandom(16)
        k = hashlib.pbkdf2_hmac("sha1", MOT_DE_PASSE, sel, 1000, 66)
        flux = _flux(k[:32], len(clair))
        chiffre = (int.from_bytes(clair, "big") ^ int.from_bytes(flux[:len(clair)], "big")).to_bytes(len(clair), "big") \
            if clair else b""
        mac = hmac.new(k[32:64], chiffre, hashlib.sha1).digest()[:10]
        donnees = sel + k[64:66] + chiffre + mac
        off = len(corps)
        drapeaux = 0x0001 | 0x0800  # chiffré, nom UTF-8
        corps += struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 51, drapeaux, 99, dos_t, dos_d, 0, len(donnees),
                             len(clair), len(n), len(extra)) + n + extra + donnees
        central += struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 51, 51, drapeaux, 99, dos_t, dos_d, 0,
                               len(donnees), len(clair), len(n), len(extra), 0, 0, 0, 0, off) + n + extra
    fin = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(entrees), len(entrees), len(central), len(corps), 0)
    return bytes(corps + central + fin)
