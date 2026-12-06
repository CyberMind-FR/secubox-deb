# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""UPX : réparation STATIQUE des p_info mis à zéro (astuce Mozi), puis décompression par l'outil upx (#4468).

L'échantillon n'est JAMAIS exécuté : la réparation se fait en mémoire ; upx -d lit une copie dans le tmpfs privé
noexec de l'unité (fichier 0600, aucun bit x), écrit le résultat à côté ; les deux sont relus puis effacés.

Format (UPX 3.x, ELF) : l_info (12 o) suit les en-têtes de programme, puis p_info = p_progid, p_filesize,
p_blocksize (4 o chacun, boutisme de l'ELF). Le PackHeader final commence par « UPX! » ; u_file_size est à +24."""
from __future__ import annotations

import logging
import os
import resource
import shutil
import struct
import subprocess
import tempfile

log = logging.getLogger("sbx-sas-analyse")

TAILLE_MAX = 32 * 1024 * 1024  # décompressé borné (un vrai chargeur IoT fait moins de 2 Mo)


def _upx_bin() -> str | None:
    return shutil.which("upx-ucl")  # seul binaire admis par le profil AppArmor


def reparer(b: bytes) -> tuple[bytes, dict]:
    """Rend (octets éventuellement réparés, constat). Ne touche que p_filesize et p_blocksize, et seulement s'ils
    sont nuls alors que le PackHeader donne une taille plausible."""
    info: dict = {"pinfo_nul": False, "repare": False}
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 1:
        return b, info | {"raison": "ELF 32 bits seulement"}
    e = "<" if b[5] == 1 else ">"
    try:
        phoff = struct.unpack_from(e + "I", b, 28)[0]
        phsz, phn = struct.unpack_from(e + "HH", b, 42)
        pinfo = phoff + phn * phsz + 12
        if pinfo < 12 or pinfo + 12 > len(b):
            raise struct.error("p_info hors du fichier")
        fsize, bsize = struct.unpack_from(e + "II", b, pinfo + 4)
    except struct.error:
        return b, info | {"raison": "en-têtes illisibles"}
    if b[pinfo - 12 + 4:pinfo - 12 + 8] != b"UPX!" and b"UPX!" not in b[pinfo - 12:pinfo + 4]:
        # l_info.l_magic = « UPX! » attendu (offset 4 de l_info) : sinon ce n'est pas l'emplacement UPX
        return b, info | {"raison": "l_info absent"}
    info["pinfo_nul"] = fsize == 0 or bsize == 0
    if not info["pinfo_nul"]:
        return b, info
    i = b.rfind(b"UPX!")
    if i < 0 or i + 28 > len(b) or i <= pinfo:
        return b, info | {"raison": "PackHeader absent"}
    taille = struct.unpack_from(e + "I", b, i + 24)[0]
    if not 0 < taille <= TAILLE_MAX:
        return b, info | {"raison": "taille du PackHeader invalide"}
    r = bytearray(b)
    struct.pack_into(e + "II", r, pinfo + 4, taille, taille)
    return bytes(r), info | {"repare": True, "taille_annoncee": taille, "offset_pinfo": pinfo}


# --no-owner/--no-mode/--no-time : sans eux upx appelle fchown, refusé par le filtre ~@privileged de l'unité
# (échec constaté sur gk2 le 06/12).
def _bornes() -> None:
    """Dans l'enfant upx : fichier écrit et mémoire bornés (entrée hostile, en-têtes forgés)."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (TAILLE_MAX + 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024,) * 2)


def decompresser(b: bytes) -> tuple[bytes | None, dict]:
    """Réparation éventuelle puis upx -d sur tmpfs privé. (décompressé ou None, constat)."""
    b2, info = reparer(b)
    upx = _upx_bin()
    if upx is None:
        return None, info | {"etat": "non_installe"}
    dossier = tempfile.mkdtemp(prefix="upx-")  # $TMPDIR = tmpfs privé noexec de l'unité
    entree, sortie = os.path.join(dossier, "e"), os.path.join(dossier, "s")
    try:
        fd = os.open(entree, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(b2)
        try:
            r = subprocess.run([upx, "-d", "-q", "--no-owner", "--no-mode", "--no-time", "-o", sortie, entree], capture_output=True, timeout=120,
                               check=False, preexec_fn=_bornes)
        except (OSError, subprocess.TimeoutExpired) as x:
            return None, info | {"etat": "erreur", "raison": str(x)[:120]}
        if r.returncode != 0 or not os.path.isfile(sortie):
            msg = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip().splitlines()
            return None, info | {"etat": "echec", "raison": (msg[-1] if msg else "upx rc=%d" % r.returncode)[:160]}
        os.chmod(sortie, 0o600)
        if os.path.getsize(sortie) > TAILLE_MAX:
            return None, info | {"etat": "echec", "raison": "décompressé trop grand"}
        with open(sortie, "rb") as f:
            clair = f.read()
        return clair, info | {"etat": "ok", "taille": len(clair)}
    finally:
        shutil.rmtree(dossier, ignore_errors=True)
