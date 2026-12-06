# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Analyse LOCALE : rien ne sort de la box. Le contenu est passé en mémoire (stdin de clamscan et de file, données
de yara) : jamais exécuté. Seul clamscan recopie stdin dans $TMPDIR, tmpfs privé noexec de l'unité (mémoire)."""
from __future__ import annotations

import glob
import hashlib
import logging
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

from . import upx

log = logging.getLogger("sbx-sas-analyse")

REGLES_YARA = Path(os.environ.get("SBX_SAS_YARA", "/etc/secubox/sas-telnet/yara"))
BASE_CLAMAV = Path(os.environ.get("SBX_SAS_CLAMAV_DB", "/var/lib/clamav"))

MACHINES = {2: "sparc", 3: "x86", 8: "mips", 20: "powerpc", 21: "powerpc64", 40: "arm", 42: "superh",
            62: "x86-64", 183: "aarch64", 243: "riscv", 4: "m68k", 18: "sparc32plus", 43: "sparcv9", 22: "s390"}


def elf(b: bytes) -> dict:
    """En-tête ELF lu octet par octet (aucun outil externe). {} si ce n'est pas un ELF."""
    if len(b) < 52 or b[:4] != b"\x7fELF":
        return {}
    classe, boutisme = b[4], b[5]
    if classe not in (1, 2) or boutisme not in (1, 2):
        return {"elf": True, "valide": False}
    e = "<" if boutisme == 1 else ">"
    etype, machine = struct.unpack_from(e + "HH", b, 16)
    out = {"elf": True, "valide": True, "bits": 32 if classe == 1 else 64,
           "boutisme": "petit" if boutisme == 1 else "grand",
           "arch": MACHINES.get(machine, f"machine {machine}"),
           "type": {1: "relogeable", 2: "exécutable", 3: "partagé", 4: "core"}.get(etype, str(etype)),
           "upx": b"UPX!" in b[:4096] or b"UPX!" in b[-4096:] or b"$Info: This file is packed with the UPX" in b,
           "statique": None, "strippe": None}
    try:
        if classe == 1:
            phoff, shoff = struct.unpack_from(e + "II", b, 28)
            phsz, phn, shsz, shn, shstr = struct.unpack_from(e + "HHHHH", b, 42)
        else:
            phoff, shoff = struct.unpack_from(e + "QQ", b, 32)
            phsz, phn, shsz, shn, shstr = struct.unpack_from(e + "HHHHH", b, 54)
        interp = False
        for i in range(min(phn, 128)):
            p = phoff + i * phsz
            if p + 4 <= len(b) and struct.unpack_from(e + "I", b, p)[0] == 3:  # PT_INTERP
                interp = True
        out["statique"] = not interp
        if shoff and shn and shoff + shn * shsz <= len(b):
            types = []
            for i in range(min(shn, 512)):
                s = shoff + i * shsz
                types.append(struct.unpack_from(e + "I", b, s + 4)[0])
            out["strippe"] = 2 not in types  # SHT_SYMTAB absent
        else:
            out["strippe"] = True  # aucune table de sections (courant pour un binaire tassé)
    except struct.error:
        out["valide"] = False
    return out


def type_file(b: bytes) -> dict:
    if not shutil.which("file"):
        return {"etat": "non_installe"}
    try:
        r = subprocess.run(["file", "-b", "-"], input=b, capture_output=True, check=True, timeout=30)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
        log.warning("file en échec : %s", e)
        return {"etat": "erreur"}
    return {"etat": "ok", "description": r.stdout.decode("utf-8", "replace").strip()[:300]}


def version_clamav() -> str | None:
    """Version des bases (daily) : fixe la fraîcheur d'un résultat. None si ClamAV absent."""
    if not shutil.which("clamscan"):
        return None
    bases = sorted(glob.glob(str(BASE_CLAMAV / "*.c[lv]d")))
    if not bases:
        return "sans-base"
    h = hashlib.sha256()
    for f in bases:
        st = os.stat(f)
        h.update(f"{os.path.basename(f)}:{st.st_size}:{int(st.st_mtime)}".encode())
    return h.hexdigest()[:16]


def clamav(b: bytes) -> dict:
    v = version_clamav()
    if v is None:
        return {"etat": "non_installe"}
    if v == "sans-base":
        return {"etat": "base_absente"}
    try:
        r = subprocess.run(["clamscan", "--no-summary", "--stdout", "-"], input=b, capture_output=True,
                           check=True, timeout=900)
        return {"etat": "propre", "base": v}
    except subprocess.CalledProcessError as e:
        if e.returncode == 1:
            m = re.search(rb"stdin: (.+) FOUND", e.stdout or b"")
            return {"etat": "detecte", "signature": m.group(1).decode("utf-8", "replace")[:200] if m else None,
                    "base": v}
        log.warning("clamscan rc=%s : %s", e.returncode, (e.stderr or b"")[:200])
        return {"etat": "erreur"}
    except (subprocess.TimeoutExpired, OSError) as e:
        log.warning("clamscan en échec : %s", e)
        return {"etat": "erreur"}


def _fichiers_yara() -> list[Path]:
    if not REGLES_YARA.is_dir():
        return []
    return sorted(p for p in REGLES_YARA.iterdir() if p.suffix in (".yar", ".yara") and p.is_file())


def version_yara() -> str | None:
    fichiers = _fichiers_yara()
    if not fichiers:
        return None
    h = hashlib.sha256()
    for p in fichiers:
        h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()[:16]


_REGLES = None


def _compiler():
    global _REGLES
    if _REGLES is None:
        import yara  # noqa: PLC0415 — python3-yara, présent par Depends ; importé seulement à l'usage
        _REGLES = yara.compile(filepaths={p.stem: str(p) for p in _fichiers_yara()})
    return _REGLES


def yara_(b: bytes) -> dict:
    if not _fichiers_yara():
        return {"etat": "sans_regles"}
    try:
        regles = _compiler()
    except ImportError:
        return {"etat": "non_installe"}
    except Exception as e:  # noqa: BLE001 — yara.SyntaxError/yara.Error : règle locale invalide, signalée
        log.warning("règles YARA refusées : %s", e)
        return {"etat": "erreur"}
    try:
        res = regles.match(data=b, timeout=60)
    except Exception as e:  # noqa: BLE001 — yara.TimeoutError/yara.Error
        log.warning("YARA en échec : %s", e)
        return {"etat": "erreur"}
    regles_ok = [{"regle": m.rule, "famille": str(m.meta.get("famille") or "") or None} for m in res][:20]
    return {"etat": "detecte" if regles_ok else "aucune", "regles": regles_ok, "version": version_yara()}


def analyser(b: bytes) -> dict:
    out = {"taille": len(b), "sha256": hashlib.sha256(b).hexdigest(), "elf": elf(b), "file": type_file(b),
           "clamav": clamav(b), "yara": yara_(b)}
    if out["elf"].get("upx"):
        # #4468 : réparation statique des p_info puis upx -d sur tmpfs privé ; jamais d'exécution de l'échantillon.
        clair, info = upx.decompresser(b)
        out["upx"] = info
        if clair:
            out["decompresse"] = {"taille": len(clair), "sha256": hashlib.sha256(clair).hexdigest(),
                                  "elf": elf(clair), "file": type_file(clair), "clamav": clamav(clair),
                                  "yara": yara_(clair)}
            del clair
    return out
