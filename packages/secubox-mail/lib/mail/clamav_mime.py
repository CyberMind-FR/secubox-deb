# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Lecture MIME d'UN message hostile, dans un processus à part (#4722 lot 3a, revue de sécurité point 4).

Lancé par clamav.py SANS privilège (utilisateur nobody), mémoire et CPU bornés (setrlimit), délai borné : le message
arrive sur l'entrée standard, la sortie est un JSON {couleur, raison, pieces: [{sha256, ext, b64}]}. Toute exception
(RecursionError d'un MIME imbriqué, encodage cassé…) -> sortie 3 ; l'appelant note le message « illisible ».
Rien n'est écrit sur disque, rien n'est exécuté."""
import base64
import email
import email.policy
import hashlib
import json
import os
import re
import sys


def couleur(msg) -> tuple:
    v = str(msg.get("X-SBX-Couleur", "") or "").strip().lower()
    c, _, reste = v.partition(";")
    m = re.search(r"raison=([a-z_]{1,32})", reste)
    return c.strip(), (m.group(1) if m else "inconnue")


def extension(nom) -> str:
    _, ext = os.path.splitext(str(nom or ""))
    ext = ext.lower().lstrip(".")
    return ext if re.fullmatch(r"[a-z0-9]{1,8}", ext) else ""


def pieces(brut: bytes, piece_max: int, maxi: int = 20):
    msg = email.message_from_bytes(brut, policy=email.policy.default)
    out, vues = [], set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        if not part.is_attachment() and part.get_content_maintype() in ("text", "message"):
            continue
        data = part.get_payload(decode=True)
        if not data or len(data) > piece_max:
            continue
        sha = hashlib.sha256(data).hexdigest()
        if sha in vues:
            continue
        vues.add(sha)
        out.append((sha, data, extension(part.get_filename())))
        if len(out) >= maxi:
            break
    return msg, out


def main(argv) -> int:
    piece_max = int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 10 * 1024 * 1024
    try:
        brut = sys.stdin.buffer.read()
        msg, ps = pieces(brut, piece_max)
        c, r = couleur(msg)
        sortie = {"couleur": c, "raison": r, "pieces": [] if c != "violet" else
                  [{"sha256": s, "ext": e, "b64": base64.b64encode(d).decode()} for s, d, e in ps]}
        sys.stdout.write(json.dumps(sortie))
        return 0
    except Exception:  # noqa: BLE001 — message illisible : l'appelant le note, rien d'autre
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
