#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Faux lxc-copy / lxc-info / lxc-attach / sudo des tests de l'orchestrateur (#4574) : aucun accès système réel.

Journal des appels : $FAUX_DIR/appels.jsonl ; tmpfs simulé du clone : $FAUX_DIR/tmpfs. Le « qemu » est simulé par
lxc-attach (aucun binaire réel lancé)."""
import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

D = Path(os.environ["FAUX_DIR"])
nom = Path(sys.argv[0]).name
args = sys.argv[1:]
racine = Path(os.environ["FAUX_RACINE"])
entree = {"cmd": nom, "args": args}
if nom == "lxc-copy":
    p = racine / "run/secubox-sas-banc/passage"
    entree["passage"] = p.read_text().strip() if p.exists() else None
with open(D / "appels.jsonl", "a") as f:
    f.write(json.dumps(entree) + "\n")


def opt(o):
    return args[args.index(o) + 1]


if nom == "sudo":
    verbe = args[2] if len(args) > 2 else ""
    n_echec = os.environ.get("FAUX_PREUVE_ECHEC_N")
    if verbe == "preuve" and n_echec:
        cpt = D / "preuves"
        n = int(cpt.read_text()) + 1 if cpt.exists() else 1
        cpt.write_text(str(n))
        sys.exit(1 if n == int(n_echec) else 0)
    sys.exit(1 if verbe in os.environ.get("FAUX_SUDO_ECHEC", "").split(",") else 0)
if nom == "lxc-copy":
    if os.environ.get("FAUX_COPY_ECHEC"):
        print("échec simulé", file=sys.stderr)
        sys.exit(1)
    c = Path(opt("-p")) / opt("-N")
    (c / "delta0/etc").mkdir(parents=True)
    (c / "delta0/etc/trace").write_bytes(b"ecrit-par-le-clone")
    (c / "config").write_text("lxc.uts.name = x\n")
    sys.exit(0)
if nom == "lxc-info":
    print("RUNNING" if "-s" in args else "Name: x\nLink: vethab12cd")
    sys.exit(0)
if nom == "lxc-attach":
    cmd = args[args.index("--") + 1:]
    t = D / "tmpfs"
    if cmd[:3] == ["/bin/busybox", "sh", "-c"]:
        (t / "banc").mkdir(parents=True)
        (t / "banc/x").write_bytes(sys.stdin.buffer.read())
        sys.exit(0)
    if cmd[0].startswith("/usr/bin/qemu-"):
        mode = os.environ.get("FAUX_QEMU", "")
        (t / "drop.bin").write_bytes(b"charge-deposee")
        if mode == "gros":
            sys.stderr.buffer.write(b"x" * 5000)
        else:
            sys.stderr.buffer.write(b'123 open("/etc/passwd",O_RDONLY) = 3\n')
        sys.stderr.flush()
        if mode == "boucle":
            time.sleep(60)
        sys.exit(0)
    if cmd[1:2] == ["tar"]:
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as tar:
            tar.add(t, arcname=".")
        sys.stdout.buffer.write(b.getvalue())
        sys.exit(0)
    sys.exit(0)
sys.exit(0)
