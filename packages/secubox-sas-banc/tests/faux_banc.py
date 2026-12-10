#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Faux sudo des tests de l'orchestrateur (#4574) : simule les verbes de secubox-sas-bancctl (creer, etat, veth,
deposer, executer, tuer, relever, couche-haute…) ; aucun accès système réel, aucun binaire réel lancé.

Journal des appels : $FAUX_DIR/appels.jsonl ; tmpfs simulé du clone : $FAUX_DIR/tmpfs."""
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
verbe = args[2] if nom == "sudo" and len(args) > 2 else ""
v = args[3:]
if verbe == "creer":
    p = racine / "run/secubox-sas-banc/passage"
    entree["passage"] = p.read_text().strip() if p.exists() else None
with open(D / "appels.jsonl", "a") as f:
    f.write(json.dumps(entree) + "\n")

clones = racine / "data/lxc/sas-banc-clones"
t = D / "tmpfs"
if nom != "sudo":
    sys.exit(0)
n_echec = os.environ.get("FAUX_PREUVE_ECHEC_N")
if verbe == "preuve" and n_echec:
    cpt = D / "preuves"
    n = int(cpt.read_text()) + 1 if cpt.exists() else 1
    cpt.write_text(str(n))
    sys.exit(1 if n == int(n_echec) else 0)
if verbe in os.environ.get("FAUX_SUDO_ECHEC", "").split(","):
    sys.exit(1)
if verbe == "creer":
    if os.environ.get("FAUX_COPY_ECHEC"):
        print("échec simulé", file=sys.stderr)
        sys.exit(1)
    c = clones / v[0]
    (c / "overlay/delta/etc").mkdir(parents=True)
    (c / "overlay/delta/etc/trace").write_bytes(b"ecrit-par-le-clone")
    sys.exit(0)
if verbe == "etat":
    print("RUNNING")
    sys.exit(0)
if verbe == "veth":
    print("vethab12cd")
    sys.exit(0)
if verbe == "deposer":
    (t / "banc").mkdir(parents=True, exist_ok=True)
    (t / "banc" / (v[1] if len(v) > 1 else "x")).write_bytes(sys.stdin.buffer.read())
    sys.exit(0)
# #4657 : processus du clone (qemu de la charge en cours, noté par executer, effacé par tuer) et seconde charge
# servie par le « ver » sur son port aléatoire (FAUX_SECONDE = fichier, FAUX_PORT = port, défaut 41234).
if verbe == "processus":
    if not os.environ.get("FAUX_PROCESSUS"):
        sys.exit(1)
    vivant = D / "vivant"
    procs = []
    if vivant.exists():
        f = vivant.read_text()
        procs.append({"pid": 4242, "exe": "/usr/bin/qemu-mips-static", "comm": "qemu-mips-stati",
                      "cmdline": f"/usr/bin/qemu-mips-static -strace -E QEMU_STRACE=1 -E QEMU_LOG_FILENAME=/tmp/.banc-strace-%d /tmp/banc/{f}"})
    procs.append({"pid": 1, "exe": "/bin/busybox", "comm": "busybox", "cmdline": "/bin/busybox sleep 3600"})
    print(json.dumps({"processus": procs, "ecoute_tcp": [int(os.environ.get("FAUX_PORT", "41234"))] if vivant.exists() else []}))
    sys.exit(0)
if verbe == "tirer":
    with open(D / "tirages.jsonl", "a") as f:
        f.write(json.dumps(v) + "\n")
    src = os.environ.get("FAUX_SECONDE")
    if src and (D / "vivant").exists() and v[1] == os.environ.get("FAUX_PORT", "41234"):
        sys.stdout.buffer.write(Path(src).read_bytes())
        sys.exit(0)
    sys.exit(1)
if verbe == "executer":
    mode = os.environ.get("FAUX_QEMU", "")
    fich = v[3] if len(v) > 3 else "x"
    if os.environ.get("FAUX_PROCESSUS") and not (fich == "s1" and (os.environ.get("FAUX_SECONDE_SORT") or os.environ.get("FAUX_SECONDE_RC"))):
        (D / "vivant").write_text(fich)
    if fich == "s1" and os.environ.get("FAUX_SECONDE_RC"):
        sys.stderr.buffer.write(b"qemu: could not open\n")
        sys.exit(int(os.environ["FAUX_SECONDE_RC"]))
    zt = os.environ.get("FAUX_CHARGE_ZIP")  # #4657 : charge relayée par le puits (zip AES déjà construit)
    if zt and fich == "x":
        pid = (racine / "run/secubox-sas-banc/passage").read_text().strip()
        d = racine / "var/lib/secubox-sas-banc/passages" / pid / "charges"
        d.mkdir(parents=True, exist_ok=True)
        z = Path(zt)
        (d / z.name).write_bytes(z.read_bytes())
    ann = os.environ.get("FAUX_ANNONCE")
    if ann and fich == "x":
        pid = (racine / "run/secubox-sas-banc/passage").read_text().strip()
        c2 = racine / "var/lib/secubox-sas-banc/passages" / pid / "c2"
        c2.mkdir(parents=True, exist_ok=True)
        (c2 / "001-10.0.0.9_80.bin").write_bytes(ann.encode())
    (t / "drop.bin").write_bytes(b"charge-deposee")
    sys.stdout.buffer.write(b"bot en ligne\n")
    sys.stdout.flush()
    x = (t / "banc/x").read_bytes() if (t / "banc/x").exists() else b""
    if b"# rejeu de la session" in x:  # rejeu simulé : étape 1 jouée, étape 2 commencée seulement
        (t / ".rejeu").mkdir(exist_ok=True)
        (t / ".rejeu/journal").write_text("1 debut 100.00\n1 fin 0 100.50\n2 debut 101.00\n")
        (t / ".rejeu/1.out").write_text("Connecting to 1.2.3.4\n")
    if mode == "bot":  # #4574 0.9.0 : chargeur qui lance un robot étranger (binfmt → qemu tracé par pid) et persiste
        (t / "bot.x86_64").write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57)
        (t / ".bot_debug.log").write_text("[bot] c2 ipv4update.st:38\n")
        (t / ".banc-strace-777").write_text(
            '777 prctl(PR_SET_NAME,"systemd-journald",0,0,0) = 0\n'
            '777 memfd_create("upx",0) = 3\n'
            '777 openat(AT_FDCWD,"/etc/init.d/.kworker",O_WRONLY|O_CREAT|O_TRUNC,0755) = 4\n'
            '777 unlink("/tmp/bot.x86_64") = 0\n'
            '777 rename("/tmp/a","/var/tmp/.systemd_journal") = 0\n'
            '777 fork() = 778\n778 setsid() = 778\n'
            '778 connect(5,{sin_family=AF_INET,sin_port=htons(38),sin_addr=inet_addr("10.101.0.1")},16) = 0\n')
        haute = clones / v[0] / "overlay/delta"
        (haute / "etc/init.d").mkdir(parents=True, exist_ok=True)
        (haute / "etc/init.d/.kworker").write_text("#!/bin/sh\n/var/tmp/.systemd_journal &\n")
        (haute / "var/spool/cron/crontabs").mkdir(parents=True, exist_ok=True)
        (haute / "var/spool/cron/crontabs/root").write_text("@reboot /var/tmp/.systemd_journal\n")
        (haute / "usr/lib").mkdir(parents=True, exist_ok=True)
        (haute / "usr/lib/.udevd_cache").write_bytes(b"\x7fELF" + b"\x00" * 60)
        sys.stderr.buffer.write(b'123 open("/etc/passwd",O_RDONLY) = 3\n'
                                b'777 execve("./bot.x86_64",{"./bot.x86_64",NULL}) = 0\n'
                                b'125 execve("./bot.aarch64",{"./bot.aarch64",NULL}) = 0\n')
    elif mode == "gros":
        sys.stderr.buffer.write(b"x" * 5000)
    else:
        sys.stderr.buffer.write(b'123 open("/etc/passwd",O_RDONLY) = 3\n')
    sys.stderr.flush()
    if mode == "boucle":
        time.sleep(60)
    sys.exit(0)
if verbe == "tuer":
    (D / "vivant").unlink(missing_ok=True)
    sys.exit(0)
if verbe == "relever":
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tar:
        tar.add(t, arcname="tmp")
    sys.stdout.buffer.write(b.getvalue())
    sys.exit(0)
if verbe == "couche-haute":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import base64
    from sas_banc.diff import couche_haute
    m = int(os.environ.get("FAUX_MAX_ENTREES", "0")) or None
    tx = []
    f, tr = couche_haute(clones / v[0] / "overlay" / "delta", **({"max_entrees": m} if m else {}), textes=tx)
    print(json.dumps({"fichiers": f, "tronquee": tr, "textes": [
        {"chemin": x["chemin"], "contenu_b64": base64.b64encode(x["contenu"]).decode()} for x in tx]}))
    sys.exit(0)
sys.exit(0)
