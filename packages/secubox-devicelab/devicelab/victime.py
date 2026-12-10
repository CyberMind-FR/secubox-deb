# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Victime SYNTHÉTIQUE telnet de DeviceLab (#4637, validation T12) — geste HORS LIGNE de l'administrateur (root),
jamais par sudoers ni par l'API. Construit un rootfs minimal à partir d'un busybox-static (Debian, GPL ; aucune
question de licence propriétaire) qui expose `busybox telnetd -l /bin/sh -p 23` : un shell DIRECT sur le port 23.

POURQUOI un shell direct. Le moteur de rejeu (devicelab.rejeu_reseau) n'envoie AUCUN identifiant : le corpus du sas
telnet ne garde que les commandes d'APRÈS le login (sas_banc.rejeu sépare login et commandes). Un telnetd « -l /bin/sh »
place donc l'attaquant au shell dès la connexion, exactement là où le dropper reprend (start/enable/…; >/var/run/.x; wget).
C'est le comportement des IoT vulnérables que les droppers Mirai/Gafgyt visent (login trivial puis shell root).

Rien n'est exécuté sur l'hôte : le busybox est COPIÉ, jamais lancé au build ; il tourne dans la victime LXC non
privilégiée. La racine construite est assainie (lecture seule, root, sans suid ni nœud spécial) comme une image extraite.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from devicelab import image
from devicelab.modeles import charger

MODELES = image.MODELES
AUDIT = image.AUDIT
Refus = image.Refus

# Applets busybox dont l'init, telnetd et les droppers ont besoin ; liens créés sans exécuter busybox.
APPLETS = ("sh", "ash", "telnetd", "getty", "login", "mount", "umount", "hostname", "ifconfig", "ip", "route",
           "echo", "cat", "cp", "mv", "rm", "chmod", "chown", "mkdir", "rmdir", "ln", "ls", "pwd", "sleep", "kill",
           "sync", "true", "false", "sed", "grep", "cut", "head", "tail", "wget", "tftp", "ftpget", "dd", "cat",
           "ps", "reboot", "halt", "dmesg", "sysctl", "sh")

INITTAB = """# DeviceLab victime telnet (#4637) : init busybox minimal.
::sysinit:/bin/mount -t proc proc /proc
::sysinit:/bin/mount -t sysfs sysfs /sys
::sysinit:/bin/hostname -F /etc/hostname
::sysinit:/etc/init.d/rcS
console::respawn:-/bin/sh
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/umount -a -r
"""

RCS = """#!/bin/sh
# Prépare /dev/pts (devpts : telnetd alloue un pty par session) puis lance telnetd.
/bin/mkdir -p /dev/pts /dev/shm /var/run /run 2>/dev/null
/bin/mount -t devpts devpts /dev/pts 2>/dev/null
# -l /bin/sh : shell DIRECT, aucun identifiant (le rejeu ne rejoue que l'après-login). -F : premier plan interdit,
# telnetd se met en fond et écoute sur 23 (port < 1024 : la victime a lxc.cap.keep = net_bind_service).
/sbin/telnetd -l /bin/sh -p 23
"""

HOSTNAME = "iot-victim\n"
PASSWD = "root:x:0:0:root:/:/bin/sh\n"
DIRS = ("bin", "sbin", "etc", "etc/init.d", "dev", "dev/pts", "dev/shm", "proc", "sys", "tmp",
        "run", "var", "var/run", "mnt", "usr", "usr/bin")


def arbre_busybox(rootfs: Path, busybox: Path) -> None:
    """Construit le rootfs minimal (busybox + liens d'applets + init/inittab/rcS). `rootfs` doit être neuf."""
    rootfs = Path(rootfs)
    for d in DIRS:
        (rootfs / d).mkdir(parents=True, exist_ok=True)
    (rootfs / "tmp").chmod(0o1777)
    (rootfs / "dev/shm").chmod(0o1777)
    with open(busybox, "rb") as src, open(rootfs / "bin/busybox", "wb") as dst:
        shutil.copyfileobj(src, dst)
    os.chmod(rootfs / "bin/busybox", 0o755)
    for applet in sorted(set(APPLETS)):
        lien = rootfs / "bin" / applet
        if not lien.exists():
            lien.symlink_to("busybox")
    (rootfs / "sbin/init").symlink_to("../bin/busybox")
    (rootfs / "sbin/telnetd").symlink_to("../bin/busybox")
    (rootfs / "sbin/getty").symlink_to("../bin/busybox")
    (rootfs / "sbin/reboot").symlink_to("../bin/busybox")
    (rootfs / "etc/inittab").write_text(INITTAB)
    rcS = rootfs / "etc/init.d/rcS"
    rcS.write_text(RCS)
    rcS.chmod(0o755)
    (rootfs / "etc/hostname").write_text(HOSTNAME)
    (rootfs / "etc/passwd").write_text(PASSWD)


def _extraire_busybox(deb: Path, dans: Path) -> Path:
    """Extrait ./bin/busybox d'un .deb Debian (busybox-static:armhf, GPL) sans l'exécuter."""
    tar = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(deb)], capture_output=True, timeout=120,
                         env={"PATH": "/usr/bin:/bin"})
    if tar.returncode != 0:
        raise Refus("deb illisible")
    cible = dans / "busybox"
    # busybox-static Debian place le binaire dans /usr/bin/busybox (anciennement /bin/busybox) : on tente les deux.
    for chemin in ("./usr/bin/busybox", "./bin/busybox"):
        with open(cible, "wb") as f:
            x = subprocess.run(["tar", "-xO", "-f", "-", chemin], input=tar.stdout, stdout=f,
                               env={"PATH": "/usr/bin:/bin"})
        if x.returncode == 0 and cible.stat().st_size > 0:
            return cible
    raise Refus("busybox absent du deb")


def construire(modele: str, version: str, busybox: Path, audit: str = AUDIT) -> dict:
    """Valide le modèle déclaré, bâtit le rootfs busybox à sa destination, l'assainit, écrit le modèle LXC. Audité."""
    dest = image.destination(modele, version)
    m = charger(Path(MODELES)).get(modele)
    if m is None or version not in m.versions or m.image != dest:
        raise Refus("modele, version ou image non declares")
    if os.path.lexists(dest):
        raise Refus("image deja presente")
    busybox = Path(busybox)
    with open(busybox, "rb") as f:
        if f.read(4) != b"\x7fELF":
            raise Refus("busybox n'est pas un ELF")
    os.makedirs(image.IMAGES, 0o755, exist_ok=True)
    image._sans_lien(image.IMAGES)
    tmp = tempfile.mkdtemp(dir=image.IMAGES, prefix=".victime-")
    try:
        rootfs = os.path.join(tmp, "rootfs")
        arbre_busybox(Path(rootfs), busybox)
        bilan = image.assainir(Path(rootfs), 0)
        parent = os.path.dirname(dest)
        os.makedirs(parent, 0o755, exist_ok=True)
        image._sans_lien(parent)
        os.rename(rootfs, dest)
        image._modele_lxc(modele, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    image.journal(audit, "devicelab_victime", modele, version, "construite", **bilan)
    return {"image": dest, **bilan}


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage : secubox-devicelab-victime MODELE VERSION BUSYBOX_DEB", file=__import__("sys").stderr)
        return 2
    import sys
    if os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 1
    modele, version, deb = argv
    try:
        with tempfile.TemporaryDirectory() as t:
            bb = _extraire_busybox(Path(deb), Path(t))
            bilan = construire(modele, version, bb)
    except Refus as e:
        print(f"refus : {e}", file=sys.stderr)
        return 1
    print(bilan["image"])
    return 0
