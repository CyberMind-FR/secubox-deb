# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Extraction d'une image de micrologiciel en rootfs de victime (#4637) — geste HORS LIGNE de l'administrateur (root),
jamais par sudoers ni par l'API. Appelé par `secubox-devicelab-image extraire FIRMWARE MODELE VERSION`.

Chaîne : binwalk (repérage du squashfs seulement, jamais -e) → tranche copiée dans un répertoire neuf 0700 →
`unsquashfs -lls` (liste) vérifiée AVANT toute écriture : aucun chemin absolu, aucun `.`/`..`, aucune entrée écrite à
travers un lien de l'image → `unsquashfs` dans ce répertoire → assainissement sans suivre de lien (périphériques,
tubes et sockets retirés, suid/sgid retirés, tout à root et sans écriture) → `qemu-<arch>-static` copié dans
usr/bin (jamais exécuté sur l'hôte : il servira dans le clone) → déplacement atomique vers
/data/devicelab/images/<modele>/<version>/rootfs → modèle LXC <modele> (lxcpath /data/lxc/devicelab-modeles) → ligne d'audit.
Rien de l'arbre extrait n'est jamais exécuté sur l'hôte.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from devicelab.modeles import RE_NOM, charger

IMAGES = "/data/devicelab/images"
LXCP = "/data/lxc"
MODELES = "/etc/secubox/devicelab/modeles.d"
GABARIT = "/usr/share/secubox-devicelab/modele.conf.in"
AUDIT = "/var/log/secubox/audit.log"
RE_VERSION = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}")
QEMU = {"arm": "qemu-arm-static", "aarch64": "qemu-aarch64-static",
        "mips": "qemu-mips-static", "mipsel": "qemu-mipsel-static"}
MAGIQUES = (b"hsqs", b"sqsh")
_LIGNE = re.compile(r"([-dlcbps])[rwxsStT-]{9} \S+/\S+ +(?:\d+|\d+, *\d+) \d{4}-\d\d-\d\d \d\d:\d\d (.*)")
_ENTREE = re.compile(r"[-dlcbps][rwxsStT-]{9} ")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refus(Exception):
    pass


@dataclass(frozen=True)
class Entree:
    type: str
    chemin: str
    cible: str = ""


def destination(modele: str, version: str) -> str:
    if not RE_NOM.fullmatch(modele) or not RE_VERSION.fullmatch(version):
        raise Refus("modele ou version invalide")
    return f"{IMAGES}/{modele}/{version}/rootfs"


def _chemin_sur(rel: str) -> None:
    if not rel or "\\" in rel or any(ord(c) < 32 for c in rel):
        raise Refus("chemin illisible")
    if any(p in ("", ".", "..") for p in rel.split("/")):
        raise Refus("chemin qui sort de la racine")


def analyser_liste(texte: str) -> list[Entree]:
    """Liste `unsquashfs -lls` → entrées vérifiées. Refus si un chemin sort de la racine ou si une entrée serait écrite
    À TRAVERS un lien de l'image (lien « a -> /etc » puis « a/passwd »)."""
    out: list[Entree] = []
    vus: set[str] = set()
    for ligne in texte.splitlines():
        if not _ENTREE.match(ligne):
            continue  # en-têtes d'unsquashfs
        m = _LIGNE.fullmatch(ligne)
        if not m:
            raise Refus("entree illisible")
        t, reste = m[1], m[2]
        cible = ""
        if t == "l":
            if reste.count(" -> ") != 1:
                raise Refus("lien ambigu")
            reste, cible = reste.split(" -> ")
        elif " -> " in reste:
            raise Refus("nom ambigu")
        if reste == "squashfs-root":
            continue
        if not reste.startswith("squashfs-root/"):
            raise Refus("chemin hors de squashfs-root")
        rel = reste[len("squashfs-root/"):]
        _chemin_sur(rel)
        if rel in vus:
            raise Refus("entree en double")
        vus.add(rel)
        out.append(Entree(t, rel, cible))
    if not out:
        raise Refus("image vide ou liste illisible")
    liens = {e.chemin for e in out if e.type == "l"}
    for e in out:
        parts = e.chemin.split("/")
        if any("/".join(parts[:i]) in liens for i in range(1, len(parts))):
            raise Refus("entree ecrite a travers un lien")
    return out


def decalage_squashfs(firmware: Path, sortie_binwalk: str) -> int:
    with open(firmware, "rb") as f:
        if f.read(4) in MAGIQUES:
            return 0
        for ligne in sortie_binwalk.splitlines():
            m = re.match(r"(\d+)\s+0x[0-9A-Fa-f]+\s+Squashfs filesystem", ligne)
            if m:
                d = int(m[1])
                f.seek(d)
                if f.read(4) not in MAGIQUES:
                    raise Refus("squashfs annonce absent au decalage")
                return d
    raise Refus("aucun squashfs dans le micrologiciel")


def assainir(racine: Path, proprietaire: int | None = 0) -> dict:
    """Parcours SANS suivre de lien : périphériques/tubes/sockets retirés, suid/sgid/sticky retirés, plus aucune
    écriture, tout lisible (le root du clone est « autre » vu de l'hôte), propriétaire root (None : inchangé, tests)."""
    racine = Path(racine)
    reel = os.path.realpath(racine)
    bilan = {"speciaux_retires": 0, "suid_retires": 0}
    for dossier, dirs, fichiers in os.walk(racine, topdown=False, followlinks=False):
        for nom in [*fichiers, *dirs]:
            p = os.path.join(dossier, nom)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                if proprietaire is not None:
                    os.lchown(p, proprietaire, proprietaire)
                continue
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                os.unlink(p)
                bilan["speciaux_retires"] += 1
                continue
            if not os.path.realpath(p).startswith(reel + "/"):
                raise Refus("entree hors de la racine")
            if st.st_mode & 0o6000:
                bilan["suid_retires"] += 1
            if proprietaire is not None:
                os.lchown(p, proprietaire, proprietaire)
            x = stat.S_ISDIR(st.st_mode) or st.st_mode & 0o111
            os.chmod(p, 0o555 if x else 0o444)
    if proprietaire is not None:
        os.lchown(racine, proprietaire, proprietaire)
    os.chmod(racine, 0o555)
    return bilan


def injecter_qemu(racine: Path, source: Path) -> None:
    """Copie qemu-<arch>-static dans usr/bin de la racine, par descripteurs, sans suivre aucun lien de l'image."""
    try:
        fd = os.open(racine, _DIR)
    except OSError:
        raise Refus("racine illisible") from None
    try:
        for comp in ("usr", "bin"):
            try:
                n = os.open(comp, _DIR, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(comp, 0o755, dir_fd=fd)
                n = os.open(comp, _DIR, dir_fd=fd)
            except OSError:
                raise Refus(f"{comp} n'est pas un repertoire (lien ?)") from None
            os.close(fd)
            fd = n
        try:
            out = os.open(Path(source).name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o555, dir_fd=fd)
        except FileExistsError:
            raise Refus("qemu deja present dans l'image") from None
        with open(source, "rb") as src, os.fdopen(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
    finally:
        os.close(fd)


def journal(audit: Path | str, event: str, modele: str, version: str, raison: str, **extra) -> None:
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "module": "devicelab", "event": event,
          "modele": modele, "version": version, "raison": raison[:160], **extra}
    os.makedirs(os.path.dirname(str(audit)) or ".", exist_ok=True)
    with open(audit, "a") as f:
        f.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")


def _lancer(argv: list[str]) -> str:
    r = subprocess.run(argv, capture_output=True, text=True, timeout=600,
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if r.returncode != 0:
        raise Refus(f"{argv[0]} en echec (rc {r.returncode})")
    return r.stdout


def _sans_lien(chemin: str) -> None:
    if os.path.realpath(chemin) != chemin:
        raise Refus("lien sur le chemin de destination")


def extraire(firmware: str, modele: str, version: str) -> dict:
    dest = destination(modele, version)
    m = charger(Path(MODELES)).get(modele)
    if m is None or version not in m.versions or m.image != dest:
        raise Refus("modele, version ou image non declares")
    if os.path.lexists(dest):
        raise Refus("image deja presente")
    qemu = Path("/usr/bin") / QEMU[m.arch]
    fd = os.open(firmware, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Refus("micrologiciel non regulier")
        donnees = f.read()
    sha = hashlib.sha256(donnees).hexdigest()
    os.makedirs(IMAGES, 0o755, exist_ok=True)
    _sans_lien(IMAGES)
    tmp = tempfile.mkdtemp(dir=IMAGES, prefix=".extraction-")  # 0700, même système de fichiers que la destination
    try:
        brut = os.path.join(tmp, "firmware.bin")
        with open(brut, "wb") as f:
            f.write(donnees)
        sortie = "" if donnees[:4] in MAGIQUES else _lancer(["binwalk", "--signature", brut])
        d = decalage_squashfs(Path(brut), sortie)
        sq = os.path.join(tmp, "image.sqfs")
        with open(sq, "wb") as f:
            f.write(donnees[d:])
        os.unlink(brut)
        analyser_liste(_lancer(["unsquashfs", "-lls", sq]))
        rootfs = os.path.join(tmp, "rootfs")
        _lancer(["unsquashfs", "-no-xattrs", "-n", "-d", rootfs, sq])
        injecter_qemu(Path(rootfs), qemu)
        bilan = assainir(Path(rootfs), 0)
        parent = os.path.dirname(dest)
        os.makedirs(parent, 0o755, exist_ok=True)
        _sans_lien(parent)
        os.rename(rootfs, dest)
        _modele_lxc(modele, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"sha256": sha, **bilan}


def _modele_lxc(modele: str, image: str) -> None:
    t = Path(GABARIT).read_text().replace("@MODELE@", modele).replace("@IMAGE@", image)
    d = f"{LXCP}/devicelab-modeles/{modele}"  # nom = modèle : lxc-copy exige ce nom dans le rootfs
    os.makedirs(d, 0o755, exist_ok=True)
    _sans_lien(d)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".config.")
    with os.fdopen(fd, "w") as f:
        f.write(t)
    os.chmod(tmp, 0o644)
    os.replace(tmp, f"{d}/config")


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[0] != "extraire":
        print("usage : secubox-devicelab-image extraire FIRMWARE MODELE VERSION", file=sys.stderr)
        return 2
    _, firmware, modele, version = argv
    if os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 1
    try:
        r = extraire(firmware, modele, version)
    except (Refus, OSError, ValueError, subprocess.TimeoutExpired) as e:
        raison = str(e) if isinstance(e, Refus) else type(e).__name__
        journal(AUDIT, "devicelab_image_refus", modele, version, raison)
        print(f"refus : {raison}", file=sys.stderr)
        return 1
    journal(AUDIT, "devicelab_image", modele, version, "extraite", **r)
    return 0
