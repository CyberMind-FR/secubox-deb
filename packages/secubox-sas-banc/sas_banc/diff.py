# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Fichiers produits par un passage (#4574) : couche haute de l'overlay du clone et tmpfs /tmp.

Rien n'est extrait ni exécuté : la couche haute est parcourue sans suivre les liens ; le tmpfs est relevé AVANT
l'arrêt du clone sous forme d'archive tar lue en flux (membres réguliers hachés, jamais écrits sur disque).
"""
from __future__ import annotations

import hashlib
import os
import stat
import tarfile
import time
from pathlib import Path
from typing import IO

MAX_FICHIERS = 2000
MAX_ENTREES = 100_000
MAX_OCTETS = 256 << 20
DELAI_COUCHE = 30.0
_BLOC = 1 << 16
# #4574, 0.9.0 : contenu des petits fichiers TEXTE (journal du robot, crontab, script init.d…) gardé pour le zip AES
# du passage ; jamais un binaire. Persistance : préfixes relevés à part dans le rapport.
TEXTE_MAX = 8 << 10
TEXTES_MAX = 32
# 0.9.2 : binaires système (copie déguisée en /lib/systemd/systemd-journald, terrain 09/12) et /root.
PERSISTANCE = ("/etc/", "/var/spool/cron/", "/usr/lib/", "/var/cache/", "/var/tmp/", "/lib/", "/bin/", "/sbin/",
               "/usr/bin/", "/usr/sbin/", "/usr/local/", "/root/")
ELF_MAX = 20 << 20          # charge exécutée gardée (chiffrée ensuite) par fichier…
ELFS_MAX = 32 << 20         # …et en tout
TRACE_MAX = 4 << 20         # trace qemu d'un processus enfant
TRACES_MAX = 16 << 20       # traces enfants en tout
PREFIXE_TRACE = "/tmp/.banc-strace-"


def est_texte(b: bytes) -> bool:
    """Texte : non vide, sans octet nul, UTF-8 valide ou à 90 % imprimable ASCII. Un ELF n'en est jamais."""
    if not b or b"\0" in b or b[:4] == b"\x7fELF":
        return False
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        imprimables = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
        return imprimables >= 0.9 * len(b)


def persistant(chemin: str) -> bool:
    return any(chemin.startswith(p) for p in PERSISTANCE)


def _nom(chemin: str) -> str:
    """Nom assaini et borné (chemin choisi par l'échantillon)."""
    propre = "".join(c if c.isprintable() and c not in "\\\"" else "_" for c in chemin)
    return propre[:512]


def _sha256_flux(f: IO[bytes], limite: int | None = None) -> str:
    h = hashlib.sha256()
    lu = 0
    for bloc in iter(lambda: f.read(_BLOC), b""):
        h.update(bloc)
        lu += len(bloc)
        if limite is not None and lu > limite:  # fichier grossi depuis lstat : on s'arrête
            break
    return h.hexdigest()


def couche_haute(delta: Path, max_entrees: int = MAX_ENTREES, max_octets: int = MAX_OCTETS,
                 delai: float = DELAI_COUCHE, textes: list | None = None) -> tuple[list[dict], str | None]:
    """Fichiers de la couche haute de l'overlay, sans suivre aucun lien. Bornes : entrées vues (répertoires compris),
    octets hachés cumulés, durée. Renvoie (fichiers, raison de troncature ou None).
    textes : si fourni, reçoit {"chemin", "contenu"} des petits fichiers texte (≤ TEXTE_MAX, TEXTES_MAX au plus,
    chemins de persistance d'abord)."""
    res: list[dict] = []
    prio: list[dict] = []
    autres: list[dict] = []
    try:
        return _couche_haute(delta, max_entrees, max_octets, delai, res, prio, autres)
    finally:
        if textes is not None:
            textes.extend((prio + autres)[:TEXTES_MAX])


def _couche_haute(delta: Path, max_entrees: int, max_octets: int, delai: float, res: list, prio: list,
                  autres: list) -> tuple[list[dict], str | None]:
    if not delta.is_dir():
        return res, None
    fin = time.monotonic() + delai
    entrees = 0
    octets = 0
    for racine, dossiers, fichiers in os.walk(delta, followlinks=False):
        entrees += len(dossiers) + len(fichiers)
        if entrees > max_entrees:
            return res, "entrees"
        if time.monotonic() > fin:
            return res, "delai"
        for nom in sorted(fichiers):
            p = Path(racine) / nom
            rel = "/" + str(p.relative_to(delta))
            try:
                st = os.lstat(p)
            except OSError:
                continue
            entree = {"zone": "rootfs", "chemin": _nom(rel), "taille": st.st_size}
            if stat.S_ISREG(st.st_mode):
                if octets + st.st_size > max_octets:
                    entree["sha256"] = None
                    res.append(entree)
                    return res, "octets"
                octets += st.st_size
                try:
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as f:
                        if st.st_size <= TEXTE_MAX:
                            b = f.read(TEXTE_MAX + 1)
                            entree["sha256"] = hashlib.sha256(b).hexdigest()
                            cible = prio if persistant(rel) else autres
                            if len(b) <= TEXTE_MAX and len(cible) < TEXTES_MAX and est_texte(b):
                                cible.append({"chemin": entree["chemin"], "contenu": b})
                        else:
                            entree["sha256"] = _sha256_flux(f, max_octets)
                except OSError:
                    entree["sha256"] = None
            else:
                entree["type"] = "autre"
            res.append(entree)
            if len(res) >= MAX_FICHIERS:
                return res, "fichiers"
            if time.monotonic() > fin:
                return res, "delai"
    return res, None


GARDER_MAX = 64 << 10  # contenu gardé par fichier du préfixe demandé (sorties du rejeu)


ZONES_RELEVEES = ("tmp/", "dev/shm/", "run/")


def tmpfs_depuis_tar(flux: IO[bytes], exclure: frozenset[str] = frozenset(), garder: dict | None = None,
                     prefixe: str = "/tmp/.rejeu/", textes: list | None = None, elfs: dict | None = None,
                     traces: dict | None = None, racine: bool = False) -> list[dict]:
    """Fichiers réguliers d'une archive tar du tmpfs (lue en flux), avec SHA-256. Liens et spéciaux listés seulement.
    garder : si fourni, reçoit le contenu (≤ GARDER_MAX) des fichiers réguliers sous `prefixe` (sorties du rejeu).
    textes : reçoit {"chemin", "contenu"} des petits fichiers texte (≤ TEXTE_MAX, TEXTES_MAX au plus).
    elfs : reçoit {chemin : octets} des ELF (≤ ELF_MAX chacun, ELFS_MAX en tout), en mémoire seulement.
    traces : reçoit {chemin : octets} des traces qemu enfants /tmp/.banc-strace-<pid> (bornées), non listées."""
    res: list[dict] = []
    budget = {"elfs": ELFS_MAX, "traces": TRACES_MAX}
    try:
        with tarfile.open(fileobj=flux, mode="r|") as tar:
            for m in tar:
                nom = m.name
                while nom.startswith("./") or nom.startswith("/"):  # jamais lstrip(".") : /tmp/.i garde son point
                    nom = nom[2:] if nom.startswith("./") else nom[1:]
                if nom in ("", "."):
                    continue
                if racine:  # tar « -C / tmp dev/shm run » (0.11.2) : chemins réels, rien hors de ces trois zones
                    if not nom.startswith(ZONES_RELEVEES):
                        continue
                    chemin = "/" + nom
                else:
                    chemin = "/tmp/" + nom
                if chemin.rstrip("/") in exclure or m.isdir():
                    continue
                entree = {"zone": "tmpfs", "chemin": _nom(chemin), "taille": m.size if m.isreg() else 0}
                if m.isreg() and traces is not None and chemin.startswith(PREFIXE_TRACE):
                    f = tar.extractfile(m)
                    b = f.read(max(0, min(TRACE_MAX, budget["traces"]))) if f else b""
                    budget["traces"] -= len(b)
                    traces[chemin] = b
                    continue
                if m.isreg():
                    f = tar.extractfile(m)
                    if f and (textes is not None or elfs is not None) and m.size <= ELF_MAX \
                            and not (garder is not None and chemin.startswith(prefixe)):
                        b = f.read(ELF_MAX + 1)
                        entree["sha256"] = hashlib.sha256(b).hexdigest()
                        if textes is not None and len(b) <= TEXTE_MAX and len(textes) < TEXTES_MAX and est_texte(b):
                            textes.append({"chemin": entree["chemin"], "contenu": b})
                        if elfs is not None and b[:4] == b"\x7fELF" and len(b) <= budget["elfs"]:
                            elfs[chemin] = b
                            budget["elfs"] -= len(b)
                    elif garder is not None and chemin.startswith(prefixe) and f:
                        contenu = f.read(GARDER_MAX)
                        garder[chemin[len(prefixe):]] = contenu
                        h = hashlib.sha256(contenu)
                        for bloc in iter(lambda: f.read(1 << 16), b""):
                            h.update(bloc)
                        entree["sha256"] = h.hexdigest()
                    else:
                        entree["sha256"] = _sha256_flux(f) if f else None
                else:
                    entree["type"] = "lien" if (m.issym() or m.islnk()) else "autre"
                res.append(entree)
                if len(res) >= MAX_FICHIERS:
                    break
    except (tarfile.TarError, EOFError, OSError):
        res.append({"zone": "tmpfs", "erreur": "archive_tronquee"})
    return res


def main(argv: list[str] | None = None) -> int:
    """`python3 -I -m sas_banc.diff DELTA` : couche haute en JSON (appelé en root par secubox-sas-bancctl couche-haute).
    DELTA n'est jamais suivi s'il est un lien (refus) ; le parcours ne suit aucun lien."""
    import json
    import sys
    a = sys.argv[1:] if argv is None else argv
    if len(a) != 1 or os.path.islink(a[0]):
        print("usage : diff DELTA (lien refusé)", file=sys.stderr)
        return 2
    import base64
    textes: list = []
    fichiers, tronquee = couche_haute(Path(a[0]), textes=textes)
    print(json.dumps({"fichiers": fichiers, "tronquee": tronquee,
                      "textes": [{"chemin": t["chemin"], "contenu_b64": base64.b64encode(t["contenu"]).decode()}
                                 for t in textes]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
