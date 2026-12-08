# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Clones éphémères du banc (#4574) : création SANS démarrage, démarrage par l'unité vérifiée, destruction.

JAMAIS `lxc-copy -e` : il démarrerait le clone lui-même, sans la garde root `secubox-sas-banc-verifie`. Le clone est
un instantané overlay du modèle (`-s -B overlay` : le modèle est la couche basse, jamais écrite), puis démarré par
`secubox-sas-banc@<nom>.service` (via `secubox-sas-bancctl demarrer`), qui vérifie la config et lance une COPIE.

Premier passage sur gk6 (#4574) : le durcissement SecuBox pose `kernel.unprivileged_userns_clone = 0`, donc AUCUN
outil LXC ne peut tourner sous secubox-sas-banc (ni lxc-copy, ni lxc-start, ni lxc-attach). Toute opération sur un
clone passe donc par un verbe FIXE de `sudo -n secubox-sas-bancctl` (sudoers étroit, commande construite par le ctl,
jamais transmise) ; le clone reste NON PRIVILÉGIÉ par son `lxc.idmap` (root du clone = uid 1325000 de l'hôte),
comme le conteneur de sas-telnet. Le durcissement n'est pas relâché.
"""
from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

MODELE = "sas-banc-modele"
CTL = "/usr/sbin/secubox-sas-bancctl"
MOTIF_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
MOTIF_NOM = re.compile(r"banc-[0-9]{14}-[0-9a-f]{8}")
MOTIF_VETH = re.compile(r"veth[A-Za-z0-9]{1,11}")


class ErreurBanc(RuntimeError):
    """Échec d'une étape du banc ; `raison` est un code court (audit)."""

    def __init__(self, raison: str, detail: str = ""):
        super().__init__(f"{raison} {detail}".strip())
        self.raison = raison


class Chemins:
    """Chemins du banc ; `racine` les préfixe (tests : aucun accès système réel)."""

    def __init__(self, racine: Path | None = None):
        r = Path(racine) if racine else Path("/")
        self.racine = r
        self.lxcpath = r / "data/lxc"
        self.clones = r / "data/lxc/sas-banc-clones"
        self.run = r / "run/secubox-sas-banc"
        self.passages = r / "var/lib/secubox-sas-banc/passages"

    @property
    def puits_pret(self) -> Path:
        return self.run / "puits-pret"

    @property
    def passage_courant(self) -> Path:
        return self.run / "passage"

    @property
    def verrou(self) -> Path:
        return self.run / "passage.verrou"


def _lancer(args: list[str], delai: float = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=delai)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(args, 125, "", str(e))


def ctl(verbe: str, *args: str, delai: float = 60) -> subprocess.CompletedProcess:
    """Verbe root fixe de secubox-sas-bancctl (sudoers étroit ; arguments revalidés par le ctl)."""
    return _lancer(["sudo", "-n", CTL, verbe, *args], delai)


def ctl_flux(verbe: str, *args: str, **kw) -> subprocess.Popen:
    """Verbe root fixe dont l'entrée ou la sortie est un flux (dépôt, exécution, relevé)."""
    return subprocess.Popen(["sudo", "-n", CTL, verbe, *args], **kw)


class Clone:
    def __init__(self, chemins: Chemins, nom: str):
        if not MOTIF_NOM.fullmatch(nom):
            raise ErreurBanc("nom_invalide")
        self.c = chemins
        self.nom = nom

    @property
    def delta(self) -> Path:
        return self.c.clones / self.nom / "overlay" / "delta"

    def creer(self) -> None:
        r = ctl("creer", self.nom, delai=120)
        if r.returncode != 0:
            raise ErreurBanc("clone_echec", r.stderr[-200:])

    def demarrer(self, attente: float = 30) -> None:
        r = ctl("demarrer", self.nom, delai=attente + 30)
        if r.returncode != 0:
            raise ErreurBanc("demarrage_echec", r.stderr[-200:])
        fin = time.monotonic() + attente
        while time.monotonic() < fin:
            s = ctl("etat", self.nom, delai=10)
            if s.returncode == 0 and s.stdout.strip() == "RUNNING":
                return
            time.sleep(0.5)
        raise ErreurBanc("demarrage_echec", "clone non RUNNING")

    def veth(self) -> str:
        v = ctl("veth", self.nom, delai=10).stdout.strip()
        if MOTIF_VETH.fullmatch(v):
            return v
        raise ErreurBanc("veth_introuvable")

    def deposer(self, **kw) -> subprocess.Popen:
        """Échantillon lu sur l'entrée standard, écrit en /tmp/banc/x du clone (0555), par le root DU CLONE."""
        return ctl_flux("deposer", self.nom, **kw)

    def executer(self, arch: str, **kw) -> subprocess.Popen:
        """Échantillon sous qemu-<arch>-static -strace, uid/gid 1000 de l'invité ; strace sur la sortie d'erreur."""
        return ctl_flux("executer", self.nom, arch, **kw)

    def tuer(self, **kw) -> subprocess.Popen:
        """kill -9 -1 sous l'uid 1000 de l'invité : tous ses processus."""
        return ctl_flux("tuer", self.nom, **kw)

    def relever(self, **kw) -> subprocess.Popen:
        """Archive tar du tmpfs /tmp du clone sur la sortie standard."""
        return ctl_flux("relever", self.nom, **kw)

    def couche_haute(self) -> tuple[list[dict], str | None]:
        """Fichiers de la couche haute (overlay/delta), relevés par le ctl (elle appartient au root du clone)."""
        r = ctl("couche-haute", self.nom, delai=90)
        try:
            d = json.loads(r.stdout) if r.returncode == 0 else None
            return list(d["fichiers"]), d["tronquee"]
        except (ValueError, TypeError, KeyError):
            return [], "releve_echec"

    def arreter(self) -> None:
        ctl("arreter", self.nom, delai=40)

    def detruire(self) -> bool:
        return ctl("detruire", self.nom, delai=120).returncode == 0


def orphelins(chemins: Chemins) -> list[str]:
    if not chemins.clones.is_dir():
        return []
    return sorted(p.name for p in chemins.clones.iterdir() if MOTIF_NOM.fullmatch(p.name))
