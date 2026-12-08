# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Clones éphémères du banc (#4574) : création SANS démarrage, démarrage par l'unité vérifiée, destruction.

JAMAIS `lxc-copy -e` : il démarrerait le clone lui-même, sans la garde root `secubox-sas-banc-verifie`. Le clone est
un instantané overlay du modèle (`-s -B overlay` : le modèle est la couche basse, jamais écrite), puis démarré par
`secubox-sas-banc@<nom>.service` (via `secubox-sas-bancctl demarrer`), qui vérifie la config et lance une COPIE root.
Ce qui exige root passe par `sudo -n secubox-sas-bancctl <verbe>` (sudoers étroit), jamais par un sudo générique.
"""
from __future__ import annotations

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


class Clone:
    def __init__(self, chemins: Chemins, nom: str):
        if not MOTIF_NOM.fullmatch(nom):
            raise ErreurBanc("nom_invalide")
        self.c = chemins
        self.nom = nom

    @property
    def delta(self) -> Path:
        return self.c.clones / self.nom / "delta0"

    def creer(self) -> None:
        r = _lancer(["lxc-copy", "-P", str(self.c.lxcpath), "-n", MODELE, "-p", str(self.c.clones),
                     "-N", self.nom, "-s", "-B", "overlay"], 120)
        if r.returncode != 0:
            raise ErreurBanc("clone_echec", r.stderr[-200:])

    def demarrer(self, attente: float = 30) -> None:
        r = ctl("demarrer", self.nom, delai=attente + 30)
        if r.returncode != 0:
            raise ErreurBanc("demarrage_echec", r.stderr[-200:])
        fin = time.monotonic() + attente
        while time.monotonic() < fin:
            s = _lancer(["lxc-info", "-P", str(self.c.clones), "-n", self.nom, "-s", "-H"], 10)
            if s.returncode == 0 and s.stdout.strip() == "RUNNING":
                return
            time.sleep(0.5)
        raise ErreurBanc("demarrage_echec", "clone non RUNNING")

    def veth(self) -> str:
        r = _lancer(["lxc-info", "-P", str(self.c.clones), "-n", self.nom], 10)
        for ligne in r.stdout.splitlines():
            cle, _, val = ligne.partition(":")
            if cle.strip() == "Link" and MOTIF_VETH.fullmatch(val.strip()):
                return val.strip()
        raise ErreurBanc("veth_introuvable")

    def attacher(self, commande: list[str], invite: bool, **kw) -> subprocess.Popen:
        """Commande dans le clone (jamais sur l'hôte). invite=True : uid/gid 1000 de l'invité, sinon root du clone."""
        ids = ["-u", "1000", "-g", "1000"] if invite else []
        return subprocess.Popen(["lxc-attach", "-P", str(self.c.clones), "-n", self.nom, "--clear-env", *ids,
                                 "--", *commande], **kw)

    def arreter(self) -> None:
        ctl("arreter", self.nom, delai=40)

    def detruire(self) -> bool:
        return ctl("detruire", self.nom, delai=120).returncode == 0


def orphelins(chemins: Chemins) -> list[str]:
    if not chemins.clones.is_dir():
        return []
    return sorted(p.name for p in chemins.clones.iterdir() if MOTIF_NOM.fullmatch(p.name))
