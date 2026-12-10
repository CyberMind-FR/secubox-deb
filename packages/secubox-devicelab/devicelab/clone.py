# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Clones éphémères de DeviceLab (#4637) : création SANS démarrage, démarrage par l'unité vérifiée, destruction.

Même forme que `sas_banc.clone` (#4574) : jamais `lxc-copy -e` (il démarrerait le clone sans la garde root
`secubox-devicelab-verifie`). Le clone est un instantané overlay du modèle, démarré par
`secubox-devicelab@<nom>.service`. Le noyau de gk6 interdit les espaces utilisateur aux comptes de service : toute
opération sur un clone passe par un verbe FIXE de `sudo -n secubox-devicelabctl` (sudoers étroit, commande construite
par le ctl). Le clone reste NON PRIVILÉGIÉ par son `lxc.idmap` (root du clone = uid 1327000 de l'hôte).
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
import time
from pathlib import Path

from sas_banc.diff import TEXTE_MAX, TEXTES_MAX

CTL = "/usr/sbin/secubox-devicelabctl"
MOTIF_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
MOTIF_NOM = re.compile(r"devlab-[0-9]{14}-[0-9a-f]{8}")
MOTIF_VETH = re.compile(r"veth[A-Za-z0-9]{1,11}")
MOTIF_MODELE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")  # même motif que modele_ok du ctl


class ErreurDevicelab(RuntimeError):
    """Échec d'une étape de DeviceLab ; `raison` est un code court (audit)."""

    def __init__(self, raison: str, detail: str = ""):
        super().__init__(f"{raison} {detail}".strip())
        self.raison = raison


class Chemins:
    """Chemins de DeviceLab ; `racine` les préfixe (tests : aucun accès système réel)."""

    def __init__(self, racine: Path | None = None):
        r = Path(racine) if racine else Path("/")
        self.racine = r
        self.lxcpath = r / "data/lxc"
        self.clones = r / "data/lxc/devicelab-clones"
        self.run = r / "run/secubox-devicelab"
        self.passages = r / "var/lib/secubox-devicelab/passages"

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
    """Verbe root fixe de secubox-devicelabctl (sudoers étroit ; arguments revalidés par le ctl)."""
    return _lancer(["sudo", "-n", CTL, verbe, *args], delai)


def ctl_flux(verbe: str, *args: str, **kw) -> subprocess.Popen:
    """Verbe root fixe dont l'entrée ou la sortie est un flux (trace, relevé)."""
    return subprocess.Popen(["sudo", "-n", CTL, verbe, *args], **kw)


class Clone:
    def __init__(self, chemins: Chemins, nom: str):
        if not MOTIF_NOM.fullmatch(nom):
            raise ErreurDevicelab("nom_invalide")
        self.c = chemins
        self.nom = nom
        self.textes_haute: list[dict] = []

    @property
    def delta(self) -> Path:
        return self.c.clones / self.nom / "overlay" / "delta"

    def creer(self, modele: str) -> None:
        if not MOTIF_MODELE.fullmatch(modele):
            raise ErreurDevicelab("modele_invalide")
        r = ctl("creer", self.nom, modele, delai=120)
        if r.returncode != 0:
            raise ErreurDevicelab("clone_echec", r.stderr[-200:])

    def demarrer(self, attente: float = 30) -> None:
        r = ctl("demarrer", self.nom, delai=attente + 30)
        if r.returncode != 0:
            raise ErreurDevicelab("demarrage_echec", r.stderr[-200:])
        fin = time.monotonic() + attente
        while time.monotonic() < fin:
            s = ctl("etat", self.nom, delai=10)
            if s.returncode == 0 and s.stdout.strip() == "RUNNING":
                return
            time.sleep(0.5)
        raise ErreurDevicelab("demarrage_echec", "clone non RUNNING")

    def veth(self) -> str:
        v = ctl("veth", self.nom, delai=10).stdout.strip()
        if MOTIF_VETH.fullmatch(v):
            return v
        raise ErreurDevicelab("veth_introuvable")

    def arreter(self) -> None:
        ctl("arreter", self.nom, delai=40)

    def redemarrer(self, attente: float = 30) -> None:
        """Arrêt puis démarrage : la couche haute (delta) est CONSERVÉE, la persistance reste observable."""
        self.arreter()
        self.demarrer(attente)

    def couche_haute(self) -> tuple[list[dict], str | None]:
        """Fichiers de la couche haute (overlay/delta), relevés par le ctl (elle appartient au root du clone).
        Petits fichiers texte (contenu) dans self.textes_haute : [{"chemin", "contenu": bytes}]."""
        self.textes_haute = []
        r = ctl("couche-haute", self.nom, delai=90)
        try:
            d = json.loads(r.stdout) if r.returncode == 0 else None
            fichiers, tronquee = list(d["fichiers"]), d["tronquee"]
        except (ValueError, TypeError, KeyError):
            return [], "releve_echec"
        for t in (d.get("textes") or [])[:TEXTES_MAX]:
            try:
                b = base64.b64decode(t["contenu_b64"], validate=True)
            except (ValueError, TypeError, KeyError, binascii.Error):
                continue
            if len(b) <= TEXTE_MAX and isinstance(t.get("chemin"), str):
                self.textes_haute.append({"chemin": t["chemin"][:512], "contenu": b})
        return fichiers, tronquee

    def detruire(self) -> bool:
        return ctl("detruire", self.nom, delai=120).returncode == 0


def orphelins(chemins: Chemins) -> list[str]:
    if not chemins.clones.is_dir():
        return []
    return sorted(p.name for p in chemins.clones.iterdir() if MOTIF_NOM.fullmatch(p.name))
