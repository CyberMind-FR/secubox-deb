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
import threading
import time
from pathlib import Path

from sas_banc.diff import TEXTE_MAX, TEXTES_MAX

from .modeles import DUREE_PLAFOND

CTL = "/usr/sbin/secubox-devicelabctl"
MOTIF_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
MOTIF_NOM = re.compile(r"devlab-[0-9]{14}-[0-9a-f]{8}")
MOTIF_VETH = re.compile(r"veth[A-Za-z0-9]{1,11}")
# Durée de vie TOTALE d'une victime, depuis son premier démarrage. RuntimeMaxSec repart de zéro à chaque redémarrage de
# l'unité : il ne borne qu'une exécution, ce plafond borne la somme des exécutions.
DUREE_VIE_MAX = DUREE_PLAFOND
# Adresse de la victime sur br-devlab : figée par lxc.net.0.ipv4.address de lxc/commun.conf (root, vérifiée), une
# seule victime à la fois. Jamais une entrée de l'utilisateur.
ADRESSE_VICTIME = "10.102.0.2"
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
        self.debut: float | None = None  # time.monotonic() du PREMIER démarrage ; jamais remis à zéro
        # Un seul verrou pour TOUT verbe qui change l'état de la victime (fil principal et veilleur d'échéance) :
        # jamais de redémarrage en vol pendant une destruction. `detruit` : destruction confirmée, plus aucun verbe.
        self.verrou = threading.RLock()
        self.detruit = False

    def echu(self) -> bool:
        """Durée de vie totale atteinte (jamais vrai avant le premier démarrage)."""
        return self.debut is not None and self.restant() <= 0

    def _vivant(self) -> None:
        if self.detruit:
            raise ErreurDevicelab("clone_detruit")

    def restant(self) -> float:
        """Secondes de vie restantes (DUREE_VIE_MAX avant le premier démarrage)."""
        return DUREE_VIE_MAX if self.debut is None else DUREE_VIE_MAX - (time.monotonic() - self.debut)

    @property
    def adresse(self) -> str:
        """Adresse IPv4 de la victime sur br-devlab (cible du rejeu)."""
        return ADRESSE_VICTIME

    @property
    def delta(self) -> Path:
        return self.c.clones / self.nom / "overlay" / "delta"

    def creer(self, modele: str) -> None:
        if not MOTIF_MODELE.fullmatch(modele):
            raise ErreurDevicelab("modele_invalide")
        with self.verrou:
            self._vivant()
            r = ctl("creer", self.nom, modele, delai=120)
        if r.returncode != 0:
            raise ErreurDevicelab("clone_echec", r.stderr[-200:])

    def _attendre_running(self, attente: float) -> None:
        fin = time.monotonic() + attente
        while time.monotonic() < fin:
            s = ctl("etat", self.nom, delai=10)
            if s.returncode == 0 and s.stdout.strip() == "RUNNING":
                return
            time.sleep(0.5)
        raise ErreurDevicelab("demarrage_echec", "clone non RUNNING")

    def demarrer(self, attente: float = 30) -> None:
        with self.verrou:
            self._vivant()
            if self.echu():
                raise ErreurDevicelab("duree_max")
            if self.debut is None:
                self.debut = time.monotonic()
            r = ctl("demarrer", self.nom, delai=attente + 30)
        if r.returncode != 0:
            raise ErreurDevicelab("demarrage_echec", r.stderr[-200:])
        self._attendre_running(attente)

    def veth(self) -> str:
        v = ctl("veth", self.nom, delai=10).stdout.strip()
        if MOTIF_VETH.fullmatch(v):
            return v
        raise ErreurDevicelab("veth_introuvable")

    def arreter(self) -> None:
        with self.verrou:
            if not self.detruit:
                ctl("arreter", self.nom, delai=40)

    def redemarrer(self, attente: float = 30) -> None:
        """Un seul verbe `redemarrer` (le ctl l'audite) ; la couche haute (delta) est CONSERVÉE. Refusé, victime
        arrêtée, si la durée de vie totale (DUREE_VIE_MAX depuis le premier démarrage) est atteinte."""
        with self.verrou:  # vérification ET verbe sous le même verrou : pas de course avec la destruction
            self._vivant()
            if self.debut is None:
                raise ErreurDevicelab("non_demarre")
            if self.echu():
                self.arreter()
                raise ErreurDevicelab("duree_max")
            r = ctl("redemarrer", self.nom, delai=attente + 30)
        if r.returncode != 0:
            raise ErreurDevicelab("redemarrage_echec", r.stderr[-200:])
        self._attendre_running(attente)

    def couche_haute(self) -> tuple[list[dict], str | None]:
        """Fichiers de la couche haute (overlay/delta), relevés par le ctl (elle appartient au root du clone).
        Petits fichiers texte (contenu) dans self.textes_haute : [{"chemin", "contenu": bytes}]."""
        self.textes_haute = []
        with self.verrou:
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
        """Une tentative ; True une fois la destruction confirmée (jamais d'échec mis en cache)."""
        with self.verrou:
            if not self.detruit:
                self.detruit = ctl("detruire", self.nom, delai=120).returncode == 0
            return self.detruit


def orphelins(chemins: Chemins) -> list[str]:
    if not chemins.clones.is_dir():
        return []
    return sorted(p.name for p in chemins.clones.iterdir() if MOTIF_NOM.fullmatch(p.name))
