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

import base64
import binascii
import json
import os
import re
import subprocess
import time
import tomllib
from pathlib import Path

from .diff import TEXTE_MAX, TEXTES_MAX

MODELE = "sas-banc-modele"
CONF = Path(os.environ.get("SBX_SAS_BANC_CONF", "/etc/secubox/sas-banc.toml"))
# Compte d'exécution de l'échantillon dans le clone (#4574, décision du propriétaire du 08/12) : « invite » (uid 1000,
# défaut) ou « racine » (root DU CLONE, uid 1325000 de l'hôte, sans capacité : lxc.cap.keep = none, no_new_privs),
# pour observer une persistance réservée à root. L'isolement réseau ne dépend pas du compte (puits, nft de l'hôte).
COMPTES = ("invite", "racine")


def verifier_compte(compte: str) -> str:
    if compte not in COMPTES:
        raise ErreurBanc("compte_invalide")
    return compte


# /tmp/banc/<fichier> du clone : échantillon, copies déposées rejouées (0.9.2), seconde charge annoncée (s1, #4657)
FICHIERS = ("x", "r1", "r2", "s1")


def verifier_fichier(fichier: str) -> str:
    if fichier not in FICHIERS:
        raise ErreurBanc("fichier_invalide")
    return fichier


def lire_compte(chemin: Path | None = None) -> str:
    """[execution] compte de sas-banc.toml ; absent, illisible ou invalide : « invite » (le défaut le plus sûr)."""
    try:
        e = tomllib.loads(Path(chemin or CONF).read_text(encoding="utf-8")).get("execution")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return "invite"
    c = e.get("compte") if isinstance(e, dict) else None
    return c if c in COMPTES else "invite"
# Simulateur de C2 du puits (#4634) : réponse minimale aux flux de commande ; relais par Tor (niveau 2) coupé par défaut.
REPONSES_C2 = ("rien", "echo", "ligne")
RELAIS_DUREE_MAX = 600
RELAIS_OCTETS_MAX = 1 << 20
MODES_RELAIS = ("fixe", "passage", "transparent")  # #4671 ; #4675 : transparent = C2 établi par le robot, 1er passage
RELAIS_PASSAGE_MAX = 4  # #4671 : destinations au plus par passage (= RelaisPassageMax du puits)
_DEST = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})")
_SOCKS = re.compile(r"(127\.0\.0\.1):([0-9]{1,5})")  # boucle locale seulement (IPAddressDeny du puits)
SOCKS_DEFAUT = "127.0.0.1:9058"  # SocksPort dédié du banc (/usr/share/secubox-sas-banc/tor-sas-banc.conf)


def lire_c2(chemin: Path | None = None) -> dict:
    """[c2] de sas-banc.toml → réglage écrit dans <run>/c2.json pour le puits. Absent ou invalide : réponse « rien »,
    relais coupé. Relais actif seulement si [c2.relais_tor] actif = true ET (destination ip:port, ou mode = "passage")
    ET socks valides ;
    jamais de repli en clair (le puits ne sort que par le SOCKS de Tor)."""
    out: dict = {"reponse": "rien"}
    try:
        d = tomllib.loads(Path(chemin or CONF).read_text(encoding="utf-8")).get("c2")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return out
    if not isinstance(d, dict):
        return out
    if d.get("reponse") in REPONSES_C2:
        out["reponse"] = d["reponse"]
    if isinstance(d.get("adaptateurs"), bool):  # SBX C2 Catcher (#4661) : actifs par défaut, false les coupe
        out["adaptateurs"] = d["adaptateurs"]
    t = d.get("relais_tor")
    if isinstance(t, dict) and t.get("actif") is True:
        # #4671 : mode « passage » = destinations propres à chaque passage (C2 déjà identifiés pour cet échantillon,
        # remplies par l'orchestrateur) ; #4675 : « transparent » = aucune destination d'avance, la cible est celle que
        # le robot établit réellement (décidée par le puits) ; « fixe » (défaut, rétrocompatible) = destination unique.
        mode = t.get("mode", "fixe")
        dest, socks = str(t.get("destination") or ""), str(t.get("socks") or SOCKS_DEFAUT)
        md, ms = _DEST.fullmatch(dest), _SOCKS.fullmatch(socks)
        dest_ok = mode in ("passage", "transparent") or (md and 0 < int(md.group(2)) < 65536)
        if mode in MODES_RELAIS and dest_ok and ms and 0 < int(ms.group(2)) < 65536:
            def borne(cle, defaut, maxi):
                v = t.get(cle, defaut)
                return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v <= maxi else defaut
            out["relais"] = {"actif": True, "mode": mode, "destination": dest if mode == "fixe" else "",
                             "socks": socks,
                             "duree_max": borne("duree_max", 120, RELAIS_DUREE_MAX),
                             "octets_max": borne("octets_max", 256 << 10, RELAIS_OCTETS_MAX)}
        else:
            out["relais_refus"] = "reglage_invalide"
    return out


CTL = "/usr/sbin/secubox-sas-bancctl"
MOTIF_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
MOTIF_NOM = re.compile(r"banc-[0-9]{14}-[0-9a-f]{8}")
MOTIF_VETH = re.compile(r"veth[A-Za-z0-9]{1,11}")


MOTIF_CHARGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")  # nom annoncé d'une seconde charge (#4657)
RE_ARG = re.compile(r"[A-Za-z0-9_.-]{1,32}")  # argument d'une relance (0.11.3), un seul mot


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

    def deposer(self, fichier: str = "x", **kw) -> subprocess.Popen:
        """Échantillon lu sur l'entrée standard, écrit en /tmp/banc/<fichier> du clone (0555), par le root DU CLONE ;
        fichier = x (échantillon) ou r1|r2 (copie déposée par la charge, rejouée, 0.9.2)."""
        extra = [] if verifier_fichier(fichier) == "x" else [fichier]  # x implicite : argv inchangé
        return ctl_flux("deposer", self.nom, *extra, **kw)

    def executer(self, arch: str, compte: str = "invite", **kw) -> subprocess.Popen:
        """Échantillon sous qemu-<arch>-static -strace, sous le compte choisi (invite = uid 1000, racine = root DU
        CLONE, #4574 0.9.0) ; strace sur la sortie d'erreur. Compte TOUJOURS passé explicitement au ctl."""
        fichier = verifier_fichier(kw.pop("fichier", "x"))
        arg = kw.pop("arg", None)
        extra = [] if fichier == "x" else [fichier]
        if arg is not None:
            if fichier == "x" or not RE_ARG.fullmatch(arg):
                raise ErreurBanc("argument_invalide")
            extra.append(arg)
        return ctl_flux("executer", self.nom, arch, verifier_compte(compte), *extra, **kw)

    def tuer(self, compte: str = "invite", **kw) -> subprocess.Popen:
        """kill -9 -1 sous le compte de l'exécution : tous ses processus (l'init, uid 1000 et pid 1, survit)."""
        return ctl_flux("tuer", self.nom, verifier_compte(compte), **kw)

    def relever(self, compte: str = "invite", **kw) -> subprocess.Popen:
        """Archive tar du tmpfs /tmp du clone sur la sortie standard, sous le compte de l'exécution (racine : les
        fichiers 0600 du root du clone restent lisibles)."""
        return ctl_flux("relever", self.nom, verifier_compte(compte), **kw)

    def processus(self) -> tuple[list[dict] | None, list[int]]:
        """Processus du clone vus de l'hôte et ports TCP en écoute (#4657, verbe en lecture seule). (None, []) si le
        relevé est illisible ; ports hors 1-65535 écartés."""
        r = ctl("processus", self.nom, delai=20)
        try:
            d = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            d = None
        if not isinstance(d, dict) or not isinstance(d.get("processus"), list):
            return None, []
        procs = [x for x in d["processus"] if isinstance(x, dict)]
        ports = d.get("ecoute_tcp") if isinstance(d.get("ecoute_tcp"), list) else []
        return procs, [x for x in ports if type(x) is int and 0 < x < 65536]

    def tirer(self, port: int, fichier: str, **kw) -> subprocess.Popen:
        """Seconde charge demandée DANS le clone, à sa propre adresse (#4657) ; corps HTTP sur la sortie standard."""
        if type(port) is not int or not 0 < port < 65536 or not MOTIF_CHARGE.fullmatch(fichier) or ".." in fichier:
            raise ErreurBanc("seconde_invalide")
        return ctl_flux("tirer", self.nom, str(port), fichier, **kw)

    def couche_haute(self) -> tuple[list[dict], str | None]:
        """Fichiers de la couche haute (overlay/delta), relevés par le ctl (elle appartient au root du clone).
        Petits fichiers texte (contenu) dans self.textes_haute : [{"chemin", "contenu": bytes}]."""
        self.textes_haute: list[dict] = []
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

    def arreter(self) -> None:
        ctl("arreter", self.nom, delai=40)

    def detruire(self) -> bool:
        return ctl("detruire", self.nom, delai=120).returncode == 0


def orphelins(chemins: Chemins) -> list[str]:
    if not chemins.clones.is_dir():
        return []
    return sorted(p.name for p in chemins.clones.iterdir() if MOTIF_NOM.fullmatch(p.name))
