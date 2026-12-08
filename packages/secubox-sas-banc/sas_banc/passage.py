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
import platform
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .arch import detecter_arch
from .clone import Chemins, Clone, ErreurBanc, ctl, orphelins
from .diff import couche_haute, tmpfs_depuis_tar

DUREE_MIN, DUREE_MAX, DUREE_DEFAUT = 60, 120, 90
MAX_ECHANTILLON = 32 << 20
MAX_STRACE = 16 << 20
MAX_TAR = 80 << 20
DELAI_RELEVE = 30
ECHELLE = 1.0  # tests seulement : raccourcit l'échéance sans changer les bornes
DANS_CLONE = "/tmp/banc/x"
_HOTE_QEMU = {"aarch64": "aarch64", "arm64": "aarch64", "x86_64": "x86_64", "amd64": "x86_64", "armv7l": "arm"}


def verifier_duree(duree: int) -> int:
    if isinstance(duree, bool) or not isinstance(duree, int) or not DUREE_MIN <= duree <= DUREE_MAX:
        raise ValueError(f"durée hors bornes {DUREE_MIN}-{DUREE_MAX} s")
    return duree


def audit(evenement: str, ident: str, raison: str) -> None:
    """Audit root append-only par le ctl ; un échec d'audit n'arrête pas le nettoyage."""
    ctl("audit", evenement, ident or "-", raison, delai=15)


def nettoyer(c: Chemins) -> list[str]:
    """Restes d'un passage interrompu : captures tcpdump, clones orphelins, temporaires du puits tué, identifiant."""
    ctl("captures-orphelines", delai=30)
    vus = orphelins(c)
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


def commande_invite(arch: str) -> list[str]:
    if arch != "sh":
        return [f"/usr/bin/qemu-{arch}-static", "-strace", DANS_CLONE]
    hote = _HOTE_QEMU.get(platform.machine())
    if hote:
        return [f"/usr/bin/qemu-{hote}-static", "-strace", "/bin/busybox", "sh", DANS_CLONE]
    return ["/bin/busybox", "sh", DANS_CLONE]


def _copier(clone: Clone, octets: bytes) -> None:
    script = ("umask 077 && /bin/busybox mkdir /tmp/banc && /bin/busybox cat > /tmp/banc/x"
              " && /bin/busybox chmod 0555 /tmp/banc/x /tmp/banc")
    p = clone.attacher(["/bin/busybox", "sh", "-c", script], invite=False, stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        p.communicate(octets, timeout=60)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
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


def _executer(clone: Clone, arch: str, duree: int, dossier: Path) -> dict:
    etat = {"octets": 0, "tronque": False}
    p = clone.attacher(commande_invite(arch), invite=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    t = threading.Thread(target=_drainer_borne, args=(p.stderr, dossier / "strace.txt", MAX_STRACE, etat),
                         daemon=True)
    t.start()
    echeance = False
    try:
        code = p.wait(timeout=duree * ECHELLE)
    except subprocess.TimeoutExpired:
        echeance = True
        p.kill()
        code = p.wait()
    _tuer_invite(clone)
    t.join(10)
    return {"echeance": echeance, "code_sortie": None if echeance else code, "strace": etat}


def _tuer_invite(clone: Clone) -> None:
    """kill -9 -1 sous l'uid de l'invité : tous ses processus (forks compris), avant le relevé."""
    try:
        k = clone.attacher(["/bin/busybox", "kill", "-9", "-1"], invite=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


def _relever_tmpfs(clone: Clone) -> list[dict]:
    p = clone.attacher(["/bin/busybox", "tar", "-cf", "-", "-C", "/tmp", "."], invite=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    minuteur = threading.Timer(DELAI_RELEVE, p.kill)
    minuteur.start()
    try:
        return tmpfs_depuis_tar(_Borne(p.stdout, MAX_TAR), exclure=frozenset({"/tmp/banc", DANS_CLONE}))
    finally:
        minuteur.cancel()
        p.kill()
        p.wait()


def passer(echantillon: Path, duree: int = DUREE_DEFAUT, chemins: Chemins | None = None) -> Path:
    """Passe un échantillon ; renvoie le répertoire du passage (rapport.json dedans)."""
    c = chemins or Chemins()
    verifier_duree(duree)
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
        nettoyer(c)
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("banc_refus", "-", "preuve_isolement")
            raise ErreurBanc("preuve_isolement")
        return _passer_verrouille(c, octets, arch, duree)
    finally:
        os.close(fd)


def _passer_verrouille(c: Chemins, octets: bytes, arch: str, duree: int) -> Path:
    ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    dossier = c.passages / ident
    (dossier / "charges").mkdir(parents=True, mode=0o750)
    clone = Clone(c, "banc-" + ident)
    rapport: dict = {"id": ident, "arch": arch, "sha256": hashlib.sha256(octets).hexdigest(), "taille": len(octets),
                     "duree": duree, "debut": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "echeance": False,
                     "code_sortie": None, "strace": None, "pcap": False, "fichiers": [], "couche_haute_tronquee": None,
                     "erreur": None}
    capture = False
    try:
        _ecrire_atomique(c.passage_courant, ident + "\n")
        clone.creer()
        # Revue finale #4574 : la preuve est refaite JUSTE AVANT le démarrage (table nft rechargée, pont ou puits tombés
        # pendant la création du clone) ; refus ⇒ clone jamais démarré, détruit par le finally.
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("banc_refus", ident, "preuve_isolement")
            raise ErreurBanc("preuve_isolement")
        clone.demarrer()
        _copier(clone, octets)
        capture = ctl("capture-debut", ident, clone.veth()).returncode == 0
        rapport["pcap"] = capture
        rapport.update(_executer(clone, arch, duree, dossier))
        haute, tronque = couche_haute(clone.delta)
        rapport["fichiers"] = _relever_tmpfs(clone) + haute
        rapport["couche_haute_tronquee"] = tronque
    except ErreurBanc as e:
        rapport["erreur"] = e.raison
    except Exception as e:  # noqa: BLE001 — le clone est détruit quoi qu'il arrive
        rapport["erreur"] = "interne:" + type(e).__name__
    finally:
        if capture:
            ctl("capture-fin", ident)
        clone.arreter()
        rapport["clone_detruit"] = clone.detruire()
        try:
            c.passage_courant.unlink()
        except FileNotFoundError:
            pass
        rapport["fin"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", 0o640)
        audit("banc_passage", ident, "erreur_" + rapport["erreur"].split(":")[0] if rapport["erreur"] else "fini")
    return dossier


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbx-banc-passer", description="Passe UN échantillon dans un clone éphémère.")
    ap.add_argument("echantillon", type=Path)
    ap.add_argument("--duree", type=int, default=DUREE_DEFAUT)
    a = ap.parse_args(argv)

    def _terme(signum, _frame):  # SIGTERM/SIGHUP : lever pour passer par le finally (clone détruit, id effacé)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _terme)
    signal.signal(signal.SIGHUP, _terme)
    try:
        dossier = passer(a.echantillon, a.duree)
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
