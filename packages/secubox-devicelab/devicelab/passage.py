# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Orchestrateur d'un passage DeviceLab (#4637) : Generate → Attack → Observe → Destroy.

Une session du sas telnet est rejouée PAR LE RÉSEAU (br-devlab seulement) contre une victime LXC clonée d'un modèle.
Garanties portées ici (revues des tâches 3, 5 et 6) :
- échéance DURE : la victime est arrêtée et détruite à `clone.debut + DUREE_VIE_MAX` quoi qu'il arrive (redémarrages,
  exceptions, rejeu figé) par un veilleur ; la destruction est aussi faite dans un `finally` ;
- cible du rejeu = adresse de la victime sur br-devlab donnée par le Clone, jamais une entrée de l'utilisateur ;
- audit (verbes existants du ctl : devicelab_refus, devicelab_passage, devicelab_alerte) de chaque refus, de
  l'attaque, du passage, de l'échéance, de l'échec de la preuve d'isolement et des services qui ne lient pas.
Jamais de micrologiciel hors du LXC : tout passe par les verbes fixes de `sudo -n secubox-devicelabctl`.
"""
from __future__ import annotations

import fcntl
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path

from sas_banc import rejeu as rj
from sas_banc import traces
from sas_banc.contacts import analyser_pcap, lire_c2_groupes
from sas_banc.diff import persistant

from . import modeles, rejeu_reseau
from .clone import Chemins, Clone, ErreurDevicelab, ctl, ctl_flux, orphelins

__all__ = ["ErreurDevicelab", "passer", "nettoyer", "audit", "MODELES"]

MODELES = Path("/etc/secubox/devicelab/modeles.d")
# Décor du sas telnet (clé de sas_banc.rejeu.UNAME_DECOR) → arch d'un modèle. Un décor absent = arch_incompatible.
ARCH_DECOR = {"arm5": "arm", "arm6": "arm", "arm7": "arm", "armv7": "arm", "aarch64": "aarch64",
              "mips": "mips", "mipsel": "mipsel"}
PORT_TELNET = 23
ATTENTE_SERVICES = 60.0   # s, bornée aussi par la vie restante du clone
SONDE_DELAI = 1.0         # s par tentative de connexion
VEILLE_PAS = 0.2          # s entre deux contrôles de l'échéance
MAX_STRACE = 16 << 20


def audit(evenement: str, ident: str, raison: str) -> None:
    """Audit root append-only par le ctl (evenement ∈ devicelab_refus|devicelab_passage|devicelab_alerte)."""
    ctl("audit", evenement, ident or "-", raison, delai=15)


def nettoyer(c: Chemins) -> list[str]:
    """Restes d'un passage interrompu : clones orphelins arrêtés et détruits, identifiant courant effacé."""
    vus = orphelins(c)
    for nom in vus:
        cl = Clone(c, nom)
        cl.arreter()
        cl.detruire()
    try:
        c.passage_courant.unlink()
    except FileNotFoundError:
        pass
    return vus


def _ecrire_atomique(chemin: Path, texte: str, mode: int = 0o640) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(texte)
    os.replace(tmp, chemin)


def _ecrire_rapport(dossier: Path, rapport: dict) -> None:
    try:  # tâche 9 : rapport figé (format, niveaux) ; d'ici là, JSON atomique
        from .rapport import ecrire
    except ImportError:
        _ecrire_atomique(dossier / "rapport.json", json.dumps(rapport, ensure_ascii=False, indent=1) + "\n")
    else:
        ecrire(dossier, rapport)


def _port_ouvert(adresse: str, port: int) -> bool:
    try:
        with socket.create_connection((adresse, port), timeout=SONDE_DELAI):
            return True
    except OSError:
        return False


def _attendre_services(clone: Clone, ports: list[int], veille: "_Veilleur") -> bool:
    fin = time.monotonic() + min(ATTENTE_SERVICES, max(0.0, clone.restant()))
    reste = list(ports)
    while True:
        veille.verifier()
        reste = [p for p in reste if not _port_ouvert(clone.adresse, p)]
        if not reste:
            return True
        if time.monotonic() >= fin:
            return False
        time.sleep(0.5)


class _Veilleur:
    """Échéance dure : à `clone.debut + DUREE_VIE_MAX`, arrête et détruit la victime, même si le fil principal est
    bloqué (rejeu figé). La destruction n'est faite qu'UNE fois (verrou), par le veilleur ou par le finally."""

    def __init__(self, clone: Clone, ident: str, tueurs: list):
        self.clone, self.ident, self.tueurs = clone, ident, tueurs
        self.verrou = threading.Lock()
        self.fin = threading.Event()
        self.echue = False
        self.detruit: bool | None = None
        self.fil = threading.Thread(target=self._veiller, daemon=True)

    def lancer(self) -> None:
        self.fil.start()

    def _veiller(self) -> None:
        while not self.fin.wait(VEILLE_PAS):
            if self.clone.debut is not None and self.clone.restant() <= 0:
                self.echue = True
                audit("devicelab_alerte", self.ident, "duree_max")
                for p in self.tueurs:
                    _tuer(p)
                self.abattre()
                return

    def verifier(self) -> None:
        if self.echue or (self.clone.debut is not None and self.clone.restant() <= 0):
            self.echue = True
            raise ErreurDevicelab("duree_max")

    def abattre(self) -> bool:
        with self.verrou:
            if self.detruit is None:
                self.clone.arreter()
                self.detruit = self.clone.detruire()
            return self.detruit

    def arreter(self) -> None:
        self.fin.set()


def _tuer(p: subprocess.Popen | None) -> None:
    if p is None or p.poll() is not None:
        return
    try:
        p.terminate()
        p.wait(5)
    except (OSError, subprocess.TimeoutExpired):
        try:
            p.kill()
        except OSError:
            pass


def _drainer(source, cible: Path, limite: int) -> None:
    with open(cible, "wb") as f:
        total = 0
        for bloc in iter(lambda: source.read(65536), b""):
            if total < limite:
                f.write(bloc[: limite - total])
            total += len(bloc)


def _verifier_duree(duree, modele: modeles.Modele) -> int:
    d = modele.duree if duree is None else duree
    if isinstance(d, bool) or not isinstance(d, int) or not 1 <= d <= modeles.DUREE_PLAFOND:
        audit("devicelab_refus", "-", "duree_invalide")
        raise ErreurDevicelab("duree_invalide")
    return d


def passer(modele_nom: str, session: Path, duree: int | None = None, chemins: Chemins | None = None,
           repertoire_modeles: Path | None = None) -> Path:
    """Rejoue `session` contre une victime du modèle `modele_nom` ; renvoie le dossier du passage."""
    c = chemins or Chemins()
    tous = modeles.charger(repertoire_modeles or MODELES)
    modele = tous.get(modele_nom)
    if modele is None:
        audit("devicelab_refus", "-", "modele_inconnu")
        raise ErreurDevicelab("modele_inconnu")
    duree = _verifier_duree(duree, modele)
    try:
        info = rj.lire_session(Path(session))
    except (OSError, ValueError):
        audit("devicelab_refus", "-", "session_invalide")
        raise ErreurDevicelab("session_invalide") from None
    decor = info.get("decor")
    if not isinstance(decor, str) or ARCH_DECOR.get(decor) != modele.arch:
        audit("devicelab_refus", "-", "arch_incompatible")  # avant tout clone
        raise ErreurDevicelab("arch_incompatible")
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ErreurDevicelab("passage_en_cours") from None
        nettoyer(c)
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("devicelab_refus", "-", "preuve_isolement")
            raise ErreurDevicelab("preuve_isolement")
        return _passer_verrouille(c, modele, info, duree)
    finally:
        os.close(fd)


def _passer_verrouille(c: Chemins, modele: modeles.Modele, info: dict, duree: int) -> Path:
    ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    dossier = c.passages / ident
    dossier.mkdir(parents=True, mode=0o750)
    clone = Clone(c, "devlab-" + ident)
    tueurs: list = []
    veille = _Veilleur(clone, ident, tueurs)
    rapport: dict = {"id": ident, "modele": modele.nom, "version": (modele.versions or [None])[0], "arch": modele.arch,
                     "debut": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duree": duree, "erreur": None,
                     "echeance": False, "services_lies": None, "services_lies_apres_redemarrage": None,
                     "redemarrage": False, "pcap": False, "scenario": None, "fichiers": [], "persistance": [],
                     "couche_haute_tronquee": None, "executions": [], "contacts_groupes": [], "c2_groupes": []}
    capture = False
    trace = None
    try:
        _ecrire_atomique(c.passage_courant, ident + "\n", 0o644)
        clone.creer(modele.nom)
        # Preuve refaite JUSTE AVANT le démarrage (table nft rechargée, pont ou puits tombés pendant la création).
        if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
            audit("devicelab_refus", ident, "preuve_isolement")
            raise ErreurDevicelab("preuve_isolement")
        veille.lancer()  # surveille dès le démarrage : clone.debut est posé avant l'appel au ctl
        clone.demarrer()
        veille.verifier()
        rapport["services_lies"] = _attendre_services(clone, modele.services, veille)
        if not rapport["services_lies"]:
            audit("devicelab_alerte", ident, "services_non_lies")
        capture = ctl("capture-debut", ident, clone.veth()).returncode == 0
        rapport["pcap"] = capture
        trace = ctl_flux("tracer", clone.nom, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE)
        tueurs.append(trace)
        drain = threading.Thread(target=_drainer, args=(trace.stderr, dossier / "strace-hote.txt", MAX_STRACE),
                                 daemon=True)
        drain.start()
        veille.verifier()
        port = PORT_TELNET if PORT_TELNET in modele.services else modele.services[0]
        audit("devicelab_passage", ident, "attaque")
        repere = (time.time(), rejeu_reseau._uptime())
        # Cible = adresse du clone sur br-devlab (jamais une entrée) ; budget borné par la vie restante.
        rapport["scenario"] = rejeu_reseau.rejouer((clone.adresse, port), info,
                                                   max(1, min(duree, int(clone.restant()))), repere)
        veille.verifier()
        if capture:  # close AVANT l'arrêt : le veth disparaît avec le clone
            ctl("capture-fin", ident)
            capture = False
        _tuer(trace)
        drain.join(10)
        clone.redemarrer()  # redémarrage simulé : la couche haute est conservée ; refus duree_max à l'échéance
        rapport["redemarrage"] = True
        rapport["services_lies_apres_redemarrage"] = _attendre_services(clone, modele.services, veille)
        clone.arreter()  # couche haute relevée clone arrêté
        haute, tronque = clone.couche_haute()
        rapport["fichiers"] = haute
        rapport["couche_haute_tronquee"] = tronque
        # Persistance : relevée APRÈS le redémarrage ; prouvée seulement si ce redémarrage a eu lieu.
        rapport["persistance"] = [dict(f, persistance_prouvee=rapport["redemarrage"]) for f in haute
                                  if persistant(str(f.get("chemin") or ""))]
    except ErreurDevicelab as e:
        rapport["erreur"] = e.raison
    except Exception as e:  # noqa: BLE001 — le clone est détruit quoi qu'il arrive
        rapport["erreur"] = "interne:" + type(e).__name__
    finally:
        veille.arreter()
        if capture:
            ctl("capture-fin", ident)
        _tuer(trace)
        rapport["clone_detruit"] = veille.abattre()
        rapport["echeance"] = veille.echue
        try:
            c.passage_courant.unlink()
        except FileNotFoundError:
            pass
        rapport["fin"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            rapport.update(analyser_pcap(dossier / "flux.pcap"))
            rapport["c2_groupes"], _ = lire_c2_groupes(dossier)
            st = dossier / "strace-hote.txt"
            if st.is_file():
                texte = st.read_text("utf-8", "replace")
                rapport["executions"] = [s for s in traces.sections("", {}, hote=texte) if s["genre"] != "echantillon"]
        except Exception as e:  # noqa: BLE001 — la synthèse ne doit jamais empêcher le rapport
            rapport["synthese_erreur"] = type(e).__name__
        _ecrire_rapport(dossier, rapport)
        audit("devicelab_passage", ident, "erreur_" + rapport["erreur"].split(":")[0] if rapport["erreur"] else "fini")
    return dossier
