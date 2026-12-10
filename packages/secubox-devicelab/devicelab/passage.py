# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Orchestrateur d'un passage DeviceLab (#4637) : Generate → Attack → Observe → Destroy.

Une session du sas telnet est rejouée PAR LE RÉSEAU (br-devlab seulement) contre une victime LXC clonée d'un modèle.
Garanties portées ici (revues des tâches 3, 5 et 6) :
- échéance DURE : la victime est arrêtée et détruite à `clone.debut + DUREE_VIE_MAX` quoi qu'il arrive (redémarrages,
  exceptions, rejeu figé) par un veilleur ; la destruction est reprise (3 essais) dans un `finally` ;
- cible du rejeu = adresse de la victime sur br-devlab donnée par le Clone, jamais une entrée de l'utilisateur ;
- audit (verbes existants du ctl : devicelab_refus, devicelab_passage, devicelab_alerte) de chaque refus, de
  l'attaque, du passage, de l'échéance, de l'échec de la preuve d'isolement et des services qui ne lient pas.
Jamais de micrologiciel hors du LXC : tout passe par les verbes fixes de `sudo -n secubox-devicelabctl`.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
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
OBSERVATION_REDEMARRAGE = 10.0  # s de trace hôte après le redémarrage (services relancés, persistance exécutée)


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
    from .rapport import ecrire  # rapport figé : format, niveaux, compteurs, adresses masquées
    ecrire(dossier, rapport)


def _octets_sortis(rapport: dict, pcap_present: bool) -> int | None:
    """0 seulement si la capture du pont a tourné jusqu'au bout (démarrée, fichier présent, non tronquée) et que la
    preuve d'isolement n'a pas échoué : tout ce que la victime émet est alors vu au pont puis absorbé par le puits
    (forward en drop, ni masquerade ni snat). Sinon None (non mesuré) : jamais 0 sans preuve."""
    if (rapport.get("pcap") is True and pcap_present and not rapport.get("pcap_tronque")
            and rapport.get("erreur") != "preuve_isolement"):
        return 0
    return None


def _identifiants_defaut(session: Path, defauts: list[str]) -> bool | None:
    """True si la session rejouée porte une identification ACCEPTÉE par le leurre dont le couple fait partie de la
    liste par défaut du modèle. None sans source (pas de liste, session illisible, aucun identifiant consigné) ;
    False seulement si les deux sources existent et ne concordent pas."""
    if not defauts:
        return None
    try:
        brut = Path(session).read_bytes()[: rj.SESSION_MAX]
    except OSError:
        return None
    vus = set()
    for ligne in brut.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("type") == "login" and e.get("accepte") is True \
                and isinstance(e.get("utilisateur"), str) and isinstance(e.get("mot_de_passe"), str):
            vus.add(f"{e['utilisateur']}:{e['mot_de_passe']}")
    if not vus:
        return None
    return bool(vus & set(defauts))


_CONNECT = re.compile(r'\b(\d+)\s+connect\((\d+),.*?inet_addr\("([0-9.]+)"\)')
_LIRE = re.compile(r'\b(?:read|recv|recvfrom)\((\d+),.*\)\s*=\s*([1-9]\d*)\s*$')


def _ordre_attaque(trace: str | None, c2_groupes: list[dict]) -> bool | None:
    """True si la trace hôte montre : connexion à une destination C2 connue (exemples des groupes C2 du puits), données
    LUES sur cette socket, PUIS une nouvelle connexion sortante (effet de l'ordre). None dans tous les autres cas
    (jamais False : l'absence de trace n'est pas l'absence d'ordre)."""
    c2 = {str(x) for g in c2_groupes if isinstance(g, dict) for x in (g.get("exemples") or [])}
    if not trace or not c2:
        return None
    sockets: set[str] = set()
    recu = False
    for ligne in trace.splitlines():
        m = _CONNECT.search(ligne)
        if m:
            if recu and m[3] not in c2:
                return True
            if m[3] in c2:
                sockets.add(m[2])
            continue
        m = _LIRE.search(ligne)
        if m and m[1] in sockets:
            recu = True
    return None


def _pcap_ok(chemin: Path) -> bool:
    try:
        return chemin.stat().st_size >= 24  # au moins l'en-tête pcap
    except OSError:
        return False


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
    bloqué (rejeu figé). Les verbes passent par `clone.verrou` (partagé avec le fil principal) ; un échec de
    destruction n'est jamais mis en cache : le `finally` réessaie (_detruire_avec_reprises)."""

    def __init__(self, clone: Clone, ident: str, tueurs: list):
        self.clone, self.ident, self.tueurs = clone, ident, tueurs
        self.fin = threading.Event()
        self.echue = False
        self.fil = threading.Thread(target=self._veiller, daemon=True)

    def lancer(self) -> None:
        self.fil.start()

    def _veiller(self) -> None:
        while not self.fin.wait(VEILLE_PAS):
            if self.clone.echu():
                self.echue = True
                audit("devicelab_alerte", self.ident, "duree_max")
                for p in self.tueurs:
                    _tuer(p)
                with self.clone.verrou:
                    self.clone.arreter()
                    self.clone.detruire()
                return

    def verifier(self) -> None:
        if self.echue or self.clone.echu():
            self.echue = True
            raise ErreurDevicelab("duree_max")

    def arreter(self) -> None:
        self.fin.set()
        if self.fil.is_alive():
            self.fil.join(150)


DESTRUCTION_ESSAIS = 3
DESTRUCTION_PAUSE = 1.0  # s, doublée à chaque essai


def _detruire_avec_reprises(clone: Clone, ident: str) -> bool:
    for i in range(DESTRUCTION_ESSAIS):
        if clone.detruit:
            return True
        with clone.verrou:
            clone.arreter()
            if clone.detruire():
                return True
        if i + 1 < DESTRUCTION_ESSAIS:
            time.sleep(DESTRUCTION_PAUSE * 2 ** i)
    audit("devicelab_alerte", ident, "destruction_echouee")
    return False


_ACCES = re.compile(r"\b(?:open|openat|openat2|execve|execveat|creat)\(")


def _vu_dans_trace(texte: str, chemin: str) -> bool:
    """Chemin ouvert ou exécuté dans une trace strace hôte (argument entre guillemets)."""
    cite = '"' + chemin + '"'
    return any(cite in ligne and _ACCES.search(ligne) for ligne in texte.splitlines())


def _persistance(avant: list[dict], apres: list[dict], trace: str | None) -> list[dict]:
    """Fichiers CRÉÉS par l'attaque (absents du relevé d'avant), sur un chemin persistant, présents après le
    redémarrage. `persistance_prouvee` seulement si une trace d'après redémarrage existe (vrai si le fichier y est
    ouvert ou exécuté) ; sans trace : `survit` seul, jamais de preuve affirmée."""
    vus = {(f.get("chemin"), f.get("sha256")) for f in avant}
    out = []
    for f in apres:
        ch = str(f.get("chemin") or "")
        if not persistant(ch) or (f.get("chemin"), f.get("sha256")) in vus:
            continue
        e = dict(f, survit=True)
        if trace:
            e["persistance_prouvee"] = _vu_dans_trace(trace, ch)
        out.append(e)
    return out


def _tracer(clone: Clone, cible: Path, tueurs: list) -> tuple[subprocess.Popen, threading.Thread]:
    with clone.verrou:
        clone._vivant()
        t = ctl_flux("tracer", clone.nom, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    tueurs.append(t)
    d = threading.Thread(target=_drainer, args=(t.stderr, cible, MAX_STRACE), daemon=True)
    d.start()
    return t, d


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
        return _passer_verrouille(c, modele, info, duree, Path(session))
    finally:
        os.close(fd)


def _passer_verrouille(c: Chemins, modele: modeles.Modele, info: dict, duree: int, session: Path) -> Path:
    ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    dossier = c.passages / ident
    dossier.mkdir(parents=True, mode=0o750)
    clone = Clone(c, "devlab-" + ident)
    tueurs: list = []
    veille = _Veilleur(clone, ident, tueurs)
    rapport: dict = {"id": ident, "modele": modele.nom, "version": (modele.versions or [None])[0], "arch": modele.arch,
                     "debut": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duree": duree, "erreur": None,
                     "echeance": False, "services_lies": None, "services_lies_apres_redemarrage": None,
                     "redemarrage": False, "pcap": False, "scenario": None, "fichiers": [], "persistance": [], "persistance_statut": None,
                     "couche_haute_tronquee": None, "executions": [], "contacts_groupes": [], "c2_groupes": []}
    capture = False
    trace = trace2 = None
    try:
        _ecrire_atomique(c.passage_courant, ident + "\n", 0o644)
        clone.creer(modele.nom)
        avant, etat_avant = clone.couche_haute()  # relevé AVANT l'attaque (clone jamais démarré) : base de la persistance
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
        with clone.verrou:
            clone._vivant()
            capture = ctl("capture-debut", ident, clone.veth()).returncode == 0
        rapport["pcap"] = capture
        trace, drain = _tracer(clone, dossier / "strace-hote.txt", tueurs)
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
        trace2, drain2 = _tracer(clone, dossier / "strace-redemarrage.txt", tueurs)
        rapport["services_lies_apres_redemarrage"] = _attendre_services(clone, modele.services, veille)
        try:  # fenêtre d'observation d'après redémarrage, bornée par la vie restante
            trace2.wait(max(0.0, min(OBSERVATION_REDEMARRAGE, clone.restant())))
        except subprocess.TimeoutExpired:
            pass
        _tuer(trace2)
        drain2.join(10)
        clone.arreter()  # couche haute relevée clone arrêté
        haute, tronque = clone.couche_haute()
        rapport["fichiers"] = haute
        rapport["couche_haute_tronquee"] = tronque
        st2 = dossier / "strace-redemarrage.txt"
        texte2 = st2.read_text("utf-8", "replace") if st2.is_file() else ""
        # Relevé d'avant (ou d'après) en échec ou tronqué : rien ne peut être dit d'un fichier « créé par l'attaque ».
        defaut = ("avant_" + str(etat_avant)) if etat_avant else ("apres_" + str(tronque)) if tronque else None
        if defaut:
            rapport["persistance"] = []
            rapport["persistance_statut"] = "non_evaluable"
            rapport["persistance_raison"] = defaut[:64]
        else:
            rapport["persistance"] = _persistance(avant, haute, texte2 or None)
            rapport["fichiers_avant"] = [f.get("chemin") for f in avant if isinstance(f, dict)][:2000]  # base de niveaux.py
            rapport["persistance_statut"] = "evaluee"
    except ErreurDevicelab as e:
        rapport["erreur"] = e.raison
    except Exception as e:  # noqa: BLE001 — le clone est détruit quoi qu'il arrive
        rapport["erreur"] = "interne:" + type(e).__name__
    finally:
        veille.arreter()
        if capture:
            ctl("capture-fin", ident)
        _tuer(trace)
        _tuer(trace2)
        rapport["clone_detruit"] = _detruire_avec_reprises(clone, ident)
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
        try:
            rapport["octets_sortis"] = _octets_sortis(rapport, _pcap_ok(dossier / "flux.pcap"))
            rapport["identifiants_defaut"] = _identifiants_defaut(session, modele.identifiants)
            st = dossier / "strace-hote.txt"
            rapport["ordre_attaque"] = _ordre_attaque(st.read_text("utf-8", "replace") if st.is_file() else None,
                                                      rapport["c2_groupes"])
        except Exception as e:  # noqa: BLE001 — jamais d'excès : valeurs non mesurées
            rapport.update(octets_sortis=None, identifiants_defaut=None, ordre_attaque=None)
            rapport["synthese_erreur"] = type(e).__name__
        _ecrire_rapport(dossier, rapport)
        audit("devicelab_passage", ident, "erreur_" + rapport["erreur"].split(":")[0] if rapport["erreur"] else "fini")
    return dossier
