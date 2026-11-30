# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Moteur d'affichage en couches des 3 LED RGB MOCHAbin (IS31FL3199, ref #3290).

Grammaire du propriétaire (2026-10-30) :
  formes  : par_led (une mesure par LED), jauge (niveau = nombre de LEDs allumées),
            mono / double / triple (une mesure portée par 1, 2 ou 3 LEDs),
            etale (séquence déphasée sur les trois LEDs), rotatif (une LED qui défile) ;
            plusieurs couches mono consécutives tournent par fenêtre de trois.
  rythmes : fixe, respiration (rampe logicielle à 3 paliers), pulsation (fréquence
            proportionnelle au niveau), eclats (N éclats = niveau).
  couches : liste ordonnée dans /etc/secubox/leds.toml, chacune précédée d'un repère
            (N éclats blancs sur la LED 2, N = rang de la couche, au plus 3).

Contraintes I²C (blocages mv64xxx de mai 2026) : images calculées en mémoire, un
canal n'est écrit que si sa valeur change, débit borné par un seau à jetons
(défaut 20 écritures/s tous canaux confondus). Le pilote leds-is31fl319x n'expose
pas les rampes matérielles de la puce (ni pattern ni blink_set) : la respiration
est logicielle, à faible résolution. Source absente ou périmée = « inconnu »
(gris-bleu faible fixe), jamais vert. Lecture seule, locale, sans réseau ni secret.
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import os
import pwd
import signal
import stat
import sys
import time
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None

log = logging.getLogger("secubox-led")

CONFIG = Path("/etc/secubox/leds.toml")
BASE_LEDS = "/sys/class/leds"
COULEURS = ("red", "green", "blue")
NB_LEDS = 3
OFF = (0, 0, 0)

FORMES = ("par_led", "jauge", "mono", "double", "triple", "etale", "rotatif")
RYTHMES = ("fixe", "respiration", "pulsation", "eclats")

# Palette validée par le propriétaire sur gk6 (2026-10-30).
PALETTE = {
    "rouge": (255, 0, 0), "vert": (0, 255, 0), "bleu": (0, 0, 255),
    "orange": (255, 80, 0), "jaune": (255, 200, 0), "violet": (150, 0, 255),
    "rose": (255, 20, 120), "cyan": (0, 220, 255), "turquoise": (0, 255, 90),
    "blanc_chaud": (255, 150, 60), "blanc": (255, 255, 255),
}
INCONNU = (40, 40, 80)          # gris-bleu faible : état inconnu
PALETTE_NIVEAU = ["vert", "jaune", "orange", "rouge", "rouge"]
NIVEAU_MAX = 4                  # 4 = critique (absolu seulement, ref #3361)
# Clé encore en apprentissage dans flux.json : ni un niveau ni « inconnu ».
# Valeur sentinelle (pas un entier) : jamais comptée comme un niveau.
APPRENTI = "apprentissage"
COULEUR_APPRENTI = "violet"
DUREE_PLAFOND = 24.0            # rotation adaptative : plafond de l'allongement (s)
RAPPEL_ALERTE = 30.0            # couches en alerte : chacune revient au plus tard en 30 s
CHEMIN_FLUX = "/run/secubox-leds/flux.json"

DEFAUT_DEBIT = 20
DEFAUT_LUMINOSITE = 0.6
DEFAUT_PAS = 0.1
DEFAUT_REPERE = 1.2
DEFAUT_MESURE = 5.0
DEFAUT_DUREE = 8.0
DEBIT_MAX_BORNE = 50
ESPACEMENT_MIN = 0.01           # 10 ms au moins entre deux écritures I2C
TAILLE_MAX_JSON = 1 << 20       # 1 Mio
CODE_REPRISE = 75               # sortie après erreurs I2C : OnFailure=secubox-led-reprise
# Comptes autorisés à posséder un fichier d'état lu : root et les producteurs
# (secubox-metrics et le SOC tournent sous « secubox » ; comptes dédiés à venir).
PROPRIETAIRES_DEFAUT = ["root", "secubox", "secubox-metrics", "secubox-soc"]
CLES_HORODATAGE = ("timestamp_epoch", "last_updated", "updated_at", "maj")
CLES_HORODATAGE_FLUX = ("genere_le",)
ERREURS_SOURCE = (OSError, ValueError, TypeError, KeyError, IndexError, ZeroDivisionError,
                  RecursionError, OverflowError, AttributeError, MemoryError)
MODES = ("matrix", "couches")
DEFAUT_MODE = "matrix"
# Mode matrix (#4127) : comète sur les 3 LED, période d'un tour par niveau global 0..4,
# palette verte « Matrix » au calme, rouge au critique (où le sens se met à sauter).
PERIODE_COMETE = (4.0, 2.4, 1.5, 0.9, 0.5)
PALETTE_COMETE = ("vert", "turquoise", "jaune", "orange", "rouge")
# Couleur par défaut d'une couche dans le mode matrix (clé `couleur` sinon).
COULEUR_COUCHE = {"systeme": "vert", "reseau": "cyan", "firewall": "violet", "waf": "rose",
                  "actor": "orange", "adguard": "turquoise", "services": "jaune", "soc": "rouge"}
DEFAUT_PERIODE = {"fixe": 1.0, "respiration": 6.0, "pulsation": 3.0, "eclats": 3.0}

SOURCES_DEFAUT = {
    "cpu": {"type": "cpu", "chemin": "/proc/stat", "seuils": [50, 75, 90]},
    "memoire": {"type": "memoire", "chemin": "/proc/meminfo", "seuils": [60, 80, 92]},
    "es": {"type": "iowait", "chemin": "/proc/stat", "seuils": [5, 15, 30]},
    # Cache de secubox-metrics (30 s) : compteur cumulé des blocages du WAF.
    "attaques": {"type": "compteur_json", "chemin": "/var/cache/secubox/metrics-cache.json",
                 "cle": "waf.waf_blocked", "seuils": [1, 10, 60], "fraicheur_max": 300},
    # Même cache : connexions HTTPS établies (instantané, pas de journal relu).
    "visites": {"type": "jauge_json", "chemin": "/var/cache/secubox/metrics-cache.json",
                "cle": "connections.https", "seuils": [1, 20, 100], "fraicheur_max": 300},
    # Alertes du SOC non acquittées ; une critique non vue = niveau 4. Le SOC
    # n'écrit ce fichier qu'au changement : fraîcheur d'un jour, et SOC arrêté
    # (socket absente) = inconnu.
    "alertes": {"type": "alertes_json", "chemin": "/var/lib/secubox/soc/alerts.json",
                "seuils": [1, 3, 10], "fraicheur_max": 86400,
                "vivant": "/run/secubox/soc.sock"},
}
COUCHES_DEFAUT = [
    {"nom": "systeme", "sources": ["cpu", "memoire", "es"], "forme": "par_led",
     "palette": ["vert", "jaune", "orange", "rouge"], "rythme": "respiration", "duree": 8},
    {"nom": "trafic", "sources": ["attaques", "visites", "alertes"], "forme": "par_led",
     "palette": ["cyan", "bleu", "violet", "rose"], "rythme": "pulsation", "duree": 8},
]


def niveau(valeur: float, seuils) -> int:
    """Valeur mesurée -> niveau 0..3 (seuils croissants)."""
    n = 0
    for s in seuils:
        if valeur >= s:
            n += 1
    return n


def _seuils_valides(s) -> bool:
    return (isinstance(s, list) and len(s) == 3
            and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in s)
            and s[0] < s[1] < s[2])


# ---------------------------------------------------------------- sources

class Source:
    """Mesure locale -> niveau 0..3, ou None (inconnu)."""

    def __init__(self, nom: str, opts: dict):
        self.nom = nom
        defaut = SOURCES_DEFAUT.get(nom, {})
        self.chemin = Path(str(opts.get("chemin") or defaut.get("chemin") or "/nonexistent"))
        self.seuils = opts.get("seuils", defaut.get("seuils", [1, 2, 3]))
        self.cle = opts.get("cle", defaut.get("cle", ""))
        self.fraicheur_max = opts.get("fraicheur_max", defaut.get("fraicheur_max", 0))
        self.vivant = opts.get("vivant", defaut.get("vivant", ""))
        self.proprietaires = opts.get("proprietaires", PROPRIETAIRES_DEFAUT)

    def lire(self, maintenant: float):
        try:
            v = self._lire(maintenant)
        except ERREURS_SOURCE:
            return None
        if v is APPRENTI:
            return v
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    def _lire(self, maintenant):  # pragma: no cover - abstrait
        raise NotImplementedError

    def _uids(self):
        uids = set()
        for nom in self.proprietaires:
            try:
                uids.add(pwd.getpwnam(nom).pw_uid)
            except KeyError:
                pass
        return uids

    def _json(self, cles_horodatage=CLES_HORODATAGE):
        """Lecture sûre d'un fichier d'état écrit par un autre compte : sans
        suivre de lien, sans bloquer (FIFO), fichier régulier, propriétaire
        attendu, non inscriptible par tous, au plus TAILLE_MAX_JSON octets."""
        if self.vivant and not os.path.exists(self.vivant):
            return None
        fd = os.open(self.chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_size > TAILLE_MAX_JSON
                    or st.st_mode & stat.S_IWOTH or st.st_uid not in self._uids()):
                return None
            brut = os.read(fd, TAILLE_MAX_JSON + 1)
        finally:
            os.close(fd)
        if len(brut) > TAILLE_MAX_JSON:
            return None
        d = json.loads(brut)
        if self.fraicheur_max:
            quand = st.st_mtime
            if isinstance(d, dict):
                for k in cles_horodatage:
                    v = d.get(k)
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
                        quand = v
                        break
            if time.time() - quand > self.fraicheur_max:
                return None
        return d

    def _cle(self, donnees):
        for morceau in self.cle.split("."):
            donnees = donnees[morceau]
        if isinstance(donnees, bool) or not isinstance(donnees, (int, float)):
            raise TypeError("valeur non numérique")
        v = float(donnees)
        if not math.isfinite(v):
            raise ValueError("valeur non finie")
        return v


class _SourceStat(Source):
    def __init__(self, nom, opts):
        super().__init__(nom, opts)
        self._prec = None

    def _champs(self):
        with open(self.chemin) as f:
            ligne = f.readline().split()
        if not ligne or ligne[0] != "cpu":
            raise ValueError("pas de ligne cpu")
        v = [int(x) for x in ligne[1:9]]
        return v + [0] * (8 - len(v))

    def _lire(self, maintenant):
        cour = self._champs()
        prec, self._prec = self._prec, cour
        if prec is None:
            return None
        d = [c - p for c, p in zip(cour, prec)]
        total = sum(d)
        if total <= 0:
            return None
        return niveau(100.0 * self._part(d) / total, self.seuils)


class SourceCpu(_SourceStat):
    """Occupation CPU (hors idle et iowait) depuis /proc/stat."""

    def _part(self, d):
        return sum(d) - d[3] - d[4]


class SourceIowait(_SourceStat):
    """Part d'attente d'E/S (iowait) depuis /proc/stat."""

    def _part(self, d):
        return d[4]


class SourceMemoire(Source):
    """Mémoire utilisée = 100 - MemAvailable / MemTotal."""

    def _lire(self, maintenant):
        info = {}
        for ligne in self.chemin.read_text().splitlines():
            k, _, v = ligne.partition(":")
            if v.strip():
                info[k] = int(v.split()[0])
        return niveau(100.0 * (1 - info["MemAvailable"] / info["MemTotal"]), self.seuils)


class SourceJaugeJson(Source):
    """Valeur instantanée lue à une clé pointée d'un fichier JSON d'état."""

    def _lire(self, maintenant):
        d = self._json()
        return None if d is None else niveau(self._cle(d), self.seuils)


class SourceCompteurJson(Source):
    """Compteur cumulé d'un fichier JSON -> débit par minute."""

    def __init__(self, nom, opts):
        super().__init__(nom, opts)
        self._prec = None

    def _lire(self, maintenant):
        d = self._json()
        if d is None:
            self._prec = None
            return None
        v = self._cle(d)
        prec, self._prec = self._prec, (maintenant, v)
        if prec is None or maintenant <= prec[0]:
            return None
        delta = v - prec[1]
        if delta < 0:                    # compteur remis à zéro : on repart
            delta = 0
        return niveau(delta * 60.0 / (maintenant - prec[0]), self.seuils)


class SourceAlertes(Source):
    """Alertes non acquittées (liste JSON) ; une critique non vue = niveau 4
    (critique, fait absolu, ref #3361)."""

    def _lire(self, maintenant):
        d = self._json()
        if d is None:
            return None
        if isinstance(d, dict):
            d = d.get("alerts", d.get("alertes", []))
        if not isinstance(d, list):
            return None
        ouvertes = [a for a in d if isinstance(a, dict) and not a.get("acknowledged")]
        if any(a.get("severity") == "critical" for a in ouvertes):
            return NIVEAU_MAX
        return niveau(len(ouvertes), self.seuils)


class SourceFlux(Source):
    """Niveau 0..4 relatif publié par le collecteur secubox-led-flux dans
    /run/secubox-leds/flux.json (ref #3361). Clé absente, invalide ou hors 0..4 =
    inconnu ; clé encore en apprentissage = APPRENTI (violet), sauf un 4 (critique
    absolu) qui prime."""

    def __init__(self, nom, opts):
        opts = {"chemin": CHEMIN_FLUX, "proprietaires": ["secubox-leds"],
                "fraicheur_max": 60, **opts}
        super().__init__(nom, opts)

    def _lire(self, maintenant):
        d = self._json(CLES_HORODATAGE_FLUX)
        if not isinstance(d, dict) or not isinstance(d.get("niveaux"), dict):
            return None
        v = d["niveaux"].get(self.cle)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= NIVEAU_MAX:
            return None
        if v == NIVEAU_MAX:
            return v
        appr = d.get("apprentissage")
        if isinstance(appr, list) and self.cle in appr:
            return APPRENTI
        return v


TYPES_SOURCE = {
    "cpu": SourceCpu, "iowait": SourceIowait, "memoire": SourceMemoire,
    "jauge_json": SourceJaugeJson, "compteur_json": SourceCompteurJson,
    "alertes_json": SourceAlertes, "flux": SourceFlux,
}


def _entier(n) -> int:
    """Niveau utilisable en calcul : 0 pour inconnu ou apprentissage."""
    return n if isinstance(n, int) and not isinstance(n, bool) else 0


# ---------------------------------------------------------------- rythmes

def multiplicateur(rythme: str, t: float, n: int, periode: float) -> float:
    """Intensité 0..1 à l'instant t, en peu de paliers (peu d'écritures)."""
    if rythme == "respiration":
        phase = (t % periode) / periode
        tri = 1 - abs(2 * phase - 1)               # 0 -> 1 -> 0
        palier = round(tri * 2) / 2                # 3 paliers
        return 0.2 + 0.8 * palier
    if rythme == "pulsation":
        if n <= 0:
            return 0.3
        p = periode / n
        return 1.0 if (t % p) < p / 2 else 0.15
    if rythme == "eclats":
        if n <= 0:
            return 0.3
        x = t % periode
        k = int(x / 0.3)
        return 1.0 if k < n and (x - k * 0.3) < 0.15 else 0.1
    return 1.0


def periode_effective(rythme: str, n, periode: float) -> float:
    n = _entier(n)
    if rythme == "pulsation" and n:
        return periode / n
    return periode


def eclats_repere(rang: int) -> int:
    """Nombre d'éclats du repère d'une couche : son rang (1, 2, 3 au plus)."""
    return min(rang + 1, 3)


# ---------------------------------------------------------------- couches

class Couche:
    def __init__(self, d: dict, cfg: "Config"):
        self.cfg = cfg
        nom = d.get("nom")
        if nom is not None and not isinstance(nom, str):
            log.warning("couche : nom %r invalide -> « couche »", nom)
            nom = None
        self.nom = nom or "couche"
        src = d.get("sources")
        if isinstance(src, str):
            src = [src]
        if not isinstance(src, list) or not src or not all(isinstance(s, str) for s in src):
            log.warning("couche %s : sources invalides, couche ignorée -> [cpu]", self.nom)
            src = ["cpu"]
        self.sources = src
        self.forme = _choix(d.get("forme", "par_led"), FORMES, "par_led", self.nom, "forme")
        self.rythme = _choix(d.get("rythme", "fixe"), RYTHMES, "fixe", self.nom, "rythme")
        pal = d.get("palette", PALETTE_NIVEAU)
        if (not isinstance(pal, list) or len(pal) not in (4, 5)
                or not all(isinstance(c, str) and c in cfg.palette for c in pal)):
            log.warning("couche %s : palette invalide %r -> %s", self.nom, pal, PALETTE_NIVEAU)
            pal = list(PALETTE_NIVEAU)
        if len(pal) == 4:                           # configs d'avant le niveau 4
            pal = list(pal) + ["rouge"]
        self.palette = pal
        self.duree = _nombre(d.get("duree", DEFAUT_DUREE), 1, 600, DEFAUT_DUREE,
                             f"couche {self.nom} : duree")
        self.periode = _nombre(d.get("periode", DEFAUT_PERIODE[self.rythme]), 0.5, 60,
                               DEFAUT_PERIODE[self.rythme], f"couche {self.nom} : periode")
        leds = d.get("leds")
        if leds is not None and not (isinstance(leds, list) and leds
                                     and all(isinstance(i, int) and 1 <= i <= 3 for i in leds)):
            log.warning("couche %s : leds invalide %r, ignoré", self.nom, leds)
            leds = None
        self.leds = [i - 1 for i in leds] if leds else None
        coul = d.get("couleur", COULEUR_COUCHE.get(self.nom, "blanc_chaud"))
        if not isinstance(coul, str) or coul not in cfg.palette:
            log.warning("couche %s : couleur %r inconnue -> blanc_chaud", self.nom, coul)
            coul = "blanc_chaud"
        self.couleur = coul

    def teinte(self, n, t: float, rythme=None):
        if n is None:
            return self.cfg.inconnu
        if n is APPRENTI:
            base = self.cfg.couleur(COULEUR_APPRENTI)
            m = multiplicateur("respiration", t, 0, DEFAUT_PERIODE["respiration"])
            return tuple(int(round(c * m)) for c in base)
        n = max(0, min(NIVEAU_MAX, _entier(n)))
        base = self.cfg.couleur(self.palette[n])
        m = multiplicateur(rythme or self.rythme, t, n, self.periode)
        return tuple(int(round(c * m)) for c in base)

    def _leds_forme(self):
        if self.leds:
            return self.leds
        return {"mono": [0], "double": [0, 1]}.get(self.forme, [0, 1, 2])

    def image(self, t: float, niveaux: list, rythme=None):
        rythme = rythme or self.rythme
        img = [OFF] * NB_LEDS
        if self.forme == "par_led":
            for i in range(min(NB_LEDS, len(niveaux))):
                img[i] = self.teinte(niveaux[i], t, rythme)
            return img
        n = niveaux[0] if niveaux else None
        if self.forme == "jauge":
            if n is None:
                img[0] = self.cfg.inconnu
            elif n is APPRENTI:
                img[0] = self.teinte(n, t)
            elif n == 0:
                img[0] = tuple(int(round(c * 0.25)) for c in self.teinte(0, t, rythme))
            else:
                for i in range(min(n, NB_LEDS)):
                    img[i] = self.teinte(n, t, rythme)
        elif self.forme == "etale":
            dephasage = periode_effective(rythme, n, self.periode) / NB_LEDS
            for i in range(NB_LEDS):
                img[i] = self.teinte(n, t - i * dephasage, rythme)
        elif self.forme == "rotatif":
            pas = 0.8 / (1 + _entier(n))
            pos = [0, 1, 2, 1][int(t / pas) % 4]
            img[pos] = self.teinte(n, t, rythme)
        else:                                       # mono / double / triple
            for i in self._leds_forme():
                img[i] = self.teinte(n, t, rythme)
        return img


def _choix(v, permis, defaut, nom, champ):
    if v not in permis:
        log.warning("couche %s : %s %r inconnu(e) -> %s", nom, champ, v, defaut)
        return defaut
    return v


def _nombre(v, mini, maxi, defaut, quoi):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not (mini <= v <= maxi):
        log.warning("%s = %r hors bornes [%s, %s] -> %s", quoi, v, mini, maxi, defaut)
        return defaut
    return v


# ---------------------------------------------------------------- configuration

class Config:
    def __init__(self):
        self.debit_max = DEFAUT_DEBIT
        self.luminosite = DEFAUT_LUMINOSITE
        self.pas = DEFAUT_PAS
        self.repere_duree = DEFAUT_REPERE
        self.periode_mesure = DEFAUT_MESURE
        self.base = BASE_LEDS
        self.mode = DEFAUT_MODE
        self.reprise_auto = True
        self.palette = dict(PALETTE)
        self.sources: dict = {}
        self.couches: list = []

    def couleur(self, nom: str, luminosite=None):
        lum = self.luminosite if luminosite is None else luminosite
        return tuple(int(round(c * lum)) for c in self.palette[nom])

    @property
    def inconnu(self):
        return tuple(max(1, int(round(c * self.luminosite))) for c in INCONNU)


def _config_sure(chemin) -> bool:
    """Le démon root refuse un leds.toml qui n'appartient pas à root ou
    qu'un autre compte peut modifier."""
    try:
        st = os.stat(chemin)
    except OSError:
        return True                               # absent : défauts, sans alarme
    if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        log.warning("%s : propriétaire non root ou inscriptible par d'autres "
                    "(attendu root:root 0644) : configuration par défaut", chemin)
        return False
    return True


def _table(brut, cle):
    v = brut.get(cle, {})
    if not isinstance(v, dict):
        log.warning("[%s] n'est pas une table (%r) : ignorée", cle, type(v).__name__)
        return {}
    return v


def _options_source(nom, opts):
    """Types des options d'une source ; une option mal typée est retirée."""
    propre = {}
    for k, v in opts.items():
        ok = {
            "type": isinstance(v, str),
            "chemin": isinstance(v, str) and v.startswith("/"),
            "cle": isinstance(v, str),
            "vivant": isinstance(v, str),
            "seuils": True,                       # validé plus loin
            "fraicheur_max": isinstance(v, (int, float)) and not isinstance(v, bool)
                              and 0 <= v <= 7 * 86400,
            "proprietaires": isinstance(v, list) and all(isinstance(x, str) for x in v),
        }.get(k, False)
        if ok:
            propre[k] = v
        else:
            log.warning("sources.%s.%s = %r invalide : ignorée", nom, k, v)
    return propre


def charger_config(chemin, exiger_root=False) -> Config:
    """leds.toml -> Config ; toute valeur invalide est remplacée par son défaut
    avec un avertissement, un fichier illisible donne la configuration livrée."""
    cfg = Config()
    brut = {}
    if chemin is not None and exiger_root and not _config_sure(chemin):
        chemin = None
    if chemin is not None:
        try:
            with open(chemin, "rb") as f:
                brut = tomllib.load(f)
        except (OSError, ValueError, AttributeError) as e:
            log.warning("%s illisible (%s) : configuration par défaut", chemin, e)
            brut = {}
    m = _table(brut, "moteur")
    cfg.debit_max = _nombre(m.get("debit_max", DEFAUT_DEBIT), 1, DEBIT_MAX_BORNE, DEFAUT_DEBIT,
                            "moteur.debit_max")
    cfg.luminosite = _nombre(m.get("luminosite", DEFAUT_LUMINOSITE), 0.05, 1.0,
                             DEFAUT_LUMINOSITE, "moteur.luminosite")
    cfg.pas = _nombre(m.get("pas", DEFAUT_PAS), 0.05, 1.0, DEFAUT_PAS, "moteur.pas")
    cfg.repere_duree = _nombre(m.get("repere_duree", DEFAUT_REPERE), 0, 5, DEFAUT_REPERE,
                               "moteur.repere_duree")
    cfg.periode_mesure = _nombre(m.get("periode_mesure", DEFAUT_MESURE), 1, 300,
                                 DEFAUT_MESURE, "moteur.periode_mesure")
    cfg.reprise_auto = bool(m.get("reprise_auto", True))
    cfg.mode = _choix(m.get("mode", DEFAUT_MODE), MODES, DEFAUT_MODE, "moteur", "mode")

    for nom, rgb in _table(brut, "couleurs").items():
        if (isinstance(rgb, list) and len(rgb) == 3
                and all(isinstance(c, int) and 0 <= c <= 255 for c in rgb)):
            cfg.palette[nom] = tuple(rgb)
        else:
            log.warning("couleurs.%s = %r invalide, ignorée", nom, rgb)

    defs = {k: dict(v) for k, v in SOURCES_DEFAUT.items()}
    for nom, opts in _table(brut, "sources").items():
        if not isinstance(opts, dict):
            log.warning("sources.%s invalide, ignorée", nom)
            continue
        defs[nom] = {**defs.get(nom, {}), **_options_source(nom, opts)}
    for nom, opts in defs.items():
        typ = opts.get("type")
        if not isinstance(typ, str) or typ not in TYPES_SOURCE:
            log.warning("sources.%s : type %r inconnu, ignorée", nom, typ)
            continue
        if typ == "flux":                           # niveau déjà calculé : pas de seuils
            opts.setdefault("seuils", [1, 2, 3])
        elif not _seuils_valides(opts.get("seuils")):
            defaut = SOURCES_DEFAUT.get(nom, {}).get("seuils", [1, 2, 3])
            log.warning("sources.%s : seuils %r invalides -> %s", nom, opts.get("seuils"), defaut)
            opts["seuils"] = defaut
        cfg.sources[nom] = TYPES_SOURCE[typ](nom, opts)

    couches = brut.get("couche")
    if couches is not None and not isinstance(couches, list):
        log.warning("couche doit être une liste de tables [[couche]] : couches par défaut")
        couches = None
    if not couches:
        couches = COUCHES_DEFAUT
    for d in couches:
        if not isinstance(d, dict):
            log.warning("couche %r n'est pas une table : ignorée", d)
            continue
        c = Couche(d, cfg)
        for s in c.sources:
            if s not in cfg.sources:
                log.warning("couche %s : source %r inconnue (affichée « inconnu »)", c.nom, s)
        cfg.couches.append(c)
    if not cfg.couches:
        cfg.couches = [Couche(d, cfg) for d in COUCHES_DEFAUT]
    return cfg


# ---------------------------------------------------------------- ordonnanceur

class Ordonnanceur:
    """Enchaîne les couches ; les couches mono consécutives forment un groupe
    rotatif (fenêtre de trois qui glisse d'une couche à chaque pas).

    ref #3361 : la durée d'une entrée s'allonge avec le plus haut niveau 0..3 de
    ses sources (duree × (1 + n), sans dépasser 24 s ni raccourcir une durée
    configurée plus longue) ; une couche dont une source est au niveau 4 passe
    seule à l'écran, en éclats, jusqu'au retour sous 4 (plusieurs : alternance,
    chacune revient au plus tard toutes les 30 s)."""

    def __init__(self, couches: list, cfg: Config):
        self.cfg = cfg
        self.entrees = []                           # (rang, [couches], rotatif)
        groupe = []
        for c in couches:
            if c.forme == "mono" and not c.leds:
                groupe.append(c)
                continue
            if groupe:
                self.entrees.append(groupe)
                groupe = []
            self.entrees.append([c])
        if groupe:
            self.entrees.append(groupe)
        self._etat = None                           # (rang, début) de l'entrée affichée
        self._ordre = [c for e in self.entrees for c in e]
        self._alerte = None                         # (couche, début) du créneau d'alerte
        self._reprise = None                        # rang normal à reprendre après l'alerte

    @staticmethod
    def _niveau_max(entree, niveaux) -> int:
        """Plus haut niveau 0..3 des sources : ni inconnu, ni apprentissage, ni 4."""
        vus = [n for c in entree for s in c.sources
               for n in [niveaux.get(s)]
               if isinstance(n, int) and not isinstance(n, bool) and 0 <= n < NIVEAU_MAX]
        return max(vus, default=0)

    def duree_entree(self, rang: int, niveaux=None) -> float:
        entree = self.entrees[rang]
        if len(entree) > 1:
            base = entree[0].duree * (len(entree) if len(entree) > 3 else 1)
        else:
            base = entree[0].duree
        n = self._niveau_max(entree, niveaux or {})
        return self.cfg.repere_duree + min(base * (1 + n), max(base, DUREE_PLAFOND))

    def alertes(self, niveaux=None):
        """(rang, couche) des couches dont une source est au niveau 4."""
        niveaux = niveaux or {}
        return [(rang, c) for rang, e in enumerate(self.entrees) for c in e
                if any(n == NIVEAU_MAX and not isinstance(n, bool)
                       for n in (niveaux.get(s) for s in c.sources))]

    def _creneau(self, c, nb) -> float:
        r = self.cfg.repere_duree
        return max(r + 2.0, min(r + c.duree, RAPPEL_ALERTE / nb))

    def _suivante(self, c, couches):
        """Couche en alerte qui suit `c` dans l'ordre des couches (avec bouclage)."""
        place = {id(x): k for k, x in enumerate(self._ordre)}
        apres = [x for x in couches if place[id(x)] > place[id(c)]]
        return (apres or couches)[0]

    def _situer_alerte(self, t, alertes):
        """Mode alerte à état : entrée au repère de la première couche en alerte ;
        ensemble modifié = créneau en cours terminé s'il est encore en alerte,
        sinon passage immédiat à la suivante, à son repère."""
        couches = [c for _, c in alertes]
        rangs = {id(c): r for r, c in alertes}
        nb = len(couches)
        if self._alerte is None or t < self._alerte[1]:
            if self._alerte is None and self._etat is not None:
                self._reprise = self._etat[0]
            self._etat = None
            self._alerte = (couches[0], t)
        c, debut = self._alerte
        if not any(x is c for x in couches):
            c, debut = self._suivante(c, couches), t
        pas = 0
        while t - debut >= self._creneau(c, nb):
            debut += self._creneau(c, nb)
            c = self._suivante(c, couches)
            pas += 1
            if pas > 4 * nb:                        # saut d'horloge : on repart ici
                debut = t
                break
        self._alerte = (c, debut)
        return rangs[id(c)], [c], t - debut

    def _situer(self, t: float, niveaux=None):
        niveaux = niveaux or {}
        alertes = self.alertes(niveaux)
        if alertes:
            return self._situer_alerte(t, alertes) + (True,)
        durees = [self.duree_entree(r, niveaux) for r in range(len(self.entrees))]
        cycle = sum(durees)
        if self._alerte is not None:                # sortie d'alerte : l'entrée d'avant, au début
            self._alerte = None
            if self._reprise is not None:
                self._etat = (self._reprise, t)
            self._reprise = None
        if self._etat is None or t < self._etat[1] or t - self._etat[1] > 4 * cycle:
            x = t % cycle if cycle > 0 else 0
            for rang, d in enumerate(durees):
                if x < d:
                    break
                x -= d
            else:                                   # pragma: no cover
                rang, x = 0, 0.0
            self._etat = (rang, t - x)
        rang, debut = self._etat
        # Avance entrée par entrée : un changement de niveau allonge ou raccourcit
        # l'entrée en cours sans sauter ailleurs dans le cycle.
        while t - debut >= durees[rang]:
            debut += durees[rang]
            rang = (rang + 1) % len(self.entrees)
        self._etat = (rang, debut)
        return rang, self.entrees[rang], t - debut, False

    def position(self, t: float, niveaux=None):
        _, e, x, _ = self._situer(t, niveaux)
        return e[0].nom, x < self.cfg.repere_duree

    def _fenetre(self, rang, e, x, niveaux):
        if len(e) <= 3:
            return list(e)
        pas = (self.duree_entree(rang, niveaux) - self.cfg.repere_duree) / len(e)
        k = int(max(0.0, x - self.cfg.repere_duree) / pas)
        return [e[(k + j) % len(e)] for j in range(3)]

    def fenetre_mono(self, t: float, niveaux=None):
        rang, e, x, _ = self._situer(t, niveaux)
        return self._fenetre(rang, e, x, niveaux)

    def image(self, t: float, niveaux: dict):
        rang, e, x, alerte = self._situer(t, niveaux)
        if x < self.cfg.repere_duree:
            n = eclats_repere(rang)
            k = int(x / 0.3)
            allume = k < n and (x - k * 0.3) < 0.15
            return [OFF, self.cfg.couleur("blanc") if allume else OFF, OFF]
        tl = x - self.cfg.repere_duree
        if alerte:
            c = e[0]
            return c.image(tl, [niveaux.get(s) for s in c.sources], rythme="eclats")
        if len(e) == 1 and not (e[0].forme == "mono" and not e[0].leds):
            c = e[0]
            return c.image(tl, [niveaux.get(s) for s in c.sources])
        img = [OFF] * NB_LEDS
        for j, c in enumerate(self._fenetre(rang, e, x, niveaux)):
            img[j] = c.teinte(niveaux.get(c.sources[0]), tl)
        return img

    def sources(self):
        return sorted({s for e in self.entrees for c in e for s in c.sources})


# ---------------------------------------------------------------- mode matrix (#4127)

def _bruit(*cles) -> int:
    """Pseudo-hasard déterministe (tests reproductibles), sans état."""
    h = 2166136261
    for c in cles:
        for o in str(c).encode():
            h = ((h ^ o) * 16777619) & 0xFFFFFFFF
    return h


def _palier(x: float, n: int = 4) -> float:
    """Quantifie 0..1 en n paliers : peu de valeurs distinctes = peu d'écritures I²C."""
    return round(max(0.0, min(1.0, x)) * n) / n


class Matrix:
    """Toutes les couches à la fois (« multipools ») au lieu de les enchaîner.

    - une comète tourne en permanence sur les 3 LED ; sa vitesse et sa couleur disent le
      niveau GLOBAL (le plus haut des sources, 0..4) : lente et verte au calme, rapide et
      orange en charge ; au critique (4) son sens saute en saccades, rouge ;
    - chaque couche dont une source dépasse 0 lance en même temps ses propres éclats, de sa
      couleur, qui balaient les 3 LED ; leur fréquence suit SON niveau (1 à 4 par 3,2 s) ;
    - tout inconnu = gris-bleu faible ; les canaux se combinent par maximum.
    Même interface que l'Ordonnanceur : image(t, niveaux) et sources()."""

    BALAYAGE = 0.12            # décalage entre deux LED d'un éclat (s)
    ECLAT = 0.18               # durée d'allumage d'une LED par éclat (s)

    def __init__(self, couches: list, cfg: Config):
        self.cfg = cfg
        self.couches = list(couches)

    def sources(self):
        return sorted({s for c in self.couches for s in c.sources})

    @staticmethod
    def _max(c, niveaux):
        vus = [n for n in (niveaux.get(s) for s in c.sources)
               if isinstance(n, int) and not isinstance(n, bool)]
        return max(vus) if vus else None

    def niveau_global(self, niveaux):
        vus = [n for n in (self._max(c, niveaux) for c in self.couches) if n is not None]
        return max(0, min(NIVEAU_MAX, max(vus))) if vus else None

    def comete(self, t: float, g: int):
        periode = PERIODE_COMETE[g]
        sens = 1
        if g == NIVEAU_MAX and _bruit("glitch", int(t / 0.6)) % 2:
            sens = -1                                  # punk : le sens saute au critique
        pos = (sens * t / periode * NB_LEDS) % NB_LEDS
        base = self.cfg.couleur(PALETTE_COMETE[g])
        fond, tete = (0.06, 0.55) if g == 0 else (0.1, 0.9)
        img = []
        for i in range(NB_LEDS):
            d = (pos - i) % NB_LEDS if sens > 0 else (i - pos) % NB_LEDS
            w = _palier(1 - d / 1.5) ** 2              # tête vive, traîne qui s'éteint
            k = fond + tete * w
            img.append(tuple(int(round(c * k)) for c in base))
        return img

    def eclats(self, t: float, rang: int, c, n: int):
        """Éclats d'une couche : n par 3,2 s, phase propre, sens alterné par couche."""
        img = [OFF] * NB_LEDS
        periode = 3.2 / n
        x = (t + (_bruit(c.nom) % 1000) / 1000 * periode) % periode
        base = self.cfg.couleur(c.couleur)
        ordre = range(NB_LEDS) if rang % 2 == 0 else range(NB_LEDS - 1, -1, -1)
        for k, i in enumerate(ordre):
            debut = k * self.BALAYAGE
            if debut <= x < debut + self.ECLAT:
                img[i] = base
        return img

    def image(self, t: float, niveaux: dict):
        g = self.niveau_global(niveaux)
        if g is None:
            return [self.cfg.inconnu] * NB_LEDS
        img = self.comete(t, g)
        for rang, c in enumerate(self.couches):
            n = self._max(c, niveaux)
            if not n:
                continue
            for i, px in enumerate(self.eclats(t, rang, c, min(n, NIVEAU_MAX))):
                img[i] = tuple(max(a, b) for a, b in zip(img[i], px))
        return img


def moteur(cfg: Config, couches=None):
    couches = cfg.couches if couches is None else couches
    return Matrix(couches, cfg) if cfg.mode == "matrix" else Ordonnanceur(couches, cfg)


# ---------------------------------------------------------------- rendu

class EcrivainSysfs:
    def __init__(self, base=BASE_LEDS):
        self.base = Path(base)

    def _ecrire(self, chemin, texte: str):
        # Sans tampon Python : l'erreur (ENODEV, ENOENT après rmmod) sort ici
        # et ne reste pas dans un tampon vidé à la sortie de l'interpréteur
        # (sortie 120 vue sur gk6).
        fd = os.open(chemin, os.O_WRONLY | os.O_TRUNC | os.O_CLOEXEC)
        try:
            os.write(fd, texte.encode())
        finally:
            os.close(fd)

    def ecrire(self, canal: str, valeur: int):
        self._ecrire(self.base / canal / "brightness", str(int(valeur)))

    def liberer_declencheurs(self):
        """Retire les déclencheurs noyau (heartbeat, timer) posés par
        secubox-leds/secubox-led-trigger : un seul écrivain sur la puce."""
        for i in range(1, NB_LEDS + 1):
            for c in COULEURS:
                try:
                    self._ecrire(self.base / f"{c}:led{i}" / "trigger", "none")
                except OSError:
                    pass
                time.sleep(0.05)


class EcrivainTexte:
    def __init__(self, horloge, flux=None):
        self.horloge = horloge
        self.flux = flux or sys.stdout

    def ecrire(self, canal, valeur):
        print(f"{self.horloge():8.2f} {canal} {valeur}", file=self.flux)


class Rendu:
    """Écrit seulement les canaux qui changent, au plus `debit_max` par
    seconde (seau à jetons), en tourniquet pour qu'aucun canal ne soit affamé."""

    def __init__(self, ecrivain, debit_max=DEFAUT_DEBIT, horloge=time.monotonic,
                 seuil_reprise=3, reprise=None, pause=time.sleep):
        self.ecrivain = ecrivain
        self.debit = float(debit_max)
        self.horloge = horloge
        self.jetons = float(debit_max)
        self.dernier = horloge()
        self.etat: dict = {}
        self.curseur = 0
        self.erreurs = 0
        self.seuil_reprise = seuil_reprise
        self.reprise = reprise
        self.pause = pause
        self._ecrit = False
        self.canaux = [f"{c}:led{i + 1}" for i in range(NB_LEDS) for c in COULEURS]

    def _recharger(self):
        t = self.horloge()
        self.jetons = min(self.debit, self.jetons + (t - self.dernier) * self.debit)
        self.dernier = t

    def afficher(self, img):
        self._recharger()
        voulu = {f"{c}:led{i + 1}": max(0, min(255, int(img[i][j])))
                 for i in range(NB_LEDS) for j, c in enumerate(COULEURS)}
        n = len(self.canaux)
        for k in range(n):
            if self.jetons < 1:
                return
            canal = self.canaux[(self.curseur + k) % n]
            if self.etat.get(canal) == voulu[canal]:
                continue
            if self._ecrit:
                self.pause(ESPACEMENT_MIN)
            self._ecrit = True
            self.jetons -= 1
            try:
                self.ecrivain.ecrire(canal, voulu[canal])
            except OSError as e:
                self.etat.pop(canal, None)
                self.erreurs += 1
                log.warning("écriture %s échouée (%s), %d/%d", canal, e, self.erreurs,
                            self.seuil_reprise)
                if self.erreurs >= self.seuil_reprise:
                    self.erreurs = 0
                    self.etat.clear()
                    if self.reprise:
                        self.reprise()
                continue
            self.erreurs = 0
            self.etat[canal] = voulu[canal]
        self.curseur = (self.curseur + 1) % n
        self._ecrit = False

    def eteindre(self):
        """Arrêt propre : les 9 canaux à 0, espacés de 50 ms."""
        for canal in self.canaux:
            try:
                self.ecrivain.ecrire(canal, 0)
                self.etat[canal] = 0
            except OSError:
                pass
            self.pause(0.05)


# ---------------------------------------------------------------- démon et démo

def boucle(cfg, ordo, rendu, horloge, attendre, duree=None, arret=lambda: False,
           niveaux_fixes=None):
    t0 = horloge()
    prochaine = t0
    niveaux = {}
    noms = ordo.sources()
    while not arret():
        t = horloge()
        if duree is not None and t - t0 >= duree:
            break
        if niveaux_fixes is not None:
            niveaux = niveaux_fixes(t - t0)
        elif t >= prochaine:
            niveaux = {n: cfg.sources[n].lire(t) if n in cfg.sources else None for n in noms}
            prochaine = t + cfg.periode_mesure
        rendu.afficher(ordo.image(t - t0, niveaux))
        attendre(cfg.pas)


def attendre_leds(base, delai=60.0, pause=None) -> bool:
    """Attend que le pilote expose les 9 canaux (module en cours de
    chargement après une reprise), sans écrire. Vrai si présents."""
    pause = pause or time.sleep
    attendu = [Path(base, f"{c}:led{i}", "brightness")
               for i in range(1, NB_LEDS + 1) for c in COULEURS]
    for _ in range(max(1, int(delai / 2))):
        if all(p.exists() for p in attendu):
            return True
        pause(2)
    return all(p.exists() for p in attendu)


def servir(cfg):
    """Démon. Après erreurs I2C répétées, sort en CODE_REPRISE : l'unité
    (RestartPreventExitStatus=75) passe en échec et OnFailure= lance
    secubox-led-reprise.service (secubox-led-reset, au plus 1 fois / 10 min).
    Aucun lancement de commande ni polkit : le démon n'a aucune capacité."""
    arret = {"demande": False, "reprise": False}

    def _stop(*_):
        arret["demande"] = True

    def _reprise():
        log.error("erreurs I2C répétées : sortie %d pour secubox-led-reprise", CODE_REPRISE)
        arret["reprise"] = arret["demande"] = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGHUP, _stop)
    ecr = EcrivainSysfs(cfg.base)
    ecr.liberer_declencheurs()
    rendu = Rendu(ecr, cfg.debit_max, reprise=_reprise if cfg.reprise_auto else None)
    ordo = moteur(cfg)
    log.info("mode %s ; couches : %s ; débit max %s écritures/s", cfg.mode,
             ", ".join(c.nom for c in cfg.couches), cfg.debit_max)
    try:
        boucle(cfg, ordo, rendu, time.monotonic, time.sleep, arret=lambda: arret["demande"])
    except Exception:                               # jamais un code imprévu
        log.exception("erreur inattendue du moteur : sortie %d", CODE_REPRISE)
        arret["reprise"] = True
    finally:
        rendu.eteindre()
    return CODE_REPRISE if arret["reprise"] else 0


def _couche_demo(forme, cfg, rythme=None):
    defaut = {"par_led": "respiration", "jauge": "fixe", "mono": "pulsation",
              "double": "pulsation", "triple": "respiration", "etale": "pulsation",
              "rotatif": "fixe"}
    sources = ["demo1", "demo2", "demo3"] if forme == "par_led" else ["demo1"]
    return Couche({"nom": f"demo-{forme}", "sources": sources, "forme": forme,
                   "rythme": rythme or defaut[forme], "duree": 600}, cfg)


def demo(args, cfg):
    """`demo <forme|couche|toutes>` : une forme avec des niveaux synthétiques
    (0, 1, 2, 3 puis inconnu, chacun `--duree`/5), ou une couche réelle."""
    if args.cible == "matrix":
        couches = cfg.couches
        cfg.mode = "matrix"
        noms = sorted({s for c in couches for s in c.sources})

        def fixes(t):
            if args.niveau is not None:
                return {s: args.niveau for s in noms}
            g = [0, 1, 2, 3, 4][int(t / max(args.duree / 5, 0.1)) % 5]
            return {s: (g if k % 3 == 0 else max(0, g - 1 - k % 2)) for k, s in enumerate(noms)}
    elif args.cible in FORMES:
        couches = [_couche_demo(args.cible, cfg, args.rythme)]
        cfg.repere_duree = 0

        def fixes(t):
            if args.niveau is not None:
                n = args.niveau
            else:
                n = [0, 1, 2, 3, None][int(t / max(args.duree / 5, 0.1)) % 5]
            if args.cible == "par_led" and args.niveau is None:
                return {"demo1": n, "demo2": None if n is None else (n + 1) % 4,
                        "demo3": None if n is None else (n + 2) % 4}
            return {"demo1": n, "demo2": n, "demo3": n}
    elif args.cible == "toutes":
        couches, fixes = cfg.couches, None
    else:
        couches = [c for c in cfg.couches if c.nom == args.cible]
        fixes = None
        if not couches:
            print(f"cible inconnue : {args.cible} (formes : {', '.join(FORMES)} ; couches : "
                  f"{', '.join(c.nom for c in cfg.couches)} ; toutes)", file=sys.stderr)
            return 2
    ordo = moteur(cfg, couches) if args.cible in ("matrix", "toutes") else Ordonnanceur(couches, cfg)

    def _interrompre(*_):
        raise KeyboardInterrupt
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _interrompre)
    if args.simule:
        h = {"t": 0.0}
        horloge = lambda: h["t"]  # noqa: E731

        def attendre(d):
            h["t"] += d
        rendu = Rendu(EcrivainTexte(horloge), cfg.debit_max, horloge=horloge,
                      pause=lambda d: None)
    else:
        horloge, attendre = time.monotonic, time.sleep
        ecr = EcrivainSysfs(cfg.base)
        ecr.liberer_declencheurs()
        rendu = Rendu(ecr, cfg.debit_max)
    try:
        boucle(cfg, ordo, rendu, horloge, attendre, duree=args.duree, niveaux_fixes=fixes)
    except KeyboardInterrupt:
        pass
    finally:
        rendu.eteindre()
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="secubox-led-pulse",
                                description="Moteur d'affichage en couches des LED MOCHAbin")
    p.add_argument("--config", default=str(CONFIG))
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("servir", help="démon (défaut)")
    d = sub.add_parser("demo", help="montre une forme, une couche ou toutes")
    d.add_argument("cible", help=f"matrix | {' | '.join(FORMES)} | <nom de couche> | toutes")
    d.add_argument("--duree", type=float, default=20.0)
    d.add_argument("--niveau", type=int, choices=[0, 1, 2, 3, 4])
    d.add_argument("--rythme", choices=RYTHMES)
    d.add_argument("--simule", action="store_true", help="sans matériel : écritures sur stdout")
    sub.add_parser("verifier", help="valide leds.toml et affiche les niveaux courants")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    chemin = Path(args.config)
    cfg = charger_config(chemin if chemin.exists() else None, exiger_root=os.geteuid() == 0)
    if args.cmd == "demo":
        return demo(args, cfg)
    if args.cmd == "verifier":
        ordo = Ordonnanceur(cfg.couches, cfg)
        for n in ordo.sources():
            if n in cfg.sources:
                cfg.sources[n].lire(time.monotonic())   # premier relevé (deltas)
        time.sleep(1)
        for c in cfg.couches:
            niv = [cfg.sources[s].lire(time.monotonic()) if s in cfg.sources else None
                   for s in c.sources]
            print(f"{c.nom}: forme={c.forme} rythme={c.rythme} duree={c.duree}s "
                  + " ".join(f"{s}={'inconnu' if n is None else n}"
                             for s, n in zip(c.sources, niv)))
        return 0
    if os.environ.get("SECUBOX_TEST") != "1" and not attendre_leds(cfg.base):
        log.error("aucune LED IS31FL3199 sous %s après 60 s : sortie %d (reprise)",
                  cfg.base, CODE_REPRISE)
        return CODE_REPRISE
    return servir(cfg)


if __name__ == "__main__":
    sys.exit(main())
