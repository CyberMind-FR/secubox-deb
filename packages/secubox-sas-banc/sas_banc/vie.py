# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4666) — vie réelle du pensionnaire (`sbx-banc-vie vivre`) et fin des sursis (`sbx-banc-vie expirer`).

Isolement : tous les clones ont la MÊME adresse (10.101.0.2, `lxc/commun.conf`). L'isolement L2 de br-banc les sépare
entre eux, mais deux clones vivants à la fois se disputeraient la table de voisinage de l'hôte (trafic mal routé, mal
attribué). Règle retenue : UN SEUL clone vivant. La vie du pensionnaire TIENT le verrou de l'orchestrateur
(`passage.verrou`) : la file voit « passage_en_cours » et reporte ; le ctl refuse en plus de démarrer un clone de
passage pendant qu'un pensionnaire tourne, et inversement.

Attribution : le puits journalise sous l'identifiant de `<run>/passage` ; la vie y écrit celui du pensionnaire, donc
son trafic (adhésion DHT, relais de collecte) est journalisé sous SON passage, jamais « hors-passage », sans changer
le puits. Réglage : `<run>/c2.json` = TOML sans relais (le relais du TOML vise les passages de la file) + réglage
PERSISTANT du pensionnaire `<run>/pensionnaire-c2.json` (miroir des gestes v5/collecte, `vivarium.py`). Aucun passage
ne tourne pendant la vie : le passage suivant n'est jamais armé ; il réécrit c2.json depuis le TOML."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from . import permanence as pm
from . import sursis as su
from . import zipae
from .marqueur import marqueur_ok
from .clone import Chemins, Clone, ErreurBanc, ctl, lire_c2

REGLAGE = "pensionnaire-c2.json"
CLES_REGLAGE = ("v4", "v5", "vivant", "relais")
REGLAGE_MAX = 64 * 1024
VIE_MAX = 6 * 3600  # = RuntimeMaxSec de secubox-sas-banc-pensionnaire@.service
PAS = 10
ARCHS = ("arm", "aarch64", "mips", "mipsel", "i386", "x86_64")


def _lire_json(p: Path, maxi: int) -> dict | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > maxi:
            return None
        try:
            d = json.loads(f.read(maxi + 1))
        except ValueError:
            return None
    return d if isinstance(d, dict) else None


def lire_reglage(run: Path, passage: str) -> dict:
    """Réglage persistant du pensionnaire (clés CLES_REGLAGE seules), s'il vise bien ce passage ; sinon {}."""
    d = _lire_json(Path(run) / REGLAGE, REGLAGE_MAX)
    if not d or d.get("passage") != passage:
        return {}
    return {k: d[k] for k in CLES_REGLAGE if k in d}


def c2_pensionnaire(run: Path, passage: str, base: dict | None = None, banc: bool = True) -> dict:
    """Réglage du puits pendant la vie : TOML sans relais + réglage persistant du pensionnaire (sans v5 ni relais
    hors banc)."""
    d = dict(lire_c2() if base is None else base)
    d.pop("relais", None)
    d.pop("relais_refus", None)
    reg = lire_reglage(run, passage)
    if not banc:
        reg.pop("v5", None)
        reg.pop("relais", None)
    d.update(reg)
    return d


def purger_hors_banc(run: Path, passage: str) -> None:
    """Marqueur absent : v5 et relais retirés du réglage persistant (jamais réappliqués hors gk6)."""
    reg = lire_reglage(run, passage)
    if "v5" in reg or "relais" in reg:
        reg.pop("v5", None)
        reg.pop("relais", None)
        _ecrire(Path(run) / REGLAGE, json.dumps({"passage": passage, **reg}) + "\n")


def _ecrire(p: Path, texte: str) -> None:
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(texte)
    os.replace(tmp, p)


def _pensionnaire(c: Chemins) -> str | None:
    p = pm.lire_pensionnaire(SimpleNamespace(pensionnaire=c.run / "pensionnaire.json"))
    return p["passage"] if p else None


def _audit(ident: str, raison: str) -> None:
    ctl("audit", "banc_passage", ident, raison, delai=15)


def clone_present(nom: str) -> bool:
    """Le clone existe (RUNNING ou STOPPED) selon le ctl root (`etat`)."""
    r = ctl("etat", nom, delai=15)
    return r.returncode == 0 and r.stdout.strip() in ("RUNNING", "STOPPED")


def _vivant(nom: str) -> bool:
    r = ctl("etat", nom, delai=15)
    return r.returncode == 0 and r.stdout.strip() == "RUNNING"


def expirer(c: Chemins) -> list[str] | None:
    """Fin des sursis échus, verrou de l'orchestrateur pris sans attente (None si un passage ou une vie le tient)."""
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        faits = su.expirer(c.run, lambda nom: Clone(c, nom).detruire())  # le ctl arrête l'unité d'abord
        for p in faits:
            su.liberer_courant(c.passage_courant, c.run, p)  # sursis allumé : <run>/passage et c2.json libérés
            _audit(p, "sursis_echu")
        return faits
    finally:
        os.close(fd)


def _relancer(c: Chemins, clone: Clone, ident: str):
    """Redépose et relance l'échantillon gardé chiffré du passage (ELF seulement ; un rejeu ne relance que le clone,
    sa persistance éventuelle comprise). Rend le Popen ou None."""
    r = _lire_json(c.passages / ident / "rapport.json", 4 << 20) or {}
    arch, sha = r.get("arch"), r.get("sha256")
    if r.get("rejeu") or arch not in ARCHS or not isinstance(sha, str) or len(sha) != 64:
        return None
    from .passage import _copier, _lire_borne  # noqa: PLC0415

    z = _lire_borne(c.passages / ident / "echantillon" / f"{sha}.zip", zipae.ZIP_MAX)
    if z is None:
        raise ErreurBanc("echantillon_absent")
    octets = zipae.lire_tout(z, maxi=1)[0][1]
    _copier(clone, octets)
    compte = r.get("compte") if r.get("compte") in ("invite", "racine") else "invite"
    return clone.executer(arch, compte, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)


def vivre(c: Chemins, dormir=time.sleep, horloge=time.monotonic, racine: Path | None = None, essai: bool = False) -> str:
    """Vie du pensionnaire armé, jusqu'au retrait, à la mort du clone ou à VIE_MAX. Rend la raison de fin."""
    ident = _pensionnaire(c)
    if ident is None:
        return "sans_pensionnaire"
    if not marqueur_ok(racine, essai):
        purger_hors_banc(c.run, ident)
        _audit(ident, "pensionnaire_refus_hors_banc")
        return "hors_banc"
    clone = Clone(c, "banc-" + ident)
    c.run.mkdir(parents=True, exist_ok=True)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    proc = None
    fin = "interne"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # attend la fin d'un passage en cours (≤ 10 min)
        if _pensionnaire(c) != ident:
            fin = "retire"
            return fin
        if not clone_present(clone.nom):
            _audit(ident, "pensionnaire_clone_absent")
            (c.run / "pensionnaire.json").unlink(missing_ok=True)
            fin = "clone_absent"
            return fin
        # 0.35.0 : clone resté ALLUMÉ en sursis (C2 vivant) → repris TEL QUEL : ni redémarrage, ni relance de
        # l'échantillon (constat gk6 : redémarré, le bot garde son verrou et ne recontacte plus son C2).
        adopte = _vivant(clone.nom)
        # prolonger … vie exige l'entrée de sursis allumé (relue en root) : appelé AVANT de lever le sursis.
        prolonge = adopte and ctl("prolonger", clone.nom, "vie", delai=30).returncode == 0
        su.lever(c.run, ident)
        _ecrire(c.run / "c2.json", json.dumps(c2_pensionnaire(c.run, ident)) + "\n")
        _ecrire(c.passage_courant, ident + "\n")
        try:
            if adopte:
                # Unité du passage portée à la vie du pensionnaire ; refus : vie bornée par l'unité, tracé.
                if not prolonge:
                    _audit(ident, "pensionnaire_prolongation_refus")
                _audit(ident, "pensionnaire_adopte")
            else:
                r = ctl("demarrer-pensionnaire", clone.nom, delai=90)
                if r.returncode != 0:
                    raise ErreurBanc("demarrage_echec")
                debut = horloge()
                while not _vivant(clone.nom):
                    if horloge() - debut > 30:
                        raise ErreurBanc("demarrage_echec")
                    dormir(1)
                proc = _relancer(c, clone, ident)
            _audit(ident, "pensionnaire_vivant")
            debut = horloge()
            fin = "vie_max"
            while horloge() - debut < VIE_MAX:
                if _pensionnaire(c) != ident:
                    fin = "retire"
                    break
                if not _vivant(clone.nom):
                    fin = "clone_mort"
                    break
                dormir(PAS)
        except SystemExit:
            fin = "arret"  # SIGTERM (retrait du paquet, arrêt de l'unité)
            raise
        except ErreurBanc as e:
            fin = e.raison
        except Exception as e:  # noqa: BLE001 — le clone est détruit quoi qu'il arrive
            fin = "interne:" + type(e).__name__
        return fin
    finally:
        # Jamais de kill sur le Popen : il appartient à root (sudo), PermissionError (gk6, 13/12 09:30) empêchait
        # _terminer et laissait le clone RUNNING. L'arrêt du clone par le ctl tue l'échantillon ; _terminer d'abord.
        try:
            _terminer(c, clone, ident, fin)
        finally:
            try:
                _reaper(proc, ident)
            finally:
                os.close(fd)


def _reaper(proc, ident: str) -> None:
    """Récupère le processus de l'échantillon après l'arrêt du clone, sans jamais le tuer ; échec audité."""
    if proc is None:
        return
    try:
        proc.wait(timeout=15)
    except Exception as e:  # noqa: BLE001 — jamais bloquant
        try:
            _audit(ident, "pensionnaire_processus_" + type(e).__name__.lower()[:32])
        except Exception:  # noqa: BLE001
            pass


def _terminer(c: Chemins, clone: Clone, ident: str, fin: str) -> None:
    if _ARRET["vu"]:
        fin = "arret"
    if fin == "clone_absent" or (fin == "retire" and not clone_present(clone.nom)):
        return
    # Registre d'abord : si la destruction échoue ou est tuée, le clone reste rendu à la passe de fin des sursis.
    if _pensionnaire(c) == ident:
        (c.run / "pensionnaire.json").unlink(missing_ok=True)
    su.echoir(c.run, ident)
    ctl("arreter-pensionnaire", clone.nom, delai=40)
    ctl("arreter", clone.nom, delai=40)  # 0.35.0 : clone adopté, vivant dans l'unité du passage
    if clone.detruire():
        su.lever(c.run, ident)
    try:
        if c.passage_courant.read_text().strip() == ident:
            c.passage_courant.unlink()
            (c.run / "c2.json").unlink(missing_ok=True)
    except OSError:
        pass
    (c.run / REGLAGE).unlink(missing_ok=True)
    _audit(ident, "pensionnaire_fin_" + fin.split(":")[0])


_ARRET = {"vu": False}


def _arret(*_):
    _ARRET["vu"] = True
    sys.exit(0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbx-banc-vie")
    ap.add_argument("geste", choices=("vivre", "expirer"))
    a = ap.parse_args(argv)
    c = Chemins()
    if a.geste == "expirer":
        print(json.dumps({"detruits": expirer(c)}))
        return 0
    # Arrêt de l'unité (retrait, mise à jour) : SIGTERM → SystemExit, pour que le `finally` détruise le clone.
    signal.signal(signal.SIGTERM, _arret)
    print(json.dumps({"fin": vivre(c, racine=Path("/"))}))
    return 0
