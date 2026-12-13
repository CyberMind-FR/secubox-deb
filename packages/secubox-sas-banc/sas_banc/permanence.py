# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SBX Vivarium (#4663) — permanence : proposer → armer.

Quand le puits voit un **C2 vivant** (échange établi, pas un SYN mort) dans un passage, on émet une PROPOSITION
(`propositions.jsonl`, journal borné, une par empreinte) — jamais d'armement automatique. L'admin arme ensuite le
passage en PENSIONNAIRE (`permanence-armer ID`), un seul à la fois : le clone est maintenu vivant au-delà de
`DUREE_MAX`, borné CPU/mémoire par le cgroup du LXC (appliqué par le ctl root). `permanence-retirer ID` le relâche.

Ce module est PUR Python et testable : il tient le journal des propositions et l'état du pensionnaire unique
(`<run>/pensionnaire.json`). #4666 : armer exige le clone gardé en SURSIS (`sursis.py`) et présent (`etat`), sinon
`clone_absent`, puis lance la vie (`secubox-sas-banc-vie.service`, `vie.py`) ; retirer rend le clone à la destruction.
Invariant : un seul pensionnaire armé à la fois ; armer un autre passage sans l'avoir relâché est refusé."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from . import sursis as su
from .marqueur import marqueur_ok

# Lot B : écrivain root du pont Vivarium → DeviceLab, déclenché APRÈS un armement réussi. Il porte sa PROPRE garde gk6
# (marqueur /etc/secubox/devicelab/banc) : sur gk2 il n'écrit rien. Jamais bloquant pour l'armement.
PONT_DEVICELAB = "/usr/sbin/secubox-sas-banc-pont-devicelab"
CTL = "/usr/sbin/secubox-sas-bancctl"

ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
# Nom de modèle DeviceLab (miroir de devicelab.modeles.RE_NOM) : le modèle de device CHOISI pour l'armement (#4663).
MODELE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
LIGNES_MAX = 500
ETAT_MAX = 64 * 1024


class Refus(Exception):
    """Geste refusé ; `args[0]` est un code court [a-z_] (audit)."""


def c2_vivant(r: dict) -> list[dict]:
    """Entrées C2 d'un rapport qui ont un échange ÉTABLI : paquets au-delà des seuls SYN ET octets reçus > 0.
    Un SYN mort (paquets == syn, octets 0) n'est PAS vivant. Rend la liste des entrées vivantes (proto/port/dest)."""
    vivants = []
    for source in (r.get("c2"), r.get("contacts")):
        for c in source or []:
            if not isinstance(c, dict):
                continue
            try:
                paquets = int(c.get("paquets") or 0)
                syn = int(c.get("syn") or 0)
                octets = int(c.get("octets") or 0)
            except (TypeError, ValueError):
                continue
            if paquets > syn and octets > 0:
                vivants.append({"proto": c.get("proto"), "port": c.get("port"), "dest": c.get("dest")})
    return vivants


def empreinte(r: dict) -> str | None:
    """Empreinte du passage pour dé-doublonner les propositions : session si rejeu, sinon sha256 de l'échantillon."""
    rj = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else None
    if rj and isinstance(rj.get("session"), str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", rj["session"]):
        return "session:" + rj["session"]
    sha = r.get("sha256")
    return sha if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) else None


def lire(chemin: Path, n: int = 20) -> list[dict]:
    """Lit un journal jsonl borné, sans suivre de lien ; lignes illisibles ignorées."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    with os.fdopen(fd, "rb") as f:
        lignes = f.read(4 << 20).splitlines()
    out = []
    for x in lignes:
        try:
            v = json.loads(x)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out[-n:] if n else out


def proposer(chemin: Path, r: dict) -> dict | None:
    """Ajoute une proposition de permanence si le passage a un C2 vivant et que son empreinte n'a jamais proposé ;
    rend la proposition écrite, sinon None. Journal borné à LIGNES_MAX, réécrit atomiquement sous verrou."""
    vivants = c2_vivant(r)
    emp = empreinte(r)
    pid = r.get("id")
    if not vivants or emp is None or not isinstance(pid, str) or not ID.fullmatch(pid):
        return None
    verrou = os.open(chemin.with_name(".propositions.verrou"),
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        tout = lire(chemin, 0)
        # Même empreinte : une proposition ARMÉE reste ; une proposition non armée est REMPLACÉE par le passage le plus
        # récent (#4666 : seul son clone peut être encore en sursis ; l'ancien est détruit, l'armer échouerait).
        if any(p.get("empreinte") == emp and p.get("arme") for p in tout):
            return None
        if any(p.get("empreinte") == emp and p.get("passage") == pid for p in tout):
            return None
        tout = [p for p in tout if p.get("empreinte") != emp]
        ports = sorted({f"{v.get('proto', '?')}/{v.get('port', '?')}" for v in vivants})
        p = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "passage": pid, "empreinte": emp,
             "arch": r.get("arch"), "c2": ports[:8], "arme": False}
        tout = (tout + [p])[-LIGNES_MAX:]
        tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            f.write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in tout))
        os.replace(tmp, chemin)
        return p
    finally:
        os.close(verrou)


class Chemins:
    def __init__(self, racine: Path | None = None):
        r = Path(racine) if racine else Path("/")
        self.racine, self.essai = r, racine is not None
        self.run = r / "run/secubox-sas-banc"
        self.pensionnaire = self.run / "pensionnaire.json"
        self.audit = r / "var/log/secubox/audit.log"
        # #4674 : geste de la page (API) → demande déposée ici, appliquée en root par `permanence-appliquer`.
        self.demande = self.run / "demande-pensionnaire"
        self.reglage = r / "run/secubox-sas-banc-reglage"
        self.resultat = self.reglage / "resultat-pensionnaire.json"


def _gid_banc() -> int:
    import grp  # noqa: PLC0415

    return grp.getgrnam("secubox-sas-banc").gr_gid


def lire_pensionnaire(c: Chemins) -> dict | None:
    """Pensionnaire courant (`{passage, depuis}`) ou None ; absent/illisible/invalide ⇒ None (aucun pensionnaire)."""
    try:
        fd = os.open(c.pensionnaire, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > ETAT_MAX:
            return None
        try:
            d = json.loads(f.read(ETAT_MAX + 1))
        except ValueError:
            return None
    return d if isinstance(d, dict) and ID.fullmatch(str(d.get("passage") or "")) else None


def _ecrire_pensionnaire(c: Chemins, data: dict) -> None:
    """Double tampon : fantôme O_EXCL → remplacement atomique ; pensionnaire.json root:secubox-sas-banc 0640."""
    texte = json.dumps(data) + "\n"
    fantome = c.pensionnaire.with_name("pensionnaire.json.nouveau")
    fantome.unlink(missing_ok=True)
    fd = os.open(fantome, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
            if not c.essai:
                os.fchown(f.fileno(), 0, _gid_banc())
        os.replace(fantome, c.pensionnaire)
    finally:
        fantome.unlink(missing_ok=True)


def _marquer_arme(c: Chemins, passage: str) -> None:
    """Marque la proposition du passage comme armée (arme=True) dans propositions.jsonl, si le journal existe."""
    chemin = c.run / "propositions.jsonl"
    verrou_chemin = chemin.with_name(".propositions.verrou")
    try:
        verrou = os.open(verrou_chemin, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    except OSError:
        return
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        tout = lire(chemin, 0)
        if not tout:
            return
        change = False
        for p in tout:
            if p.get("passage") == passage and not p.get("arme"):
                p["arme"] = True
                change = True
        if not change:
            return
        tmp = chemin.with_name(f".{chemin.name}.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as f:
            f.write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in tout))
        os.replace(tmp, chemin)
    finally:
        os.close(verrou)


def _journal(c: Chemins, passage: str, raison: str, acteur: str | None = None) -> None:
    c.audit.parent.mkdir(parents=True, exist_ok=True)
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "banc_passage",
                        "passage": passage, "raison": raison, **({"acteur": acteur} if acteur else {})},
                       ensure_ascii=False)
    fd = os.open(c.audit, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "a") as f:
        f.write(ligne + "\n")


def declencher_pont(c: Chemins) -> None:
    """Lance l'écrivain root du pont DeviceLab (Lot B) après un armement réussi : il lit pensionnaire.json, et
    n'écrit la demande QUE sur le banc gk6 (sa propre garde). Jamais bloquant ni fatal pour l'armement : toute erreur
    est avalée (une box sans DeviceLab, ou gk2, continue normalement). En essai, ne tourne que si SBX_SAS_BANC_PONT
    désigne l'écrivain (sinon no-op, pour ne pas perturber les tests purs de permanence)."""
    if c.essai:
        pont = os.environ.get("SBX_SAS_BANC_PONT")
        if not pont:
            return
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "SECUBOX_SAS_BANC_ESSAI": str(c.racine)}
        lib = os.environ.get("SBX_SAS_BANC_LIB")
        if lib:
            env["SBX_SAS_BANC_LIB"] = lib
        argv = [sys.executable, "-I", pont]
    else:
        pont = PONT_DEVICELAB
        if not os.path.isfile(pont):
            return
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
        # Le service pensionnaire tourne en ProtectSystem=strict : l'écrivain doit écrire /run/secubox-devicelab et
        # /var/lib/secubox-devicelab-sessions (appartenant à secubox-devicelab, hors de NOTRE bac à sable).
        # systemd-run le lance dans le contexte de PID 1, hors du namespace durci (patron MODULE-COMPLIANCE :
        # system-driving op depuis un service strict → systemd-run, jamais subprocess/sudo simple).
        argv = ["/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet", pont]
    try:
        subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass


def clone_present(c: Chemins, passage: str) -> bool:
    """Le clone banc-<passage> existe (RUNNING ou STOPPED), selon le ctl root (`etat`, lxc-info). En essai : le
    dossier <racine>/data/lxc/sas-banc-clones/banc-<passage> existe."""
    nom = "banc-" + passage
    if c.essai:
        return (c.racine / "data/lxc/sas-banc-clones" / nom).is_dir()
    try:
        r = subprocess.run([CTL, "etat", nom], capture_output=True, text=True, timeout=20, check=False,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() in ("RUNNING", "STOPPED")


def _systemctl(c: Chemins, verbe: str, unite: str) -> bool:
    """systemctl start --no-block / is-active d'une unité FIXE du banc ; en essai : rien (False)."""
    if c.essai:
        return False
    argv = ["/usr/bin/systemctl", verbe, "--quiet", unite] if verbe == "is-active" else \
        ["/usr/bin/systemctl", verbe, "--no-block", unite]
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              check=False, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def armer(c: Chemins, passage: str, acteur: str | None = None, modele: str | None = None) -> dict:
    """Arme le passage en pensionnaire UNIQUE. Refus si un autre passage est déjà pensionnaire. Idempotent sur le
    même passage. Rend {ok, raison}. L'application cgroup/keepalive est faite ENSUITE par le ctl root.
    Lecture + écriture sous verrou exclusif : l'unicité est structurelle, pas seulement garantie par l'O_EXCL.
    `modele` (facultatif, #4663) : modèle de device DeviceLab choisi par l'admin, enregistré avec le pensionnaire s'il
    respecte le motif ; absent ⇒ rien n'est enregistré et le pont retombe sur le défaut (iot-telnet-busybox)."""
    try:
        if not ID.fullmatch(passage or ""):
            raise Refus("passage_invalide")
        verrou = os.open(c.pensionnaire.with_name(".pensionnaire.verrou"),
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            fcntl.flock(verrou, fcntl.LOCK_EX)
            actuel = lire_pensionnaire(c)
            if actuel is not None and actuel.get("passage") != passage:
                raise Refus("pensionnaire_deja_pris")
            # #4666 : on n'arme qu'un clone VIVANT gardé en sursis (C2 vivant, 30 min), jamais un clone détruit.
            if not marqueur_ok(c.racine, c.essai):
                raise Refus("hors_banc")  # #4666 : un pensionnaire ne vit que sur le banc (gk6), jamais gk2
            if actuel is None and not (su.valide(c.run, passage) and clone_present(c, passage)):
                raise Refus("clone_absent")
            if actuel is None:
                etat = {"passage": passage, "depuis": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                if isinstance(modele, str) and MODELE.fullmatch(modele):
                    etat["modele"] = modele
                _ecrire_pensionnaire(c, etat)
        finally:
            os.close(verrou)
        _marquer_arme(c, passage)
        _journal(c, passage, "permanence_armer", acteur)
        _systemctl(c, "start", "secubox-sas-banc-vie.service")  # vie du clone (#4666), sans attendre
        declencher_pont(c)  # Lot B : construire la demande DeviceLab (gardé gk6 côté écrivain), jamais bloquant
        return {"ok": True, "raison": "armer"}
    except Refus as e:
        raison = str(e.args[0]) if e.args else "refus"
        try:
            _journal(c, passage or "-", "permanence_refus_" + raison, acteur)
        except OSError:
            pass
        return {"ok": False, "raison": raison}


def retirer(c: Chemins, passage: str, acteur: str | None = None) -> dict:
    """Relâche le pensionnaire si c'est bien ce passage (ou sans condition si l'état est absent). Rend {ok, raison}."""
    try:
        if not ID.fullmatch(passage or ""):
            raise Refus("passage_invalide")
        actuel = lire_pensionnaire(c)
        if actuel is not None and actuel.get("passage") != passage:
            raise Refus("pas_ce_pensionnaire")
        try:
            os.unlink(c.pensionnaire)
        except OSError:
            pass
        # #4666 : la vie voit le retrait (≤ 10 s) et détruit le clone ; sans vie active, le clone est rendu à la passe
        # de fin des sursis (sursis échu), lancée tout de suite.
        if not _systemctl(c, "is-active", "secubox-sas-banc-vie.service"):
            try:
                su.echoir(c.run, passage, None if c.essai else _gid_banc())
            except (OSError, KeyError, ValueError):
                pass
            _systemctl(c, "start", "secubox-sas-banc-sursis.service")
        (c.run / "pensionnaire-c2.json").unlink(missing_ok=True)
        _journal(c, passage, "permanence_retirer", acteur)
        return {"ok": True, "raison": "retirer"}
    except Refus as e:
        raison = str(e.args[0]) if e.args else "refus"
        try:
            _journal(c, passage or "-", "permanence_refus_" + raison, acteur)
        except OSError:
            pass
        return {"ok": False, "raison": raison}


# ---------------------------------------------------------------- demande de la page (API → ctl root, #4674)
DEMANDE_MAX = 4096
ACTEUR = re.compile(r"[A-Za-z0-9._@-]{1,64}")


# #4666 Partie B (DHT) et Partie A restante (collecte) : action de la page → geste vivarium, pensionnaire courant seul.
ACTIONS_VIVARIUM = {"dht-armer": "v5-armer", "dht-retirer": "v5-desarmer",
                    "collecte-armer": "collecte-armer", "collecte-retirer": "collecte-desarmer"}


def demande_valide(corps: bytes) -> dict:
    """{acteur, action armer|retirer|dht-armer|dht-retirer|collecte-armer|collecte-retirer, passage} aux motifs
    stricts, plus un `modele` FACULTATIF (nom de device DeviceLab, #4663) ; sinon Refus("demande_invalide")."""
    try:
        d = json.loads(corps)
    except ValueError:
        raise Refus("demande_invalide") from None
    if (not isinstance(d, dict) or set(d) not in ({"acteur", "action", "passage"}, {"acteur", "action", "passage", "modele"})
            or d["action"] not in ("armer", "retirer", *ACTIONS_VIVARIUM)
            or not isinstance(d["acteur"], str) or not ACTEUR.fullmatch(d["acteur"])
            or not isinstance(d["passage"], str) or not ID.fullmatch(d["passage"])
            or ("modele" in d and not (isinstance(d["modele"], str) and MODELE.fullmatch(d["modele"])))):
        raise Refus("demande_invalide")
    return d


def ecrire_demande(run: Path, acteur: str, action: str, passage: str, modele: str | None = None) -> None:
    """Dépôt atomique de la demande (API) : un seul fichier, la plus récente gagne. `modele` (facultatif) n'est écrit
    que s'il est fourni : une demande sans modèle reste {acteur, action, passage} (rétro-compatible)."""
    d = {"acteur": acteur, "action": action, "passage": passage}
    if modele:
        d["modele"] = modele
    corps = json.dumps(d).encode()
    demande_valide(corps)
    tmp = Path(run) / f".demande-pensionnaire.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(corps)
    os.replace(tmp, Path(run) / "demande-pensionnaire")


def _lire_demande(c: Chemins) -> dict:
    try:
        fd = os.open(c.demande, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise Refus("demande_absente") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > DEMANDE_MAX:
            raise Refus("demande_invalide")
        if not c.essai:
            import pwd  # noqa: PLC0415
            try:
                attendu = pwd.getpwnam("secubox-sas-banc").pw_uid
            except KeyError:
                raise Refus("compte_absent") from None
            if st.st_uid != attendu:
                raise Refus("demande_proprietaire")
        return demande_valide(f.read(DEMANDE_MAX + 1))


def _resultat(c: Chemins, r: dict, acteur: str, action: str | None, passage: str | None) -> dict:
    out = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": bool(r["ok"]), "raison": r["raison"],
           "acteur": acteur, "action": action, "passage": passage}
    c.reglage.mkdir(parents=True, exist_ok=True)
    tmp = c.reglage / f".resultat-pensionnaire.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(out, f)
        if not c.essai:
            os.fchown(f.fileno(), 0, _gid_banc())
    os.replace(tmp, c.resultat)
    return out


def appliquer(c: Chemins) -> dict:
    """Traite la demande déposée par l'API : armer/retirer (audit fait par armer/retirer, acteur compris), résultat
    déposé pour la page, demande retirée dans tous les cas."""
    try:
        try:
            d = _lire_demande(c)
        except Refus as e:
            raison = str(e.args[0]) if e.args else "refus"
            try:
                _journal(c, "-", "permanence_refus_" + raison)
            except OSError:
                pass
            return _resultat(c, {"ok": False, "raison": raison}, "inconnu", None, None)
        if d["action"] in ACTIONS_VIVARIUM:
            # #4666 Partie B (DHT) et Partie A restante (collecte) : geste du PENSIONNAIRE armé seulement ;
            # vivarium.appliquer refuse hors banc (gk6). Revérifié en root : le passage doit être le pensionnaire courant.
            from sas_banc import vivarium  # noqa: PLC0415
            pens = lire_pensionnaire(c)
            if pens is None or pens.get("passage") != d["passage"]:
                r = {"ok": False, "raison": "pas_ce_pensionnaire"}
                try:
                    _journal(c, d["passage"], "permanence_refus_pas_ce_pensionnaire", d["acteur"])
                except OSError:
                    pass
                return _resultat(c, r, d["acteur"], d["action"], d["passage"])
            geste = ACTIONS_VIVARIUM[d["action"]]
            r = vivarium.appliquer(vivarium.Chemins(c.racine if c.essai else None), geste, d["passage"])
            return _resultat(c, r, d["acteur"], d["action"], d["passage"])
        if d["action"] == "armer" and not any(p.get("passage") == d["passage"] for p in lire(c.run / "propositions.jsonl", 0)):
            # La page n'arme qu'une proposition (C2 vivant vu par le puits) ; revérifié ici, en root.
            r = {"ok": False, "raison": "sans_proposition"}
            try:
                _journal(c, d["passage"], "permanence_refus_sans_proposition", d["acteur"])
            except OSError:
                pass
            return _resultat(c, r, d["acteur"], d["action"], d["passage"])
        if d["action"] == "armer":
            r = armer(c, d["passage"], d["acteur"], d.get("modele"))
        else:
            r = retirer(c, d["passage"], d["acteur"])
        return _resultat(c, r, d["acteur"], d["action"], d["passage"])
    finally:
        c.demande.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="permanence")
    ap.add_argument("geste", choices=("armer", "retirer", "appliquer"))
    ap.add_argument("passage", nargs="?")
    ap.add_argument("--racine", type=Path, default=None)
    a = ap.parse_args(argv)
    if a.racine is None and os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 1
    c = Chemins(a.racine)
    if a.geste == "appliquer":
        if a.passage is not None:
            ap.error("appliquer : aucun argument")
        r = appliquer(c)
    elif a.passage is None:
        ap.error("passage requis")
    else:
        r = armer(c, a.passage) if a.geste == "armer" else retirer(c, a.passage)
    print(json.dumps({"ok": r["ok"], "raison": r["raison"]}))
    return 0 if r["ok"] else 1
