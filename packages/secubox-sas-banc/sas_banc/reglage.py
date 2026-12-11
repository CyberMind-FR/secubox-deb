# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Réglage du relais Tor du simulateur de C2 (#4634, 0.15.0) : `[c2.relais_tor]` de /etc/secubox/sas-banc.toml.

Deux moitiés, sans écriture root depuis l'API :
- l'API (utilisateur secubox-sas-banc, sans droit sur /etc) LIT le réglage (`lire`, `masquer_destination`, `tor_etat`) et
  DÉPOSE une demande JSON dans /run/secubox-sas-banc/demande-relais ; une unité `.path` lance alors, en root,
  `secubox-sas-bancctl relais-appliquer` ;
- le ctl root (`appliquer`) relit la demande avec des motifs stricts, écrit la config en DOUBLE TAMPON (copie fantôme
  `.nouveau` dans le même dossier → validation par le lecteur même du puits → copie `.avant` pour le retour arrière →
  remplacement atomique → relecture, retour arrière si la relecture diffère), journalise dans audit.log et dépose le
  résultat dans /run/secubox-sas-banc-reglage/resultat.json (dossier à root : l'API n'y écrit pas).

La destination n'est jamais servie en clair : `masquer_destination` ne garde que le premier octet et le port. Une
destination venue d'un passage (« depuis_passage ») est lue côté serveur dans son rapport, jamais envoyée à la page.
Le relais ne s'active que vers une adresse IPv4 PUBLIQUE ; il reste désactivé par défaut (aucun effet sans demande).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path

from .clone import MODES_RELAIS, RELAIS_PASSAGE_MAX, lire_c2

DEMANDE_MAX = 4096
CONF_MAX = 256 * 1024
ACTEUR = re.compile(r"[A-Za-z0-9._@-]{1,64}")
_DEST = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})")
_ENTETE = re.compile(r"^\s*\[c2\.relais_tor\]\s*(#.*)?$")
_AUTRE_ENTETE = re.compile(r"^\s*\[")
_CLE = {"actif": re.compile(r"^\s*actif\s*="), "destination": re.compile(r"^\s*destination\s*="),
        "mode": re.compile(r"^\s*mode\s*=")}
RAPPORT_MAX = 8 << 20
PASSAGES_SCRUTES = 200  # #4671 : passages récents relus au plus pour retrouver les C2 d'un échantillon
SOCKS_PORT = 9058
DROP_IN = "80-secubox-sas-banc.conf"


class Refus(Exception):
    """Demande refusée ; `args[0]` est un code court [a-z_] (audit, page)."""


def valider_destination(s) -> str | None:
    """« ip:port » avec une IPv4 publique et un port 1-65535 ; sinon None. Aucun nom, aucun IPv6 (le puits ne demande
    que des adresses IPv4 au SOCKS de Tor)."""
    m = _DEST.fullmatch(str(s or "").strip())
    if not m:
        return None
    try:
        ip = ipaddress.IPv4Address(m.group(1))
    except ValueError:
        return None
    port = int(m.group(2))
    if not ip.is_global or not 0 < port < 65536 or str(ip) != m.group(1):
        return None
    return f"{ip}:{port}"


def masquer_destination(s) -> str | None:
    """« 203.x.x.x:6667 » : premier octet et port seulement (une destination peut être l'infrastructure de l'attaquant)."""
    m = _DEST.fullmatch(str(s or ""))
    return f"{m.group(1).split('.')[0]}.x.x.x:{m.group(2)}" if m else None


def lire(conf: Path) -> dict:
    """État du réglage, sans la destination en clair. Fichier absent ou invalide : relais inactif."""
    out = {"actif": False, "mode": "fixe", "destination": None, "destination_masquee": None, "valide": False,
           "socks_local": True, "duree_max": None, "octets_max": None}
    try:
        t = tomllib.loads(Path(conf).read_text(encoding="utf-8")).get("c2", {}).get("relais_tor")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError, AttributeError):
        return out
    if not isinstance(t, dict):
        return out
    dest = t.get("destination") if isinstance(t.get("destination"), str) else None
    out["actif"] = t.get("actif") is True
    out["mode"] = t["mode"] if t.get("mode") in MODES_RELAIS else ("fixe" if "mode" not in t else None)
    out["destination"] = valider_destination(dest)
    out["destination_masquee"] = masquer_destination(out["destination"])
    r = lire_c2(conf).get("relais")
    out["valide"] = bool(r)
    out["socks_local"] = bool(re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", str(t.get("socks") or f"127.0.0.1:{SOCKS_PORT}")))
    for k in ("duree_max", "octets_max"):
        out[k] = r[k] if r else (t.get(k) if isinstance(t.get(k), int) and not isinstance(t.get(k), bool) else None)
    return out


def tor_etat(proc_tcp: Path, torrc_d: Path) -> dict:
    """Sous-système Tor, en LECTURE SEULE : SOCKS dédié à l'écoute (127.0.0.1:9058 dans /proc/net/tcp) et drop-in posé."""
    ecoute = False
    attendu = f"0100007F:{SOCKS_PORT:04X}"
    try:
        for ligne in Path(proc_tcp).read_text().splitlines()[1:]:
            c = ligne.split()
            if len(c) > 3 and c[1] == attendu and c[3] == "0A":  # 0A = LISTEN
                ecoute = True
                break
    except OSError:
        pass
    drop = (Path(torrc_d) / DROP_IN).is_file()
    return {"drop_in": drop, "ecoute": ecoute, "disponible": ecoute}


def c2_du_rapport(rapport: dict | None, n: int = 1) -> list[str]:
    """Destinations C2 « ip:port » TCP publiques d'un rapport, du groupe le plus actif au moins actif, uniques, `n` au
    plus (non masquées : usage serveur seulement). Les groupes viennent du puits (c2_groupes, flux de commande classés
    C2), jamais d'un simple contact : un balayage ou une cible d'attaque n'y figure pas."""
    if not isinstance(rapport, dict):
        return []
    groupes = [g for g in (rapport.get("c2_groupes") or []) if isinstance(g, dict) and g.get("proto") == "tcp"]
    groupes.sort(key=lambda g: -(g.get("flux") if isinstance(g.get("flux"), int) else 0))
    out: list[str] = []
    for g in groupes:
        for ex in g.get("exemples") or []:
            if not isinstance(ex, str) or len(out) >= n:
                continue
            v = valider_destination(ex if ":" in ex else f"{ex}:{g.get('port')}")
            if v and v not in out:
                out.append(v)
    return out


def suggerer(rapport: dict | None) -> str | None:
    """Destination C2 « ip:port » TCP la plus active du rapport d'un passage (non masquée : usage serveur seulement)."""
    l = c2_du_rapport(rapport, 1)
    return l[0] if l else None


def _rapport_borne(p: Path) -> dict | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        b = f.read(RAPPORT_MAX + 1)
    try:
        d = json.loads(b) if len(b) <= RAPPORT_MAX else None
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")


def c2_de_l_echantillon(passages: Path, sha256: str, n: int = RELAIS_PASSAGE_MAX, exclure: str | None = None) -> list[str]:
    """Mode « passage » (#4671) : C2 déjà identifiés par le puits pour CET échantillon (même sha256) dans ses passages
    antérieurs, du plus récent au plus ancien ; `n` au plus (borne dure RELAIS_PASSAGE_MAX), IPv4 publiques seulement
    (valider_destination). Liste vide : aucun relais pour ce passage (le simulateur répond, comme sans relais)."""
    n = max(0, min(int(n), RELAIS_PASSAGE_MAX))
    if not _SHA.fullmatch(str(sha256 or "")) or n == 0:
        return []
    try:
        noms = sorted((e.name for e in os.scandir(passages) if _ID.fullmatch(e.name) and e.name != exclure
                       and e.is_dir(follow_symlinks=False)), reverse=True)[:PASSAGES_SCRUTES]
    except OSError:
        return []
    out: list[str] = []
    for nom in noms:
        r = _rapport_borne(Path(passages) / nom / "rapport.json")
        if not r or r.get("sha256") != sha256:
            continue
        for d in c2_du_rapport(r, n):
            if d not in out and len(out) < n:
                out.append(d)
        if len(out) >= n:
            break
    return out


# ---------------------------------------------------------------- demande (API → ctl root)

def demande_valide(corps: bytes) -> dict:
    try:
        d = json.loads(corps)
    except ValueError:
        raise Refus("demande_invalide") from None
    if not isinstance(d, dict) or set(d) - {"acteur", "actif", "destination", "mode"} or not isinstance(d.get("actif"), bool):
        raise Refus("demande_invalide")
    mode = d.get("mode")
    if mode is not None and mode not in MODES_RELAIS:
        raise Refus("mode_invalide")
    acteur = d.get("acteur")
    if not isinstance(acteur, str) or not ACTEUR.fullmatch(acteur):
        raise Refus("acteur_invalide")
    dest = d.get("destination")
    if dest is not None:
        dest = valider_destination(dest)
        if dest is None:
            raise Refus("destination_invalide")
    return {"acteur": acteur, "actif": d["actif"], "destination": dest, "mode": mode}


def ecrire_demande(run: Path, acteur: str, actif: bool, destination: str | None, mode: str | None = None) -> None:
    """Dépôt atomique de la demande (API) : un seul fichier, la plus récente gagne."""
    tmp = Path(run) / f".demande-relais.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        d = {"acteur": acteur, "actif": actif, "destination": destination}
        if mode is not None:
            d["mode"] = mode
        json.dump(d, f)
    os.replace(tmp, Path(run) / "demande-relais")


# ---------------------------------------------------------------- édition du TOML

def _ligne(cle: str, valeur) -> str:
    return f"{cle} = {json.dumps(valeur)}"  # booléen -> true/false, chaîne -> "…" (déjà validée)


def modifier_texte(texte: str, actif: bool, destination: str | None, mode: str | None = None) -> str:
    """Remplace `actif` (et `destination`, `mode` si fournis) dans [c2.relais_tor] sans toucher au reste ; section
    ajoutée si absente."""
    lignes = texte.split("\n")
    debut = next((i for i, ln in enumerate(lignes) if _ENTETE.match(ln)), None)
    voulu = {"actif": _ligne("actif", actif)}
    if destination is not None:
        voulu["destination"] = _ligne("destination", destination)
    if mode is not None:
        voulu["mode"] = _ligne("mode", mode)
    if debut is None:
        suite = ["", "[c2.relais_tor]"] + list(voulu.values()) + [""]
        base = texte if texte.endswith("\n") or not texte else texte + "\n"
        return base + "\n".join(suite)
    fin = next((i for i in range(debut + 1, len(lignes)) if _AUTRE_ENTETE.match(lignes[i])), len(lignes))
    corps, vus = [], set()
    for ln in lignes[debut + 1:fin]:
        for cle, motif in _CLE.items():
            if cle in voulu and motif.match(ln):
                if cle in vus:
                    ln = None  # doublon : retiré (TOML refuserait la redéfinition)
                else:
                    vus.add(cle)
                    ln = voulu[cle]
                break
        if ln is not None:
            corps.append(ln)
    manque = [voulu[c] for c in voulu if c not in vus]
    # nouvelles clés juste après l'en-tête (avant d'éventuelles lignes vides de fin de section)
    return "\n".join(lignes[:debut + 1] + manque + corps + lignes[fin:])


# ---------------------------------------------------------------- application (ctl root)

class Chemins:
    def __init__(self, racine: Path | None = None):
        r = Path(racine) if racine else Path("/")
        self.racine, self.essai = r, racine is not None
        self.conf = r / "etc/secubox/sas-banc.toml"
        self.run = r / "run/secubox-sas-banc"
        self.demande = self.run / "demande-relais"
        self.reglage = r / "run/secubox-sas-banc-reglage"
        self.resultat = self.reglage / "resultat.json"
        self.audit = r / "var/log/secubox/audit.log"
        self.torrc_d = r / "etc/tor/torrc.d"
        self.modele_tor = r / "usr/share/secubox-sas-banc/tor-sas-banc.conf"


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
                raise Refus("demande_proprietaire") from None
        return demande_valide(f.read(DEMANDE_MAX + 1))


def _journal(c: Chemins, acteur: str, raison: str, dest, mode: str | None = None) -> None:
    c.audit.parent.mkdir(parents=True, exist_ok=True)
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "banc_relais", "passage": "-",
                        "raison": raison, "acteur": acteur, "destination": masquer_destination(dest),
                        **({"mode": mode} if mode else {})}, ensure_ascii=False)
    fd = os.open(c.audit, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "a") as f:
        f.write(ligne + "\n")


def _resultat(c: Chemins, ok: bool, raison: str, acteur: str, actif: bool, dest, mode: str | None = None) -> dict:
    r = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ok": ok, "raison": raison, "acteur": acteur,
         "actif": actif, "destination": masquer_destination(dest), "mode": mode}
    c.reglage.mkdir(parents=True, exist_ok=True)
    if not c.essai:
        os.chown(c.reglage, 0, _gid_banc())
        os.chmod(c.reglage, 0o750)
    tmp = c.reglage / f".resultat.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(r, f)
    if not c.essai:
        os.chown(tmp, 0, _gid_banc())
    os.replace(tmp, c.resultat)
    return r


def _gid_banc() -> int:
    import grp  # noqa: PLC0415
    return grp.getgrnam("secubox-sas-banc").gr_gid


def _installer_dropin(c: Chemins, recharger) -> None:
    """Prérequis de l'activation : SOCKS dédié de Tor. Dossier torrc.d absent : refus ; drop-in absent : copié depuis le
    modèle du paquet (atomique) puis `tor` rechargé. Jamais rien à la désactivation."""
    if not c.torrc_d.is_dir() or c.torrc_d.is_symlink():
        raise Refus("tor_absent")
    cible = c.torrc_d / DROP_IN
    if cible.is_file():
        return
    try:
        modele = c.modele_tor.read_bytes()
    except OSError:
        raise Refus("modele_tor_absent") from None
    tmp = c.torrc_d / f".{DROP_IN}.nouveau"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(modele)
    os.replace(tmp, cible)
    if not recharger():
        cible.unlink(missing_ok=True)
        raise Refus("tor_rechargement")


def _recharger_tor() -> bool:
    try:
        return subprocess.run(["systemctl", "reload", "tor"], timeout=30, capture_output=True).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _ecrire_conf(c: Chemins, actif: bool, destination: str | None, mode: str | None = None) -> None:
    """Double tampon : fantôme → validation → copie de repli → remplacement atomique → relecture (sinon retour arrière)."""
    try:
        st = os.lstat(c.conf)
        if not stat.S_ISREG(st.st_mode) or st.st_size > CONF_MAX:
            raise Refus("conf_invalide")
        texte = c.conf.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise Refus("conf_illisible") from None
    nouveau = modifier_texte(texte, actif, destination, mode)
    fantome = c.conf.with_name(c.conf.name + ".nouveau")
    avant = c.conf.with_name(c.conf.name + ".avant")
    fantome.unlink(missing_ok=True)
    fd = os.open(fantome, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(nouveau)
        f.flush()
        os.fsync(f.fileno())
    try:
        shutil.copymode(c.conf, fantome)
        if not c.essai:
            os.chown(fantome, st.st_uid, st.st_gid)
        try:
            tomllib.loads(nouveau)
        except tomllib.TOMLDecodeError:
            raise Refus("toml_invalide") from None
        lu = lire(fantome)
        if lu["actif"] != actif or (actif and (not lu["valide"] or (destination and lu["destination"] != destination)
                                               or (mode and lu["mode"] != mode))):
            raise Refus("validation_echec")
        shutil.copy2(c.conf, avant)
        os.replace(fantome, c.conf)
    finally:
        fantome.unlink(missing_ok=True)
    apres = lire(c.conf)
    if apres["actif"] != actif or (actif and not apres["valide"]):
        shutil.copy2(avant, c.conf)
        raise Refus("relecture_echec")


def appliquer(c: Chemins, recharger=None) -> dict:
    """Traite la demande déposée : jamais d'exception hors Refus, demande retirée dans tous les cas."""
    # Arbre d'essai : jamais de vrai `systemctl reload tor` (le test injecte ce qu'il veut vérifier).
    recharger = recharger or ((lambda: True) if c.essai else _recharger_tor)
    acteur, actif, dest, mode = "inconnu", False, None, None
    try:
        try:
            d = _lire_demande(c)
            acteur, actif, dest, mode = d["acteur"], d["actif"], d["destination"], d["mode"]
            if actif:
                actuel = lire(c.conf)
                # #4671 : une destination fournie sans mode = relais fixe (rétrocompatible) ; mode absent : celui réglé.
                mode = mode or ("fixe" if dest else (actuel["mode"] or "fixe"))
                if mode == "fixe":
                    dest = dest or actuel["destination"]
                    if not dest:
                        raise Refus("destination_requise")
                _installer_dropin(c, recharger)
            _ecrire_conf(c, actif, dest if actif else None, mode if actif else None)
        except Refus as e:
            raison = str(e.args[0]) if e.args else "refus"
            _journal(c, acteur, "refus_" + raison, dest)
            return _resultat(c, False, raison, acteur, actif, dest)
        m = mode if actif else None
        _journal(c, acteur, "active" if actif else "desactive", dest if actif else None, m)
        return _resultat(c, True, "active" if actif else "desactive", acteur, actif, dest if actif else None, m)
    finally:
        c.demande.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="relais-appliquer")
    ap.add_argument("--racine", type=Path, default=None)
    a = ap.parse_args(argv)
    if a.racine is None and os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 1
    r = appliquer(Chemins(a.racine))
    print(json.dumps({"ok": r["ok"], "raison": r["raison"]}))
    return 0 if r["ok"] else 1
