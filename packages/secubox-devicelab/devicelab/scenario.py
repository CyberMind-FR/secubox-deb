#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Dialogue C2 capturé → scénario rejouable hors ligne par le puits, mode « script » (#4650).

Source : `passages/<id>/c2/<n>-<ip>_<port>.echange.json` (+ `.canal.txt`, copie non tronquée), écrits par le puits
de `secubox-sas-banc`. Cible : `<racine>/scenarios/<modele>/<empreinte>.json`, format
`secubox-devicelab/c2-scenario/1` (contrat de `internal/puits/script.go`), mode 0640, création exclusive (immuable).

- Seuls les ⬇️ d'origine `relais` (vrai dialogue C2) deviennent des réponses ; les réponses toutes faites du puits
  (`puits`), un rejeu (`script`) ou une émulation (`emule`) sont écartés. Un ⬇️ SANS `origine` ⇒ refus (capture
  antérieure à l'origine : on ne sait pas si c'est un ordre).
- ⬆️ = repère, jamais l'égalité stricte : `prefixe_stable` (voir sa doc), ou `repere: longueur` sans préfixe stable.
- `delai_ms` = écart avec le segment GARDÉ précédent (début de connexion pour le premier).
- Une entrée `connexions[]` par connexion C2 (avant/après redémarrage) ; `segments` (rejoués par le puits à CHAQUE
  connexion) = la première.
- Tronqué (segments omis, canal plafonné, segment > 512 octets non retrouvé dans canal.txt, > 4096 segments) ⇒
  `incomplet: true`.
- Sources lues `O_NOFOLLOW` sous un descripteur du passage : aucun lien suivi (ni fichier, ni `c2/`).
- `destination` en clair : fichier réservé à l'administrateur (0640), jamais servi à une lecture anonyme.
"""
from __future__ import annotations

import base64
import grp
import json
import os
import re
import stat
from pathlib import Path

FORMAT = "secubox-devicelab/c2-scenario/1"
OCTETS_MAX = 1 << 20  # ScenarioOctetsMax (script.go)
SEGMENTS_MAX = 4096  # ScenarioSegmentMax (script.go)
PREFIXE_MAX = 16
PREFIXE_MIN = 4  # en deçà, un repère ne discrimine rien ({, \x00, G) ⇒ repère longueur
CONNEXIONS_MAX = 16  # connexions gardées dans connexions[] (au-delà : incomplet, connexions_omises)
ECHANGES_MAX = 64  # .echange.json lus au plus, dans l'ordre (au-delà : incomplet, echanges_non_lus)
GROUPE = "secubox-devicelab"  # API (construire) et puits tournent sous secubox-devicelab
RACINE = Path("/data/devicelab")
_CANAL_MAX = 16 << 20  # canal.txt : 1 Mio par sens, échappé jusqu'à ×4
_ECHANGE_MAX = 4 << 20
_NOM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ECHANGE = re.compile(r"^(\d+)-[0-9A-Za-z.:_\[\]-]+\.echange\.json$")
_LIRE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_DIR = _LIRE | os.O_DIRECTORY


class ScenarioRefuse(ValueError):
    """Source ou scénario refusé (lien, origine absente, format, borne)."""


# --- repère ⬆️ ---------------------------------------------------------------------------------------------------
_VARIABLES = (
    re.compile(rb"[0-9]{4,}"),  # compteur, horodatage, PID, port…
    re.compile(rb"[0-9A-Fa-f]{8,}"),  # empreinte, identifiant hexadécimal
    re.compile(rb"(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{8,}"),  # jeton alphanumérique mêlé
)
_NON_IMPRIMABLE = re.compile(rb"[^\x20-\x7e\r\n\t]{4,}")


def prefixe_stable(msg: bytes) -> bytes:
    """Préfixe stable attendu d'un message ⬆️ (b"" s'il n'y en a pas ⇒ repère `longueur`).

    Les 16 premiers octets au plus, coupés AVANT le premier octet d'une suite qui a l'air variable, cherchée sur tout
    le message (une suite commencée avant l'octet 16 coupe aussi) : 4 chiffres ou plus ; 8 hexadécimaux ou plus ;
    8 alphanumériques ou plus mêlant lettres et chiffres (identifiant aléatoire) ; 4 octets non imprimables ou plus
    dont au moins 4 valeurs distinctes (binaire d'allure aléatoire ; un en-tête binaire répétitif reste un repère).
    Moins de 4 octets restants : pas de préfixe (il correspondrait à presque tout).
    """
    coupe = min(len(msg), PREFIXE_MAX)
    for rx in _VARIABLES:
        m = rx.search(msg)
        if m and m.start() < coupe:
            coupe = m.start()
    for m in _NON_IMPRIMABLE.finditer(msg):
        if m.start() >= coupe:
            break
        if len(set(m.group())) >= 4:
            coupe = m.start()
            break
    return msg[:coupe] if coupe >= PREFIXE_MIN else b""


# --- lecture des sources ------------------------------------------------------------------------------------------
def _lire(dirfd: int, nom: str, maxi: int) -> bytes:
    try:
        fd = os.open(nom, _LIRE, dir_fd=dirfd)
    except FileNotFoundError:
        raise
    except OSError as e:  # ELOOP : lien
        raise ScenarioRefuse(f"source illisible ou lien : {nom} ({e.strerror})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ScenarioRefuse(f"source non régulière : {nom}")
        with os.fdopen(os.dup(fd), "rb") as f:
            b = f.read(maxi + 1)
    finally:
        os.close(fd)
    if len(b) > maxi:
        raise ScenarioRefuse(f"source trop grande : {nom}")
    return b


def _desechapper(s: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(s):
        c = s[i]
        if c == "\\" and s[i + 1:i + 2] == "n":
            out += b"\n"
            i += 2
        elif c == "\\" and s[i + 1:i + 2] == "\\":
            out += b"\\"
            i += 2
        elif c == "\\" and s[i + 1:i + 2] == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        else:
            out += c.encode("latin-1")
            i += 1
    return bytes(out)


def _canal(texte: bytes) -> dict[str, list[bytes]]:
    """canal.txt (canal.go/ecrireCanal) → octets complets par sens, dans l'ordre. Entrée suivie d'un marqueur
    « --- » : gardée telle quelle (la longueur ne collera pas ⇒ segment non complété)."""
    par: dict[str, list[bytes]] = {}
    sens, morceaux = None, []

    def clore():
        if sens is not None:
            par.setdefault(sens, []).append(_desechapper("".join(morceaux)))

    hdr = re.compile(r"^# t=-?\d+ms (\w+) \d+ octets$")
    for ligne in texte.decode("latin-1").split("\n"):
        m = hdr.match(ligne)
        if m:
            clore()
            sens, morceaux = m.group(1), []
        elif sens is not None and ligne[:2] in ("> ", "< "):
            morceaux.append(ligne[2:])
        elif ligne.startswith(("#", "---")):
            clore()
            sens = None
    clore()
    return par


def _b64(x) -> bytes:
    try:
        return base64.b64decode(x or "", validate=True)
    except (ValueError, TypeError):
        raise ScenarioRefuse("donnees : base64 invalide") from None


def _connexion(c2fd: int, nom: str) -> dict | None:
    """Une connexion C2 → segments du scénario, ou None si aucun ⬇️ `relais` (rien de C2 à rejouer)."""
    try:
        e = json.loads(_lire(c2fd, nom, _ECHANGE_MAX))
    except FileNotFoundError:
        raise ScenarioRefuse(f"échange disparu : {nom}") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ScenarioRefuse(f"échange illisible : {nom}") from None
    segs = e.get("segments") if isinstance(e, dict) else None
    if not isinstance(segs, list):
        raise ScenarioRefuse(f"échange sans segments : {nom}")
    for s in segs:
        if not isinstance(s, dict) or s.get("sens") not in ("recu", "envoye"):
            raise ScenarioRefuse(f"segment invalide : {nom}")
        if s["sens"] == "envoye" and not s.get("origine"):
            raise ScenarioRefuse(f"échange {nom} : ⬇️ sans origine (capture antérieure à #4650), refus")
    if not any(s["sens"] == "envoye" and s["origine"] == "relais" for s in segs):
        return None
    incomplet = bool(e.get("segments_omis")) or bool(e.get("canal_tronque"))
    canal: dict[str, list[bytes]] = {}
    base = nom[: -len(".echange.json")]
    try:
        canal = _canal(_lire(c2fd, base + ".canal.txt", _CANAL_MAX))
    except FileNotFoundError:  # canal absent : seuls les segments tronqués en pâtissent (incomplet)
        pass
    rang = {"recu": 0, "envoye": 0}
    out, t_prec, ecartes = [], 0, 0
    for s in segs:
        x, octets = _b64(s.get("donnees")), int(s.get("octets") or 0)
        if octets > len(x):  # segment tronqué à 512 octets : copie complète dans canal.txt ?
            lst = canal.get(s["sens"], [])
            plein = lst[rang[s["sens"]]] if rang[s["sens"]] < len(lst) else b""
            if len(plein) == octets and plein.startswith(x):
                x = plein
            elif s["sens"] == "envoye":
                incomplet = True
        if x:
            rang[s["sens"]] += 1
        if s["sens"] == "envoye" and s["origine"] != "relais":
            ecartes += 1
            continue
        if not x and not octets:
            continue
        t = max(int(s.get("t_ms") or 0), t_prec)
        g = {"delai_ms": t - t_prec}
        t_prec = t
        if s["sens"] == "envoye":
            g.update(sens="bas", donnees=base64.b64encode(x).decode())
        else:
            p = prefixe_stable(x)
            if p:
                g.update(sens="haut", repere="prefixe", donnees=base64.b64encode(p).decode())
            else:
                g.update(sens="haut", repere="longueur", octets=max(octets, len(x)), donnees="")
        out.append(g)
    if len(out) > SEGMENTS_MAX:
        out, incomplet = out[:SEGMENTS_MAX], True
    return {"echange": f"c2/{nom}", "debut": e.get("debut"), "incomplet": incomplet,
            "reponses_ecartees": ecartes, "segments": out}


# --- validation (mêmes règles que script.go) ---------------------------------------------------------------------
def valider(sc) -> None:
    if not isinstance(sc, dict) or sc.get("format") != FORMAT or not isinstance(sc.get("segments"), list):
        raise ScenarioRefuse("format de scénario inconnu")
    if len(sc["segments"]) > SEGMENTS_MAX:
        raise ScenarioRefuse("trop de segments")
    for i, g in enumerate(sc["segments"]):
        if not isinstance(g, dict) or not isinstance(g.get("delai_ms", 0), int) or g.get("delai_ms", 0) < 0:
            raise ScenarioRefuse(f"segment {i} : delai_ms")
        d = _b64(g.get("donnees"))
        if g.get("sens") == "bas":
            continue
        if g.get("sens") != "haut":
            raise ScenarioRefuse(f"segment {i} : sens inconnu")
        rep = g.get("repere", "")
        if rep in ("", "prefixe"):
            if not d:
                raise ScenarioRefuse(f"segment {i} : repère préfixe vide")
        elif rep == "longueur":
            if not isinstance(g.get("octets"), int) or g["octets"] <= 0:
                raise ScenarioRefuse(f"segment {i} : repère longueur sans octets")
        else:
            raise ScenarioRefuse(f"segment {i} : repère inconnu")


def construire(passage: Path, modele: str, empreinte: str, dest: str, racine: Path = RACINE) -> Path:
    for v in (modele, empreinte):
        if not isinstance(v, str) or not _NOM.fullmatch(v):
            raise ValueError(f"nom refusé : {v!r}")
    if not isinstance(dest, str) or not dest or len(dest) > 64 or not dest.isprintable():
        raise ValueError("destination refusée")
    passage = Path(passage)
    try:
        pfd = os.open(passage, _DIR)
    except OSError as e:
        raise ScenarioRefuse(f"passage illisible ou lien : {passage} ({e.strerror})") from None
    try:
        try:
            c2fd = os.open("c2", _DIR, dir_fd=pfd)
        except OSError as e:
            raise ScenarioRefuse(f"c2/ illisible ou lien ({e.strerror})") from None
        try:
            noms = sorted((n for n in os.listdir(c2fd) if _ECHANGE.match(n)),
                          key=lambda n: (int(_ECHANGE.match(n).group(1)), n))
            non_lus = max(len(noms) - ECHANGES_MAX, 0)
            connexions = []
            for n in noms[:ECHANGES_MAX]:
                c = _connexion(c2fd, n)
                if c:
                    connexions.append(c)
        finally:
            os.close(c2fd)
    finally:
        os.close(pfd)
    if not connexions:
        raise ScenarioRefuse("aucun dialogue C2 relayé (origine relais) à rejouer")
    omises = max(len(connexions) - CONNEXIONS_MAX, 0)
    connexions = connexions[:CONNEXIONS_MAX]
    sc = {"format": FORMAT, "modele": modele, "empreinte": empreinte, "destination": dest,
          "passage": passage.name, "incomplet": bool(omises or non_lus) or any(c["incomplet"] for c in connexions),
          "connexions_omises": omises, "echanges_non_lus": non_lus,
          "segments": connexions[0]["segments"], "connexions": connexions}
    b = _borner(sc)
    valider(sc)
    rep = Path(racine) / "scenarios" / modele
    for d in (rep.parent, rep):
        try:
            os.mkdir(d, 0o750)
            os.chmod(d, 0o750)  # explicite : le umask n'y est pour rien
        except FileExistsError:
            pass
        if not stat.S_ISDIR(os.lstat(d).st_mode):
            raise ScenarioRefuse(f"répertoire de scénarios = lien ou non-répertoire : {d}")
    cible = rep / f"{empreinte}.json"
    fd = os.open(cible, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        try:
            os.fchown(fd, -1, grp.getgrnam(GROUPE).gr_gid)  # le puits (secubox-devicelab) lit par le groupe
        except KeyError:  # groupe absent (poste de dev) : groupe hérité
            pass
        os.fchmod(fd, 0o640)
        with os.fdopen(os.dup(fd), "wb") as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        os.unlink(cible)
        raise
    finally:
        os.close(fd)
    return cible


def _dump(sc) -> bytes:
    return json.dumps(sc, ensure_ascii=False, separators=(",", ":")).encode()


def _borner(sc: dict) -> bytes:
    """1 Mio appliqué à ce qui est ÉCRIT : connexions retirées par la fin, puis segments de la première coupés ;
    jamais de refus pour cause de nombre de connexions. Ce qui est retiré ⇒ incomplet."""
    b = _dump(sc)
    cx = sc["connexions"]
    while len(b) > OCTETS_MAX and len(cx) > 1:
        cx.pop()
        sc["connexions_omises"] += 1
        sc["incomplet"] = True
        b = _dump(sc)
    if len(b) > OCTETS_MAX:  # segments présents deux fois (segments = connexions[0])
        segs, budget, garde = sc["segments"], (OCTETS_MAX - (len(b) - 2 * len(_dump(sc["segments"])))) // 2, 0
        for g in segs:
            budget -= len(_dump(g)) + 1
            if budget < 0:
                break
            garde += 1
        del segs[garde:]
        sc["incomplet"] = cx[0]["incomplet"] = True
        b = _dump(sc)
    if len(b) > OCTETS_MAX or not sc["segments"]:
        raise ScenarioRefuse("scénario impossible à borner à 1 Mio")
    return b


def charger(chemin: Path) -> dict:
    """Relit un scénario (lien refusé, borné à 1 Mio) et revalide le format comme le puits."""
    chemin = Path(chemin)
    try:
        dfd = os.open(chemin.parent, _DIR)
    except OSError as e:
        raise ScenarioRefuse(f"répertoire illisible : {e.strerror}") from None
    try:
        b = _lire(dfd, chemin.name, OCTETS_MAX)
    except FileNotFoundError:
        raise ScenarioRefuse(f"scénario absent : {chemin}") from None
    finally:
        os.close(dfd)
    try:
        sc = json.loads(b)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ScenarioRefuse("scénario illisible") from None
    valider(sc)
    return sc
