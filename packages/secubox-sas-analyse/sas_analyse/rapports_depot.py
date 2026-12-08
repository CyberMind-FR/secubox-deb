# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Dépôt des rapports PDF (#4574) sous <ETAT>/rapports/ : jour/<AAAA-MM-JJ>.pdf (30 gardés), semaine/<AAAA-MM-JJ>.pdf
(12 gardés, date = dernier jour de la semaine), acteurs/<cle>.pdf (cache borné en octets et en nombre),
demandes/<genre>-<cle> (déposées par l'API, traitées par sbx-sas-rapports, unité bornée en mémoire).

L'API ne génère jamais : elle sert un PDF à jour ou dépose une demande. Ce module n'importe pas fpdf."""
from __future__ import annotations

import logging
import os
import re
from datetime import date, datetime, timedelta
from pathlib import Path

from . import rapports_pdf as R

log = logging.getLogger("sbx-sas-rapports")

GENRES = ("jour", "semaine", "acteurs")
GARDES = {"jour": 30, "semaine": 12}
ACTEURS_MAX = 200
ACTEURS_OCTETS = 64 << 20
PDF_MAX = 16 << 20
FRAIS_S = 900          # une fiche de la période en cours est refaite au-delà de 15 min
ANCIENNETE_J = 400     # fiche demandée au plus 400 jours en arrière
RE_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
RE_DEMANDE = re.compile(r"(jour|semaine)-(\d{4}-\d{2}-\d{2})|acteurs-([0-9a-f]{64}|[0-9a-f]{16})")


def date_valide(texte: str, aujourd_hui: date) -> date | None:
    """Date AAAA-MM-JJ réelle, ni future ni plus vieille que ANCIENNETE_J ; None sinon."""
    if not isinstance(texte, str) or not RE_DATE.fullmatch(texte):
        return None
    try:
        d = date.fromisoformat(texte)
    except ValueError:
        return None
    return d if aujourd_hui - timedelta(days=ANCIENNETE_J) <= d <= aujourd_hui else None


def cle_valide(genre: str, cle: str) -> bool:
    if genre in ("jour", "semaine"):
        return bool(RE_DATE.fullmatch(cle or ""))
    return genre == "acteurs" and bool(R.SHA.fullmatch(cle or "") or R.CAMPAGNE.fullmatch(cle or ""))


def chemin(racine: Path, genre: str, cle: str) -> Path:
    if not cle_valide(genre, cle):
        raise ValueError("clé de rapport invalide")
    return racine / genre / f"{cle}.pdf"


def _source_acteur(cle: str) -> Path:
    return R.ANALYSE / (f"{cle}.json" if R.SHA.fullmatch(cle) else "campagnes.json")


def a_jour(racine: Path, genre: str, cle: str, maintenant: datetime | None = None) -> bool:
    """Le PDF rangé reflète-t-il les données ? Fiche : générée après la fin de sa période, sinon depuis moins de
    FRAIS_S. Acteur : plus récent que son analyse (ou que campagnes.json)."""
    try:
        st = os.stat(chemin(racine, genre, cle), follow_symlinks=False)
    except OSError:
        return False
    maintenant = maintenant or datetime.now(R.fuseau())
    if genre == "acteurs":
        try:
            return st.st_mtime >= os.stat(_source_acteur(cle)).st_mtime
        except OSError:
            return True
    _, fin = R.bornes("jour" if genre == "jour" else "semaine", date.fromisoformat(cle))
    return st.st_mtime >= fin.timestamp() or maintenant.timestamp() - st.st_mtime < FRAIS_S


def lire(racine: Path, genre: str, cle: str) -> bytes | None:
    try:
        fd = os.open(chemin(racine, genre, cle), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(PDF_MAX + 1)
    return b if 4 < len(b) <= PDF_MAX and b.startswith(b"%PDF") else None


def demander(racine: Path, genre: str, cle: str) -> None:
    """Dépose la demande (fichier vide, idempotent) ; l'unité de chemin lance sbx-sas-rapports."""
    if not cle_valide(genre, cle):
        raise ValueError("clé de rapport invalide")
    d = racine / "demandes"
    try:
        fd = os.open(d / f"{genre}-{cle}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    except FileExistsError:
        return
    os.close(fd)


def ecrire(racine: Path, genre: str, cle: str, contenu: bytes) -> Path:
    if not contenu.startswith(b"%PDF") or len(contenu) > PDF_MAX:
        raise ValueError("PDF invalide ou trop gros")
    p = chemin(racine, genre, cle)
    p.parent.mkdir(mode=0o750, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(contenu)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    return p


def purger(racine: Path) -> int:
    """Garde les 30 fiches du jour et les 12 de la semaine les plus récentes ; cache des acteurs borné."""
    retires = 0
    for genre, n in GARDES.items():
        fichiers = sorted((p for p in (racine / genre).glob("*.pdf") if RE_DATE.fullmatch(p.stem)), reverse=True)
        for p in fichiers[n:]:
            p.unlink(missing_ok=True)
            retires += 1
    act = []
    for p in (racine / "acteurs").glob("*.pdf"):
        try:
            st = p.stat()
        except OSError:
            continue
        act.append((st.st_mtime, st.st_size, p))
    act.sort(reverse=True)
    total = 0
    for i, (_, taille, p) in enumerate(act):
        total += taille
        if i >= ACTEURS_MAX or total > ACTEURS_OCTETS:
            p.unlink(missing_ok=True)
            retires += 1
    return retires


def generer(racine: Path, genre: str, cle: str) -> Path:
    if genre == "acteurs":
        contenu = R.acteur(cle)
    else:
        contenu = R.fiche(genre, date.fromisoformat(cle))
    return ecrire(racine, genre, cle, contenu)


def traiter_demandes(racine: Path) -> dict:
    """Chaque demande est retirée, réussie ou non (jamais de boucle de l'unité de chemin sur un échec)."""
    bilan = {"faits": 0, "refuses": 0, "echecs": 0}
    try:
        noms = sorted(p.name for p in (racine / "demandes").iterdir())
    except OSError:
        return bilan
    for n in noms[:100]:
        (racine / "demandes" / n).unlink(missing_ok=True)
        m = RE_DEMANDE.fullmatch(n)
        if not m:
            bilan["refuses"] += 1
            continue
        genre, cle = (m.group(1), m.group(2)) if m.group(1) else ("acteurs", m.group(3))
        if genre != "acteurs" and date_valide(cle, datetime.now(R.fuseau()).date()) is None:
            bilan["refuses"] += 1
            continue
        if a_jour(racine, genre, cle):
            continue
        try:
            generer(racine, genre, cle)
            bilan["faits"] += 1
        except LookupError:
            bilan["refuses"] += 1
        except (OSError, ValueError) as e:
            log.warning("rapport %s-%s non généré : %s", genre, cle, e)
            bilan["echecs"] += 1
    purger(racine)
    return bilan


def planifie(racine: Path, maintenant: datetime | None = None) -> list[Path]:
    """Minuterie de 23:55 : fiche du jour, et celle de la semaine le dimanche ; puis rétention."""
    maintenant = maintenant or datetime.now(R.fuseau())
    jour = maintenant.date()
    faits = [generer(racine, "jour", jour.isoformat())]
    if jour.weekday() == 6:
        faits.append(generer(racine, "semaine", jour.isoformat()))
    purger(racine)
    return faits


def lister(racine: Path) -> dict:
    out: dict = {}
    for genre in GENRES:
        lst = []
        for p in (racine / genre).glob("*.pdf") if (racine / genre).is_dir() else []:
            if not cle_valide(genre, p.stem):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            lst.append({"cle": p.stem, "octets": st.st_size,
                        "t": datetime.fromtimestamp(st.st_mtime, R.fuseau()).isoformat(timespec="seconds")})
        out[genre] = sorted(lst, key=lambda x: x["cle"] if genre != "acteurs" else x["t"], reverse=True)[:200]
    return out
