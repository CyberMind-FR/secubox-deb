# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Charges collectées HORS SESSION par Tor (#4666, constat gk6 du 13/12 : 0 charge collectée, 21 non collectées).

Le puits (internal/puits/hors_session_tor.go) écrit une ligne de flux.jsonl par tentative ; une charge réellement
collectée porte verdict « relaye », raison « hors_session_tor;<nom> » (ou « hors_session_tor_deja_connue;<nom> ») et
fichier « charges/<sha256>.zip ». Ce module, pur, les rend sous la forme de rapport.json["secondes_charges"] pour que
la page (bandeau vivant) et le pont DeviceLab les comptent, dédoublonnées par sha256. Une charge identique à
l'échantillon est « deja_connue » (jamais comptée comme collectée)."""
from __future__ import annotations

import re

ORIGINE = "hors_session_tor"
_FICHIER = re.compile(r"charges/([0-9a-f]{64})\.zip")
_NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DEST = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
LIGNES_MAX = 20000


def charges(flux, sha_echantillon: str | None = None) -> list[dict]:
    """Entrées « secondes_charges » des charges collectées hors session (une par sha256, la première gagne)."""
    out: list[dict] = []
    vus: set[str] = set()
    for x in (flux if isinstance(flux, list) else [])[:LIGNES_MAX]:
        if not isinstance(x, dict) or x.get("verdict") != "relaye":
            continue
        raison = str(x.get("raison") or "")
        if not raison.startswith(ORIGINE):
            continue
        m = _FICHIER.fullmatch(str(x.get("fichier") or ""))
        nom = raison.split(";", 1)[1] if ";" in raison else ""
        if not m or not _NOM.fullmatch(nom) or ".." in nom or m.group(1) in vus:
            continue
        sha = m.group(1)
        vus.add(sha)
        port = x.get("port") if isinstance(x.get("port"), int) and not isinstance(x.get("port"), bool) else None
        taille = x.get("octets") if isinstance(x.get("octets"), int) and not isinstance(x.get("octets"), bool) else None
        dest = str(x.get("dest") or "")
        out.append({"nom": nom, "port": port, "statut": "deja_connue" if sha == sha_echantillon else "tiree",
                    "taille": taille, "sha256": sha, "origine": ORIGINE,
                    "identique_a_la_charge": sha == sha_echantillon,
                    "dest": dest if _DEST.fullmatch(dest) else None})
    return out


def fusionner(secondes, ajouts: list[dict]) -> list[dict]:
    """secondes_charges + ajouts dont le sha256 n'y figure pas déjà (dédoublonnage). Ne modifie pas l'entrée."""
    base = [s for s in (secondes if isinstance(secondes, list) else []) if isinstance(s, dict)]
    connus = {s.get("sha256") for s in base if s.get("sha256")}
    return base + [a for a in ajouts if a.get("sha256") not in connus]
