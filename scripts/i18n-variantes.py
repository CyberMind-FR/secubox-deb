#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Variantes traduites des pages SANS script (bêta 3, #4376).

Une page qui ne peut pas charger /shared/i18n.js (aucun script par conception, CSP stricte, page servie par un démon)
est traduite CÔTÉ SERVEUR : on pré-génère `page.<langue>.html` à côté de `page.html`, et le serveur (nginx sur
Accept-Language, ou le code Python/Go qui sert déjà la page) choisit la variante ; repli : la page française.

Table : `<dossier>/i18n-variantes.json`
    {"pages": ["index.html"], "langues": {"en-US": {"texte français": "traduction", …}, "en-GB": {…surcharge…}, …}}
- Le français reste la source, écrit dans la page ; on ne modifie jamais une variante à la main.
- Chaque texte français doit exister dans au moins une des pages (sinon la table ment) ; remplacement exact, du plus
  long au plus court. `<html lang="fr">` prend le code de la langue.
- en-GB : surcharge partielle de en-US (ses clés seulement) ; de-DE, es-ES, it-IT, en-US : complets (mêmes clés).

Usage : scripts/i18n-variantes.py [--verifier] [racine]   (--verifier : code 1 si une variante diffère ou manque)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
LANGUES = ("en-US", "en-GB", "de-DE", "es-ES", "it-IT")
COMPLETES = ("en-US", "de-DE", "es-ES", "it-IT")
HTML_LANG = re.compile(r'<html lang="fr"')


def tables(racine: Path) -> list[Path]:
    return sorted(p for p in racine.glob("packages/**/i18n-variantes.json") if "/debian/" not in p.as_posix())


def paires(table: dict, langue: str) -> dict:
    d = dict(table["langues"].get("en-US", {})) if langue == "en-GB" else {}
    d.update(table["langues"].get(langue, {}))
    return d


def variante(source: str, d: dict, langue: str) -> str:
    out = source
    for fr in sorted(d, key=len, reverse=True):
        out = out.replace(fr, d[fr])
    return HTML_LANG.sub(f'<html lang="{langue[:2]}"', out, count=1)


def controler(chemin: Path) -> tuple[list[str], dict[Path, str]]:
    """(erreurs, {variante: contenu attendu}) d'une table."""
    erreurs, attendu = [], {}
    try:
        table = json.loads(chemin.read_text(encoding="utf-8"))
    except ValueError as e:
        return [f"{chemin}: JSON invalide ({e})"], {}
    sources = {p: (chemin.parent / p).read_text(encoding="utf-8") for p in table.get("pages", [])}
    if not sources:
        return [f"{chemin}: aucune page"], {}
    tout = "".join(sources.values())
    ref = set(table["langues"].get("en-US", {}))
    for lg in COMPLETES:
        if set(table["langues"].get(lg, {})) != ref:
            erreurs.append(f"{chemin}: {lg} n'a pas exactement les clés de en-US")
    if not set(table["langues"].get("en-GB", {})) <= ref:
        erreurs.append(f"{chemin}: en-GB porte une clé absente de en-US")
    for lg in LANGUES:
        for fr, tr in paires(table, lg).items():
            if fr not in tout:
                erreurs.append(f"{chemin}: {lg} : texte français introuvable « {fr[:60]} »")
            if not isinstance(tr, str) or not tr.strip():
                erreurs.append(f"{chemin}: {lg} : traduction vide « {fr[:60]} »")
            elif set(re.findall(r"__[A-Z]+__|\{\{[A-Z]+\}\}", fr)) != set(re.findall(r"__[A-Z]+__|\{\{[A-Z]+\}\}", tr)):
                erreurs.append(f"{chemin}: {lg} : marqueurs différents « {fr[:60]} »")
        for nom, src in sources.items():
            base = nom.rsplit(".", 1)
            attendu[chemin.parent / f"{base[0]}.{lg}.{base[1]}"] = variante(src, paires(table, lg), lg)
    return erreurs, attendu


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--verifier", action="store_true")
    ap.add_argument("racine", nargs="?", default=str(RACINE))
    a = ap.parse_args(argv)
    erreurs = []
    for t in tables(Path(a.racine)):
        e, attendu = controler(t)
        erreurs += e
        for cible, contenu in attendu.items():
            actuel = cible.read_text(encoding="utf-8") if cible.exists() else None
            if actuel == contenu:
                continue
            if a.verifier:
                erreurs.append(f"{cible}: variante à régénérer (scripts/i18n-variantes.py)")
            else:
                cible.write_text(contenu, encoding="utf-8")
                print(f"écrit {cible}")
    for e in erreurs:
        print(e, file=sys.stderr)
    return 1 if erreurs else 0


if __name__ == "__main__":
    sys.exit(main())
