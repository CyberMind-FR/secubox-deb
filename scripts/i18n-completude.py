#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Complétude des catalogues de traduction (bêta 3, #4332).

Pour chaque dossier `www/<module>/` (ou `composants/<c>/www/<module>/`, ou `internal/**/static/` d'un démon Go, #4375) qui porte `i18n/` : toutes les clés STATIQUES de ses pages
(`T("clé", "français")`, `data-i18n="clé"`, `data-i18n-attr="attr:clé"`) doivent exister dans chaque catalogue
présent (toutes les langues : en-US, de-DE, es-ES, it-IT complets ; en-GB, surcharge partielle de en-US, n'est
contrôlé que sur les clés qu'il porte), avec les mêmes variables `{nom}` que le texte français. Pour `www/shared/`,
seuls la barre latérale (`sidebar.js`, #4335) et les composants traduits
(`etat-module.js`, `health-banner.js`, #4361) sont lus. Une copie locale de `i18n.js` (vhost public sans /shared/, #4377)
n'est pas lue comme une page et doit être identique à `packages/secubox-hub/www/shared/i18n.js`. Les clés dynamiques (préfixe + identifiant
de l'API) sont vérifiées par les tests du module.
Pages SANS script (#4376) : leurs variantes `page.<langue>.html` (table `i18n-variantes.json`) sont contrôlées par
scripts/i18n-variantes.py, appelé ici : table complète et variantes à jour.

Lot G (#4382) : même contrôle pour les textes d'API. Pour chaque dossier `packages/<p>/api/i18n/` (et
`common/secubox_core/i18n/`), les clés des appels `t("clé", "fr")`, `T(...)`, `ErreurApi(code, "clé", "fr")` du code
Python voisin, plus les valeurs de la table `DETAILS_*` (`"detail": "clé"`) quand elle existe, doivent figurer dans chaque
catalogue complet avec les mêmes variables.

Usage : scripts/i18n-completude.py [--langue en-US] [racine]   (code 1 si une clé manque)
"""
import argparse
import json
import re
import sys
from pathlib import Path

T_RE = re.compile(r"""\bT\(\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"((?:[^"\\]|\\.)*)\"""")
ATTR_RE = re.compile(r'data-i18n="([A-Za-z0-9_.\-]+)"')
ATTRS_RE = re.compile(r'data-i18n-attr="([^"]+)"')
VAR_RE = re.compile(r"\{(\w+)\}")
JINJA_T_RE = re.compile(r'\bt\(\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"([^"]*)"')   # {{ t("clé", "français") }} des gabarits (#4412)
PARTIELLES = {"en-GB"}                          # surcharges partielles : clés présentes contrôlées, absentes = repli
PAGES_LIMITEES = {"shared": ("sidebar.js", "etat-module.js", "health-banner.js",          # dossiers communs : seules ces pages portent les clés (#4335, #4361)
                             "error.html", "wrong-domain.html", "unknown-module.html")}   # pages d erreur du hub (#4374)
# Pages dont le catalogue vit AILLEURS que dans le dossier `i18n/` voisin (lot F4, #4378) : page (relative à packages/) ->
# dossier du catalogue (relatif à packages/). La page est retirée du dossier voisin et contrôlée contre ce catalogue.
# empty-site.html : servie par le vhost public d'un site vide, qui n'expose que ce catalogue (pas celui du panneau).
CATALOGUE_DEPORTE = {
    "secubox-metablogizer/www/metablogizer/empty-site.html": "secubox-metablogizer/www/metablogizer/vide/i18n",
}
# Copies locales du mécanisme (#4377) : un vhost public sans /shared/ sert sa copie de i18n.js à côté de la page. Elle n'est
# pas une page (son commentaire d'exemple porte de fausses clés) et doit rester IDENTIQUE à la source.
SOURCE_I18N = Path("packages/secubox-hub/www/shared/i18n.js")


def cles_page(texte: str) -> dict:
    """{clé: texte français ou None} des clés statiques d'une page."""
    out = {k: fr for k, fr in T_RE.findall(texte)}
    out.update({k: out.get(k) for k in ATTR_RE.findall(texte)})
    for spec in ATTRS_RE.findall(texte):
        for part in spec.split(";"):
            if ":" in part:
                k = part.split(":", 1)[1].strip()
                out.setdefault(k, None)
    return out


def verifier(racine: Path, langue: str | None) -> list[str]:
    erreurs = []
    dossiers = set(racine.glob("packages/*/www/**/i18n")) | set(racine.glob("packages/*/composants/*/www/**/i18n"))
    dossiers |= set(racine.glob("packages/*/internal/**/static/i18n"))   # pages Go embarquées (go:embed), lot F5 (#4375)
    dossiers |= set(racine.glob("packages/*/www-vhost/**/i18n")) | set(racine.glob("packages/*/admin/i18n"))   # vhost de box légère, panneau hors www/ (#4415)
    for dossier in sorted(dossiers):          # composants/*/www compris depuis le lot C (#4343)
        pages = [p for p in dossier.parent.glob("*") if p.suffix in (".html", ".js")]
        pages = [p for p in pages if p.name != "i18n.js"]   # copie embarquée du mécanisme lui-même (#4390), pas une page
        if dossier.parent.name in PAGES_LIMITEES:
            pages = [p for p in pages if p.name in PAGES_LIMITEES[dossier.parent.name]]
        rel = lambda x: x.relative_to(racine / "packages").as_posix()   # noqa: E731
        pages = [p for p in pages if rel(p) not in CATALOGUE_DEPORTE]
        pages += [racine / "packages" / pg for pg, cat in CATALOGUE_DEPORTE.items() if cat == rel(dossier) and (racine / "packages" / pg).exists()]
        cles = {}
        for p in pages:
            cles.update(cles_page(p.read_text(encoding="utf-8")))
        for cat in sorted(dossier.glob("*.json")):
            if langue and cat.stem != langue:
                continue
            try:
                d = json.loads(cat.read_text(encoding="utf-8"))
            except ValueError as e:
                erreurs.append(f"{cat}: JSON invalide ({e})")
                continue
            if not isinstance(d, dict) or not all(isinstance(v, str) for v in d.values()):
                erreurs.append(f"{cat}: catalogue non plat (texte attendu partout)")
                continue
            partiel = cat.stem == "en-GB"   # surcharge partielle de en-US : seules les clés présentes sont vérifiées
            for k, fr in sorted(cles.items()):
                if k not in d and cat.stem in PARTIELLES:
                    continue
                if k not in d:
                    if partiel:
                        continue
                    erreurs.append(f"{cat}: clé absente « {k} »")
                elif fr is not None and set(VAR_RE.findall(fr)) != set(VAR_RE.findall(d[k])):
                    erreurs.append(f"{cat}: variables différentes pour « {k} »")
    source = (racine / SOURCE_I18N).read_bytes() if (racine / SOURCE_I18N).exists() else None
    for copie in sorted((set(racine.glob("packages/*/www/**/i18n.js")) | set(racine.glob("packages/*/internal/**/static/i18n.js")) | set(racine.glob("packages/*/www-vhost/**/i18n.js"))) - {racine / SOURCE_I18N}):   # copies Go embarquées comprises (#4411)
        if source is not None and copie.read_bytes() != source:
            erreurs.append(f"{copie}: copie de {SOURCE_I18N} divergente (recopier la source)")
    return erreurs


PY_T_RE = re.compile(r'\b_?[tT]\(\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"((?:[^"\\]|\\.)*)"')
PY_ERR_RE = re.compile(r'\bErreurApi\(\s*\d{3}\s*,\s*"([A-Za-z0-9_.\-]+)"\s*,\s*"((?:[^"\\]|\\.)*)"')
PY_TABLE_RE = re.compile(r'DETAILS_[A-Z_]*\s*(?::[^=]*)?=\s*\{(.*?)\n\}', re.S)
PY_PAIRE_RE = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:\s*"([A-Za-z0-9_.\-]+)"')


def cles_python(texte: str) -> dict:
    """{clé: français} des textes d'API d'un fichier Python."""
    out = {k: fr for k, fr in PY_T_RE.findall(texte)}
    out.update({k: fr for k, fr in PY_ERR_RE.findall(texte)})
    for bloc in PY_TABLE_RE.findall(texte):
        out.update({k: fr for fr, k in PY_PAIRE_RE.findall(bloc)})
    return out


def verifier_api(racine: Path, langue: str | None) -> list[str]:
    erreurs = []
    dossiers = set(racine.glob("packages/*/api/i18n")) | set(racine.glob("common/secubox_core/i18n"))
    for dossier in sorted(dossiers):
        cles = {}
        for f in sorted(dossier.parent.rglob("*.py")):
            if "tests" in f.parts or "i18n" in f.relative_to(dossier.parent).parts[:-1]:
                continue
            cles.update(cles_python(f.read_text(encoding="utf-8")))
        for f in sorted(dossier.parent.rglob("templates/*.html")):   # gabarits Jinja rendus par le service, lot F8 (#4412)
            cles.update(dict(JINJA_T_RE.findall(f.read_text(encoding="utf-8"))))
        for cat in sorted(dossier.glob("*.json")):
            if langue and cat.stem != langue:
                continue
            try:
                d = json.loads(cat.read_text(encoding="utf-8"))
            except ValueError as e:
                erreurs.append(f"{cat}: JSON invalide ({e})")
                continue
            if not isinstance(d, dict) or not all(isinstance(v, str) for v in d.values()):
                erreurs.append(f"{cat}: catalogue non plat (texte attendu partout)")
                continue
            for k, fr in sorted(cles.items()):
                if k not in d:
                    if cat.stem not in PARTIELLES:
                        erreurs.append(f"{cat}: clé absente « {k} »")
                elif set(VAR_RE.findall(fr)) != set(VAR_RE.findall(d[k])):
                    erreurs.append(f"{cat}: variables différentes pour « {k} »")
    return erreurs


def verifier_variantes(racine: Path) -> list[str]:
    """Pages sans script (#4376) : tables i18n-variantes.json complètes et variantes pré-générées à jour."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("i18n_variantes", Path(__file__).resolve().parent / "i18n-variantes.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    erreurs = []
    for t in m.tables(racine):
        e, attendu = m.controler(t)
        erreurs += e
        for cible, contenu in attendu.items():
            if not cible.exists() or cible.read_text(encoding="utf-8") != contenu:
                erreurs.append(f"{cible}: variante à régénérer (scripts/i18n-variantes.py)")
    return erreurs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--langue")
    ap.add_argument("racine", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    a = ap.parse_args()
    erreurs = verifier(Path(a.racine), a.langue) + verifier_api(Path(a.racine), a.langue) + verifier_variantes(Path(a.racine))
    for e in erreurs:
        print(e)
    print(f"i18n : {len(erreurs)} manque(s)")
    return 1 if erreurs else 0


if __name__ == "__main__":
    sys.exit(main())
