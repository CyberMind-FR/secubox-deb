# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Un prerm ne désactive une unité qu'à la suppression (#4174, #4176).

Constat (gk2, 30/11) : un prerm qui fait `systemctl disable` sur `upgrade` (ou
`deconfigure`) supprime le lien wants à chaque mise à jour ; le postinst qui ne
réarme que par `deb-systemd-helper` ne le recrée pas et le service s'éteint au
redémarrage suivant. Règle : `stop` sur remove|upgrade|deconfigure, `disable`
dans une branche `remove` seule.

Le test lit chaque prerm livré (paquet, composant absorbé, `maintscripts/`) et
suit les branches `case "$1"` et `if [ "$1" = … ]` : un `disable` (systemctl ou
deb-systemd-helper) hors de toute condition, ou dans une branche qui admet
`upgrade`, `deconfigure` ou `*`, fait échouer la CI. Il refuse aussi une boucle
de scripts absorbés (`for _s in …/maintscripts/*.<script>`) répétée dans un même
script de maintenance : chaque composant y était lancé deux ou trois fois.
"""
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
TOUTES = None  # branche sans restriction sur $1 : toutes les actions de dpkg
INTERDITES = {"upgrade", "deconfigure", "failed-upgrade", "*"}
DISABLE = re.compile(r"\bsystemctl\b[^#\n]*\bdisable\b|\bdeb-systemd-helper\s+disable\b")
CASE_1 = re.compile(r'^case\s+"?\$\{?1\}?"?\s+in\b')
CASE_AUTRE = re.compile(r"^case\s+.*\bin\b")
VALEUR_1 = re.compile(r'"?\$\{?1\}?"?\s*==?\s*"?([a-z*-]+)"?')
BOUCLE = re.compile(r"^\s*for\s+\w+\s+in\s+(\S*/maintscripts/\*\.\w+)\s*;")


def _scripts(nom):
    motifs = (f"packages/*/debian/{nom}", f"packages/*/debian/*.{nom}",
              f"packages/*/composants/*/debian/{nom}", f"packages/**/maintscripts/*.{nom}")
    return sorted({f for m in motifs for f in RACINE.glob(m) if f.is_file()})


def _effectif(pile):
    ens = TOUTES
    for cadre in pile:
        val = cadre["valeurs"]
        if val is not TOUTES:
            ens = set(val) if ens is TOUTES else ens & val
    return ens


def constats(texte):
    """Lignes (numéro, actions admises) où un disable peut courir hors suppression."""
    pile, trouves = [], []
    for num, brute in enumerate(texte.splitlines(), 1):
        ligne = brute.split(" #")[0].strip() if not brute.strip().startswith("#") else ""
        if not ligne:
            continue
        if CASE_1.match(ligne) or CASE_AUTRE.match(ligne):
            pile.append({"type": "case", "sur_1": bool(CASE_1.match(ligne)),
                         "valeurs": TOUTES, "attend": True})
            continue
        if ligne == "esac" and pile and pile[-1]["type"] == "case":
            pile.pop()
            continue
        if re.match(r"^(if|elif)\b", ligne) and "then" in ligne + " then":
            valeurs = set(VALEUR_1.findall(ligne)) if "$1" in ligne or "${1" in ligne else TOUTES
            if ligne.startswith("elif") and pile and pile[-1]["type"] == "if":
                pile[-1]["valeurs"] = valeurs or TOUTES
            else:
                pile.append({"type": "if", "valeurs": valeurs or TOUTES})
            corps = ligne.split("then", 1)[1] if "then" in ligne else ""
            if re.search(r"\bfi\s*;?$", corps):
                if DISABLE.search(corps):
                    ens = _effectif(pile)
                    if ens is TOUTES or ens & INTERDITES:
                        trouves.append((num, ens))
                pile.pop()
            continue
        if ligne.startswith("else") and pile and pile[-1]["type"] == "if":
            pile[-1]["valeurs"] = TOUTES
            continue
        if re.match(r"^fi\b", ligne) and pile and pile[-1]["type"] == "if":
            pile.pop()
            continue
        reste = ligne
        haut = pile[-1] if pile else None
        if haut and haut["type"] == "case" and haut["attend"]:
            m = re.match(r"^\(?([^()]+)\)(.*)$", ligne)
            if m:
                motifs = {p.strip().strip("\"'") for p in m.group(1).split("|")}
                haut["valeurs"] = motifs if haut["sur_1"] else TOUTES
                haut["attend"] = False
                reste = m.group(2)
        # « [ "$1" = remove ] && systemctl disable … » sur une seule ligne
        if DISABLE.search(reste):
            local = list(pile)
            garde = re.match(r"^\[\s*(.*?)\s*\]\s*&&", reste)
            if garde and "$1" in garde.group(1):
                local.append({"valeurs": set(VALEUR_1.findall(garde.group(1)))})
            ens = _effectif(local)
            if ens is TOUTES or ens & INTERDITES:
                trouves.append((num, ens))
        if haut and haut["type"] == "case" and ";;" in reste:
            haut["valeurs"], haut["attend"] = TOUTES, True
    return trouves


def test_aucun_prerm_ne_desactive_sur_upgrade_ni_deconfigure():
    fautes = []
    for f in _scripts("prerm"):
        for num, ens in constats(f.read_text(encoding="utf-8")):
            quand = "sans condition" if ens is TOUTES else "|".join(sorted(ens))
            fautes.append(f"{f.relative_to(RACINE)}:{num} ({quand})")
    assert not fautes, (
        "disable hors d'une branche `remove)` seule (#4176) — stop sur "
        "remove|upgrade|deconfigure, disable sur remove seulement : " + "; ".join(fautes)
    )


def test_aucune_boucle_de_scripts_absorbes_repetee():
    fautes = []
    for nom in ("prerm", "postinst", "postrm", "preinst"):
        for f in _scripts(nom):
            vues = {}
            for num, ligne in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                m = BOUCLE.match(ligne)
                if m:
                    vues.setdefault(m.group(1), []).append(num)
            fautes += [f"{f.relative_to(RACINE)} : {c} aux lignes {n}"
                       for c, n in vues.items() if len(n) > 1]
    assert not fautes, "boucle de scripts absorbés répétée : " + "; ".join(fautes)


def test_le_lecteur_reconnait_les_formes_courantes():
    mauvais = [
        'case "$1" in\n  remove|upgrade|deconfigure)\n    systemctl disable a || true\n    ;;\nesac\n',
        'case "$1" in\n  remove|deconfigure)\n    systemctl disable a || true\n    ;;\nesac\n',
        "systemctl stop a\nsystemctl disable a || true\n",
        'if [ "$1" = "upgrade" ] || [ "$1" = remove ]; then\n  deb-systemd-helper disable a\nfi\n',
        'case "$1" in\n  *)\n    systemctl disable --now a\n    ;;\nesac\n',
    ]
    bons = [
        'case "$1" in\n  remove|upgrade|deconfigure)\n    systemctl stop a\n    ;;\nesac\n'
        'case "$1" in\n  remove)\n    systemctl disable a || true\n    ;;\nesac\n',
        'if [ "$1" = "remove" ]; then\n  for u in a b; do\n    systemctl disable "$u"\n  done\nfi\n',
        'case "$1" in\n  upgrade) : ;;\n  remove)\n    systemctl disable a\n    ;;\nesac\n',
        '[ "$1" = remove ] && systemctl disable a || true\n',
    ]
    for texte in mauvais:
        assert constats(texte), texte
    for texte in bons:
        assert not constats(texte), texte
