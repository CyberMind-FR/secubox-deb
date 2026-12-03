# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Référentiel de criticité des services protégés (#4279) : `/etc/secubox/criticite.toml`.

    [vhosts]                       # motif glob du nom de site → criticité
    "mail.*" = "critique"
    "leurre.*" = "leurre"
    [modules]                      # module (cible qui n'est pas un site : comptes de messagerie, accès distant)
    mail = "critique"

Criticités : critique, haute, normale, faible, leurre. Un nom qui ne correspond à rien vaut `normale` (défaut prudent,
dit comme tel). Le nom exact gagne, puis le motif le plus long. Un leurre fait baisser Exposition et Impact.

Écriture en double tampon (CSPN) : texte validé en entier (TOML, clés, valeurs, bornes) dans un fichier d'ombre du même
dossier, ancienne version gardée en `.precedent` (retour arrière), renommage atomique, une ligne d'audit. Un texte
invalide ne touche à rien.
"""
import fnmatch
import os
import re
import tempfile
import tomllib
from typing import Any, Dict, Optional, Tuple

from . import defense_etat

CHEMIN_DEFAUT = "/etc/secubox/criticite.toml"
CRITICITES = ("critique", "haute", "normale", "faible", "leurre")
DEFAUT = "normale"
TAILLE_MAX = 64 * 1024
ENTREES_MAX = 500
_MOTIF = re.compile(r"^[a-z0-9*?.\[\]_-]{1,253}$")
_MODULE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class Invalide(ValueError):
    pass


def chemin() -> str:
    return os.environ.get("SECUBOX_SOC_CRITICITE") or CHEMIN_DEFAUT


def valider(texte: str) -> Dict[str, Dict[str, str]]:
    """Référentiel normalisé `{"vhosts": {...}, "modules": {...}}`, ou `Invalide` avec le motif."""
    if not isinstance(texte, str) or len(texte.encode("utf-8")) > TAILLE_MAX:
        raise Invalide("texte absent ou trop long")
    try:
        d = tomllib.loads(texte)
    except tomllib.TOMLDecodeError as e:
        raise Invalide(f"TOML illisible : {e}") from e
    inconnues = set(d) - {"vhosts", "modules"}
    if inconnues:
        raise Invalide(f"section inconnue : {sorted(inconnues)[0]}")
    res: Dict[str, Dict[str, str]] = {"vhosts": {}, "modules": {}}
    for sec, motif in (("vhosts", _MOTIF), ("modules", _MODULE)):
        t = d.get(sec, {})
        if not isinstance(t, dict):
            raise Invalide(f"[{sec}] doit être une table")
        for k, v in t.items():
            k2 = str(k).strip().lower()
            if not motif.match(k2):
                raise Invalide(f"[{sec}] nom refusé : {k2[:64]}")
            if v not in CRITICITES:
                raise Invalide(f"[{sec}] {k2} : criticité inconnue (attendu : {', '.join(CRITICITES)})")
            res[sec][k2] = v
    if len(res["vhosts"]) + len(res["modules"]) > ENTREES_MAX:
        raise Invalide("trop d'entrées")
    return res


def charger() -> Tuple[Dict[str, Dict[str, str]], Optional[str]]:
    """(référentiel, motif d'erreur). Absent ou invalide : référentiel vide (tout vaut le défaut prudent) et le motif."""
    try:
        with open(chemin(), "rb") as f:
            brut = f.read(TAILLE_MAX + 1)
    except FileNotFoundError:
        return {"vhosts": {}, "modules": {}}, "absent"
    except OSError as e:
        return {"vhosts": {}, "modules": {}}, f"illisible ({e.__class__.__name__})"
    try:
        return valider(brut.decode("utf-8")), None
    except (Invalide, UnicodeDecodeError) as e:
        return {"vhosts": {}, "modules": {}}, f"invalide ({e})"


def pour_vhost(ref: Dict[str, Dict[str, str]], nom: str) -> Tuple[str, str]:
    """(criticité, source). Nom exact, puis motif le plus long, sinon le défaut prudent."""
    n = (nom or "").strip().lower()
    v = ref.get("vhosts", {})
    if n in v:
        return v[n], f"référentiel : {n}"
    for motif in sorted((m for m in v if any(c in m for c in "*?[")), key=lambda m: (-len(m), m)):
        if fnmatch.fnmatchcase(n, motif):
            return v[motif], f"référentiel : {motif}"
    return DEFAUT, "défaut prudent"


def pour_module(ref: Dict[str, Dict[str, str]], module: str) -> Tuple[str, str]:
    m = (module or "").strip().lower()
    if m in ref.get("modules", {}):
        return ref["modules"][m], f"référentiel : module {m}"
    return DEFAUT, "défaut prudent"


def ecrire(texte: str, par: str) -> Dict[str, Any]:
    """Double tampon : ombre validée → ancienne version gardée → renommage atomique → audit. Lève `Invalide`,
    `OSError`, ou `defense_etat.AuditIndisponible` (le changement est alors défait : pas de décision sans trace)."""
    ref = valider(texte)
    cible = chemin()
    dossier = os.path.dirname(os.path.abspath(cible))
    precedent = cible + ".precedent"
    fd, ombre = tempfile.mkstemp(prefix=".criticite-", suffix=".ombre", dir=dossier)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o640)
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
        with open(ombre, "rb") as f:                       # relu depuis le disque : on valide ce qui sera en place
            valider(f.read().decode("utf-8"))
        avait = os.path.exists(cible)
        if avait:
            with open(cible, "rb") as src, open(precedent + ".tmp", "wb") as dst:
                dst.write(src.read())
            os.chmod(precedent + ".tmp", 0o640)
            os.replace(precedent + ".tmp", precedent)
        os.replace(ombre, cible)
    except BaseException:
        try:
            os.unlink(ombre)
        except OSError:
            pass
        raise
    try:
        defense_etat.ecrire_audit(f"criticite-ecrire operateur={defense_etat.champ_sain(par, 64)} "
                                  f"vhosts={len(ref['vhosts'])} modules={len(ref['modules'])}")
    except defense_etat.AuditIndisponible:
        retour_arriere(avait)
        raise
    return {"vhosts": len(ref["vhosts"]), "modules": len(ref["modules"])}


def retour_arriere(avait: bool = True) -> None:
    """Remet la version précédente (4R : rollback) ; sans version précédente, retire le fichier (défaut prudent)."""
    cible = chemin()
    if avait and os.path.exists(cible + ".precedent"):
        os.replace(cible + ".precedent", cible)
    elif not avait:
        try:
            os.unlink(cible)
        except FileNotFoundError:
            pass
