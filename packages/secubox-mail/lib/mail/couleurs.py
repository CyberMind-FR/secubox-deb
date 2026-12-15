# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Messagerie arc-en-ciel, lot 1 : couleurs en observation (#4722).

Sous-commandes (appelées par `mailctl couleurs ...`, en root sur l'hôte) :
  rendre                 seuils de /etc/secubox/mail.toml [couleurs] -> JSON pour la règle rspamd (stdout)
  stats [jours] [--json] répartition des couleurs par jour, lue dans le redis du conteneur mail

`decider` est la table de décision de référence : templates/rspamd/sbx_arc_en_ciel.lua la reproduit à l'identique.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

COULEURS = ("vert", "bleu", "jaune", "orange", "rouge", "violet")

# Valeurs provisoires du lot 1, à caler sur une semaine de mesure (mêmes valeurs que la règle Lua).
DEFAUTS = {
    "actif": True,
    "seuil_orange": 4.0,
    "seuil_rouge": 10.0,
    "seuil_violet": 20.0,
    "bleu_score_max": 2.0,
    "affinite_jours": 180,
    "stats_jours": 40,
    # Lot 3c : raison « publicitaire » (part des liens vers régies et traqueurs), en observation.
    "pub_actif": True,
    "pub_part_min": 0.3,
    "pub_liens_min": 2,
    "pub_couleur": "orange",
}
PUB_COULEURS = ("jaune", "orange", "rouge")

CONFIG = os.environ.get("CONFIG_FILE", "/etc/secubox/mail.toml")


def decider(e: dict, s: dict) -> tuple[str, str]:
    """Couleur et raison d'un courriel entrant. Miroir exact de `decider` dans sbx_arc_en_ciel.lua."""
    score = float(e.get("score", 0.0))
    if e.get("virus"):
        return "violet", "virus"
    if e.get("usurpation_locale"):
        return "violet", "usurpation"
    if score >= s["seuil_violet"]:
        return "violet", "score"
    if score >= s["seuil_rouge"]:
        return "rouge", "score"
    if score >= s["seuil_orange"]:
        return "orange", "score"
    dmarc, dkim, spf = e.get("dmarc", "none"), e.get("dkim", "none"), e.get("spf", "none")
    if dmarc == "fail" or dkim == "reject" or (spf == "fail" and dkim != "allow"):
        return "orange", "authentification"
    if e.get("affinite") and e.get("auth_expediteur"):
        return "vert", "correspondant"
    if (s["pub_actif"] and int(e.get("pub_liens", 0)) >= s["pub_liens_min"]
            and float(e.get("pub_part", 0.0)) >= s["pub_part_min"]):
        return s["pub_couleur"], "publicitaire"
    if dmarc == "allow" and score < s["bleu_score_max"]:
        return "bleu", "dmarc_aligne"
    return "jaune", "inconnu"


def valider(brut: dict) -> dict:
    """Seuils propres : types respectés, bornes cohérentes, sinon ValueError (rien n'est poussé)."""
    s = dict(DEFAUTS)
    for k, v in (brut or {}).items():
        if k not in DEFAUTS:
            continue
        d = DEFAUTS[k]
        if k == "pub_couleur":
            if v not in PUB_COULEURS:
                raise ValueError(f"pub_couleur : {', '.join(PUB_COULEURS)} attendu")
            s[k] = v
        elif k == "pub_part_min":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0.0 < v <= 1.0:
                raise ValueError("pub_part_min : nombre dans ]0, 1] attendu")
            s[k] = float(v)
        elif isinstance(d, bool):
            if not isinstance(v, bool):
                raise ValueError(f"{k} : booléen attendu")
            s[k] = v
        elif isinstance(d, int):
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 3650:
                raise ValueError(f"{k} : entier de 1 à 3650 attendu")
            s[k] = v
        else:
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"{k} : nombre attendu")
            s[k] = float(v)
    if not s["bleu_score_max"] <= s["seuil_orange"] < s["seuil_rouge"] < s["seuil_violet"]:
        raise ValueError("ordre attendu : bleu_score_max <= seuil_orange < seuil_rouge < seuil_violet")
    return s


SEUILS_AUTO = os.environ.get("SECUBOX_MAIL_SEUILS_AUTO", "/var/lib/secubox/mail/seuils-auto.json")


def lire_toml_brut(chemin: str = CONFIG) -> dict:
    if tomllib is None or not os.path.exists(chemin):
        return {}
    with open(chemin, "rb") as f:
        return tomllib.load(f)


def _seuils_auto(auto: dict) -> dict:
    """Seuils posés par le calibrage automatique (lot 2), seulement s'il est actif et dans ses bornes ; sinon {}."""
    if isinstance(auto, dict) and auto.get("actif") is False:
        return {}
    try:
        with open(SEUILS_AUTO, encoding="utf-8") as f:
            d = json.load(f).get("seuils", {})
    except (OSError, ValueError, AttributeError):
        return {}
    out = {}
    for k in ("seuil_orange", "seuil_rouge", "seuil_violet"):
        v = d.get(k) if isinstance(d, dict) else None
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return {}
        c = k.split("_")[1]
        lo, hi = (auto or {}).get(c + "_min"), (auto or {}).get(c + "_max")
        if isinstance(lo, (int, float)) and v < lo or isinstance(hi, (int, float)) and v > hi:
            return {}
        out[k] = float(v)
    return out


def lire_config(chemin: str = CONFIG) -> dict:
    brut = dict(lire_toml_brut(chemin).get("couleurs", {}))
    base = valider(brut)
    auto = _seuils_auto(brut.get("auto", {}))
    if not auto:
        return base
    try:
        return valider({**brut, **auto})
    except ValueError:
        return base


def _jours(n: int, aujourd_hui: dt.date | None = None) -> list[str]:
    j = aujourd_hui or dt.datetime.now(dt.timezone.utc).date()
    return [(j - dt.timedelta(days=i)).strftime("%Y%m%d") for i in range(n - 1, -1, -1)]


def analyser_hgetall(sortie: str) -> dict:
    """`redis-cli --raw HGETALL` : lignes champ/valeur alternées -> {couleur: n} (couleurs inconnues ignorées)."""
    lignes = [x.strip() for x in sortie.splitlines() if x.strip()]
    out = {c: 0 for c in COULEURS}
    for champ, val in zip(lignes[0::2], lignes[1::2]):
        if champ in out and val.isdigit():
            out[champ] = int(val)
    return out


def stats(jours: int, conteneur: str, lecteur=None) -> dict:
    """Répartition par jour (UTC). `lecteur(cle) -> sortie HGETALL` ; par défaut redis-cli dans le conteneur."""
    def _redis(cle: str) -> str:
        r = subprocess.run(["lxc-attach", "-n", conteneur, "--", "redis-cli", "--raw", "HGETALL", cle],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            raise RuntimeError("redis illisible dans le conteneur")
        return r.stdout
    lire = lecteur or _redis
    par_jour = []
    total = {c: 0 for c in COULEURS}
    for j in _jours(jours):
        d = analyser_hgetall(lire("sbx:couleurs:" + j))
        for c in COULEURS:
            total[c] += d[c]
        par_jour.append({"jour": f"{j[:4]}-{j[4:6]}-{j[6:]}", **d})
    return {"jours": jours, "par_jour": par_jour, "total": total, "messages": sum(total.values()),
            "observation": True}


def main(argv: list[str]) -> int:
    if not argv:
        print("usage : couleurs.py rendre | stats [jours] [--json] [--conteneur NOM]", file=sys.stderr)
        return 2
    cmd, reste = argv[0], argv[1:]
    if cmd == "rendre":
        try:
            print(json.dumps(lire_config(), sort_keys=True))
        except (ValueError, OSError) as e:
            print(f"seuils refusés : {e}", file=sys.stderr)
            return 1
        return 0
    if cmd == "stats":
        en_json = "--json" in reste
        conteneur = "mail"
        if "--conteneur" in reste:
            i = reste.index("--conteneur") + 1
            if i >= len(reste) or not reste[i] or reste[i].startswith("-"):
                print("--conteneur : nom attendu", file=sys.stderr)
                return 2
            conteneur = reste[i]
        nombres = [a for a in reste if a.isdigit()]
        jours = max(1, min(int(nombres[0]) if nombres else 7, 40))
        try:
            r = stats(jours, conteneur)
            r["seuils"] = lire_config()
        except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as e:
            print(f"statistiques illisibles : {e}", file=sys.stderr)
            return 1
        if en_json:
            print(json.dumps(r))
            return 0
        print("jour        " + " ".join(f"{c:>7}" for c in COULEURS) + "   total")
        for ligne in r["par_jour"]:
            print(f"{ligne['jour']}  " + " ".join(f"{ligne[c]:>7}" for c in COULEURS) + f"   {sum(ligne[c] for c in COULEURS):>5}")
        print("total       " + " ".join(f"{r['total'][c]:>7}" for c in COULEURS) + f"   {r['messages']:>5}")
        print("observation : aucune couleur ne trie ni ne refuse (lot 1)")
        return 0
    print(f"sous-commande inconnue : {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
