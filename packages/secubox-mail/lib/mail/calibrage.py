# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Messagerie arc-en-ciel, lot 2 : calibrage automatique des seuils (#4722).

Une fois par jour (secubox-mail-calibrage.timer) :
1. lit, sur les `jours` derniers jours, l'histogramme des scores (sbx:scores:AAAAMMJJ, posé par la règle rspamd) et
   les reclassements des utilisateurs (sbx:reclass:AAAAMMJJ, posés par sbx-apprendre : « spam:<tranche> » = déplacé
   VERS Junk, « ham:<tranche> » = sorti de Junk) ;
2. propose, pour chaque seuil, la valeur entière qui minimise les erreurs de reclassement dans ses bornes ;
3. n'applique qu'à l'intérieur de garde-fous DURS lus dans mail.toml [couleurs.auto] : bornes min/max par seuil,
   pas maximal par jour, ordre bleu_score_max <= orange < rouge < violet, échantillon minimal (200 messages),
   reclassements minimaux. Violet ne s'assouplit JAMAIS (il ne peut que baisser = protéger plus) ;
4. double tampon : seuils-auto.json.new -> validé (couleurs.valider) -> bascule -> `mailctl couleurs deploy`
   (rspamadm configtest + rollback) ; un échec remet le fichier précédent. Chaque changement est audité et gardé dans
   l'historique (affiché par la page d'administration). Gel : `calibrage gel on|off`.

Rien n'est lu en clair : uniquement des compteurs.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import subprocess
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("couleurs", os.path.join(ICI, "couleurs.py"))
couleurs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(couleurs)

ETAT_DIR = os.environ.get("SECUBOX_MAIL_ETAT", "/var/lib/secubox/mail")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
MAILCTL = os.environ.get("MAILCTL", "/usr/sbin/mailctl")

SEUILS = ("seuil_orange", "seuil_rouge", "seuil_violet")

AUTO_DEFAUT = {
    "actif": False,            # nouvelle protection : désactivée tant qu'elle n'est pas validée sur gk2
    "jours": 14,
    "min_echantillon": 200,
    "min_reclassements": 10,
    "min_boites": 3,           # reclassements venus d'au moins 3 boîtes distinctes
    "max_par_boite": 20,       # part d'une seule boîte plafonnée (un compte compromis ne déplace pas les seuils)
    "pas_max": 1.0,
    "orange_min": 3.0, "orange_max": 8.0,
    "rouge_min": 7.0, "rouge_max": 15.0,
    "violet_min": 15.0, "violet_max": 30.0,
}
# Poids d'une erreur « légitime au-dessus du seuil » face à « indésirable en dessous » : plus le seuil trie fort, plus
# un faux positif coûte.
POIDS_LEGITIME = {"seuil_orange": 1.0, "seuil_rouge": 2.0, "seuil_violet": 5.0}
HISTORIQUE_MAX = 60


def valider_auto(brut) -> dict:
    a = dict(AUTO_DEFAUT)
    for k, v in (brut or {}).items():
        if k not in AUTO_DEFAUT:
            continue
        d = AUTO_DEFAUT[k]
        if isinstance(d, bool):
            if not isinstance(v, bool):
                raise ValueError(f"auto.{k} : booléen attendu")
        elif isinstance(d, int):
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 100000:
                raise ValueError(f"auto.{k} : entier positif attendu")
        else:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not -50 <= v <= 100:
                raise ValueError(f"auto.{k} : nombre attendu")
            v = float(v)
        a[k] = v
    if not 1 <= a["jours"] <= 40:
        raise ValueError("auto.jours : 1 à 40")
    if not 0.1 <= a["pas_max"] <= 5:
        raise ValueError("auto.pas_max : 0,1 à 5")
    for c in ("orange", "rouge", "violet"):
        if a[c + "_min"] > a[c + "_max"]:
            raise ValueError(f"auto.{c} : min > max")
    return a


def _somme(h: dict, pred) -> int:
    return sum(n for b, n in h.items() if pred(b))


def cout(t: int, legit: dict, indes: dict, poids: float) -> float:
    """Erreurs si le seuil vaut t : légitimes (sortis de Junk) avec score >= t, indésirables (mis en Junk) sous t."""
    return poids * _somme(legit, lambda b: b >= t) + _somme(indes, lambda b: b < t)


def meilleur(lo: float, hi: float, actuel: float, legit: dict, indes: dict, poids: float) -> float:
    cands = list(range(int(-(-lo // 1)), int(hi // 1) + 1)) or [actuel]
    return float(min(cands, key=lambda t: (cout(t, legit, indes, poids), abs(t - actuel))))


def agreger(par_boite: dict, max_par_boite: int) -> tuple[dict, dict, int]:
    """{boite_h: {"spam": {tranche: n}, "ham": {...}}} -> (légitimes, indésirables, nombre de boîtes).
    Chaque boîte compte au plus `max_par_boite` gestes au total (réduits proportionnellement par tranche)."""
    legit: dict = {}
    indes: dict = {}
    for d in par_boite.values():
        tot = sum(sum(x.values()) for x in d.values())
        f = min(1.0, max_par_boite / tot) if tot else 0.0
        for sens, cible in (("ham", legit), ("spam", indes)):
            for b, n in d.get(sens, {}).items():
                cible[b] = cible.get(b, 0) + n * f
    return legit, indes, sum(1 for d in par_boite.values() if any(d.values()))


def proposer(hist: dict, legit: dict, indes: dict, seuils: dict, auto: dict, boites: int = 0) -> tuple[dict, str]:
    """Nouveaux seuils (dict complet) et motif. Fonction pure : garde-fous appliqués ici, testés un par un.
    `boites` : nombre de boîtes distinctes d'où viennent les reclassements (agreger)."""
    actuels = {k: float(seuils[k]) for k in SEUILS}
    total = sum(hist.values())
    if total < auto["min_echantillon"]:
        return dict(seuils), f"échantillon insuffisant ({total} < {auto['min_echantillon']})"
    if boites < auto["min_boites"]:
        return dict(seuils), f"reclassements de trop peu de boîtes ({boites} < {auto['min_boites']})"
    if sum(legit.values()) + sum(indes.values()) < auto["min_reclassements"]:
        return dict(seuils), "trop peu de reclassements"
    neuf = dict(seuils)
    for k, c in (("seuil_orange", "orange"), ("seuil_rouge", "rouge"), ("seuil_violet", "violet")):
        lo, hi = auto[c + "_min"], auto[c + "_max"]
        if k == "seuil_violet":
            hi = min(hi, actuels[k])                     # violet : jamais au-dessus de l'actuel
        p = meilleur(lo, hi, actuels[k], legit, indes, POIDS_LEGITIME[k])
        pas = max(-auto["pas_max"], min(auto["pas_max"], p - actuels[k]))
        v = max(lo, min(auto[c + "_max"], actuels[k] + pas))
        if k == "seuil_violet":
            v = min(v, actuels[k])
        neuf[k] = round(v, 2)
    try:
        couleurs.valider(neuf)
    except ValueError:
        return dict(seuils), "ordre des seuils non tenu : rien ne change"
    if all(neuf[k] == actuels[k] for k in SEUILS):
        return dict(seuils), "seuils déjà au mieux"
    return neuf, "ajusté"


# ─── Lecture des compteurs ────────────────────────────────────────────────────
def analyser(sortie: str) -> dict:
    lignes = [x.strip() for x in sortie.splitlines() if x.strip()]
    return {k: int(v) for k, v in zip(lignes[0::2], lignes[1::2]) if v.lstrip("-").isdigit()}


def compteurs(jours: int, conteneur: str, lecteur=None) -> tuple[dict, dict]:
    """(histogramme des scores, reclassements par boîte). Champs « sens:tranche:boite_h » ; un ancien champ sans
    boîte compte comme une boîte inconnue unique (« ? »)."""
    def _redis(cle: str) -> str:
        r = subprocess.run(["lxc-attach", "-n", conteneur, "--", "redis-cli", "--raw", "HGETALL", cle],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            raise RuntimeError("redis illisible dans le conteneur")
        return r.stdout
    lire = lecteur or _redis
    hist: dict = {}
    par_boite: dict = {}
    for j in couleurs._jours(jours):
        for b, n in analyser(lire("sbx:scores:" + j)).items():
            if b.lstrip("-").isdigit():
                hist[int(b)] = hist.get(int(b), 0) + n
        for champ, n in analyser(lire("sbx:reclass:" + j)).items():
            parts = champ.split(":")
            if len(parts) not in (2, 3) or parts[0] not in ("spam", "ham") or not parts[1].lstrip("-").isdigit():
                continue
            hb = parts[2] if len(parts) == 3 and parts[2] else "?"
            d = par_boite.setdefault(hb, {}).setdefault(parts[0], {})
            d[int(parts[1])] = d.get(int(parts[1]), 0) + n
    return hist, par_boite


# ─── État ─────────────────────────────────────────────────────────────────────
def _chemin(nom: str) -> str:
    return os.path.join(ETAT_DIR, nom)


def lire_json(nom: str, defaut):
    try:
        with open(_chemin(nom), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return defaut


def ecrire_json(nom: str, d) -> None:
    os.makedirs(ETAT_DIR, mode=0o750, exist_ok=True)
    tmp = _chemin(nom) + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o640)
    os.replace(tmp, _chemin(nom))


def audit(action: str, **champs) -> None:
    ligne = {"ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "module": "mail",
             "action": action, "acteur": os.environ.get("SBX_ACTEUR") or os.environ.get("SUDO_USER") or "root",
             **champs}
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


def lire_auto() -> dict:
    return valider_auto(couleurs.lire_toml_brut().get("couleurs", {}).get("auto"))


def etat() -> dict:
    return {"auto": lire_auto(), "gel": bool(lire_json("calibrage-etat.json", {}).get("gel", False)),
            "seuils_auto": lire_json("seuils-auto.json", None), "historique": lire_json("calibrage-historique.json", []),
            "seuils_effectifs": couleurs.lire_config()}


def calibrer(conteneur: str, lecteur=None, deployer=None) -> dict:
    auto = lire_auto()
    if not auto["actif"]:
        return {"change": False, "motif": "calibrage automatique désactivé (mail.toml [couleurs.auto] actif = false)"}
    if lire_json("calibrage-etat.json", {}).get("gel"):
        return {"change": False, "motif": "gelé par l'administrateur"}
    avant = couleurs.lire_config()
    hist, par_boite = compteurs(auto["jours"], conteneur, lecteur)
    legit, indes, nb = agreger(par_boite, auto["max_par_boite"])
    neuf, motif = proposer(hist, legit, indes, avant, auto, nb)
    echantillon = {"messages": sum(hist.values()), "sortis_de_junk": round(sum(legit.values())),
                   "mis_en_junk": round(sum(indes.values())), "boites": nb}
    if motif != "ajusté":
        return {"change": False, "motif": motif, "echantillon": echantillon}
    precedent = lire_json("seuils-auto.json", None)
    ecrire_json("seuils-auto.json", {"seuils": {k: neuf[k] for k in SEUILS},
                                     "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    try:
        couleurs.valider(couleurs.lire_config())       # relecture : la fusion donne bien un jeu valide
        (deployer or _deployer)()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        if precedent is None:
            try:
                os.remove(_chemin("seuils-auto.json"))
            except OSError:
                pass
        else:
            ecrire_json("seuils-auto.json", precedent)
        audit("couleurs_calibrage_retour_arriere", motif=str(e)[:120])
        return {"change": False, "motif": f"déploiement refusé, seuils précédents remis : {e}"}
    entree = {"ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "avant": {k: avant[k] for k in SEUILS}, "apres": {k: neuf[k] for k in SEUILS}, **echantillon}
    hist_j = lire_json("calibrage-historique.json", [])
    ecrire_json("calibrage-historique.json", ([entree] + hist_j)[:HISTORIQUE_MAX])
    audit("couleurs_calibrage_auto", avant=entree["avant"], apres=entree["apres"], **echantillon)
    return {"change": True, **entree}


def _deployer() -> None:
    r = subprocess.run([MAILCTL, "couleurs", "deploy"], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("mailctl couleurs deploy a échoué")


def geler(on: bool) -> dict:
    ecrire_json("calibrage-etat.json", {"gel": on})
    audit("couleurs_calibrage_gel" if on else "couleurs_calibrage_degel")
    return {"gel": on}


def main(argv: list[str]) -> int:
    conteneur = "mail"
    if "--conteneur" in argv:
        i = argv.index("--conteneur")
        if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
            print("--conteneur : nom attendu", file=sys.stderr)
            return 2
        conteneur = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    try:
        if argv == ["etat"]:
            print(json.dumps(etat()))
        elif argv == ["calibrer"]:
            r = calibrer(conteneur)
            print(json.dumps(r, ensure_ascii=False))
        elif len(argv) == 2 and argv[0] == "gel" and argv[1] in ("on", "off"):
            print(json.dumps(geler(argv[1] == "on")))
        else:
            print("usage : calibrage.py etat | calibrer | gel on|off [--conteneur NOM]", file=sys.stderr)
            return 2
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        print(f"échec : {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
