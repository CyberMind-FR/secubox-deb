# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Statistiques de filtrage du courrier (#4752). Appelé par `mailctl filtrage-stats collecter` (root, minuterie
secubox-mail-filtrage-stats) ; JAMAIS calculé à la requête : l'API ne lit que le cache.

Local (conteneur mail) :
- `rspamc -j stat` : messages analysés et actions (reject, soft reject, rewrite subject, add header, greylist,
  no action). Ces compteurs sont CUMULÉS depuis la création des statistiques de rspamd ; le relevé journalier se fait
  par DIFFÉRENCE entre deux passes. Un compteur qui baisse = remise à zéro (redémarrage sans statistiques gardées) :
  la passe compte alors la valeur courante entière (tout ce qui a été vu depuis la remise), jamais un écart négatif.
  Première passe : base posée, rien n'est attribué (le cumul ancien n'appartient à aucun jour connu).
- Antivirus : compteurs par jour `sbx:antivirus:AAAAMMJJ` (virus, injoignable) que la règle sbx_arc_en_ciel tient
  dans le redis du conteneur (clamd déporté sur gk6) ; lus tels quels, jour par jour.
- Relevé gardé RELEVE_JOURS (90) jours dans ETAT/releve.json.

Boîtes externes : compteurs déjà tenus par lib/mail/externes.py (couleurs par jour, filtrés, déplacés, dernier passage).

Cache : CACHE (JSON) en double tampon : écrit à côté (.new), relu et validé, l'ancien gardé en .prec, puis bascule
atomique. Une passe en échec (conteneur arrêté, rspamc muet, redis illisible) n'écrase JAMAIS le relevé local complet :
la partie locale précédente est reprise, marquée `degrade`, avec l'erreur ; le relevé journalier n'avance pas.
Aucune adresse, aucun sujet, aucun contenu de message n'est lu ni gardé ici.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys

ETAT = os.environ.get("SECUBOX_MAIL_FILTRAGE_ETAT", "/var/lib/secubox/mail/filtrage")
CACHE = os.environ.get("SECUBOX_MAIL_FILTRAGE_CACHE", "/var/cache/secubox/mail/filtrage-stats.json")
ICI = os.path.dirname(os.path.abspath(__file__))
ACTIONS = ("reject", "soft reject", "rewrite subject", "add header", "greylist", "no action")
AV = ("virus", "injoignable")
RELEVE_JOURS = 90
AFFICHE_JOURS = 30
SCRIPT_AV = r'''for k in "$@"; do echo "@@$k"; redis-cli --raw HGETALL "$k" || exit 3; done'''


class Illisible(RuntimeError):
    """Mesure locale illisible : la passe est dégradée, rien n'est écrasé."""


def maintenant() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def horodatage(t: dt.datetime | None = None) -> str:
    return (t or maintenant()).strftime("%Y-%m-%dT%H:%M:%SZ")


def attach(ct: str, *cmd: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["lxc-attach", "-n", ct, "--", "env", "HOME=/root", *cmd], capture_output=True, text=True,
                          timeout=timeout, check=False)


def lire_json(chemin: str) -> dict:
    try:
        with open(chemin, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def ecrire_json(chemin: str, donnees: dict, mode: int = 0o640) -> None:
    os.makedirs(os.path.dirname(chemin), mode=0o750, exist_ok=True)
    tmp = chemin + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(donnees, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, chemin)
    _fsync_dossier(os.path.dirname(chemin))


def _fsync_dossier(d: str) -> None:
    """Bascule durable : le renommage est écrit sur disque avant de rendre la main."""
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# ─── Mesures locales ─────────────────────────────────────────────────────────
def _entier(v) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
        raise Illisible("compteur rspamd invalide")
    return int(v)


def analyser_stat(texte: str) -> dict:
    """Sortie de `rspamc -j stat` -> {scanned, actions{6}, spam, ham, uptime}. Illisible : Illisible."""
    try:
        d = json.loads(texte)
    except ValueError:
        raise Illisible("rspamc stat illisible") from None
    if not isinstance(d, dict) or not isinstance(d.get("actions"), dict) or "scanned" not in d:
        raise Illisible("rspamc stat incomplet")
    a = d["actions"]
    return {"scanned": _entier(d["scanned"]), "actions": {k: _entier(a.get(k, 0)) for k in ACTIONS},
            "spam": _entier(d.get("spam_count", 0)), "ham": _entier(d.get("ham_count", 0)),
            "uptime": _entier(d.get("uptime", 0))}


def lire_rspamd(ct: str, executer=attach) -> dict:
    try:
        r = executer(ct, "rspamc", "-j", "stat")
    except (OSError, subprocess.SubprocessError) as exc:
        raise Illisible(f"rspamc injoignable ({exc.__class__.__name__})") from None
    if r.returncode != 0:
        raise Illisible("rspamc stat en échec (conteneur arrêté ou rspamd absent)")
    return analyser_stat(r.stdout or "")


def jours(n: int, t: dt.datetime | None = None) -> list[str]:
    j = (t or maintenant()).date()
    return [(j - dt.timedelta(days=i)).isoformat() for i in range(n - 1, -1, -1)]


def analyser_av(sortie: str) -> dict:
    """Sortie de SCRIPT_AV -> {AAAA-MM-JJ: {virus, injoignable}}."""
    out, cle, champs = {}, None, []

    def clore():
        if cle is None:
            return
        v = {k: 0 for k in AV}
        for c, n in zip(champs[0::2], champs[1::2]):
            if c in v and n.isdigit():
                v[c] = int(n)
        j = cle.rsplit(":", 1)[-1]
        out[f"{j[:4]}-{j[4:6]}-{j[6:]}"] = v
    for ligne in sortie.splitlines():
        ligne = ligne.strip()
        if ligne.startswith("@@sbx:antivirus:"):
            clore()
            cle, champs = ligne[2:], []
        elif ligne and cle is not None:
            champs.append(ligne)
    clore()
    return out


def lire_antivirus(ct: str, n: int, executer=attach, t: dt.datetime | None = None) -> dict:
    cles = ["sbx:antivirus:" + j.replace("-", "") for j in jours(n, t)]
    try:
        r = executer(ct, "sh", "-c", SCRIPT_AV, "sbx", *cles)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Illisible(f"redis injoignable ({exc.__class__.__name__})") from None
    if r.returncode != 0:
        raise Illisible("redis illisible dans le conteneur")
    return analyser_av(r.stdout or "")


# ─── Relevé journalier par différence ────────────────────────────────────────
def integrer(releve: dict, stat: dict, t: dt.datetime | None = None) -> dict:
    """Ajoute l'écart depuis la passe précédente au jour courant (UTC). Remise à zéro (un compteur baisse) : la
    valeur courante entière est comptée. Première passe : base seulement. Rend le nouveau relevé (l'ancien intact)."""
    t = t or maintenant()
    n = {"jours": {k: dict(v) for k, v in (releve.get("jours") or {}).items() if isinstance(v, dict)},
         "remises": int(releve.get("remises") or 0), "depuis": releve.get("depuis") or horodatage(t)}
    prec = releve.get("dernier") if isinstance(releve.get("dernier"), dict) else None
    cur = {"scanned": stat["scanned"], "actions": dict(stat["actions"]), "uptime": stat.get("uptime", 0),
           "ts": horodatage(t)}
    remise = False
    if prec is not None:
        pa = prec.get("actions") or {}
        remise = stat["scanned"] < int(prec.get("scanned") or 0) or any(
            stat["actions"][k] < int(pa.get(k) or 0) for k in ACTIONS)
        if remise:
            delta = {"scanned": stat["scanned"], "actions": dict(stat["actions"])}
            n["remises"] += 1
            n["derniere_remise"] = horodatage(t)
        else:
            delta = {"scanned": stat["scanned"] - int(prec.get("scanned") or 0),
                     "actions": {k: stat["actions"][k] - int(pa.get(k) or 0) for k in ACTIONS}}
        j = n["jours"].setdefault(t.date().isoformat(), {})
        j["analyses"] = int(j.get("analyses") or 0) + delta["scanned"]
        ja = dict(j.get("actions") or {})
        for k in ACTIONS:
            ja[k] = int(ja.get(k) or 0) + delta["actions"][k]
        j["actions"] = ja
    if releve.get("derniere_remise") and "derniere_remise" not in n:
        n["derniere_remise"] = releve["derniere_remise"]
    n["dernier"] = cur
    n["jours"] = {k: n["jours"][k] for k in sorted(n["jours"])[-RELEVE_JOURS:]}
    n["remise"] = remise
    return n


# ─── Boîtes externes ─────────────────────────────────────────────────────────
def _externes_mod():
    sys.path.insert(0, ICI)
    try:
        import externes  # noqa: PLC0415
    finally:
        sys.path.remove(ICI)
    return externes


def bloc_externes(x=None, t: dt.datetime | None = None) -> list:
    """Une entrée par boîte : couleurs par jour sur AFFICHE_JOURS, totaux, dernier passage, option auto. Aucun secret."""
    x = x or _externes_mod()
    js = jours(AFFICHE_JOURS, t)
    out = []
    for e in x.entrees():
        p = x.public(e)
        cs = x.lire_json(x.chemin_etat(e["id"])).get("compteurs") or {}
        par_jour = []
        for j in js:
            c = cs.get(j.replace("-", "")) or {}
            par_jour.append({"jour": j, **{k: int(c.get(k) or 0) if isinstance(c.get(k), int) else 0 for k in x.COULEURS}})
        out.append({k: p.get(k) for k in ("id", "adresse", "proprietaire", "profil", "local_user", "auto", "suspendu",
                                          "deplacer", "filtres_total", "deplaces_total", "dernier", "dernier_ok", "ok",
                                          "erreur", "prochain_essai", "oauth_reconnexion", "couleurs_30j")}
                   | {"par_jour": par_jour})
    return out


# ─── Passe complète et cache en double tampon ────────────────────────────────
def chemin_releve() -> str:
    return os.path.join(ETAT, "releve.json")


def vue_locale(releve: dict, stat: dict, av: dict, t: dt.datetime | None = None) -> dict:
    par_jour = []
    for j in jours(AFFICHE_JOURS, t):
        r = (releve.get("jours") or {}).get(j) or {}
        par_jour.append({"jour": j, "analyses": int(r.get("analyses") or 0),
                         "actions": {k: int((r.get("actions") or {}).get(k) or 0) for k in ACTIONS},
                         "antivirus": av.get(j) or {k: 0 for k in AV}})
    return {"ok": True, "degrade": False, "erreur": None, "releve": horodatage(t),
            "cumul": {"analyses": stat["scanned"], "actions": stat["actions"], "spam": stat["spam"], "ham": stat["ham"],
                      "uptime_s": stat.get("uptime", 0)},
            "par_jour": par_jour, "jours_gardes": len(releve.get("jours") or {}), "remises": releve.get("remises", 0),
            "derniere_remise": releve.get("derniere_remise"), "suivi_depuis": releve.get("depuis")}


def valider(cache: dict) -> bool:
    return (isinstance(cache, dict) and isinstance(cache.get("local"), dict) and isinstance(cache.get("externes"), list)
            and isinstance(cache.get("genere"), str))


def publier(cache: dict) -> None:
    """Double tampon : .new écrit, relu, validé ; l'actuel devient .prec ; bascule atomique."""
    if not valider(cache):
        raise ValueError("cache invalide : rien n'est publié")
    os.makedirs(os.path.dirname(CACHE), mode=0o750, exist_ok=True)
    tmp = CACHE + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cache, f)
        f.flush()
        os.fsync(f.fileno())
    if not valider(lire_json(tmp)):
        os.unlink(tmp)
        raise ValueError("cache relu invalide : rien n'est publié")
    if os.path.isfile(CACHE) and not os.path.islink(CACHE) and valider(lire_json(CACHE)):
        prec = CACHE + ".prec"
        fs = os.open(CACHE, os.O_RDONLY | os.O_NOFOLLOW)
        fdp = os.open(prec + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fs, "rb") as s, os.fdopen(fdp, "wb") as d:
            d.write(s.read())
            d.flush()
            os.fsync(d.fileno())
        os.chmod(prec + ".new", 0o640)
        os.replace(prec + ".new", prec)
    os.replace(tmp, CACHE)
    _fsync_dossier(os.path.dirname(CACHE))


def lire_cache() -> dict:
    """Pour l'API : le cache, sinon sa copie précédente ; {} si aucun."""
    for c in (CACHE, CACHE + ".prec"):
        d = lire_json(c)
        if valider(d):
            return d
    return {}


def collecter(ct: str, executer=attach, x=None, t: dt.datetime | None = None) -> dict:
    t = t or maintenant()
    ancien = lire_cache()
    releve = lire_json(chemin_releve())
    try:
        stat = lire_rspamd(ct, executer)
        try:
            av, av_ok = lire_antivirus(ct, AFFICHE_JOURS, executer, t), True
        except Illisible:
            av, av_ok = {}, False           # antivirus seul illisible : le relevé rspamd reste bon
        nouveau = integrer(releve, stat, t)
        local = vue_locale(nouveau, stat, av, t) | {"antivirus_lisible": av_ok, "remise_cette_passe": nouveau["remise"]}
        ecrire_json(chemin_releve(), {k: v for k, v in nouveau.items() if k != "remise"}, 0o640)
    except Illisible as exc:
        # Passe dégradée : jamais d'écrasement du relevé complet précédent.
        local = dict(ancien.get("local") or {}) | {"ok": False, "degrade": True, "erreur": str(exc)[:120],
                                                   "essai": horodatage(t)}
    try:
        ext, ext_err = bloc_externes(x, t), None
    except Exception as exc:  # noqa: BLE001 — état externe illisible : on garde l'ancien bloc
        ext, ext_err = list(ancien.get("externes") or []), exc.__class__.__name__
    cache = {"genere": horodatage(t), "local": local, "externes": ext, "externes_erreur": ext_err,
             "actions": list(ACTIONS), "jours": AFFICHE_JOURS}
    publier(cache)
    return cache


def main(argv: list) -> int:
    ct = "mail"
    args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--conteneur" and i + 1 < len(argv):
            ct = argv[i + 1]; i += 2; continue      # noqa: E702
        args.append(argv[i]); i += 1                # noqa: E702
    cmd = args[0] if args else "collecter"
    if cmd == "collecter":
        c = collecter(ct)
        print(json.dumps({"ok": c["local"].get("ok") is True, "genere": c["genere"], "erreur": c["local"].get("erreur"),
                          "externes": len(c["externes"])}))
        return 0          # passe dégradée : cache publié quand même (partie locale précédente gardée)
    if cmd == "lire":
        print(json.dumps(lire_cache()))
        return 0
    print("usage : mailctl filtrage-stats collecter|lire", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
