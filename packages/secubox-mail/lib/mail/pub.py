# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Messagerie arc-en-ciel, lot 3c : liens publicitaires et traqueurs (#4722), EN OBSERVATION.

Sous-commandes (appelées par `mailctl pub ...`, en root sur l'hôte) :
  exporter            listes de l'hôte -> cartes rspamd compactes (domaines uniques) dans ETAT_DIR
  pousser [--force]   cartes -> conteneur mail (écriture atomique, contrôle, retour arrière, audit)
  rafraichir          exporter puis pousser seulement si les cartes ont changé (minuterie quotidienne)
  stats [jours] [--json]  part des messages avec liens publicitaires, lue dans le redis du conteneur

Sources : les caches de listes déjà téléchargés par secubox-ad-guard (secubox_filterlists, #740/#3205),
/var/lib/secubox/filterlists/cache/. Catégories retenues : publicité (easylist, adguard-base, oisd-small) et
traqueurs (easyprivacy). Les listes malveillantes ou adultes ne sont PAS reprises : rspamd a déjà ses propres
listes d'URL (SURBL/URIBL/DBL, phishing). Aucun téléchargement ici : sans cache, rien n'est exporté.
Dédoublonnage par suffixe (un sous-domaine d'un domaine déjà listé est retiré, la règle Lua remonte les suffixes),
exceptions « @@|| » et liste blanche d'ad-guard retirées, taille plafonnée (PLAFOND_OCTETS par carte, 2,5 Mo : 5 Mo pour les deux).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

CACHE = os.environ.get("SECUBOX_FILTERLISTS_CACHE", "/var/lib/secubox/filterlists/cache")
LISTE_BLANCHE = os.environ.get("SECUBOX_FILTERLISTS_BLANCHE", "/var/lib/secubox/filterlists/whitelist-domains.txt")
ETAT_DIR = os.environ.get("SECUBOX_MAIL_PUB_DIR", "/var/lib/secubox/mail/pub")
AUDIT = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
LECTURE_MAX = 32 * 1024 * 1024    # une source plus grosse est ignorée (cache corrompu ou piégé)
PLAFOND_OCTETS = int(os.environ.get("SECUBOX_MAIL_PUB_PLAFOND", str(5 * 1024 * 1024 // 2)))

# source -> (format, catégorie)
SOURCES = {
    "easylist": ("easylist", "pub"),
    "adguard-base": ("easylist", "pub"),
    "oisd-small": ("domains", "pub"),
    "easyprivacy": ("easylist", "traqueur"),
}
CARTES = {"pub": "sbx_pub.map", "traqueur": "sbx_traqueurs.map"}
DANS_CONTENEUR = "/etc/rspamd/"

_DOM = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_EL = re.compile(r"^\|\|([a-z0-9.-]+)\^(\$(third-party|3p|all|document|popup)(,(third-party|3p|all|document|popup))*)?$")


def lire_sur(chemin: str, maxi: int = LECTURE_MAX) -> str:
    """Fichier ordinaire seulement, jamais par un lien (O_NOFOLLOW), taille bornée."""
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{chemin} : pas un fichier ordinaire")
        if st.st_size > maxi:
            raise OSError(f"{chemin} : plus de {maxi} octets")
        return f.read(maxi + 1)[:maxi].decode("utf-8", errors="replace")


def dossier_sur(chemin: str) -> None:
    """Crée le dossier de sortie au besoin ; refuse un lien, un autre propriétaire, ou un dossier ouvert en écriture."""
    os.makedirs(chemin, mode=0o755, exist_ok=True)
    st = os.lstat(chemin)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise RuntimeError(f"{chemin} : dossier refusé (lien, autre propriétaire ou inscriptible par d'autres)")


def ecrire_atomique(chemin: str, texte: str, mode: int = 0o644) -> None:
    """Fichier temporaire unique (mkstemp : O_EXCL, jamais un nom prévisible), puis rename."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(chemin), prefix="." + os.path.basename(chemin) + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
        os.chmod(tmp, mode)
        os.replace(tmp, chemin)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def domaine_valide(d: str) -> bool:
    return bool(_DOM.match(d))


def analyser(texte: str, fmt: str) -> tuple[set, set]:
    """-> (domaines bloqués, exceptions). easylist : seules les règles de domaine entier « ||d^ » (options neutres)."""
    bloques, exceptions = set(), set()
    for ligne in texte.splitlines():
        s = ligne.strip().lower()
        if not s or s[0] in "!#[":
            continue
        if fmt == "easylist":
            if s.startswith("@@"):
                m = _EL.match(s[2:])
                if m and domaine_valide(m.group(1)):
                    exceptions.add(m.group(1))
                continue
            m = _EL.match(s)
            if m and domaine_valide(m.group(1)):
                bloques.add(m.group(1))
        else:
            d = s.split()[-1].lstrip("*.").rstrip(".")
            if domaine_valide(d):
                bloques.add(d)
    return bloques, exceptions


def _suffixes(d: str):
    p = d.split(".")
    for i in range(1, len(p) - 1):
        yield ".".join(p[i:])


def compacter(domaines: set, retirer: set = frozenset()) -> list:
    """Retire les domaines (et leurs sous-domaines) de `retirer`, puis tout sous-domaine d'un domaine présent."""
    garde = {d for d in domaines if d not in retirer and not any(s in retirer for s in _suffixes(d))}
    return sorted(d for d in garde if not any(s in garde for s in _suffixes(d)))


def plafonner(domaines: list, plafond: int) -> tuple[list, int]:
    """Garde d'abord les domaines les plus courts en étiquettes (ils couvrent le plus), dans la limite d'octets."""
    ordre = sorted(domaines, key=lambda d: (d.count("."), d))
    out, taille = [], 0
    for d in ordre:
        if taille + len(d) + 1 > plafond:
            continue
        out.append(d)
        taille += len(d) + 1
    return sorted(out), len(domaines) - len(out)


def exporter(cache: str = CACHE, sortie: str = ETAT_DIR, plafond: int = PLAFOND_OCTETS) -> dict:
    par_cat = {"pub": set(), "traqueur": set()}
    exceptions, lues = set(), {}
    for nom, (fmt, cat) in SOURCES.items():
        chemin = os.path.join(cache, nom + ".txt")
        try:
            b, e = analyser(lire_sur(chemin), fmt)
        except OSError as err:
            if os.path.lexists(chemin):
                print(f"source ignorée : {err}", file=sys.stderr)
            continue
        par_cat[cat] |= b
        exceptions |= e
        lues[nom] = {"domaines": len(b), "mtime": int(os.path.getmtime(chemin))}
    if not lues:
        raise RuntimeError(f"aucune liste en cache dans {cache} (secubox-ad-guard n'a pas encore compilé)")
    try:
        exceptions |= {x.strip().lower() for x in lire_sur(LISTE_BLANCHE, 4 * 1024 * 1024).splitlines()
                       if domaine_valide(x.strip().lower())}
    except OSError:
        pass
    traq = compacter(par_cat["traqueur"], exceptions)
    # Un domaine des deux catégories reste traqueur (plus précis) ; la publicité ne le reprend pas.
    pub = compacter(par_cat["pub"], exceptions | set(traq))
    dossier_sur(sortie)
    etat = {"ts": int(dt.datetime.now(dt.timezone.utc).timestamp()), "sources": lues, "cartes": {}}
    for cat, liste in (("pub", pub), ("traqueur", traq)):
        liste, coupes = plafonner(liste, plafond)
        texte = "".join(d + "\n" for d in liste)
        chemin = os.path.join(sortie, CARTES[cat])
        ecrire_atomique(chemin, texte)
        etat["cartes"][cat] = {"fichier": CARTES[cat], "domaines": len(liste), "coupes": coupes,
                               "octets": len(texte), "sha256": hashlib.sha256(texte.encode()).hexdigest()}
    _ecrire_json(os.path.join(sortie, "etat.json"), {**lire_etat(sortie), **etat})
    return etat


def _ecrire_json(chemin: str, d: dict) -> None:
    ecrire_atomique(chemin, json.dumps(d, sort_keys=True))


def lire_etat(sortie: str = ETAT_DIR) -> dict:
    try:
        with open(os.path.join(sortie, "etat.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def audit(action: str, **champs) -> None:
    ligne = json.dumps({"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                        "module": "mail", "action": action, **champs}, sort_keys=True)
    try:
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
    except OSError:
        print(f"audit non écrit : {action}", file=sys.stderr)


def attach(ct: str, *cmd: str, entree: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["lxc-attach", "-n", ct, "--", "env", "HOME=/root", *cmd], input=entree,
                          capture_output=True, text=True, timeout=timeout)


def pousser(ct: str, sortie: str = ETAT_DIR, executer=attach, force: bool = False) -> dict:
    """Pose les deux cartes dans le conteneur, chacune par .new + mv ; compte les lignes reçues ; tout écart ->
    retour arrière des deux cartes (copie .avant-pub). rspamd relit seul un fichier de carte modifié : ni
    rechargement ni redémarrage."""
    etat = lire_etat(sortie)
    cartes = etat.get("cartes") or {}
    if set(cartes) != set(CARTES):
        raise RuntimeError("cartes absentes : lancer d'abord « mailctl pub exporter »")
    empreinte = {c: cartes[c]["sha256"] for c in CARTES}
    if not force and etat.get("pousse", {}).get("sha256") == empreinte:
        return {"pousse": False, "raison": "inchangé"}
    noms = [DANS_CONTENEUR + f for f in CARTES.values()]
    sauve = "for f in " + " ".join(noms) + '; do rm -f "$f.avant-pub" "$f.absent" "$f.new"; ' \
            'if [ -f "$f" ]; then cp -p "$f" "$f.avant-pub"; else : > "$f.absent"; fi; done'
    retour = "for f in " + " ".join(noms) + '; do rm -f "$f.new"; ' \
             'if [ -f "$f.absent" ]; then : > "$f"; rm -f "$f.absent"; ' \
             'elif [ -f "$f.avant-pub" ]; then mv -f "$f.avant-pub" "$f"; fi; done'
    nettoie = "for f in " + " ".join(noms) + '; do rm -f "$f.avant-pub" "$f.absent" "$f.new"; done'
    def remettre(motif: str) -> None:
        if executer(ct, "sh", "-c", retour).returncode != 0:
            audit("mail_pub_retour_arriere_echec", carte=motif)
            raise RuntimeError(f"retour arrière ÉCHOUÉ ({motif}) : vérifier /etc/rspamd/sbx_*.map dans le conteneur")
        audit("mail_pub_retour_arriere", carte=motif)

    if executer(ct, "sh", "-c", sauve).returncode != 0:
        raise RuntimeError("sauvegarde des cartes impossible dans le conteneur")
    for cat, nom in CARTES.items():
        texte = lire_sur(os.path.join(sortie, nom))
        cible = DANS_CONTENEUR + nom
        r = executer(ct, "sh", "-c", f'cat > "{cible}.new" && chmod 0644 "{cible}.new" && wc -l < "{cible}.new"',
                     entree=texte, timeout=120)
        attendu = texte.count("\n")
        if r.returncode != 0 or r.stdout.strip() != str(attendu):
            remettre(cat)
            raise RuntimeError(f"carte {cat} mal reçue dans le conteneur : précédente remise")
    bascule = " && ".join(f'mv -f "{n}.new" "{n}"' for n in noms)
    if executer(ct, "sh", "-c", bascule).returncode != 0:
        remettre("bascule")
        raise RuntimeError("bascule des cartes impossible : précédentes remises")
    executer(ct, "sh", "-c", nettoie)
    etat["pousse"] = {"sha256": empreinte, "ts": int(dt.datetime.now(dt.timezone.utc).timestamp())}
    _ecrire_json(os.path.join(sortie, "etat.json"), etat)
    audit("mail_pub_cartes_posees", pub=cartes["pub"]["domaines"], traqueur=cartes["traqueur"]["domaines"],
          observation=True)
    return {"pousse": True, "pub": cartes["pub"]["domaines"], "traqueur": cartes["traqueur"]["domaines"]}


CHAMPS = ("messages", "avec_pub", "avec_traqueur", "pixel", "desabonnement", "publicitaire")


def analyser_hgetall(sortie: str) -> dict:
    lignes = [x.strip() for x in sortie.splitlines() if x.strip()]
    out = {c: 0 for c in CHAMPS}
    for champ, val in zip(lignes[0::2], lignes[1::2]):
        if champ in out and val.isdigit():
            out[champ] = int(val)
    return out


def stats(jours: int, ct: str, lecteur=None, sortie: str = ETAT_DIR, aujourd_hui: dt.date | None = None) -> dict:
    def _redis(cle: str) -> str:
        r = attach(ct, "redis-cli", "--raw", "HGETALL", cle, timeout=15)
        if r.returncode != 0:
            raise RuntimeError("redis illisible dans le conteneur")
        return r.stdout
    lire = lecteur or _redis
    j0 = aujourd_hui or dt.datetime.now(dt.timezone.utc).date()
    par_jour, total = [], {c: 0 for c in CHAMPS}
    for i in range(jours - 1, -1, -1):
        j = (j0 - dt.timedelta(days=i)).strftime("%Y%m%d")
        d = analyser_hgetall(lire("sbx:pub:" + j))
        for c in CHAMPS:
            total[c] += d[c]
        par_jour.append({"jour": f"{j[:4]}-{j[4:6]}-{j[6:]}", **d})
    etat = lire_etat(sortie)
    part = round(total["avec_pub"] / total["messages"], 4) if total["messages"] else 0.0
    return {"jours": jours, "par_jour": par_jour, "total": total, "part_pub": part, "observation": True,
            "cartes": etat.get("cartes", {}), "exporte": etat.get("ts"), "pousse": (etat.get("pousse") or {}).get("ts")}


def main(argv: list[str]) -> int:
    if not argv:
        print("usage : pub.py exporter | pousser [--force] | rafraichir | stats [jours] [--json] [--conteneur NOM]",
              file=sys.stderr)
        return 2
    cmd, reste = argv[0], argv[1:]
    ct = "mail"
    if "--conteneur" in reste:
        i = reste.index("--conteneur") + 1
        if i >= len(reste) or not reste[i] or reste[i].startswith("-"):
            print("--conteneur : nom attendu", file=sys.stderr)
            return 2
        ct = reste[i]
    try:
        if cmd == "exporter":
            print(json.dumps(exporter()))
        elif cmd in ("pousser", "rafraichir"):
            if cmd == "rafraichir":
                exporter()
            print(json.dumps(pousser(ct, force="--force" in reste)))
        elif cmd == "stats":
            nombres = [a for a in reste if a.isdigit()]
            r = stats(max(1, min(int(nombres[0]) if nombres else 7, 40)), ct)
            if "--json" in reste:
                print(json.dumps(r))
            else:
                print(f"messages {r['total']['messages']}, avec liens publicitaires {r['total']['avec_pub']} "
                      f"({r['part_pub']:.1%}), traqueurs {r['total']['avec_traqueur']}, pixels {r['total']['pixel']}, "
                      f"raison publicitaire {r['total']['publicitaire']} — observation")
        else:
            print(f"sous-commande inconnue : {cmd}", file=sys.stderr)
            return 2
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as e:
        print(f"pub : {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
