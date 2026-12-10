# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Catalogue des commandes C2 d'une famille (#4650) : le mode 3 (C2 émulé) y puise ce qu'il envoie à la victime.

Fichier `<racine>/grammaires/<famille>/<empreinte>.jsonl` (JSON Lines, 0640, répertoires 0750, administrateurs) :
la 1re ligne est l'en-tête `{"format": "secubox-devicelab/c2-grammaire/1", "famille", "empreinte"}`, chaque ligne
suivante une entrée `{id, commande, effet, reponse_attendue, source, etat, preuves}`.

- AJOUT SEUL : ouverture `O_APPEND|O_NOFOLLOW` sous `flock`, jamais de troncature ni de réécriture. L'état effectif
  d'une commande est sa DERNIÈRE entrée (`etat_courant`). `confirmer` ajoute donc une nouvelle entrée `observee` ;
  une observation contraire ajoute aussi, sans toucher l'existante.
- `observee` exige une preuve : dict non vide `{passage, ordre_attaque: {segment, ts, comportement, preuves}}`
  (forme de `c2.ordre_attaque`). Aucune preuve ⇒ refus, y compris par `ajouter`.
- `id` = `^[a-z0-9_]{1,32}$` (seule forme acceptée par `c2-emuler ID COMMANDE`), dérivé de la commande.
- Entrées de l'attaquant bornées : commande 256 octets, 512 entrées par dérivation, fichier 4 Mio.
- `deriver_statique` est PUR : il ne lit que des extraits déjà produits (`sas_banc.extraits`) et n'ouvre, n'exécute
  ni ne décompresse jamais l'échantillon. L'analyse proprement dite tourne dans un LXC d'analyse sans réseau
  (branchement dans une tâche ultérieure).
- Le texte de l'attaquant n'est écrit que dans ce fichier réservé à l'administrateur.
"""
from __future__ import annotations

import fcntl
import grp
import hashlib
import json
import os
import re
import stat
from pathlib import Path

FORMAT = "secubox-devicelab/c2-grammaire/1"
GROUPE = "secubox-devicelab"
RACINE = Path("/data/devicelab")
EFFETS = ("balayage", "propagation", "attaque", "telechargement", "mise_a_jour", "arret", "inconnu")
SOURCES = ("statique", "dynamique", "emulee")
ETATS = ("hypothese", "observee")
COMPORTEMENTS = ("balayage", "propagation", "attaque", "telechargement")  # = c2.COMPORTEMENTS
COMMANDE_MAX = 256  # octets
ENTREES_MAX = 512  # par dérivation
FICHIER_MAX = 4 << 20
PREUVES_MAX = 16 << 10  # octets JSON de preuves par entrée
_LIGNES_MAX = 4096  # lignes lues par extrait
_ID = re.compile(r"^[a-z0-9_]{1,32}$")
_NOM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LIRE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CLES = ("id", "commande", "effet", "reponse_attendue", "source", "etat", "preuves")

# Vocabulaire de verbes de bot repérés dans les chaînes d'un échantillon → effet présumé (toujours `hypothese`).
_VERBES = {
    "scan": "balayage", "scanner": "balayage", "portscan": "balayage", "synscan": "balayage",
    "spread": "propagation", "propagate": "propagation", "infect": "propagation", "worm": "propagation",
    "attack": "attaque", "flood": "attaque", "ddos": "attaque", "synflood": "attaque", "udpflood": "attaque",
    "httpflood": "attaque", "stomp": "attaque", "stop": "arret", "kill": "arret", "killall": "arret",
    "exit": "arret", "die": "arret", "download": "telechargement", "wget": "telechargement",
    "tftp": "telechargement", "fetch": "telechargement", "update": "mise_a_jour", "upgrade": "mise_a_jour",
}
_MOT = re.compile(r"[A-Za-z]{3,16}")


class GrammaireRefuse(ValueError):
    """Entrée, preuve ou catalogue refusé."""


def id_commande(commande: str) -> str:
    """Identifiant déterministe : la commande elle-même si c'est déjà un id, sinon tranche normalisée + empreinte."""
    if _ID.fullmatch(commande):
        return commande
    tranche = re.sub(r"[^a-z0-9_]+", "_", commande.lower()).strip("_")[:23]
    return f"{tranche}_{hashlib.sha256(commande.encode('utf-8', 'surrogatepass')).hexdigest()[:8]}".lstrip("_")


def _texte(v, nom: str, vide_ok: bool = False) -> str:
    if not isinstance(v, str) or (not v and not vide_ok):
        raise GrammaireRefuse(f"{nom} : texte attendu")
    try:
        n = len(v.encode("utf-8"))
    except UnicodeEncodeError:
        raise GrammaireRefuse(f"{nom} : texte invalide") from None
    if n > COMMANDE_MAX:
        raise GrammaireRefuse(f"{nom} : plus de {COMMANDE_MAX} octets")
    return v


def valider_preuve(p) -> None:
    """Preuve d'observation : passage + un élément d'`ordre_attaque` (segment, ts, comportement, preuves)."""
    if not isinstance(p, dict) or not p:
        raise GrammaireRefuse("preuve absente : observee exige une preuve")
    if not isinstance(p.get("passage"), str) or not p["passage"] or len(p["passage"]) > 128:
        raise GrammaireRefuse("preuve : passage manquant")
    o = p.get("ordre_attaque")
    if not isinstance(o, dict) or not all(k in o for k in ("segment", "ts", "comportement", "preuves")):
        raise GrammaireRefuse("preuve : élément ordre_attaque incomplet")
    if o["comportement"] not in COMPORTEMENTS or not o["preuves"]:
        raise GrammaireRefuse("preuve : comportement ou preuves invalides")


def valider_entree(e) -> dict:
    """Entrée normalisée (id dérivé si absent), ou GrammaireRefuse."""
    if not isinstance(e, dict):
        raise GrammaireRefuse("entrée : objet attendu")
    cmd = _texte(e.get("commande"), "commande")
    ident = e.get("id") or id_commande(cmd)
    if not isinstance(ident, str) or not _ID.fullmatch(ident):  # fullmatch + `$` : jamais « a\n »
        raise GrammaireRefuse("entrée : id invalide")
    if e.get("effet") not in EFFETS or e.get("source") not in SOURCES or e.get("etat") not in ETATS:
        raise GrammaireRefuse("entrée : effet, source ou état inconnu")
    rep = e.get("reponse_attendue")
    if rep is not None:
        _texte(rep, "reponse_attendue", vide_ok=True)
    preuves = e.get("preuves", [])
    try:
        taille = len(json.dumps(preuves, ensure_ascii=False))
    except (TypeError, ValueError):
        raise GrammaireRefuse("entrée : preuves non sérialisables") from None
    if taille > PREUVES_MAX:
        raise GrammaireRefuse("entrée : preuves trop grosses")
    if e["etat"] == "observee":
        valider_preuve(preuves)
    return {"id": ident, "commande": cmd, "effet": e["effet"], "reponse_attendue": rep, "source": e["source"],
            "etat": e["etat"], "preuves": preuves}


def _nom_catalogue(catalogue: Path) -> tuple[str, str]:
    famille, empreinte = catalogue.parent.name, catalogue.stem
    if (catalogue.suffix != ".jsonl" or not _NOM.fullmatch(famille) or not _NOM.fullmatch(empreinte)):
        raise GrammaireRefuse(f"catalogue refusé : {catalogue}")
    return famille, empreinte


def _mkdir(d: Path) -> None:
    try:
        os.mkdir(d, 0o750)
        os.chmod(d, 0o750)
    except FileExistsError:
        pass
    if not stat.S_ISDIR(os.lstat(d).st_mode):
        raise GrammaireRefuse(f"répertoire de grammaire = lien ou non-répertoire : {d}")


def _ecrire(catalogue: Path, entree: dict) -> None:
    famille, empreinte = _nom_catalogue(catalogue)
    ligne = (json.dumps(entree, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    _mkdir(catalogue.parent.parent)
    _mkdir(catalogue.parent)
    try:
        fd = os.open(catalogue, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    except OSError as e:  # ELOOP : lien
        raise GrammaireRefuse(f"catalogue illisible ou lien : {e.strerror}") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GrammaireRefuse("catalogue non régulier")
        morceau = ligne
        if st.st_size == 0:
            try:
                os.fchown(fd, -1, grp.getgrnam(GROUPE).gr_gid)
            except KeyError:  # groupe absent (poste de dev)
                pass
            os.fchmod(fd, 0o640)
            en_tete = {"format": FORMAT, "famille": famille, "empreinte": empreinte}
            morceau = (json.dumps(en_tete, separators=(",", ":")) + "\n").encode() + ligne
        if st.st_size + len(morceau) > FICHIER_MAX:
            raise GrammaireRefuse("catalogue plein : ajout refusé")
        if os.write(fd, morceau) != len(morceau):  # O_APPEND : une seule écriture, sous verrou
            raise GrammaireRefuse("écriture incomplète")
        os.fsync(fd)
    finally:
        os.close(fd)  # libère aussi le verrou


def ajouter(catalogue: Path, entree: dict) -> None:
    """Ajoute une entrée (jamais de réécriture). `observee` exige une preuve valide."""
    _ecrire(Path(catalogue), valider_entree(entree))


def charger(catalogue: Path) -> list[dict]:
    """Entrées dans l'ordre d'ajout (lien refusé, borné à 4 Mio, chaque ligne revalidée)."""
    catalogue = Path(catalogue)
    _nom_catalogue(catalogue)
    try:
        fd = os.open(catalogue, _LIRE)
    except FileNotFoundError:
        raise GrammaireRefuse(f"catalogue absent : {catalogue}") from None
    except OSError as e:
        raise GrammaireRefuse(f"catalogue illisible ou lien : {e.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GrammaireRefuse("catalogue non régulier")
        with os.fdopen(os.dup(fd), "rb") as f:
            b = f.read(FICHIER_MAX + 1)
    finally:
        os.close(fd)
    if len(b) > FICHIER_MAX:
        raise GrammaireRefuse("catalogue trop grand")
    try:
        lignes = b.decode("utf-8").splitlines()
        en_tete = json.loads(lignes[0])
        if not isinstance(en_tete, dict) or en_tete.get("format") != FORMAT:
            raise ValueError
        return [valider_entree(json.loads(x)) for x in lignes[1:]]
    except (ValueError, IndexError):  # JSONDecodeError, UnicodeDecodeError, GrammaireRefuse ⊂ ValueError
        raise GrammaireRefuse("catalogue illisible ou corrompu") from None


def etat_courant(catalogue) -> dict[str, dict]:
    """{id: dernière entrée}. `catalogue` : chemin ou liste d'entrées déjà chargée."""
    entrees = catalogue if isinstance(catalogue, list) else charger(Path(catalogue))
    return {e["id"]: e for e in entrees}


def confirmer(catalogue: Path, commande: str, preuve) -> None:
    """`hypothese → observee` seulement avec preuve : ajoute une entrée `observee` (rien n'est réécrit).
    `commande` : id de la commande dans le catalogue."""
    valider_preuve(preuve)
    cur = etat_courant(catalogue).get(commande)
    if cur is None:
        raise GrammaireRefuse("commande inconnue du catalogue")
    ajouter(catalogue, dict(cur, source="dynamique", etat="observee", preuves=preuve))


def deriver_statique(extraits) -> list[dict]:
    """Entrées `statique`/`hypothese` tirées d'extraits déjà produits (chaînes des fichiers déposés). PUR : aucune
    lecture de l'échantillon, rien n'est exécuté ni décompressé. Au plus ENTREES_MAX, sans doublon, déterministe."""
    out: dict[str, dict] = {}
    if not isinstance(extraits, list):
        return []
    for ex in extraits:
        lignes = ex.get("lignes") if isinstance(ex, dict) else None
        if not isinstance(lignes, list):
            continue
        for n, ligne in enumerate(lignes[:_LIGNES_MAX]):
            if not isinstance(ligne, str):
                continue
            for mot in _MOT.findall(ligne):
                effet = _VERBES.get(mot.lower())
                cmd = mot.lower()
                if effet is None or id_commande(cmd) in out:
                    continue
                if len(out) >= ENTREES_MAX:
                    return list(out.values())
                out[id_commande(cmd)] = {
                    "id": id_commande(cmd), "commande": cmd, "effet": effet, "reponse_attendue": None,
                    "source": "statique", "etat": "hypothese",
                    "preuves": [{"chemin": str(ex.get("chemin") or "")[:256], "sha256": ex.get("sha256"),
                                 "ligne": n}]}
    return list(out.values())
