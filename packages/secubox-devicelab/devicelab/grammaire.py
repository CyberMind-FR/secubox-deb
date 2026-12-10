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
  une observation contraire ajoute aussi, sans toucher l'existante. Jamais de rétrogradation : une `hypothese` sur
  une commande `observee`, ou un doublon identique (même id, état, effet), n'écrit rien.
- Création atomique : en-tête écrit + fsync dans un temporaire du même répertoire, puis publié par `os.link` (échoue
  si la cible existe) : un en-tête partiel n'est jamais visible.
- Lecteur TOLÉRANT : toute ligne malformée ou non terminée par `\n`, où qu'elle soit, est sautée et comptée
  (`lignes_ignorees`, via `charger_diagnostic`). Seul l'en-tête doit être valide (sinon : falsification, refus).
- Lignes : JSON ASCII (`ensure_ascii`), découpées sur `\n` seul (U+2028/U+0085 ne coupent rien). Un fragment final
  non terminé (écriture interrompue) est ignoré en lecture ; le prochain ajout le ferme par `\n` + un marqueur
  `{"type":"reprise"}` (la ligne qui précède un marqueur est écartée). Le marqueur est facultatif : la
  correction ne dépend jamais de lui.
  Lecteurs en LOCK_SH, écrivains (dont `confirmer`, lecture comprise) en LOCK_EX.
- `observee` exige une preuve : dict non vide `{passage, ordre_attaque: {segment, ts, comportement, preuves}}`
  (forme de `c2.ordre_attaque`). Aucune preuve ⇒ refus, y compris par `ajouter`. Le passage n'est PAS cherché sur disque ici (forme seulement).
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
import math
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path

from .clone import MOTIF_ID  # identifiant de passage : <14 chiffres>-<8 hex>

FORMAT = "secubox-devicelab/c2-grammaire/1"
GROUPE = "secubox-devicelab"
RACINE = Path("/data/devicelab")
EFFETS = ("balayage", "propagation", "attaque", "telechargement", "mise_a_jour", "arret", "inconnu")
SOURCES = ("statique", "dynamique", "emulee")
ETATS = ("hypothese", "observee")
COMPORTEMENTS = ("balayage", "propagation", "attaque", "telechargement")  # = c2.COMPORTEMENTS
# effet du catalogue -> comportement d'`ordre_attaque` qui le prouve ; les autres effets (mise à jour, arrêt,
# inconnu) ne se prouvent pas par un ordre d'attaque : non confirmables ici.
EFFET_COMPORTEMENT = {"balayage": "balayage", "propagation": "propagation", "attaque": "attaque",
                      "telechargement": "telechargement"}
COMMANDE_MAX = 256  # octets
ENTREES_MAX = 512  # par dérivation
FICHIER_MAX = 4 << 20
TEMP_AGE_MAX = 3600  # s : temporaires de création orphelins balayés au-delà
PREUVES_MAX = 16 << 10  # octets JSON de preuves par entrée
_LIGNES_MAX = 4096  # lignes lues par extrait
_ID = re.compile(r"[a-z0-9_]{1,32}")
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


TYPE_REPRISE = "reprise"


class GrammaireRefuse(ValueError):
    """Entrée, preuve ou catalogue refusé."""


def id_commande(commande: str) -> str:
    """Identifiant déterministe, toujours `<tranche ≤ 15>_<16 hex de sha256>` (≤ 32) : jamais un littéral, donc
    jamais en collision avec lui, et lié à la commande exacte."""
    tranche = re.sub(r"[^a-z0-9_]+", "_", commande.lower()).strip("_")[:15]
    h = hashlib.sha256(commande.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return f"{tranche}_{h}"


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


def _entier(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def valider_preuve(p, effet: str | None = None) -> None:
    """Preuve d'observation : `{passage, ordre_attaque: {segment: {echange, index, t_ms}, ts, comportement,
    preuves: [..]}}` (forme de `c2.ordre_attaque`). `effet` : le comportement doit le prouver (table explicite).
    Le passage n'est pas recherché sur disque ici : le contrôle est de forme."""
    if not isinstance(p, dict) or not p:
        raise GrammaireRefuse("preuve absente : observee exige une preuve")
    if not isinstance(p.get("passage"), str) or not MOTIF_ID.fullmatch(p["passage"]):
        raise GrammaireRefuse("preuve : identifiant de passage invalide")
    o = p.get("ordre_attaque")
    if not isinstance(o, dict):
        raise GrammaireRefuse("preuve : élément ordre_attaque manquant")
    seg = o.get("segment")
    if (not isinstance(seg, dict) or not isinstance(seg.get("echange"), str) or not seg["echange"]
            or not _entier(seg.get("index")) or not _entier(seg.get("t_ms"))):
        raise GrammaireRefuse("preuve : segment invalide (echange, index, t_ms)")
    ts = o.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        raise GrammaireRefuse("preuve : ts invalide")
    if o.get("comportement") not in COMPORTEMENTS:
        raise GrammaireRefuse("preuve : comportement invalide")
    if (not isinstance(o.get("preuves"), list) or not o["preuves"]
            or not all(isinstance(x, dict) for x in o["preuves"])):
        raise GrammaireRefuse("preuve : preuves vides")
    if effet is not None and EFFET_COMPORTEMENT.get(effet) != o["comportement"]:
        raise GrammaireRefuse("preuve : le comportement ne prouve pas cet effet")


def valider_entree(e) -> dict:
    """Entrée normalisée (id dérivé si absent, sinon id == id_commande(commande)), ou GrammaireRefuse."""
    if not isinstance(e, dict):
        raise GrammaireRefuse("entrée : objet attendu")
    cmd = _texte(e.get("commande"), "commande")
    ident = e.get("id", id_commande(cmd))
    if not isinstance(ident, str) or not _ID.fullmatch(ident) or ident != id_commande(cmd):
        raise GrammaireRefuse("entrée : id invalide ou sans rapport avec la commande")
    if e.get("effet") not in EFFETS or e.get("source") not in SOURCES or e.get("etat") not in ETATS:
        raise GrammaireRefuse("entrée : effet, source ou état inconnu")
    rep = e.get("reponse_attendue")
    if rep is not None:
        _texte(rep, "reponse_attendue", vide_ok=True)
    preuves = e.get("preuves", [])
    try:
        taille = len(json.dumps(preuves))  # ASCII : caractères = octets
    except (TypeError, ValueError, RecursionError):
        raise GrammaireRefuse("entrée : preuves non sérialisables") from None
    if taille > PREUVES_MAX:
        raise GrammaireRefuse("entrée : preuves trop grosses")
    if e["etat"] == "observee":
        valider_preuve(preuves, e["effet"])
    return {"id": ident, "commande": cmd, "effet": e["effet"], "reponse_attendue": rep, "source": e["source"],
            "etat": e["etat"], "preuves": preuves}


def _nom_catalogue(catalogue: Path) -> tuple[str, str]:
    famille, empreinte = catalogue.parent.name, catalogue.stem
    if (catalogue.suffix != ".jsonl" or not _NOM.fullmatch(famille) or not _NOM.fullmatch(empreinte)):
        raise GrammaireRefuse(f"catalogue refusé : {catalogue}")
    return famille, empreinte


def _gid():
    try:
        return grp.getgrnam(GROUPE).gr_gid
    except KeyError:  # groupe absent (poste de dev) : groupe hérité, comme scenario.py
        return None


def _mkdir(d: Path) -> None:
    try:
        os.mkdir(d, 0o750)
        os.chmod(d, 0o750)
        gid = _gid()
        if gid is not None:
            os.chown(d, -1, gid)  # un administrateur du groupe doit pouvoir traverser
    except FileExistsError:
        pass
    if not stat.S_ISDIR(os.lstat(d).st_mode):
        raise GrammaireRefuse(f"répertoire de grammaire = lien ou non-répertoire : {d}")


def _ligne(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def _lire_fd(fd: int) -> bytes:
    if os.fstat(fd).st_size > FICHIER_MAX:
        raise GrammaireRefuse("catalogue trop grand")
    out, pos = bytearray(), 0
    while True:
        b = os.pread(fd, 1 << 16, pos)
        if not b:
            return bytes(out)
        out += b
        pos += len(b)


def _analyser(b: bytes) -> tuple[list[dict], int]:
    """(entrées valides, nombre de lignes ignorées). Tolérant : toute ligne malformée, tout fragment final non
    terminé et toute ligne qui précède un marqueur de reprise sont sautés et comptés. L'en-tête (1re ligne
    terminée) doit être valide, sinon refus."""
    lignes = b.split(b"\n")  # \n seul : U+2028 & co ne coupent rien
    reste = lignes.pop()  # fragment final (b"" si le fichier finit par \n)
    if not lignes:
        raise GrammaireRefuse("catalogue sans en-tête")
    try:
        en_tete = json.loads(lignes[0])
    except (ValueError, RecursionError):
        en_tete = None
    if not isinstance(en_tete, dict) or en_tete.get("format") != FORMAT:
        raise GrammaireRefuse("catalogue illisible : en-tête invalide")
    lus: list = []  # (None | "reprise" | entrée) par ligne
    for x in lignes[1:]:
        try:
            o = json.loads(x)
            if isinstance(o, dict) and o.get("type") == TYPE_REPRISE and len(o) == 1:
                lus.append("reprise")
            else:
                lus.append(valider_entree(o))
        except (ValueError, RecursionError):  # JSON, UTF-8, GrammaireRefuse
            lus.append(None)
    ignorees = 1 if reste else 0
    for i, v in enumerate(lus):
        if v == "reprise" and i > 0 and lus[i - 1] not in (None, "reprise"):
            lus[i - 1] = None  # fragment fermé par la reprise : jamais acquitté
    ignorees += sum(1 for v in lus if v is None)
    return [v for v in lus if v is not None and v != "reprise"], ignorees


def _balayer_temporaires(catalogue: Path) -> None:
    """Supprime les `.<nom>.*.tmp` vieux de plus d'une heure (reste d'un crash)."""
    motif = f".{catalogue.name}."
    try:
        noms = os.listdir(catalogue.parent)
    except OSError:
        return
    for n in noms:
        if n.startswith(motif) and n.endswith(".tmp"):
            chemin = catalogue.parent / n
            try:
                st = os.lstat(chemin)
                if stat.S_ISREG(st.st_mode) and time.time() - st.st_mtime > TEMP_AGE_MAX:
                    os.unlink(chemin)
            except OSError:
                pass


def _creer(catalogue: Path, famille: str, empreinte: str) -> None:
    """Création atomique : en-tête + fsync dans un temporaire unique (mkstemp, O_EXCL), puis `os.link` (échoue si
    la cible existe : un autre créateur a gagné, c'est un succès). Le temporaire est toujours supprimé."""
    _balayer_temporaires(catalogue)
    fd, tmp = tempfile.mkstemp(dir=catalogue.parent, prefix=f".{catalogue.name}.", suffix=".tmp")
    try:
        try:
            gid = _gid()
            if gid is not None:
                os.fchown(fd, -1, gid)
            os.fchmod(fd, 0o640)
            vue = memoryview(_ligne({"format": FORMAT, "famille": famille, "empreinte": empreinte}))
            while vue:
                vue = vue[os.write(fd, vue):]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, catalogue)
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)


def _sous_verrou(catalogue: Path, construire, creer: bool) -> bool:
    """Sous LOCK_EX : lit l'état, appelle `construire(etat_courant)` → entrée ou None (rien à écrire), puis ajoute
    en UNE écriture (bouclée sur les écritures courtes). Retourne True si une ligne a été ajoutée."""
    famille, empreinte = _nom_catalogue(catalogue)
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
    if creer:
        _mkdir(catalogue.parent.parent)
        _mkdir(catalogue.parent)
        try:
            os.lstat(catalogue)
        except FileNotFoundError:
            _creer(catalogue, famille, empreinte)
    try:
        fd = os.open(catalogue, flags, 0o640)
    except FileNotFoundError:
        raise GrammaireRefuse(f"catalogue absent : {catalogue}") from None
    except OSError as e:  # ELOOP : lien
        raise GrammaireRefuse(f"catalogue illisible ou lien : {e.strerror}") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GrammaireRefuse("catalogue non régulier")
        prefixe = b""
        donnees = _lire_fd(fd)
        entrees, _ = _analyser(donnees)
        if not donnees.endswith(b"\n"):  # fragment d'une écriture interrompue : on le ferme (marqueur facultatif)
            prefixe = b"\n" + _ligne({"type": TYPE_REPRISE})
        entree = construire(etat_courant(entrees))
        if entree is None:
            return False
        morceau = prefixe + _ligne(entree)
        if st.st_size + len(morceau) > FICHIER_MAX:
            raise GrammaireRefuse("catalogue plein : ajout refusé")
        vue = memoryview(morceau)
        while vue:
            vue = vue[os.write(fd, vue):]
        os.fsync(fd)
        return True
    finally:
        os.close(fd)  # libère aussi le verrou


def ajouter(catalogue: Path, entree: dict) -> bool:
    """Ajoute une entrée (jamais de réécriture). `observee` exige une preuve valide. N'écrit rien (False) pour une
    `hypothese` sur une commande déjà `observee` ni pour un doublon identique (id, état, effet)."""
    e = valider_entree(entree)

    def construire(etat):
        cur = etat.get(e["id"])
        if cur is not None:
            if e["etat"] == "hypothese" and cur["etat"] == "observee":
                return None
            if cur["etat"] == e["etat"] and cur["effet"] == e["effet"]:
                return None
        return e
    return _sous_verrou(Path(catalogue), construire, creer=True)


def charger(catalogue: Path) -> list[dict]:
    """Entrées valides (voir charger_diagnostic)."""
    return charger_diagnostic(catalogue)[0]


def charger_diagnostic(catalogue: Path) -> tuple[list[dict], int]:
    """(entrées, lignes_ignorees) : `lignes_ignorees` > 0 = catalogue endommagé (pour l'API). Entrées dans l'ordre d'ajout (lien refusé, LOCK_SH, borné à 4 Mio, chaque ligne revalidée)."""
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
        fcntl.flock(fd, fcntl.LOCK_SH)
        return _analyser(_lire_fd(fd))
    finally:
        os.close(fd)


def etat_courant(catalogue) -> dict[str, dict]:
    """{id: dernière entrée}. `catalogue` : chemin ou liste d'entrées déjà chargée."""
    entrees = catalogue if isinstance(catalogue, list) else charger(Path(catalogue))
    return {e["id"]: e for e in entrees}


def confirmer(catalogue: Path, commande: str, preuve) -> None:
    """`hypothese → observee` seulement avec preuve : ajoute une entrée `observee` (rien n'est réécrit).
    `commande` : id de la commande. Lecture de l'état et ajout sous un même LOCK_EX."""
    def construire(etat):
        cur = etat.get(commande)
        if cur is None:
            raise GrammaireRefuse("commande inconnue du catalogue")
        valider_preuve(preuve, cur["effet"])
        if cur["etat"] == "observee":
            return None
        return valider_entree(dict(cur, source="dynamique", etat="observee", preuves=preuve))
    _sous_verrou(Path(catalogue), construire, creer=False)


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
                # arret / mise_a_jour / inconnu : aucun ordre d'attaque ne les prouve, ils ne sortiraient jamais de
                # `hypothese` (voir EFFET_COMPORTEMENT) : non dérivés.
                if effet not in EFFET_COMPORTEMENT or id_commande(cmd) in out:
                    continue
                if len(out) >= ENTREES_MAX:
                    return list(out.values())
                out[id_commande(cmd)] = {
                    "id": id_commande(cmd), "commande": cmd, "effet": effet, "reponse_attendue": None,
                    "source": "statique", "etat": "hypothese",
                    "preuves": [{"chemin": str(ex.get("chemin") or "")[:256], "sha256": ex.get("sha256"),
                                 "ligne": n}]}
    return list(out.values())
