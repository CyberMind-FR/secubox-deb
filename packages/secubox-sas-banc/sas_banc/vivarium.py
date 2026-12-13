# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4663) — gestes d'armement du puits, écrits dans <run>/c2.json (réglage PAR PASSAGE lu par le puits).

Tout est OFF par défaut : un geste arme CE passage seulement ; le prochain passage réécrit c2.json depuis le TOML
(l'armement ne persiste pas). Gestes (ctl root, sudoers étroit) :
  - vivant-armer ID DEST[,DEST…]  : liste blanche de C2 relayés PAR TOR (le relais Tor est activé, socks par défaut si
                                    absent). DEST = IPv4 PUBLIQUE:port ; au plus VIVANT_MAX.
  - vivant-desarmer ID            : retire la liste blanche (et coupe le relais s'il n'avait pas de destination simple).
  - v4-armer ID / v4-desarmer ID  : réponses DHT bornées (pont 10.101.0.0/24 seulement) on/off.
  - v5-armer ID / v5-desarmer ID  : ADHÉSION RÉELLE à la DHT (#4666, Partie B) on/off — relai UDP direct vers le vrai
                                    nœud visé, réponses réelles au clone. gk6 UNIQUEMENT (refus hors banc) ; observe +
                                    reçoit (announce_peer jamais relayé), borné.
  - collecte-armer ID / collecte-desarmer ID : RELAIS DE COLLECTE (#4666, Partie A restante) on/off — mode « transparent »
                                    (#4675) du relais Tor PAR PASSAGE SEULEMENT : le robot établit lui-même sa vraie
                                    destination (ordre du maître reçu via l'adhésion DHT, V5), relayée par Tor telle
                                    quelle, pour collecter la charge réelle. gk6 UNIQUEMENT (refus hors banc). Garde
                                    anti-écrasement : refusé si un relais OPÉRATEUR (TOML, mode fixe/passage) est déjà
                                    actif pour ce passage — jamais de bascule silencieuse d'un réglage posé à la main.

L'édition est en DOUBLE TAMPON (fantôme O_EXCL → JSON validé → remplacement atomique), c2.json rendu root:secubox-sas-banc
0640 (le puits le lit), chaque geste audité (banc_passage) ; jamais d'exception hors Refus. Le geste iothunt-servir
(dépôt d'artefacts capturés au catalogue) et la permanence sont hors de ce module (orchestrateur / ctl dédié)."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

from .marqueur import MARQUEUR_BANC, marqueur_ok  # noqa: F401 — MARQUEUR_BANC réexporté

ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
_DEST = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})")
SOCKS_DEFAUT = "127.0.0.1:9058"
C2_MAX = 64 * 1024
VIVANT_MAX = 8
GESTES = ("vivant-armer", "vivant-desarmer", "v4-armer", "v4-desarmer", "v5-armer", "v5-desarmer",
          "collecte-armer", "collecte-desarmer")
MODE_TRANSPARENT = "transparent"
RELAIS_DUREE_DEFAUT, RELAIS_OCTETS_DEFAUT = 120, 256 * 1024
# gk6 : l'adhésion réelle à la DHT (v5) n'est armée que là où le marqueur de banc existe (jamais gk2).


class Refus(Exception):
    """Geste refusé ; `args[0]` est un code court [a-z_] (audit)."""


def valider_dest(s) -> str:
    """« ip:port » IPv4 PUBLIQUE, port 1-65535 ; sinon Refus (aucun nom, aucun IPv6, aucune adresse privée)."""
    m = _DEST.fullmatch(str(s or "").strip())
    if not m:
        raise Refus("destination_invalide")
    try:
        ip = ipaddress.IPv4Address(m.group(1))
    except ValueError:
        raise Refus("destination_invalide") from None
    port = int(m.group(2))
    if not ip.is_global or not 0 < port < 65536 or str(ip) != m.group(1):
        raise Refus("destination_invalide")
    return f"{ip}:{port}"


def valider_liste(arg: str) -> list[str]:
    parts = [p for p in str(arg or "").split(",") if p != ""]
    if not parts or len(parts) > VIVANT_MAX:
        raise Refus("liste_invalide")
    vus, out = set(), []
    for p in parts:
        d = valider_dest(p)
        if d not in vus:
            vus.add(d)
            out.append(d)
    return out


class Chemins:
    def __init__(self, racine: Path | None = None):
        r = Path(racine) if racine else Path("/")
        self.racine, self.essai = r, racine is not None
        self.run = r / "run/secubox-sas-banc"
        self.c2 = self.run / "c2.json"
        self.audit = r / "var/log/secubox/audit.log"


def _gid_banc() -> int:
    import grp  # noqa: PLC0415

    return grp.getgrnam("secubox-sas-banc").gr_gid


def lire_c2_courant(c: Chemins) -> dict:
    """Lit <run>/c2.json (réglage courant du passage) ; absent/illisible/invalide ⇒ réglage minimal « rien »."""
    try:
        fd = os.open(c.c2, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return {"reponse": "rien"}
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > C2_MAX:
            return {"reponse": "rien"}
        try:
            d = json.loads(f.read(C2_MAX + 1))
        except ValueError:
            return {"reponse": "rien"}
    return d if isinstance(d, dict) else {"reponse": "rien"}


def ecrire_c2(c: Chemins, data: dict) -> None:
    """Double tampon : fantôme O_EXCL → JSON revalidé → remplacement atomique ; c2.json root:secubox-sas-banc 0640."""
    texte = json.dumps(data) + "\n"
    if len(texte.encode()) > C2_MAX:
        raise Refus("c2_trop_grand")
    json.loads(texte)  # revalidation (jamais un JSON cassé livré au puits)
    fantome = c.c2.with_name("c2.json.nouveau")
    fantome.unlink(missing_ok=True)
    fd = os.open(fantome, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
            if not c.essai:
                os.fchown(f.fileno(), 0, _gid_banc())  # sur le fd, pas de fenêtre TOCTOU
        os.replace(fantome, c.c2)
    finally:
        fantome.unlink(missing_ok=True)


CLES_REGLAGE = ("v4", "v5", "vivant", "relais")  # = vie.CLES_REGLAGE


def _lire_petit(p: Path) -> dict | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > C2_MAX:
            return None
        try:
            d = json.loads(f.read(C2_MAX + 1))
        except ValueError:
            return None
    return d if isinstance(d, dict) else None


def _pensionnaire(c: Chemins) -> str | None:
    d = _lire_petit(c.run / "pensionnaire.json")
    p = str((d or {}).get("passage") or "")
    return p if ID.fullmatch(p) else None


def _courant(c: Chemins) -> str | None:
    try:
        return (c.run / "passage").read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _reglage(c: Chemins, passage: str) -> dict:
    d = _lire_petit(c.run / "pensionnaire-c2.json")
    if not d or d.get("passage") != passage:
        return {}
    return {k: d[k] for k in CLES_REGLAGE if k in d}


def _ecrire_reglage(c: Chemins, passage: str, d: dict) -> None:
    """Réglage persistant du pensionnaire, en double tampon, root:secubox-sas-banc 0640 (lu par sa vie)."""
    texte = json.dumps({"passage": passage, **{k: d[k] for k in CLES_REGLAGE if k in d}}) + "\n"
    cible = c.run / "pensionnaire-c2.json"
    fantome = cible.with_name("pensionnaire-c2.json.nouveau")
    fantome.unlink(missing_ok=True)
    fd = os.open(fantome, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
            if not c.essai:
                os.fchown(f.fileno(), 0, _gid_banc())
        os.replace(fantome, cible)
    finally:
        fantome.unlink(missing_ok=True)


def _journal(c: Chemins, passage: str, raison: str) -> None:
    c.audit.parent.mkdir(parents=True, exist_ok=True)
    ligne = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "banc_passage",
                        "passage": passage, "raison": raison}, ensure_ascii=False)
    fd = os.open(c.audit, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "a") as f:
        f.write(ligne + "\n")


def appliquer(c: Chemins, geste: str, passage: str, arg: str = "") -> dict:
    """Applique un geste d'armement à c2.json. Rend {ok, raison}. Jamais d'exception hors Refus."""
    try:
        if geste not in GESTES:
            raise Refus("geste_inconnu")
        if not ID.fullmatch(passage or ""):
            raise Refus("passage_invalide")
        # #4666 : geste du PENSIONNAIRE → réglage PERSISTANT (<run>/pensionnaire-c2.json, réappliqué par sa vie) ;
        # c2.json n'est touché que s'il est bien le sien (<run>/passage), jamais celui d'un autre passage.
        pens = _pensionnaire(c)
        le_sien = _courant(c) == passage
        # Un pensionnaire vit : aucune adhésion ni collecte pour un autre passage (le seul clone vivant est le sien).
        if pens is not None and pens != passage and geste in ("v5-armer", "collecte-armer"):
            raise Refus("pensionnaire_vivant")
        if pens == passage and not le_sien:
            d = {"reponse": "rien", **_reglage(c, passage)}
        else:
            d = lire_c2_courant(c)
        if geste == "vivant-armer":
            d["vivant"] = valider_liste(arg)
            rel = d.get("relais") if isinstance(d.get("relais"), dict) else {}
            rel["actif"] = True
            rel.setdefault("socks", SOCKS_DEFAUT)
            d["relais"] = rel
        elif geste == "vivant-desarmer":
            d.pop("vivant", None)
            # coupe le relais si aucune destination simple ni liste du passage (#4671) : le mode vivant était sa seule
            # raison d'être
            rel = d.get("relais")
            if isinstance(rel, dict) and not rel.get("destination") and not rel.get("destinations"):
                rel["actif"] = False
        elif geste == "v4-armer":
            d["v4"] = True
        elif geste == "v4-desarmer":
            d.pop("v4", None)
        elif geste == "v5-armer":
            if not marqueur_ok(c.racine, c.essai):
                raise Refus("hors_banc")  # gk2 ne rejoint JAMAIS la vraie DHT
            d["v5"] = True
        elif geste == "v5-desarmer":
            d.pop("v5", None)
        elif geste == "collecte-armer":
            if not marqueur_ok(c.racine, c.essai):
                raise Refus("hors_banc")  # gk2 ne relaie jamais une collecte réelle
            rel = d.get("relais") if isinstance(d.get("relais"), dict) else None
            # Validation POSITIVE (pas une négation) : seul un relais déjà transparent peut être réarmé sans refus ;
            # tout le reste — réglage opérateur TOML (fixe/passage) OU relais du mode vivant (#4663, destination/
            # destinations posées par `vivant-armer`, sans `mode` explicite) — est un réglage existant du PASSAGE,
            # jamais écrasé en silence.
            if rel and rel.get("actif") and rel.get("mode") != MODE_TRANSPARENT:
                raise Refus("relais_operateur_actif")
            d["relais"] = {"actif": True, "mode": MODE_TRANSPARENT,
                            "socks": (rel or {}).get("socks", SOCKS_DEFAUT),
                            "duree_max": (rel or {}).get("duree_max", RELAIS_DUREE_DEFAUT),
                            "octets_max": (rel or {}).get("octets_max", RELAIS_OCTETS_DEFAUT)}
        elif geste == "collecte-desarmer":
            d.pop("relais", None)
        if pens == passage:
            _ecrire_reglage(c, passage, d)
        if le_sien:  # c2.json n'est écrit que pour le passage qui tourne (jamais le suivant armé)
            ecrire_c2(c, d)
        _journal(c, passage, "vivarium_" + geste)
        return {"ok": True, "raison": geste}
    except Refus as e:
        raison = str(e.args[0]) if e.args else "refus"
        try:
            _journal(c, passage or "-", "vivarium_refus_" + raison)
        except OSError:
            pass
        return {"ok": False, "raison": raison}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vivarium")
    ap.add_argument("geste", choices=GESTES)
    ap.add_argument("passage")
    ap.add_argument("arg", nargs="?", default="")
    ap.add_argument("--racine", type=Path, default=None)
    a = ap.parse_args(argv)
    if a.racine is None and os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 1
    r = appliquer(Chemins(a.racine), a.geste, a.passage, a.arg)
    print(json.dumps(r))
    return 0 if r["ok"] else 1
