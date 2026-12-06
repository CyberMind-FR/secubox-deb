# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Zip de regroupement multi-architectures (#4481) : les variantes d'une même charge, par campagne, ou par chargeur
tant qu'aucune campagne n'est liée.

Un regroupement = un zip AES (mot de passe « infected ») avec chaque variante sous `<arch>/<sha256>` et un
`MANIFESTE.json` (architecture, sha256, taille, URL masquée, date de collecte, EVID, verdict de l'analyseur).
Les zip unitaires `<sha256>.zip` restent la référence (chaîne de preuve EVID, quarantaine) : ils sont relus en
mémoire, jamais extraits sur disque, jamais exécutés. Moins de deux architectures : aucun regroupement.
Reconstruit seulement si l'ensemble des empreintes change ; écriture atomique (temporaire puis renommage)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Callable

from . import rapport, zipae

SHA = re.compile(r"[0-9a-f]{64}")
ARCH = re.compile(r"[a-z0-9_]{1,16}")
NOM = re.compile(r"(campagne|chargeur)-[0-9a-f]{16}")
MAX_VARIANTES = 32


def _arch(v) -> str:
    a = str(v or "").strip().lower()
    return a if ARCH.fullmatch(a) else "inconnue"


def _verdict(r: dict) -> dict:
    fam = r.get("famille") if isinstance(r.get("famille"), dict) else {}
    loc = r.get("local") if isinstance(r.get("local"), dict) else {}
    y = loc.get("yara") if isinstance(loc.get("yara"), dict) else {}
    regles = [str(m.get("regle"))[:64] for m in y.get("regles") or [] if isinstance(m, dict) and m.get("regle")][:16]
    return {"famille": fam.get("nom"), "statut": fam.get("statut"), "yara": regles}


def groupes(historique: list[tuple[bytes, dict]], camps: list[dict]) -> dict[str, list[dict]]:
    """{nom de regroupement: [variante]} ; variante = première ligne d'historique de l'empreinte."""
    premiere: dict[str, dict] = {}
    for _, d in historique:
        s = d.get("sha256")
        if isinstance(s, str) and SHA.fullmatch(s) and s not in premiere:
            premiere[s] = d
    rattache: dict[str, str] = {}
    for c in camps:
        cid = c.get("id")
        if isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{16}", cid):
            for s in c.get("sha256") or []:
                rattache.setdefault(s, f"campagne-{cid}")
    out: dict[str, list[dict]] = {}
    for s, d in premiere.items():
        nom = rattache.get(s)
        if nom is None:
            ch = d.get("ip") or d.get("url")
            if not isinstance(ch, str) or not ch:
                continue
            nom = "chargeur-" + hashlib.sha256(ch.encode()).hexdigest()[:16]  # jamais l'adresse dans un nom
        out.setdefault(nom, []).append(d)
    return out


def manifeste(variantes: list[dict], resultats: dict[str, dict]) -> list[dict]:
    m = []
    for d in sorted(variantes, key=lambda x: (_arch(x.get("arch")), x["sha256"]))[:MAX_VARIANTES]:
        m.append({"arch": _arch(d.get("arch")), "sha256": d["sha256"],
                  "taille": d.get("taille") if isinstance(d.get("taille"), int) else None,
                  "url": rapport.url_masquee(d["url"]) if isinstance(d.get("url"), str) else None,
                  "collecte": d.get("t"), "evid": d.get("evid") if isinstance(d.get("evid"), str) else None,
                  "verdict": _verdict(resultats.get(d["sha256"], {}))})
    return m


def ecrire_atomique(chemin: Path, donnees: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=chemin.parent, prefix=".regroupement-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(donnees)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, chemin)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def construire(dossier: Path, historique: list[tuple[bytes, dict]], camps: list[dict], resultats: dict[str, dict],
               lire_clair: Callable[[str], bytes]) -> dict[str, dict]:
    """Construit ou garde les regroupements. Rend {nom: {"archis": N, "variantes": n}} des zip présents."""
    dossier.mkdir(mode=0o750, exist_ok=True)
    index: dict[str, dict] = {}
    vus = set()
    for nom, variantes in groupes(historique, camps).items():
        man = manifeste(variantes, resultats)
        archis = sorted({v["arch"] for v in man})
        zp = dossier / f"{nom}.zip"
        if len(archis) < 2:
            continue
        signature = hashlib.sha256(json.dumps(man, sort_keys=True).encode()).hexdigest()
        sig_p = dossier / f"{nom}.sig"
        vus.add(nom)
        try:
            deja = sig_p.read_text().strip() == signature and zp.is_file()
        except OSError:
            deja = False
        if not deja:
            entrees = []
            for v in man:
                try:
                    clair = lire_clair(v["sha256"])  # en mémoire seulement, empreinte vérifiée par l'appelant
                except (OSError, zipae.ZipInvalide):
                    continue
                entrees.append((f"{v['arch']}/{v['sha256']}", clair))
            if len({e[0].split('/')[0] for e in entrees}) < 2:
                vus.discard(nom)
                continue
            garde = {e[0].split("/", 1)[1] for e in entrees}
            man = [v for v in man if v["sha256"] in garde]
            entrees.append(("MANIFESTE.json", json.dumps({"regroupement": nom, "mot_de_passe": "infected",
                                                           "variantes": man}, ensure_ascii=False,
                                                          indent=1).encode()))
            ecrire_atomique(zp, zipae.ecrire(entrees))
            ecrire_atomique(sig_p, signature.encode())
        index[nom] = {"archis": len(archis), "variantes": len(man)}
    for p in dossier.glob("*.zip"):  # regroupement devenu sans objet (une seule architecture) : retiré
        if NOM.fullmatch(p.stem) and p.stem not in vus:
            p.unlink(missing_ok=True)
            (dossier / f"{p.stem}.sig").unlink(missing_ok=True)
    return index
