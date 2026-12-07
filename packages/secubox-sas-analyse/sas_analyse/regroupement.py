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

from . import rapport, scripts, zipae

SHA = re.compile(r"[0-9a-f]{64}")
ARCH = re.compile(r"[a-z0-9_]{1,16}")
NOM = re.compile(r"(campagne|chargeur)-[0-9a-f]{16}")
MAX_VARIANTES = 32


# #4519 : architecture déduite du suffixe du fichier proposé (bins/x.arm7, mirai.mpsl, ...). Texte seulement.
_ARCH_URL = re.compile(r"(?:^|[._-])(x86_64|amd64|aarch64|arm64|armv?[4-7]l?|arm|mipsel|mpsl|mips64|mips|m68k|"
                       r"ppc64|ppc|powerpc|sh4|spc|sparc|i[3-6]86|x86|arc|riscv64)$", re.I)
_ALIAS = {"amd64": "x86_64", "arm64": "aarch64", "mipsel": "mpsl", "powerpc": "ppc", "sparc": "spc",
          "i386": "x86", "i486": "x86", "i586": "x86", "i686": "x86"}


def arch_url(u: str) -> str:
    nom = str(u or "").split("?")[0].rstrip("/").rsplit("/", 1)[-1]
    m = _ARCH_URL.search(nom)
    if not m:
        return "inconnue"
    a = m.group(1).lower().rstrip("l") if m.group(1).lower().startswith("armv") else m.group(1).lower()
    a = a.replace("armv", "arm")
    return _ALIAS.get(a, a)


def _arch(v) -> str:
    a = str(v or "").strip().lower()
    return a if ARCH.fullmatch(a) else "inconnue"


def arch_ligne(d: dict) -> str:
    """Architecture RÉELLE d'une charge : le type ELF du collecteur (« elf-mips ») prime sur le champ arch, qui
    porte le décor servi au robot (#4519 : sur gk2 un même binaire mips était rangé m68k, x86, armv7...)."""
    t = str(d.get("type") or "")
    if t.startswith("elf-") and ARCH.fullmatch(t[4:].lower()):
        return t[4:].lower()
    return _arch(d.get("arch"))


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
            # #4519 : une charge servie par une URL que le script de la campagne propose lui est rattachée, même
            # si la session de collecte n'est plus dans la fenêtre de l'hôte.
            proposees = set(c.get("urls") or [])
            for _, d in historique:
                if d.get("url") in proposees and isinstance(d.get("sha256"), str) and SHA.fullmatch(d["sha256"]):
                    rattache.setdefault(d["sha256"], f"campagne-{cid}")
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
    for d in sorted(variantes, key=lambda x: (arch_ligne(x), x["sha256"]))[:MAX_VARIANTES]:
        m.append({"arch": arch_ligne(d), "sha256": d["sha256"],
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
               lire_clair: Callable[[str], bytes], rapports: dict[str, str] | None = None) -> dict[str, dict]:
    """Construit ou garde les regroupements. Rend {nom: {"archis": N, "variantes": n}} des zip présents.
    `rapports` (#4519) : RAPPORT.md du regroupement (clé = nom) et de chaque variante (clé = sha256), joints au zip ;
    un rapport qui change reconstruit le zip."""
    rapports = rapports or {}
    dossier.mkdir(mode=0o750, exist_ok=True)
    index: dict[str, dict] = {}
    vus = set()
    for nom, variantes in groupes(historique, camps).items():
        man = manifeste(variantes, resultats)
        archis = sorted({v["arch"] for v in man})
        zp = dossier / f"{nom}.zip"
        if len(archis) < 2:
            continue
        mds = {k: rapports[k] for k in [nom] + [v["sha256"] for v in man] if k in rapports}
        signature = hashlib.sha256(json.dumps([man, mds], sort_keys=True).encode()).hexdigest()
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
                if v["sha256"] in mds:
                    entrees.append((f"{v['arch']}/{v['sha256']}.RAPPORT.md", mds[v["sha256"]].encode()))
            if len({e[0].split('/')[0] for e in entrees if not e[0].endswith(".md")}) < 2:
                vus.discard(nom)
                continue
            garde = {e[0].split("/", 1)[1] for e in entrees if not e[0].endswith(".md")}
            man = [v for v in man if v["sha256"] in garde]
            entrees.append(("MANIFESTE.json", json.dumps({"regroupement": nom, "mot_de_passe": "infected",
                                                           "variantes": man}, ensure_ascii=False,
                                                          indent=1).encode()))
            if nom in mds:
                entrees.append(("RAPPORT.md", mds[nom].encode()))
            ecrire_atomique(zp, zipae.ecrire(entrees))
            ecrire_atomique(sig_p, signature.encode())
        index[nom] = {"archis": len(archis), "variantes": len(man)}
    for p in dossier.glob("*.zip"):  # regroupement devenu sans objet (une seule architecture) : retiré
        if NOM.fullmatch(p.stem) and p.stem not in vus:
            p.unlink(missing_ok=True)
            (dossier / f"{p.stem}.sig").unlink(missing_ok=True)
    return index


def propositions(hote: dict, historique: list[tuple[bytes, dict]]) -> dict[str, list[str]]:
    """{id de campagne: URL proposées} : script de la campagne, commandes et IoC de ses sessions, sorties tentées
    (collectées ou non) de ses sessions. Les URL ne sont jamais suivies ici."""
    par_session: dict[str, str] = {}
    out: dict[str, list[str]] = {}

    def ajouter(cid, u):
        if isinstance(u, str) and 0 < len(u) < 2048 and u not in out.setdefault(cid, []) and len(out[cid]) < 256:
            out[cid].append(u)
    for c in hote.get("campagnes") or []:
        if isinstance(c, dict) and isinstance(c.get("id"), str):
            for cmd in c.get("script") or []:
                for u in scripts.urls(cmd if isinstance(cmd, str) else ""):
                    ajouter(c["id"], u)
    for s in hote.get("sessions") or []:
        if not isinstance(s, dict) or s.get("test") or not isinstance(s.get("campagne"), str):
            continue
        par_session[s.get("id")] = s["campagne"]
        for cmd in (s.get("commandes") or [])[:scripts.COMMANDES_MAX]:
            for u in scripts.urls(cmd if isinstance(cmd, str) else ""):
                ajouter(s["campagne"], u)
        for i in s.get("ioc") or []:
            if isinstance(i, dict) and i.get("genre") == "url":
                ajouter(s["campagne"], i.get("valeur"))
    for _, d in historique:
        cid = par_session.get(d.get("session"))
        if cid:
            ajouter(cid, d.get("url"))
    return out


def dossiers(dossier: Path, historique: list[tuple[bytes, dict]], camps: list[dict], resultats: dict[str, dict],
             scripts_camp: dict[str, list[str]]) -> dict[str, dict]:
    """Dossier `<nom>.json` par campagne (et par chargeur) : TOUTES les architectures proposées, binaires collectés
    (lien vers l'échantillon et son rapport) et URL proposées non collectées (texte masqué, jamais suivies), plus
    les scripts de la campagne. Écrit même sous deux architectures, contrairement au zip. Rend {nom: résumé} ; la clé
    « corps » (contenu du dossier) sert au RAPPORT.md et est retirée par l'appelant."""
    dossier.mkdir(mode=0o750, exist_ok=True)
    grp = groupes(historique, camps)
    collectees = {d.get("url") for _, d in historique if isinstance(d.get("sha256"), str)}
    resumes: dict[str, dict] = {}
    noms = set(grp) | {f"campagne-{c['id']}" for c in camps if isinstance(c.get("id"), str)
                       and re.fullmatch(r"[0-9a-f]{16}", c["id"])}
    par_nom = {f"campagne-{c['id']}": c for c in camps if isinstance(c.get("id"), str)}
    for nom in sorted(noms):
        c = par_nom.get(nom, {})
        archis: dict[str, dict] = {}
        for v in manifeste(grp.get(nom, []), resultats):
            a = archis.setdefault(v["arch"], {"collectes": [], "non_collectees": []})
            a["collectes"].append({"sha256": v["sha256"], "taille": v["taille"], "url": v["url"],
                                   "collecte": v["collecte"], "evid": v["evid"], "verdict": v["verdict"],
                                   "echantillon": f"{v['sha256']}.zip", "rapport": f"rapport/{v['sha256']}"})
        vues = set()
        for u in c.get("urls") or []:
            if u in collectees:
                continue
            m = rapport.url_masquee(u)
            if m in vues:
                continue
            vues.add(m)
            archis.setdefault(arch_url(u), {"collectes": [], "non_collectees": []})["non_collectees"].append(
                {"url": m, "statut": "non_collecte"})
        scr = sorted(scripts_camp.get(nom.split("-", 1)[1], []))[:64] if nom.startswith("campagne-") else []
        if not archis and not scr:
            continue
        corps = {"regroupement": nom, "campagne": c.get("id"), "archis": dict(sorted(archis.items())),
                 "scripts": scr}
        donnees = json.dumps(corps, ensure_ascii=False, indent=1, sort_keys=True).encode()
        p = dossier / f"{nom}.json"
        try:
            ancien = p.read_bytes() if p.is_file() and not p.is_symlink() else None
        except OSError:
            ancien = None
        if ancien != donnees:
            ecrire_atomique(p, donnees)
        resumes[nom] = {"corps": corps, "archis": sorted(archis), "collectees": sum(len(a["collectes"]) for a in archis.values()),
                        "non_collectees": sum(len(a["non_collectees"]) for a in archis.values()),
                        "scripts": len(scr)}
    for p in dossier.glob("*.json"):  # dossier sans objet (campagne sortie de la fenêtre de l'hôte) : retiré
        if NOM.fullmatch(p.stem) and p.stem not in resumes:
            p.unlink(missing_ok=True)
    return resumes
