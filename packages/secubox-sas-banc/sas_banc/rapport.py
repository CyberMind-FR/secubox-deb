# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rapport d'un passage du banc (#4574) : HoneyEvent `banc_rapport` scellé (`rapport.jsonl`) + `passage-<id>.zip`.

L'événement tient sous le plafond de 16 Kio du contrat ET, enveloppé (`{"echantillon", "evenement"}`), sous la borne
de corps du compte de service `sas-banc` (16 Kio, `secubox_core.compte_service.TAILLE_MAX_CORPS`) : les listes sont
TRONQUÉES, le plus significatif d'abord gardé (charges, puis flux relayés, puis fichiers, puis autres flux). Le
rapport complet (listes entières, `couche_haute_tronquee`, ce qui a été tronqué) va dans le zip AES « infected »,
qui reste sur le banc ; l'événement porte son SHA-256 dans `origine` (`banc-zip/1`).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import analyste
from . import botnets as bt
from . import honeyevent as h
from . import zipae
from .contacts import signature_propre

CORPS_MAX = 16 * 1024          # = compte_service.TAILLE_MAX_CORPS (garde commune, non assouplie)
FORMAT_ZIP = "banc-zip/1"
FLUX_LIGNES_MAX = 20000
STRACE_LIGNE = re.compile(rb"^[0-9]+ [a-z_][a-z0-9_]*\(")
ZIP_CLAIR_MAX = 32 << 20       # contenu clair mis dans le zip ; au-delà, pièces omises (listées)
_RE_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
_RE_CHARGE = re.compile(r"([0-9a-f]{64})\.zip")
_RE_TRACE = re.compile(r"[0-9]{1,10}\.txt")
_RE_RELANCE = re.compile(r"[0-9]{1,3}\.(?:txt|sortie|hote)")
_RE_C2 = re.compile(r"[0-9]{1,6}-[0-9A-Za-z._-]{1,80}\.(?:bin|echange\.json)")  # #4634 : conversations
_RE_CATALOGUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_RE_SHA = re.compile(r"[0-9a-f]{64}")
ELF = b"\x7fELF"


RESUME_CLES = ("contacts", "c2", "catalogue", "sortie_octets", "etapes")


def enveloppe(echantillon: str | None, ev: dict, resume: dict | None = None, session: str | None = None) -> bytes:
    """Corps du POST /banc/rapport : forme canonique (celle que mesure la borne). Un échantillon OU une session
    rejouée ; `resume` = décomptes entiers (hors sceau), facultatif."""
    corps: dict = {"session": session} if session else {"echantillon": echantillon}
    corps["evenement"] = ev
    if resume:
        corps["resume"] = {k: int(v) for k, v in resume.items() if k in RESUME_CLES}
        att = attaques_propres(resume.get("attaques"))
        if att:
            corps["resume"]["attaques"] = att
        if isinstance(resume.get("analyse_resume"), dict):
            corps["resume"]["analyse_resume"] = resume["analyse_resume"]
        bn = bt.resume_propre(resume.get("botnet"))  # #4713 : registre des botnets, hors sceau
        if bn:
            corps["resume"]["botnet"] = bn
    return h.canonique(corps)


ATTAQUES_MAX = 10


def attaques_propres(liste) -> list[dict]:
    """Au plus 10 {proto, port, signature, flux} revalidés (types, bornes, signature sans IP), flux décroissants."""
    out = []
    for g in liste if isinstance(liste, list) else []:
        if not isinstance(g, dict) or g.get("proto") not in ("tcp", "udp"):
            continue
        try:
            port, flux = int(g.get("port")), int(g.get("flux"))
        except (TypeError, ValueError):
            continue
        if 0 <= port <= 65535 and flux >= 0:
            out.append({"proto": g["proto"], "port": port, "signature": signature_propre(g.get("signature")),
                        "flux": min(flux, 2**31 - 1)})
    out.sort(key=lambda g: (-g["flux"], g["port"], g["signature"]))
    return out[:ATTAQUES_MAX]


# Place de l'enveloppe autour de l'événement (clés, empreinte de l'échantillon, résumé au plus large), mesurée.
_ENVELOPPE = len(enveloppe("0" * 64, {}, {**{k: 2**31 - 1 for k in RESUME_CLES},
                                          "attaques": [{"proto": "tcp", "port": 65535, "signature": "\"" * 120,
                                                        "flux": 2**31 - 1}] * ATTAQUES_MAX,
                                          "analyse_resume": {"verdict": "\U0001F9A0" * 160, "score": 100,
                                                             "techniques": ["T1059.004"] * 20,
                                                             "categories": {"\"" * 32 + str(i): 2**31 - 1
                                                                            for i in range(10)},
                                                             "cves": ["CVE-2026-1234567"] * 20, "kev": 20,
                                                             "passage": "0" * 14 + "-" + "0" * 8,
                                                             "premier": "2026-12-08T00:00:00.000000000Z",
                                                             "dernier": "2026-12-08T00:00:00.000000000Z"},
                                          # #4713 : résumé de botnet au plus large (bornes de bt.resume_propre)
                                          "botnet": {"cle": "b-" + "0" * 12, "etat": "attaquant",
                                                     "c2": ["f" * 58 + ":65535"] * bt.C2_MAX,
                                                     "noms": ["a" * 253] * bt.NOMS_MAX,
                                                     "ordres": ["0" * 32] * bt.ORDRES_MAX}})) - 2


def resume(dossier: Path) -> dict:
    """Décomptes du passage pour la box d'analyse : contacts, flux C2, charges du catalogue remises, octets de sortie
    des étapes rejouées, étapes. Jamais de contenu."""
    brut = _lire(dossier / "rapport.json", 8 << 20)
    try:
        r = json.loads(brut) if brut else {}
    except ValueError:
        r = {}
    r = r if isinstance(r, dict) else {}
    def total(cle_total: str, cle_liste: str) -> int:
        # #4574 : totaux réels (sans plafond) quand le rapport les porte ; sinon la longueur de la liste bornée.
        n = len(r.get(cle_liste) or [])
        v = r.get(cle_total)
        return max(v, n) if isinstance(v, int) and not isinstance(v, bool) else n

    out = {"contacts": total("contacts_total", "contacts"), "c2": total("c2_total", "c2"),
           "catalogue": len(r.get("catalogue") or []),
           "sortie_octets": len(str(r.get("sortie") or "").encode())}   # aperçu de la sortie de la charge
    if isinstance(r.get("rejeu"), dict):
        out["etapes"] = int(r["rejeu"].get("etapes") or 0)
        sc = _lire(dossier / "scenario.json", 16 << 20)
        try:
            etapes = json.loads(sc).get("etapes") if sc else []
        except (ValueError, AttributeError):
            etapes = []
        out["sortie_octets"] += sum(len(str(e.get("sortie") or "").encode()) for e in etapes or []
                                   if isinstance(e, dict))
    out = {k: max(0, min(v, 2**31 - 1)) for k, v in out.items()}
    bn = bt.resume_propre(r.get("botnet"))  # #4713 : ajouté APRÈS le bornage des décomptes entiers
    if bn:
        out["botnet"] = bn
    att = attaques_propres(r.get("c2_groupes"))
    if att:
        out["attaques"] = att  # types d'attaque réels de la charge, vus par gk2 (jamais d'adresse)
    ar = analyste.resume_compact(r.get("analyse"), r.get("id"))
    if ar:
        out["analyse_resume"] = ar  # verdict, score, techniques, catégories, CVE (identifiants seuls, #4574)
    return out
LIMITE_EV = min(h.TAILLE_MAX, CORPS_MAX - _ENVELOPPE) - h.MARGE_SCEAU


def _t(s) -> datetime | None:
    try:
        return datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _lire(p: Path, maxi: int) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read(maxi)


def compter_appels(p: Path) -> int:
    """Appels système de la trace qemu -strace (« <pid> nom(... ») ; lue en flux."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return 0
    with os.fdopen(fd, "rb") as f:
        return sum(1 for ligne in f if STRACE_LIGNE.match(ligne))


def lire_flux(p: Path) -> list[dict]:
    """Lignes de flux.jsonl du puits conformes au vocabulaire de banc_rapport ; les autres ignorées."""
    out = []
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return out
    with os.fdopen(fd, "rb") as f:
        for n, brut in enumerate(f):
            if n >= FLUX_LIGNES_MAX:
                break
            try:
                x = json.loads(brut)
            except ValueError:
                continue
            if not isinstance(x, dict):
                continue
            m = {"proto": x.get("proto"), "dest": h.assainir(str(x.get("dest", "")), h.BANC_CHAINE),
                 "port": x.get("port"), "octets": x.get("octets"), "verdict": x.get("verdict")}
            if m["verdict"] == "emule":  # #4661 : réponse inerte de l'adaptateur, rien relayé ; vocabulaire inchangé
                m["verdict"] = "puits"
            if m["proto"] in h.BANC_PROTOS and m["verdict"] in h.BANC_VERDICTS and h._entier(m["port"], 0, 65535) \
                    and h._entier(m["octets"], 0, 2**53):
                out.append(m)
    return out


def lire_charges(d: Path, jour: str) -> list[dict]:
    try:
        noms = sorted(os.listdir(d))
    except OSError:
        return []
    return [{"sha256": m.group(1), "evid": f"EVID-{jour}-{m.group(1)[:12]}", "url_assainie": ""}
            for m in map(_RE_CHARGE.fullmatch, noms) if m]


def _fichiers(r: dict) -> list[dict]:
    out = []
    for x in r.get("fichiers") or []:
        if isinstance(x, dict) and isinstance(x.get("sha256"), str) and h.RE_SHA.fullmatch(x["sha256"]) \
                and h._entier(x.get("taille"), 0, 2**53):
            out.append({"chemin": h.assainir(str(x.get("chemin", "")), h.BANC_CHAINE), "sha256": x["sha256"],
                        "taille": x["taille"]})
    return out


def tronquer(ev: dict, charges: list, flux: list, fichiers: list) -> dict:
    """Remplit les listes de l'événement, le plus significatif d'abord, tant qu'il tient sous LIMITE_EV (et 256
    éléments par liste). Rend le décompte de ce qui est gardé/omis."""
    d = ev["donnees"]
    d["charges"], d["flux"], d["fichiers"] = [], [], []
    relayes = [f for f in flux if f["verdict"] == "relaye"]
    autres = [f for f in flux if f["verdict"] != "relaye"]
    plein = set()
    for cle, liste in (("charges", charges), ("flux", relayes), ("fichiers", fichiers), ("flux", autres)):
        for x in liste:
            if cle in plein or len(d[cle]) >= h.BANC_LISTE_MAX:
                break
            d[cle].append(x)
            if len(h.canonique(ev)) > LIMITE_EV:
                d[cle].pop()
                plein.add(cle)
                break
    return {k: {"total": n, "garde": len(d[k])} for k, n in
            (("charges", len(charges)), ("flux", len(flux)), ("fichiers", len(fichiers)))}


def construire(dossier: Path, site: str) -> tuple[dict, bytes, dict]:
    """(événement scellé, zip AES, rapport complet) d'un répertoire de passage. Lève ValueError si rapport.json
    est absent ou illisible."""
    brut = _lire(dossier / "rapport.json", 8 << 20)
    r = json.loads(brut) if brut else None
    if not isinstance(r, dict) or not _RE_ID.fullmatch(str(r.get("id"))) or r.get("arch") not in h.BANC_ARCHS:
        raise ValueError("rapport.json illisible")
    debut, fin = _t(r.get("debut")), _t(r.get("fin"))
    duree = int((fin - debut).total_seconds()) if debut and fin else 0
    issue = "erreur" if r.get("erreur") else ("echeance" if r.get("echeance") else "fin")
    jour = (debut or datetime.now(timezone.utc)).strftime("%Y%m%d")
    flux = lire_flux(dossier / "flux.jsonl")
    charges = lire_charges(dossier / "charges", jour)
    fichiers = _fichiers(r)
    ev = {"version": h.VERSION, "id": h.nouvel_id(),
          "t": r.get("fin") if fin else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "capteur": {"nom": "sas-banc", "protocole": "banc", "port": 0, "site": site if h.RE_SITE.fullmatch(site or "")
                      else "inconnu"},
          "session": "banc-" + r["id"], "type": "banc_rapport",
          "donnees": {"arch": r["arch"], "duree_s": max(0, min(duree, h.BANC_DUREE_MAX)), "issue": issue,
                      "appels": compter_appels(dossier / "strace.txt"), "fichiers": [], "flux": [], "charges": []}}
    troncature = tronquer(ev, charges, flux, fichiers)
    complet = dict(r, banc={"appels": ev["donnees"]["appels"], "issue": issue, "flux": flux, "charges": charges,
                            "fichiers": fichiers, "troncature": troncature})
    z, _ = _zip(dossier, complet)
    ev["origine"] = {"format": FORMAT_ZIP, "empreinte": hashlib.sha256(z).hexdigest()}
    h.sceller([ev])
    erreurs = h.valider(ev)
    if erreurs:
        raise ValueError("événement non conforme : " + "; ".join(erreurs[:3]))
    return ev, z, complet


def pieces(dossier: Path, complet: dict) -> list[tuple[str, Path]]:
    """(nom dans l'archive, fichier) de toutes les pièces candidates du passage, noms validés par motifs stricts."""
    charges = (complet.get("banc") or {}).get("charges")
    if charges is None:
        charges = lire_charges(dossier / "charges", "")
    out = [("strace.txt", dossier / "strace.txt"), ("hote.txt", dossier / "hote.txt"),
           ("flux.jsonl", dossier / "flux.jsonl"),
              ("flux.pcap", dossier / "flux.pcap"), ("textes.zip", dossier / "textes.zip")]
    # #4574, 0.9.0 : traces qemu par processus des charges lancées par binfmt (traces/<pid>.txt).
    out += [(f"traces/{n}", dossier / "traces" / n) for n in complet.get("traces_enfants") or []
           if isinstance(n, str) and _RE_TRACE.fullmatch(n)]
    out += [(f"charges/{c['sha256']}.zip", dossier / "charges" / f"{c['sha256']}.zip")
           for c in charges]
    # 0.10.0 : archive complète. Tout binaire y reste CHIFFRÉ (zip AES « infected » imbriqué) : échantillon et
    # catalogue le sont par construction ; un .bin C2 ou une sortie qui commence par un en-tête ELF aussi.
    out += [("rapport.pdf", dossier / "rapport.pdf"), ("scenario.json", dossier / "scenario.json"),
           ("sortie.txt", dossier / "sortie.txt")]
    out += [(f"relances/{n}", dossier / "relances" / n) for n in _noms(dossier / "relances", _RE_RELANCE)]
    out += [(f"c2/{n}", dossier / "c2" / n) for n in _noms(dossier / "c2", _RE_C2)]
    sha = complet.get("sha256")
    if isinstance(sha, str) and _RE_SHA.fullmatch(sha):
        out.append((f"echantillon/{sha}.zip", dossier / "echantillon" / f"{sha}.zip"))
    out += [(f"catalogue/{n}.zip", dossier / "catalogue" / n) for n in _noms(dossier / "catalogue", _RE_CATALOGUE)
           if ".." not in n]
    return out


def _zip(dossier: Path, complet: dict) -> tuple[bytes, list]:
    entrees, total, omis = [], 0, []
    pieces_ = pieces(dossier, complet)
    for nom, p in pieces_:
        try:
            taille = os.stat(p, follow_symlinks=False).st_size
        except OSError:
            continue
        if total + taille > ZIP_CLAIR_MAX:
            omis.append(nom)
            continue
        b = _lire(p, taille + 1)
        if b is None or len(b) > taille:
            omis.append(nom)
            continue
        if nom.startswith(("catalogue/", "c2/")) or nom.endswith(".sortie") or (b[:4] == ELF and not nom.endswith(".zip")):
            b = zipae.ecrire([(p.name, b)])
            if not nom.endswith(".zip"):
                nom += ".zip"
        entrees.append((nom, b))
        total += len(b)
    complet["banc"]["omis_du_zip"] = omis
    rapport = json.dumps(complet, ensure_ascii=False, indent=1).encode()
    return zipae.ecrire([("rapport.json", rapport)] + entrees), omis


def _noms(d: Path, motif: re.Pattern) -> list[str]:
    try:
        return sorted(n for n in os.listdir(d) if motif.fullmatch(n))
    except OSError:
        return []


def _ecrire(p: Path, b: bytes, mode: int = 0o640) -> None:
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.replace(tmp, p)


def ecrire(dossier: Path, site: str) -> dict:
    """Écrit rapport.jsonl et passage-<id>.zip dans le répertoire du passage ; rend l'événement scellé."""
    ev, z, _ = construire(dossier, site)
    _ecrire(dossier / f"passage-{dossier.name}.zip", z)
    _ecrire(dossier / "rapport.jsonl", h.canonique(ev) + b"\n")
    return ev
