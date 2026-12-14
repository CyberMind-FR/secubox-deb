# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Analyseur automatique du banc (#4574) : chaque attaque capturée passe au banc simulateur (gk6), sans geste.

Appelé à chaque passage de sbx-sas-analyse (utilisateur secubox-sas-analyse, jamais root). Remplit la file TIRÉE par
le banc (<ETAT>/banc/file) avec :
  * chaque échantillon collecté (local ou remonté d'un site), le plus ancien d'abord ;
  * chaque session du sas telnet qui contient des commandes, la plus ancienne d'abord. Une copie RÉDUITE est posée
    dans <ETAT>/banc/sessions/<id>.jsonl : début (session, décor, instant) et commandes seulement — jamais l'adresse
    source, les identifiants tentés ni les réponses du leurre.

Rattrapage : sans état (premier passage après la montée de version) ou sur demande (`secubox-sas-analysectl
banc-rattrapage`, fichier <ETAT>/banc/rattrapage), TOUTES les attaques archivées sont reprises depuis la plus ancienne.
La file reste bornée (`banc_auto_en_file`, au plus BANC_FILE_MAX) : elle est rechargée au fil des passages, à mesure
que le banc la consomme ; le curseur (dernière session examinée) et les échantillons déjà mis en file sont gardés
dans <ETAT>/banc/auto.json. Dédoublonnage : un élément dont le rapport est déjà reçu n'est jamais remis en file ; deux
sessions aux commandes IDENTIQUES (même robot, même script) ne passent qu'une fois (signature des commandes).
Chaque mise en file automatique est auditée (sas_banc_mise_en_file_auto) ; audit impossible = rien mis en file.
"""
from __future__ import annotations

import calendar
import hashlib
import json
from datetime import datetime, timezone
import logging
import os
import re
import time
from pathlib import Path

from . import botnets

log = logging.getLogger("sbx-sas-analyse")

SESSIONS = Path(os.environ.get("SBX_SAS_SESSIONS", "/var/lib/secubox-sas-telnet/capture/sessions"))
RE_SITE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
RE_SESSION = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")
RE_FICHIER_SESSION = re.compile(r"([0-9]{8}T[0-9]{6}Z-[0-9a-f]{12})\.jsonl")
SHA = re.compile(r"[0-9a-f]{64}")
PREFIXE_SESSION = "s-"
BANC_FILE_MAX = 1000
RATTRAPAGE_MAX_S = 24 * 3600
SESSION_MAX = 8 << 20
COMMANDES_MAX = 400
COMMANDE_MAX = 16 << 10
LECTURES_MAX = 3000           # sessions examinées par passage (le rattrapage avance par tranches)
CALME_S = 600                 # une session modifiée il y a moins de 10 min est peut-être encore ouverte
SIGNATURES_MAX = 50000


def cle_session(ident: str) -> str:
    return PREFIXE_SESSION + ident


def lire_etat(banc: Path, lire_json) -> dict:
    e = lire_json(banc / "auto.json", {}, 16 * 1024 * 1024)
    e = e if isinstance(e, dict) else {}
    return {"curseur": e.get("curseur") if isinstance(e.get("curseur"), str) else "",
            "echantillons": [s for s in e.get("echantillons") or [] if isinstance(s, str) and SHA.fullmatch(s)],
            "signatures": {k: v for k, v in (e.get("signatures") or {}).items()
                           if isinstance(k, str) and isinstance(v, str)},
            "rattrapage": e.get("rattrapage"), "fini": e.get("fini") is True,
            # #4489 : sessions des sites déjà examinées (par site), site d'origine des éléments mis en file
            "sites": {k: [i for i in v if isinstance(i, str)] for k, v in (e.get("sites") or {}).items()
                      if isinstance(k, str) and RE_SITE.fullmatch(k) and isinstance(v, list)},
            "origines": {k: v for k, v in (e.get("origines") or {}).items()
                         if isinstance(k, str) and isinstance(v, str) and RE_SITE.fullmatch(v)}}


def en_file(banc: Path) -> list[str]:
    try:
        return [n for n in os.listdir(banc / "file")
                if SHA.fullmatch(n) or (n.startswith(PREFIXE_SESSION) and RE_SESSION.fullmatch(n[2:]))]
    except OSError:
        return []


def rapport_recu(banc: Path, cle: str) -> bool:
    return (banc / "rapports" / f"{cle}.json").is_file()


def commandes(brut: bytes) -> tuple[dict, list[dict]]:
    """(début, commandes) d'une session JSONL du sas ; champs réduits, rien d'autre n'est gardé."""
    debut: dict = {}
    out: list[dict] = []
    for ligne in brut.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        if e.get("type") == "debut" and not debut:
            debut = {"t": e.get("t"), "session": e.get("session"), "type": "debut", "decor": e.get("decor")}
        elif e.get("type") == "commande" and isinstance(e.get("commande"), str) and e["commande"].strip():
            out.append({"t": e.get("t"), "session": e.get("session"), "type": "commande",
                        "commande": e["commande"][:COMMANDE_MAX]})
            if len(out) >= COMMANDES_MAX:
                break
    return debut, out


#: marqueurs aléatoires par session (`echo -e '\x46\x44…'`, chaînes hexadécimales) : neutralisés dans la signature,
#: sinon chaque session du même robot paraît unique (campagne de 127 sessions sans passage rattaché, 08/12).
_RE_MARQUEUR = re.compile(r"(\\x[0-9A-Fa-f]{2})+")


def signature(cmds: list[dict]) -> str:
    """Signature v1 (empreinte nue), gardée telle quelle : auto.json en contient des milliers."""
    return hashlib.sha256("\n".join(_RE_MARQUEUR.sub(r"\\x*", c["commande"]) for c in cmds).encode()).hexdigest()


#: v2 (09/12) : marqueur par session écrit en fragments collés (`echo "_d18534""41250__"`, robot « ppc » rejoué des
#: dizaines de fois), suites de ≥ 4 chiffres, hexadécimal aléatoire ≥ 8. Les URL, chemins et verbes restent distincts.
_RE_FRAGMENTS = re.compile(r"""(?:"[^"\s]*"){2,}|(?:'[^'\s]*'){2,}""")
_RE_HEXA = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{8,}(?![0-9A-Za-z])")
_RE_CHIFFRES = re.compile(r"[0-9]{4,}")
PREFIXE_V2 = "v2:"


def _normaliser_v2(c: str) -> str:
    c = _RE_MARQUEUR.sub(r"\\x*", c)
    c = _RE_FRAGMENTS.sub("\"*\"", c)
    c = _RE_HEXA.sub("#h", c)
    return _RE_CHIFFRES.sub("#", c)


def signature_v2(cmds: list[dict]) -> str:
    return PREFIXE_V2 + hashlib.sha256("\n".join(_normaliser_v2(c["commande"]) for c in cmds).encode()).hexdigest()


def signatures(cmds: list[dict]) -> tuple[str, str]:
    """(v2, v1) : v2 est stockée désormais ; v1 sert à reconnaître les signatures déjà enregistrées."""
    return signature_v2(cmds), signature(cmds)


def connue(sigs: dict, cmds: list[dict]) -> str | None:
    """Session de référence d'un script déjà vu, par sa signature v2 puis v1 (compatibilité d'auto.json)."""
    for s in signatures(cmds):
        if isinstance(sigs.get(s), str):
            return sigs[s]
    return None


def _lire(p: Path, maxi: int) -> bytes | None:
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    return None if len(b) > maxi else b


def _creer(p: Path, b: bytes = b"") -> None:
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(b)


def _ecrire(p: Path, b: bytes) -> None:
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.replace(tmp, p)


TYPES_PASSABLES = ("elf-", "script")   # « donnees » (page web, texte) : rien à exécuter au banc


def passables(index: dict, connus) -> dict[str, str]:
    """sha256 → première vue, pour les échantillons connus exécutables au banc (ELF ou script)."""
    out = {}
    for sha in connus:
        f = index.get(sha) if isinstance(index.get(sha), dict) else {}
        if str(f.get("type") or "").startswith(TYPES_PASSABLES):
            out[sha] = str(f.get("premiere") or "")
    return out


def expirer(banc: Path, maintenant: float, delai_s: int, auditer) -> int:
    """Retire les mises en file AUTOMATIQUES restées plus de delai_s (élément refusé par le banc, banc arrêté) :
    la file bornée ne se bouche jamais. Une mise en file manuelle n'expire pas."""
    n = 0
    for cle in en_file(banc):
        p = banc / "file" / cle
        try:
            st = os.stat(p, follow_symlinks=False)
        except OSError:
            continue
        if maintenant - st.st_mtime < delai_s or _lire(p, 16) != b"auto":
            continue
        try:
            auditer("sas_banc_file_expiree", cle=cle)
        except OSError:
            break
        p.unlink(missing_ok=True)
        if cle.startswith(PREFIXE_SESSION):
            (banc / "sessions" / f"{cle[2:]}.jsonl").unlink(missing_ok=True)
        n += 1
    return n


def seuil_fraicheur(maintenant: float, heures: float) -> str:
    """Identifiant de session (horodatage UTC) en deçà duquel une session est trop ancienne pour le banc."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(maintenant - heures * 3600))


def perimer(banc: Path, seuil: str, auditer) -> int:
    """#4666 : retire de la file les sessions AUTOMATIQUES capturées avant le seuil de fraîcheur — le banc rejoue
    l'actualité, pas l'arriéré d'hier. Un échantillon et une mise en file manuelle ne sont jamais retirés."""
    n = 0
    for cle in en_file(banc):
        if not cle.startswith(PREFIXE_SESSION) or cle[2:] >= seuil:
            continue
        p = banc / "file" / cle
        if _lire(p, 16) != b"auto":
            continue
        try:
            auditer("sas_banc_file_perimee", cle=cle)
        except OSError:
            break
        p.unlink(missing_ok=True)
        (banc / "sessions" / f"{cle[2:]}.jsonl").unlink(missing_ok=True)
        n += 1
    return n


def _cmds_reduits(banc: Path, ident: str) -> list[dict]:
    brut = _lire(banc / "sessions" / f"{ident}.jsonl", SESSION_MAX)
    return commandes(brut)[1] if brut else []


def purger_doublons(banc: Path, sigs: dict, auditer) -> int:
    """Retire de la file les sessions dont le script (signature v2) est déjà en file ou déjà rapporté : le reliquat
    des copies du robot « ppc » mises en file avant la v2. Les échantillons (sha256) ne sont jamais touchés ; la
    première session de chaque script reste ; chaque retrait est audité (sas_banc_doublon_retire)."""
    gardees: dict[str, str] = {}
    try:
        rapportes = sorted(n[2:-5] for n in os.listdir(banc / "rapports")
                           if n.startswith(PREFIXE_SESSION) and n.endswith(".json") and not n.endswith(".resume.json")
                           and RE_SESSION.fullmatch(n[2:-5]))
    except OSError:
        rapportes = []
    for ident in rapportes:
        if cmds := _cmds_reduits(banc, ident):
            gardees.setdefault(signature_v2(cmds), ident)
    n = 0
    for cle in sorted(en_file(banc)):
        if not cle.startswith(PREFIXE_SESSION):
            continue
        ident = cle[2:]
        cmds = _cmds_reduits(banc, ident)
        if not cmds:
            continue
        v2 = signature_v2(cmds)
        ref = gardees.get(v2)
        if ref is None:
            autre = sigs.get(v2)
            if isinstance(autre, str) and autre != ident and rapport_recu(banc, cle_session(autre)):
                ref = autre
        if ref is None or ref == ident:
            gardees.setdefault(v2, ident)
            sigs.setdefault(v2, ident)
            continue
        try:
            auditer("sas_banc_doublon_retire", cle=cle, reference=ref)
        except OSError:
            break
        (banc / "file" / cle).unlink(missing_ok=True)
        (banc / "sessions" / f"{ident}.jsonl").unlink(missing_ok=True)
        n += 1
    return n


def alimenter(banc: Path, echantillons: dict[str, str], conf: dict, auditer, lire_json, ecrire_json,
              maintenant: float | None = None, sites: Path | None = None, origines: dict[str, str] | None = None) -> dict:
    """Recharge la file du banc ; rend un bilan. echantillons : sha256 → première vue (passables()) ; sites : dossier
    des captures remontées (<site>/sessions/<id>.jsonl) ; origines : sha256 → site pour les échantillons remontés."""
    bilan = {"actif": bool(conf.get("banc_auto")), "echantillons": 0, "sessions": 0, "doublons": 0,
             "deja_rapportes": 0, "rattrapage": False}
    if not conf.get("banc_auto") or not (banc / "file").is_dir():
        return bilan
    maintenant = time.time() if maintenant is None else maintenant
    etat = lire_etat(banc, lire_json)
    demande = banc / "rattrapage"
    if demande.is_file() and not demande.is_symlink():
        d = lire_json(demande, {}, 4096) or {}
        etat = {"curseur": "", "echantillons": [], "signatures": {}, "fini": False, "sites": {},
                "origines": etat["origines"],
                "rattrapage": {"demande": d.get("t"), "utilisateur": d.get("utilisateur")}}
        demande.unlink(missing_ok=True)
        auditer("sas_banc_rattrapage_debut", utilisateur=d.get("utilisateur"))
        bilan["rattrapage"] = True
    (banc / "sessions").mkdir(mode=0o750, exist_ok=True)
    bilan["expires"] = expirer(banc, maintenant, int(conf.get("banc_auto_expiration_h") or 48) * 3600, auditer)
    bilan["doublons_retires"] = purger_doublons(banc, etat["signatures"], auditer)
    # #4666 : fraîcheur — au-delà de `banc_auto_fraicheur_h` (6 h par défaut, 0 = sans limite), une session est de
    # l'arriéré : sautée, et retirée de la file si elle y attend. Un rattrapage DEMANDÉ ignore la limite.
    # Un rattrapage demandé ne tient que RATTRAPAGE_MAX_S (24 h) : au-delà il est abandonné (audité) et l'actualité
    # reprend la main — constat du 13/12 : rattrapage du 08/12 toujours en cours, banc bloqué sur l'archive.
    rat = etat.get("rattrapage")
    if isinstance(rat, dict) and not bilan["rattrapage"]:
        try:
            t0 = calendar.timegm(time.strptime(str(rat.get("demande") or ""), "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            t0 = 0
        if maintenant - t0 > RATTRAPAGE_MAX_S:
            try:
                auditer("sas_banc_rattrapage_abandonne", demande=rat.get("demande"), curseur=etat["curseur"] or "-")
                etat.pop("rattrapage", None)
            except OSError:
                pass
    heures = conf.get("banc_auto_fraicheur_h", 6)
    heures = float(heures) if isinstance(heures, (int, float)) and not isinstance(heures, bool) and heures > 0 else 0
    seuil = seuil_fraicheur(maintenant, heures) if heures and not etat.get("rattrapage") else ""
    if seuil:
        bilan["perimees"] = perimer(banc, seuil, auditer)
        if etat["curseur"] < seuil:
            try:
                auditer("sas_banc_arriere_saute", de=etat["curseur"] or "-", a=seuil)
                etat["curseur"] = seuil
            except OSError:
                pass
    cibles = max(1, min(int(conf.get("banc_auto_en_file") or 20), BANC_FILE_MAX))
    place = cibles - len(en_file(banc))
    # Les échantillons ne sont pas bornés par la place des sessions (une file pleine de sessions ne les bloque plus).
    place_ech = BANC_FILE_MAX - len(en_file(banc))
    vus = set(etat["echantillons"])

    def auditer_ou_arreter(**champs) -> bool:
        try:
            auditer("sas_banc_mise_en_file_auto", **champs)
        except OSError:
            return False
        return True

    # 1. Échantillons, le plus ancien d'abord (première vue), jamais deux fois.
    for sha in sorted(echantillons, key=lambda s: (echantillons[s], s)):
        if place_ech <= 0:
            break
        if sha in vus:
            continue
        if rapport_recu(banc, sha) or (banc / "file" / sha).exists():
            vus.add(sha)
            bilan["deja_rapportes"] += 1
            continue
        site = (origines or {}).get(sha)
        if not auditer_ou_arreter(sha256=sha, type="echantillon", site=site):
            place = place_ech = 0
            break
        try:
            _creer(banc / "file" / sha, b"auto")
        except FileExistsError:
            pass
        vus.add(sha)
        if site:
            etat["origines"][sha] = site
        place_ech -= 1
        bilan["echantillons"] += 1
    etat["echantillons"] = sorted(vus)

    # 2. Sessions avec commandes, la plus ancienne d'abord : locales (curseur), puis celles remontées de chaque site
    #    (#4489, ensemble des sessions examinées : une session d'un site peut arriver après une plus récente).
    sources: list[tuple[str | None, Path]] = [(None, SESSIONS)]
    if sites is not None:
        try:
            sources += [(d.name, d / "sessions") for d in sorted(sites.iterdir())
                        if RE_SITE.fullmatch(d.name) and d.is_dir() and not d.is_symlink()]
        except OSError:
            pass
    lues, restant = 0, False
    for site, dossier in sources:
        try:
            noms = sorted(m.group(1) for m in map(RE_FICHIER_SESSION.fullmatch, os.listdir(dossier)) if m)
        except OSError:
            continue
        vus_site = set(etat["sites"].get(site, [])) if site else None

        def vu(ident: str) -> bool:
            if seuil and ident < seuil:
                return True  # arriéré : jamais mis en file
            return ident in vus_site if site else ident <= etat["curseur"]

        def marquer(ident: str) -> None:
            if site:
                vus_site.add(ident)
            else:
                etat["curseur"] = ident
        for ident in noms:
            if vu(ident):
                continue
            if place <= 0 or lues >= LECTURES_MAX:
                restant = True
                break
            p = dossier / f"{ident}.jsonl"
            try:
                st = os.stat(p, follow_symlinks=False)
            except OSError:
                marquer(ident)
                continue
            if maintenant - st.st_mtime < CALME_S:
                restant = True
                if site:
                    continue
                break  # session locale peut-être encore ouverte : le curseur l'attend
            lues += 1
            brut = _lire(p, SESSION_MAX)
            debut, cmds = commandes(brut) if brut else ({}, [])
            cle = cle_session(ident)
            if not cmds:
                marquer(ident)
                continue
            # #4713 : corrélation telnet + observation des botnets morts (écart seulement si ecart_morts = true)
            try:
                if botnets.observer(banc / "botnets", ident, cmds, auditer, bool(conf.get("ecart_morts")),
                                    datetime.now(timezone.utc)):
                    bilan["ecartes_morts"] = bilan.get("ecartes_morts", 0) + 1
                    marquer(ident)
                    continue
            except (OSError, ValueError, TypeError, AttributeError, botnets.RegistreIllisible):
                pass  # registre indisponible : la session suit le chemin normal
            sig = signature_v2(cmds)
            if connue(etat["signatures"], cmds) is not None:
                bilan["doublons"] += 1
                marquer(ident)
                continue
            if rapport_recu(banc, cle) or (banc / "file" / cle).exists():
                etat["signatures"][sig] = ident
                bilan["deja_rapportes"] += 1
                marquer(ident)
                continue
            if not auditer_ou_arreter(session=ident, type="session", commandes=len(cmds), decor=debut.get("decor"),
                                      site=site):
                restant = True
                break
            if debut and site:
                debut["site"] = site
            reduit = b"".join(json.dumps(x, ensure_ascii=False).encode() + b"\n"
                              for x in ([debut] if debut else []) + cmds)
            _ecrire(banc / "sessions" / f"{ident}.jsonl", reduit)
            try:
                _creer(banc / "file" / cle, b"auto")
            except FileExistsError:
                pass
            if site:
                etat["origines"][cle] = site
            etat["signatures"][sig] = ident
            marquer(ident)
            place -= 1
            bilan["sessions"] += 1
        if site:
            etat["sites"][site] = sorted(vus_site)[-SIGNATURES_MAX:]
    if len(etat["signatures"]) > SIGNATURES_MAX:
        etat["signatures"] = dict(list(etat["signatures"].items())[-SIGNATURES_MAX:])
    if len(etat["origines"]) > SIGNATURES_MAX:
        etat["origines"] = dict(list(etat["origines"].items())[-SIGNATURES_MAX:])
    restant = restant or any(s not in vus for s in echantillons)
    if etat.get("rattrapage") and not restant and not etat["fini"]:
        try:
            auditer("sas_banc_rattrapage_fin", curseur=etat["curseur"])
        except OSError:
            pass
    etat["fini"] = not restant
    bilan["restant"] = restant
    bilan["en_file"] = len(en_file(banc))
    ecrire_json(banc / "auto.json", etat)
    try:  # #4713 : corrélation WAF en tâche de fond, une passe ; l'API ne fait que lire le résultat
        botnets.correler(banc / "botnets", botnets.WAF_MENACES, datetime.now(timezone.utc))
    except (OSError, ValueError, TypeError, AttributeError, botnets.RegistreIllisible):
        pass
    return bilan


# --- Résumés des rapports reçus (vue Captures, campagnes) -------------------------------------------------------------
RESUME_CLES = ("contacts", "c2", "catalogue", "sortie_octets", "etapes")
#: types d'attaque réels de la charge (#4574) : groupes de flux sortants par port et première ligne de requête.
ATTAQUES_MAX = 10
_RE_SIGNATURE = re.compile(r"[\x20-\x7e]{1,120}")
_RE_IPV4 = re.compile(r"(?<![0-9])[0-9]{1,3}(\.[0-9]{1,3}){3}(?![0-9])")


def attaques_valides(x) -> list[dict] | None:
    """Liste `attaques` du banc, validée champ par champ ; None si elle est mal formée (jamais d'adresse IP)."""
    if not isinstance(x, list) or len(x) > ATTAQUES_MAX:
        return None
    out = []
    for a in x:
        if not (isinstance(a, dict) and set(a) == {"proto", "port", "signature", "flux"}
                and a["proto"] in ("tcp", "udp") and type(a["port"]) is int and 0 <= a["port"] <= 65535
                and type(a["flux"]) is int and 0 <= a["flux"] < 2**31 and isinstance(a["signature"], str)
                and _RE_SIGNATURE.fullmatch(a["signature"]) and not _RE_IPV4.search(a["signature"])):
            return None
        out.append({k: a[k] for k in ("proto", "port", "signature", "flux")})
    return out


#: couche analyste du banc (#4574, sas-banc 0.8.0) : identifiants seulement, la box bâtit elle-même les liens.
ANALYSE_CLES = ("verdict", "score", "techniques", "categories", "cves", "kev", "passage", "premier", "dernier")
_RE_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_RE_PASSAGE = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
_RE_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z?")
_RE_CATEGORIE = re.compile(r"[^\W\d_][\w '/-]{0,31}")
# IPv6 : au moins trois « : » (une heure hh:mm:ss n'en a que deux).
_RE_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")


def analyse_valide(x) -> dict | None:
    """analyse_resume du banc, validé strictement ; None s'il est mal formé. Verdict imprimable ≤ 160 car. sans
    adresse IPv4/IPv6 ; score 0-100 ; techniques T####(.###) ≤ 20 ; catégories ≤ 10 (nom → flux) ; CVE ≤ 20 ;
    kev 0-20 ; identifiant de passage et instants au format du banc. Aucune URL acceptée."""
    if not isinstance(x, dict) or not {"verdict", "score"} <= set(x) or set(x) - set(ANALYSE_CLES):
        return None
    v, sc = x["verdict"], x["score"]
    if not (isinstance(v, str) and 0 < len(v) <= 160 and v.isprintable() and not _RE_IPV4.search(v)
            and not _RE_IPV6.search(v) and "://" not in v and "<" not in v and ">" not in v):
        return None
    if type(sc) is not int or not 0 <= sc <= 100:
        return None
    out: dict = {"verdict": v, "score": sc}
    t = x.get("techniques", [])
    if not (isinstance(t, list) and len(t) <= 20 and all(isinstance(i, str) and _RE_TECHNIQUE.fullmatch(i) for i in t)):
        return None
    out["techniques"] = list(dict.fromkeys(t))
    c = x.get("cves", [])
    if not (isinstance(c, list) and len(c) <= 20 and all(isinstance(i, str) and _RE_CVE.fullmatch(i) for i in c)):
        return None
    out["cves"] = list(dict.fromkeys(c))
    cat = x.get("categories", {})
    if not (isinstance(cat, dict) and len(cat) <= 10 and all(
            isinstance(k, str) and _RE_CATEGORIE.fullmatch(k) and type(n) is int and 0 <= n < 2**31
            for k, n in cat.items())):
        return None
    out["categories"] = dict(cat)
    if "kev" in x:
        if type(x["kev"]) is not int or not 0 <= x["kev"] <= 20:
            return None
        out["kev"] = x["kev"]
    if "passage" in x:
        if not (isinstance(x["passage"], str) and _RE_PASSAGE.fullmatch(x["passage"])):
            return None
        out["passage"] = x["passage"]
    for k in ("premier", "dernier"):
        if k in x:
            if not (isinstance(x[k], str) and _RE_INSTANT.fullmatch(x[k])):
                return None
            out[k] = x[k]
    return out


def lien_cve(cve: str) -> str | None:
    """Lien NVD bâti ICI depuis un identifiant validé (aucune URL reçue du banc)."""
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if _RE_CVE.fullmatch(str(cve)) else None


def lien_technique(t: str) -> str | None:
    return ("https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/") if _RE_TECHNIQUE.fullmatch(str(t)) \
        else None


def resume(banc: Path, cle: str, lire_json) -> dict | None:
    """Résumé d'un rapport reçu : issue, appels, passage, instant, et les décomptes envoyés par le banc."""
    r = lire_json(banc / "rapports" / f"{cle}.json", None, 64 * 1024)
    if not isinstance(r, dict) or not isinstance(r.get("donnees"), dict):
        return None
    d = r["donnees"]
    out = {"etat": "rapport", "passage": r.get("session"), "t": r.get("t"), "issue": d.get("issue"),
           "appels": d.get("appels"), "flux": len(d.get("flux") or []), "charges": len(d.get("charges") or []),
           "zip_sha256": (r.get("origine") or {}).get("empreinte")}
    res = lire_json(banc / "rapports" / f"{cle}.resume.json", {}, 16384)
    if isinstance(res, dict):
        out.update({k: res[k] for k in RESUME_CLES if isinstance(res.get(k), int)})
        att = attaques_valides(res.get("attaques"))
        if att:
            out["attaques"] = att
        an = analyse_valide(res.get("analyse_resume")) if "analyse_resume" in res else None
        if an:
            out["analyse"] = an  # verdict, score, techniques, CVE du banc (#4574, revalidés à la lecture)
        if isinstance(res.get("site"), str) and RE_SITE.fullmatch(res["site"]):
            out["site"] = res["site"]   # site d'origine de l'attaque (#4489), posé par la box d'analyse
    return out


def agreger(resumes: list[dict]) -> dict | None:
    """Résumé de campagne : nombre de passages et sommes des décomptes."""
    resumes = [r for r in resumes if r]
    if not resumes:
        return None
    out = {"passages": len(resumes), "issues": {}}
    for r in resumes:
        out["issues"][r.get("issue") or "?"] = out["issues"].get(r.get("issue") or "?", 0) + 1
        for k in ("contacts", "c2", "catalogue", "charges", "flux"):
            if isinstance(r.get(k), int):
                out[k] = out.get(k, 0) + r[k]
    att: dict[tuple, int] = {}
    for r in resumes:
        for a in r.get("attaques") or []:
            k = (a["proto"], a["port"], a["signature"])
            att[k] = att.get(k, 0) + a["flux"]
    if att:
        out["attaques"] = [{"proto": k[0], "port": k[1], "signature": k[2], "flux": n}
                           for k, n in sorted(att.items(), key=lambda kv: (-kv[1], kv[0]))[:ATTAQUES_MAX]]
    an = [r["analyse"] for r in resumes if isinstance(r.get("analyse"), dict)]
    if an:  # campagne : verdict du passage le plus agressif, unions bornées, catégories sommées
        pire = max(an, key=lambda a: a["score"])
        cats: dict[str, int] = {}
        for a in an:
            for k, n in a.get("categories", {}).items():
                cats[k] = min(cats.get(k, 0) + n, 2**31 - 1)
        out["analyse"] = {
            "verdict": pire["verdict"], "score": pire["score"], "passages_analyses": len(an),
            "techniques": sorted({t for a in an for t in a.get("techniques", [])})[:20],
            "cves": sorted({c for a in an for c in a.get("cves", [])})[:20],
            "categories": dict(sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),
            "kev": max((a["kev"] for a in an if "kev" in a), default=None),
            "premier": min((a["premier"] for a in an if a.get("premier")), default=None),
            "dernier": max((a["dernier"] for a in an if a.get("dernier")), default=None)}
    out["dernier"] = max((r.get("t") or "" for r in resumes), default=None)
    return out
