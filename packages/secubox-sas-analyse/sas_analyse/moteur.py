# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Un passage de sbx-sas-analyse (minuteur) : analyse locale de chaque échantillon nouveau, puis réputation par
empreinte dans les quotas, puis demandes de partage d'administrateur (réglage relu). Résultats :
<ANALYSE>/<sha256>.json et <ANALYSE>/etat.json, écrits atomiquement."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import VERSION, bans, campagnes, famille, local, rapport, regroupement, reputation, scripts, zipae
from . import archives, banc_auto

log = logging.getLogger("sbx-sas-analyse")

ECHANTILLONS = Path(os.environ.get("SBX_SAS_ECHANTILLONS", "/data/secubox/sas/echantillons"))
# #4489 : charges remontées des sites (sbx-sas-remontee de secubox-sas-telnet) : <SITES>/<site>/echantillons/<sha>.zip
# et <SITES>/<site>/echantillons.json (fiches du site). Analysées ici comme les locales ; la locale prime.
SITES = Path(os.environ.get("SBX_SAS_SITES", "/data/secubox/sas/sites"))
ANALYSE = Path(os.environ.get("SBX_SAS_ANALYSE", "/data/secubox/sas/analyse"))
# #4519 : scripts reçus par les leurres, zip AES <sha256>.zip + index.json (jamais exécutés)
SCRIPTS: Path | None = Path(os.environ["SBX_SAS_SCRIPTS"]) if os.environ.get("SBX_SAS_SCRIPTS") else None
# #4519 : archive de suivi par binaire : l'échantillon + RAPPORT.md (le zip du collecteur n'est jamais réécrit)
ARCHIVES: Path | None = Path(os.environ["SBX_SAS_ARCHIVES"]) if os.environ.get("SBX_SAS_ARCHIVES") else None


def _scripts() -> Path:
    return SCRIPTS or ANALYSE / "scripts"


def _archives() -> Path:
    return ARCHIVES or ANALYSE / "archives"
ETAT = Path(os.environ.get("SBX_SAS_ETAT", "/var/lib/secubox-sas-analyse"))
HOTE = Path(os.environ.get("SBX_SAS_HOTE", "/var/lib/secubox-sas-telnet/hote"))
CONF = Path(os.environ.get("SBX_SAS_ANALYSE_CONF", "/etc/secubox/sas-analyse.toml"))
AUDIT = Path(os.environ.get("SBX_AUDIT", "/var/log/secubox/audit.log"))
SHA = re.compile(r"[0-9a-f]{64}")
NOM_SITE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
DEFAUT = {"reputation": True, "partage_echantillons": False, "cache_h": 24, "vt_par_minute": 4, "vt_par_jour": 500,
          "vt_par_passage": 20, "abuse_par_passage": 60, "urls_par_echantillon": 5,
          # #4574 : analyseur automatique (chaque attaque passe au banc), file bornée rechargée à chaque passage
          "banc_auto": True, "banc_auto_en_file": 20, "banc_auto_expiration_h": 48,
          "ecart_morts": False}  # #4713 : botnets morts en observation seulement (audit), écart sur décision
DORMIR = time.sleep  # remplacé par les tests


def maintenant() -> datetime:
    return datetime.now(timezone.utc)


def rfc(t: datetime) -> str:
    return t.isoformat(timespec="seconds")


def lire_conf() -> dict:
    c = dict(DEFAUT)
    try:
        with open(CONF, "rb") as f:
            lu = tomllib.load(f)
    except FileNotFoundError:
        return c
    except (OSError, tomllib.TOMLDecodeError) as e:
        log.warning("configuration illisible (%s) : défauts, partage coupé", e)
        return c
    for k, v in lu.items():
        if k in DEFAUT and type(v) is type(DEFAUT[k]):
            c[k] = v
    return c


def cle(nom: str) -> str | None:
    """Clé passée par systemd (LoadCredential, repli SetCredential vide). Jamais journalisée."""
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    if not d:
        return None
    try:
        v = Path(d, nom).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, UnicodeDecodeError):
        return None
    return v if v and len(v) <= 256 and v.isprintable() else None


def auditer(evenement: str, **champs) -> None:
    e = {"ts": rfc(maintenant()), "module": "sas-analyse", "evenement": evenement}
    e.update({k: v for k, v in champs.items() if v is not None})
    try:
        fd = os.open(AUDIT, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as err:
        log.warning("audit impossible (%s) : %s", err, evenement)
        raise
    try:
        os.write(fd, (json.dumps(e, ensure_ascii=True) + "\n").encode())
    finally:
        os.close(fd)


def lire_json(p: Path, defaut, maxi: int = 4 * 1024 * 1024):
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return defaut
    except OSError as e:
        log.warning("lecture de %s refusée : %s", p, e)
        return defaut
    with os.fdopen(fd, "rb") as f:
        b = f.read(maxi + 1)
    if len(b) > maxi:
        return defaut
    try:
        return json.loads(b)
    except ValueError:
        return defaut


def ecrire_json(p: Path, obj) -> None:
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _sites() -> list[Path]:
    try:
        return sorted(p for p in SITES.iterdir() if NOM_SITE.fullmatch(p.name) and p.is_dir() and not p.is_symlink())
    except OSError:
        return []


def zips() -> dict[str, Path]:
    """sha256 → zip : le local d'abord, puis chaque site remonté (#4489). Noms validés, jamais de lien suivi."""
    out: dict[str, Path] = {}
    for d in [ECHANTILLONS] + [s / "echantillons" for s in _sites()]:
        try:
            for p in d.glob("*.zip"):
                if SHA.fullmatch(p.name[:-4]) and p.name[:-4] not in out:
                    out[p.name[:-4]] = p
        except OSError:
            continue
    return out


def _fiche_site(fiche: dict, site: str) -> dict:
    """Champs repris d'une fiche venue d'un site (hostile si le site l'est) : liste fermée, bornée."""
    urls = [u for u in (fiche.get("urls") or []) if isinstance(u, str) and len(u) < 2048][:16] \
        if isinstance(fiche.get("urls"), list) else []
    out = {"urls": urls, "site": site}
    for k in ("type", "derniere", "premiere"):
        if isinstance(fiche.get(k), str):
            out[k] = fiche[k][:64]
    for k in ("taille", "nombre"):
        if isinstance(fiche.get(k), int):
            out[k] = fiche[k]
    return out


def index_sites() -> dict[str, dict]:
    """Fiches des charges remontées (#4489), chacune marquée de son site ; la première vue l'emporte."""
    out: dict[str, dict] = {}
    for s in _sites():
        ix = (lire_json(s / "echantillons.json", {}, 16 * 1024 * 1024) or {}).get("echantillons") or {}
        if isinstance(ix, dict):
            for sha, fiche in ix.items():
                if isinstance(fiche, dict) and SHA.fullmatch(str(sha)) and sha not in out:
                    out[sha] = _fiche_site(fiche, s.name)
    return out


def lire_echantillon(sha: str) -> bytes:
    chemin = ECHANTILLONS / f"{sha}.zip"
    if not chemin.is_file():
        chemin = zips().get(sha, chemin)
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        donnees = f.read(zipae.ZIP_MAX + 1)
    _nom, clair = zipae.lire(donnees)
    import hashlib  # noqa: PLC0415
    if hashlib.sha256(clair).hexdigest() != sha:
        raise zipae.ZipInvalide("empreinte du contenu différente du nom")
    return clair


class Quota:
    """VT public : 4/min et 500/jour (CGU actuelles). Compteur du jour persistant ; espacement en minute."""

    def __init__(self, etat: dict, conf: dict):
        self.e = etat.setdefault("vt", {})
        jour = maintenant().date().isoformat()
        if self.e.get("jour") != jour:
            self.e.update({"jour": jour, "n": 0})
        self.conf, self.passage, self.dernier = conf, 0, 0.0

    def prendre(self) -> bool:
        if self.e["n"] >= self.conf["vt_par_jour"] or self.passage >= self.conf["vt_par_passage"]:
            return False
        ecart = 60.0 / max(1, self.conf["vt_par_minute"])
        if self.dernier:
            attente = self.dernier + ecart - time.monotonic()
            if attente > 0:
                DORMIR(attente)
        self.dernier = time.monotonic()
        self.e["n"] += 1
        self.passage += 1
        return True


def perime(bloc: dict | None, cache_h: int) -> bool:
    if not isinstance(bloc, dict) or not bloc.get("t"):
        return True
    try:
        t = datetime.fromisoformat(bloc["t"])
    except ValueError:
        return True
    # Une erreur ou un quota se retente après une heure ; un résultat se garde cache_h heures.
    duree = timedelta(hours=1) if bloc.get("etat") in ("erreur", "quota") else timedelta(hours=cache_h)
    return maintenant() - t >= duree


def _poser(rep: dict, k: str, v: dict) -> bool:
    if rep.get(k) == v:
        return False
    rep[k] = v
    return True


def passage() -> int:
    conf = lire_conf()
    ANALYSE.mkdir(mode=0o750, exist_ok=True)
    etat = lire_json(ETAT / "quota.json", {})
    quota = Quota(etat, conf)
    cvt, cab = cle("vt"), cle("abusech")
    index = (lire_json(ECHANTILLONS / "index.json", {}, 16 * 1024 * 1024) or {}).get("echantillons") or {}
    index = index_sites() | (index if isinstance(index, dict) else {})
    vloc = {"code": VERSION, "clamav": local.version_clamav(), "yara": local.version_yara()}
    shas = sorted(zips())
    n_abuse, bilan = 0, {"analyses": 0, "erreurs": 0}
    for sha in shas:
        chemin = ANALYSE / f"{sha}.json"
        r = lire_json(chemin, {}) or {}
        change = False
        if r.get("versions_locales") != vloc or "local" not in r:
            try:
                clair = lire_echantillon(sha)
            except (OSError, zipae.ZipInvalide) as e:
                log.warning("échantillon %s illisible : %s", sha[:12], e)
                r["local"] = {"etat": "illisible", "raison": str(e)[:120]}
                bilan["erreurs"] += 1
            else:
                r["local"] = local.analyser(clair)
                del clair
                bilan["analyses"] += 1
            r.update({"sha256": sha, "versions_locales": vloc, "t_local": rfc(maintenant())})
            change = True
        rep = r.setdefault("reputation", {})
        change |= _poser(r, "liens", reputation.liens(sha))
        if conf["reputation"] and perime(rep.get("circl"), conf["cache_h"]):
            rep["circl"] = reputation.circl(sha) | {"t": rfc(maintenant())}  # sans clé (#4468)
            change = True
        if not conf["reputation"]:
            pass  # rien ne sort : les derniers résultats restent affichés tels quels
        else:
            if cvt is None:
                change |= _poser(rep, "virustotal", {"etat": "non_configure"})
            elif perime(rep.get("virustotal"), conf["cache_h"]) and quota.prendre():
                rep["virustotal"] = reputation.virustotal(sha, cvt) | {"t": rfc(maintenant())}
                change = True
            if cab is None:
                change |= _poser(rep, "malwarebazaar", {"etat": "non_configure"})
                change |= _poser(rep, "urlhaus", {"etat": "non_configure"})
            else:
                if perime(rep.get("malwarebazaar"), conf["cache_h"]) and n_abuse < conf["abuse_par_passage"]:
                    rep["malwarebazaar"] = reputation.malwarebazaar(sha, cab) | {"t": rfc(maintenant())}
                    n_abuse += 1
                    change = True
                fiche = index.get(sha) if isinstance(index.get(sha), dict) else {}
                urls = [u for u in (fiche.get("urls") or []) if isinstance(u, str) and
                        u.startswith(("http://", "https://")) and len(u) < 2048][:conf["urls_par_echantillon"]]
                uh = rep.get("urlhaus") if isinstance(rep.get("urlhaus"), dict) else {}
                if urls and (perime(uh, conf["cache_h"]) or uh.get("etat") == "non_configure") \
                        and n_abuse + len(urls) <= conf["abuse_par_passage"]:
                    res = []
                    for u in urls:
                        res.append(reputation.urlhaus(u, cab))
                        n_abuse += 1
                        DORMIR(1)
                    pires = [x["etat"] for x in res]
                    rep["urlhaus"] = {"etat": "connu" if "connu" in pires else "erreur" if "erreur" in pires
                                      else "inconnu", "urls": res, "t": rfc(maintenant())}
                    change = True
        fiche = index.get(sha) if isinstance(index.get(sha), dict) else {}
        change |= _poser(r, "famille", famille.statut(r, fiche))
        if change:
            ecrire_json(chemin, r)
        rapport.ecrire(ANALYSE, sha, r, fiche, ECHANTILLONS)
    traiter_demandes(conf, cab)
    # Plan de ban sur malware livré (#4466) : appliqué par root (secubox-sas-telnetctl bannir-malware).
    plan = bans.calculer(ECHANTILLONS, ANALYSE, HOTE)
    ecrire_json(ANALYSE / "bans.json", {"t": rfc(maintenant()), "bans": plan})
    suivre_campagnes(plan)
    try:  # #4574 : un échec ici ne prive jamais du reste du passage
        # Échantillons remontés des sites (#4489) : la fiche porte le site d'origine (la locale prime et n'en a pas).
        origines = {s: f["site"] for s, f in index.items() if isinstance(f, dict) and isinstance(f.get("site"), str)}
        bilan["banc"] = banc_auto.alimenter(ETAT / "banc", banc_auto.passables(index, shas), conf, auditer,
                                            lire_json, ecrire_json, sites=SITES, origines=origines)
    except OSError as e:
        log.warning("file automatique du banc non alimentée : %s", e)
    ecrire_json(ETAT / "quota.json", etat)
    ecrire_json(ANALYSE / "etat.json", {
        "t": rfc(maintenant()), "version": VERSION, "reputation": conf["reputation"],
        "partage_echantillons": conf["partage_echantillons"],
        "services": {"virustotal": "configure" if cvt else "non_configure",
                     "malwarebazaar": "configure" if cab else "non_configure",
                     "urlhaus": "configure" if cab else "non_configure",
                     "clamav": "non_installe" if vloc["clamav"] is None else "base_absente"
                     if vloc["clamav"] == "sans-base" else "pret",
                     "yara": "sans_regles" if vloc["yara"] is None else "pret"},
        "vt_jour": etat.get("vt", {}).get("n"), "vt_par_jour": conf["vt_par_jour"],
        "echantillons": len(shas)} | bilan)
    return 0


def suivre_campagnes(plan: list) -> None:
    """Chaîne de preuve (maillon 3 dans chaque <sha256>.json) et suivi des campagnes (campagnes.json), #4463."""
    hote = lire_json(HOTE / "analyse.json", {}, 16 * 1024 * 1024) or {}
    hist = campagnes.lignes_brutes(ECHANTILLONS / "historique.jsonl")
    resultats = {}
    for p in ANALYSE.glob("*.json"):
        if SHA.fullmatch(p.stem):
            r = lire_json(p, {}) or {}
            resultats[p.stem] = r
    for sha, pv in campagnes.preuves(hist, hote).items():
        r = resultats.get(sha)
        if r is not None and r.get("preuves") != pv:
            r["preuves"] = pv
            ecrire_json(ANALYSE / f"{sha}.json", r)
    banc = ETAT / "banc"
    for sha, r in resultats.items():  # #4574 : résumé du passage au banc, rattaché à l'échantillon
        b = banc_auto.resume(banc, sha, lire_json)
        if b is not None and r.get("banc") != b:
            r["banc"] = b
            ecrire_json(ANALYSE / f"{sha}.json", r)
    camps = campagnes.campagnes(hote, hist, resultats, plan)
    # #4574 : une session n'est rejouée qu'une fois par script (signature des commandes) ; les autres sessions du
    # même robot, et celles sorties de l'index des 2000 dernières, se rattachent au passage par cette signature.
    signatures = banc_auto.lire_etat(banc, lire_json).get("signatures") or {}
    camp_sessions: dict[str, set[str]] = {}
    for s in hote.get("sessions") or []:
        if not (isinstance(s, dict) and isinstance(s.get("campagne"), str) and isinstance(s.get("id"), str)
                and banc_auto.RE_SESSION.fullmatch(s["id"])):
            continue
        cles = camp_sessions.setdefault(s["campagne"], set())
        cles.add(s["id"])
        cmds = [x for x in (s.get("commandes") or []) if isinstance(x, str) and x.strip()]
        if cmds:
            rep = banc_auto.connue(  # v2 puis v1 : les passages enregistrés avant la v2 restent rattachés
                signatures, [{"commande": x[:banc_auto.COMMANDE_MAX]} for x in cmds[:banc_auto.COMMANDES_MAX]])
            if isinstance(rep, str) and banc_auto.RE_SESSION.fullmatch(rep):
                cles.add(rep)
    for c in camps:  # #4574 : passages au banc de la campagne (échantillons et sessions rejouées), chacun une fois
        res = [banc_auto.resume(banc, x, lire_json) for x in c.get("sha256") or []]
        res += [banc_auto.resume(banc, banc_auto.cle_session(i), lire_json)
                for i in sorted(camp_sessions.get(c["id"], set()))[:500]]
        b = banc_auto.agreger(res)
        if b:
            c["banc"] = b
    props = regroupement.propositions(hote, hist)
    for c in camps:  # #4519 : URL proposées, pour rattacher les charges et lister les architectures non collectées
        c["urls"] = props.get(c["id"], [])
    try:  # #4519 : scripts reçus par les leurres, archivés comme les binaires
        idx_scripts = scripts.archiver(_scripts(), hote, lire_json(_scripts() / "index.json", {}, 16 * 1024 * 1024) or {})
        ecrire_json(_scripts() / "index.json", {"t": rfc(maintenant())} | idx_scripts)
    except OSError as e:
        log.warning("scripts non archivés : %s", e)
        idx_scripts = lire_json(_scripts() / "index.json", {}, 16 * 1024 * 1024) or {}
    scamp = scripts.par_campagne(idx_scripts)
    try:  # #4519 : un dossier par campagne (et chargeur), toutes architectures proposées, même une seule
        doss = regroupement.dossiers(ANALYSE / "regroupements", hist, camps, resultats, scamp)
    except OSError as e:
        log.warning("dossiers de regroupement non écrits : %s", e)
        doss = {}
    # #4519 : RAPPORT.md joint à chaque zip (binaire, regroupement), d'après le rapport SOC existant
    par_sha: dict[str, list[dict]] = {}
    for _, d in hist:
        if isinstance(d.get("sha256"), str) and SHA.fullmatch(d["sha256"]):
            par_sha.setdefault(d["sha256"], []).append(d)
    par_id = {f"campagne-{c['id']}": c for c in camps}
    rapports = {sha: archives.rapport_binaire(ANALYSE, sha, resultats.get(sha, {}), par_sha.get(sha, []), camps,
                                              plan, scamp) for sha in resultats}
    rapports |= {n: archives.rapport_dossier(d.pop("corps"), par_id.get(n, {})) for n, d in doss.items()}
    try:  # #4481 : variantes multi-architectures ; un échec ici ne prive pas du suivi des campagnes
        regs = regroupement.construire(ANALYSE / "regroupements", hist, camps, resultats, lire_echantillon, rapports)
    except OSError as e:
        log.warning("regroupements non construits : %s", e)
        regs = {}
    archiver_binaires(rapports, resultats)
    for n, d in doss.items():
        d["zip"] = n in regs
    for c in camps:
        c.pop("urls", None)
        nom = f"campagne-{c['id']}"
        r = regs.get(nom)
        if r:
            c["regroupement"] = {"nom": nom} | r
        if nom in doss:
            c["dossier"] = {"nom": nom} | doss[nom]
    chargeurs = [{"nom": n} | r | ({"dossier": {"nom": n} | doss[n]} if n in doss else {})
                 for n, r in sorted(regs.items()) if n.startswith("chargeur-")]
    chargeurs += [{"nom": n, "dossier": {"nom": n} | d} for n, d in sorted(doss.items())
                  if n.startswith("chargeur-") and n not in regs]
    ecrire_json(ANALYSE / "campagnes.json", {"t": rfc(maintenant()), "campagnes": camps,
                                              "regroupements_chargeur": chargeurs[:200]})


def archiver_binaires(rapports: dict[str, str], resultats: dict[str, dict]) -> None:
    """#4519 : <ARCHIVES>/<sha256>.zip = l'échantillon (relu, empreinte vérifiée, jamais extrait) + RAPPORT.md,
    regénéré quand le rapport change. Le zip du collecteur reste la référence de la chaîne de preuve, intact."""
    dossier = _archives()
    dossier.mkdir(mode=0o750, exist_ok=True)
    for sha in resultats:
        if sha not in rapports:
            continue
        try:
            archives.ecrire(dossier, sha, lambda s=sha: [(s, lire_echantillon(s))], rapports[sha])
        except (OSError, zipae.ZipInvalide) as e:
            log.warning("archive de %s non écrite : %s", sha[:12], e)


def traiter_demandes(conf: dict, cab: str | None) -> None:
    """Demandes de partage déposées par l'API (administrateur, double confirmation). Réglage RELU ici : couper
    partage_echantillons annule toute demande en attente."""
    dossier = ETAT / "demandes"
    if not dossier.is_dir():
        return
    for p in sorted(dossier.glob("*.json")):
        sha = p.stem
        d = lire_json(p, {}, 4096) or {}
        if not SHA.fullmatch(sha) or d.get("sha256") != sha:
            p.unlink(missing_ok=True)
            continue
        if not conf["partage_echantillons"] or cab is None:
            try:
                auditer("sas_partage_refuse", sha256=sha, utilisateur=d.get("utilisateur"),
                        raison="reglage coupe" if not conf["partage_echantillons"] else "cle abuse.ch absente")
            except OSError:
                continue  # demande gardée : retraitée quand l'audit sera possible
            p.unlink(missing_ok=True)
            continue
        p.unlink(missing_ok=True)
        try:
            clair = lire_echantillon(sha)
        except (OSError, zipae.ZipInvalide) as e:
            try:
                auditer("sas_partage_refuse", sha256=sha, utilisateur=d.get("utilisateur"), raison=str(e)[:80])
            except OSError:
                pass  # déjà journalisé par auditer ; la demande est retirée (échantillon illisible)
            continue
        try:
            auditer("sas_partage_envoi", sha256=sha, utilisateur=d.get("utilisateur"), destination="malwarebazaar")
        except OSError:
            continue  # pas d'envoi non audité
        res = reputation.partager_malwarebazaar(sha, clair, cab)
        try:
            auditer("sas_partage_resultat", sha256=sha, etat=res["etat"], statut=res.get("statut"))
        except OSError:
            log.warning("résultat du partage de %s non audité", sha[:12])
        chemin = ANALYSE / f"{sha}.json"
        r = lire_json(chemin, {}) or {}
        r["partage"] = res | {"t": rfc(maintenant()), "destination": "malwarebazaar"}
        ecrire_json(chemin, r)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    os.umask(0o027)
    return passage()
