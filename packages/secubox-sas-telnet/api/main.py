# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SecuBox-Deb :: sas telnet — API de LECTURE (#4398), socket /run/secubox/sas-telnet.sock.

  GET /health                      vivacité (publique)
  GET /status                      état, compteurs, preuve d'isolement — SANS aucune adresse (require_lecture)
  GET /modules                     catalogue des modules du leurre et leur état (require_lecture)
  POST /protection                 geste : {"actif": bool} = mode actif | observation (#4681, require_jwt)
  POST /module/<nom>               geste : {"actif": bool} pour un module du catalogue (require_jwt)
  GET /arriere-plans               simulé actif ; réel et hybride VERROUILLÉS (require_lecture)
  GET /sessions                    résumé des sessions, adresses comprises (require_jwt)
  GET /sessions/{id}               événements d'une session, pour le rejeu (require_jwt)
  GET /campagnes, /indicateurs     scripts regroupés, indicateurs PROPOSÉS (require_jwt)
  GET /decors                      répartition des sessions et échantillons par décor servi (require_jwt, #4459)
  GET /signatures                  signatures comportementales, /24 et AS distincts (require_jwt, #4457)
  GET /remontee/...                LECTURE par la box d'analyse (compte de service sas-lecture, #4489) : sessions,
                                   journal d'une session, fiches et zip d'une charge de CE site

Multi-sites (#4489) : chaque session et chaque charge porte `site` (CE site, ou le site remonté sous
/data/secubox/sas/sites/<site>/ par sbx-sas-remontee).

AUCUNE route d'action : le mode et la redirection se changent par secubox-sas-telnetctl (root), sur décision du
propriétaire. Tout ce qui vient des captures est HOSTILE : servi en JSON, jamais interprété ; le rendu échappe.
"""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

from secubox_core.auth import require_jwt, require_lecture
from secubox_core.compte_service import garde_compte_service

from . import remontee

#: #4489 : la box d'analyse (clé privée sur elle seule) lit les captures de CE site par le maillage.
require_sas_lecture = garde_compte_service("sas-lecture")

app = FastAPI(title="SecuBox sas telnet", version="0.3.0")

ETAT = Path("/run/secubox-sas-telnet/etat.json")
HOTE = Path("/var/lib/secubox-sas-telnet/hote")
PREUVE = Path("/var/lib/secubox-sas-telnet/preuve.json")
SESSIONS = Path("/var/lib/secubox-sas-telnet/capture/sessions")
MAX_FICHIER = 512 * 1024
ECHANTILLONS = Path("/data/secubox/sas/echantillons")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ID_SESSION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
SITES = remontee.SITES


def _site_local() -> str:
    return remontee.site_local()


def _sites() -> list[Path]:
    return remontee.dossiers_sites(SITES)


def _site_json(site: Path, nom: str) -> dict:
    v = _json(site / nom, {}, 16 * 1024 * 1024)
    return v if isinstance(v, dict) else {}


def _json(chemin: Path, defaut, maxi: int = 32 * 1024 * 1024):
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return defaut
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return defaut
        b = f.read(maxi + 1)
    if len(b) > maxi:
        return defaut
    try:
        return json.loads(b)
    except ValueError:
        return defaut


def _rapport() -> dict:
    r = _json(HOTE / "analyse.json", {})
    return r if isinstance(r, dict) else {}


@app.get("/health")
async def health():
    return {"status": "ok", "module": "sas-telnet"}


@app.get("/status", dependencies=[Depends(require_lecture)])
def status():
    etat = _json(ETAT, {}, 64 * 1024)
    res = _json(HOTE / "resume.json", {}, 256 * 1024)
    preuve = _json(PREUVE, None, 64 * 1024)
    if not isinstance(preuve, dict):
        preuve = None
    familles = res.get("familles_24h") if isinstance(res.get("familles_24h"), dict) else {}
    return {
        "mode": etat.get("mode"),
        "redirection_demandee": bool(etat.get("redirection_demandee")),
        "redirection_active": bool(etat.get("redirection_active")),
        "sonde_ok": bool(etat.get("sonde_ok")),
        # #4509 : faux SSH (port 22 du WAN, sources publiques), interrupteur redirection_ssh du TOML.
        "redirection_ssh_demandee": bool(etat.get("redirection_ssh_demandee")),
        "redirection_ssh_active": bool(etat.get("redirection_ssh_active")),
        "sonde_ssh_ok": bool(etat.get("sonde_ssh_ok")),
        "sorties_bloquees": etat.get("sorties_bloquees"),
        # Mesuré : fuites relevées par la dernière preuve d'isolement (root de l'hôte dans l'espace réseau du sas).
        "sorties_reelles": preuve.get("fuites") if preuve else None,
        "ports": [p for p in (etat.get("ports") or []) if isinstance(p, int)][:8],
        "maj": etat.get("t"),
        "erreur": etat.get("erreur") or None,
        "sessions_24h": int(res.get("sessions_24h") or 0),
        "connexions_acceptees_24h": int(res.get("connexions_acceptees_24h") or 0),
        "campagnes": int(res.get("campagnes") or 0),
        "signatures": int(res.get("signatures") or 0),
        "indicateurs_proposes": int(res.get("indicateurs_proposes") or 0),
        "familles_24h": {str(k): int(v) for k, v in familles.items() if isinstance(v, int)},
        "preuve_isolement": preuve,
        "collecte": _etat_collecte(),
        "remontee": _etat_remontee(),
    }


def _etat_remontee() -> dict:
    """#4489 : nom de CE site et dernier tirage de chaque site remonté (sans adresse de robot)."""
    sites = []
    for d in _sites():
        e = _site_json(d, "etat.json")
        sites.append({"site": d.name, "maj": e.get("t"), "ok": bool(e.get("ok")), "erreur": e.get("erreur") or None,
                      "sessions": int(e.get("sessions") or 0), "echantillons": int(e.get("echantillons") or 0)})
    return {"site": _site_local(), "sites": sites}


def _etat_collecte() -> dict:
    """État du dernier passage du collecteur (#4428) : sans les cibles des sondes au-delà de leur résultat."""
    e = _json(ECHANTILLONS / "collecte.json", {}, 64 * 1024)
    sondes = e.get("sondes") if isinstance(e.get("sondes"), list) else []
    bloquees = sum(1 for s in sondes if isinstance(s, dict) and s.get("bloquee") is True)
    return {
        "demandee": bool(e.get("demandee")),
        "active": bool(e.get("active")),
        "raison": e.get("raison") or None,
        "maj": e.get("t"),
        "sondes": len(sondes),
        "sondes_bloquees": bloquees,
    }


def _index_collecte() -> dict:
    ix = _json(ECHANTILLONS / "index.json", {}, 16 * 1024 * 1024)
    return ix if isinstance(ix, dict) else {}


@app.get("/arriere-plans", dependencies=[Depends(require_lecture)])
def arriere_plans():
    raison = "hors POC : exécute du vrai code ; décision explicite du propriétaire et relecture de sécurité requises"
    return {"arriere_plans": [
        {"id": "simule", "actif": True, "verrouille": False},
        {"id": "reel", "actif": False, "verrouille": True, "raison": raison},
        {"id": "hybride", "actif": False, "verrouille": True, "raison": raison},
    ]}


@app.get("/sessions", dependencies=[Depends(require_jwt)])
def sessions(limite: int = 200):
    limite = max(1, min(limite, 2000))
    out = []
    url_sha = _index_collecte().get("url_sha") or {}
    if not isinstance(url_sha, dict):
        url_sha = {}
    asn, pays = _lecteur_asn(), _lecteur_pays()
    lots = [(_site_local(), _rapport().get("sessions") or [], url_sha)]
    for d in _sites():
        r = _site_json(d, "sessions.json")
        us = r.get("url_sha") if isinstance(r.get("url_sha"), dict) else {}
        lots.append((d.name, r.get("sessions") or [], us))
    try:
        for site, liste, us in lots:
            for s in (liste if isinstance(liste, list) else [])[:limite]:
                if not isinstance(s, dict):
                    continue
                s = dict(s)
                s["site"] = site
                s["commandes"] = len(s.get("commandes") or [])
                s["echantillons"] = sorted({us[i.get("valeur")] for i in (s.get("ioc") or [])
                                            if isinstance(i, dict) and i.get("valeur") in us})
                s.update(_geo(asn, pays, s.get("src")))  # #4473 : AS et pays par session, bases locales seulement
                out.append(s)
    finally:
        for lec in (asn, pays):
            if lec is not None:
                lec.close()
    if len(lots) > 1:  # plusieurs sites : la plus récente d'abord, toutes origines confondues
        out.sort(key=lambda x: str(x.get("debut") or ""), reverse=True)
        out = out[:limite]
    return {"total": len(out), "sessions": out}


@app.get("/sessions/{ident}", dependencies=[Depends(require_jwt)])
def session(ident: str):
    if not ID_SESSION.fullmatch(ident):
        raise HTTPException(status_code=400, detail="identifiant invalide")
    evenements, site = _evenements(ident)
    if evenements is None:
        raise HTTPException(status_code=404, detail="session inconnue")
    if site is None:
        resume = next((s for s in _rapport().get("sessions") or [] if isinstance(s, dict) and s.get("id") == ident), None)
    else:
        resume = next((s for s in _site_json(SITES / site, "sessions.json").get("sessions") or []
                       if isinstance(s, dict) and s.get("id") == ident), None)
    return {"id": ident, "site": site or _site_local(), "resume": resume, "evenements": evenements}


def _lire_evenements(chemin: Path) -> list | None:
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    evenements = []
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        for ligne in f.read(MAX_FICHIER).splitlines()[:5000]:
            try:
                e = json.loads(ligne)
            except ValueError:
                continue
            if isinstance(e, dict):
                evenements.append(e)
    return evenements


def _evenements(ident: str) -> tuple[list | None, str | None]:
    """Événements d'une session : CE site d'abord (site None), puis chaque site remonté (#4489)."""
    ev = _lire_evenements(SESSIONS / f"{ident}.jsonl")
    if ev is not None:
        return ev, None
    for d in _sites():
        ev = _lire_evenements(d / "sessions" / f"{ident}.jsonl")
        if ev is not None:
            return ev, d.name
    return None, None


ASN_MMDB = Path("/var/lib/GeoIP/GeoLite2-ASN.mmdb")


def _lecteur_asn():
    """Lecteur ASN local (GeoLite2) s'il existe ; sinon None : le nombre d'AS est alors rendu nul, jamais estimé."""
    try:
        import maxminddb  # noqa: PLC0415 — dépendance facultative (Recommends)
        return maxminddb.open_database(str(ASN_MMDB))
    except Exception:  # noqa: BLE001 — base absente ou illisible : pas d'AS
        return None


PAYS_MMDB = Path("/var/lib/GeoIP/GeoLite2-Country.mmdb")


def _lecteur_pays():
    try:
        import maxminddb  # noqa: PLC0415 — dépendance facultative (Recommends)
        return maxminddb.open_database(str(PAYS_MMDB))
    except Exception:  # noqa: BLE001 — base absente ou illisible : pas de pays
        return None


def _geo(asn, pays, src) -> dict:
    """{asn, as_nom, pays} d'une source, None quand la base locale manque ou ne sait pas : jamais estimé."""
    out = {"asn": None, "as_nom": None, "pays": None}
    if not isinstance(src, str):
        return out
    try:
        a = asn.get(src) if asn is not None else None
        c = pays.get(src) if pays is not None else None
    except ValueError:
        return out
    if isinstance(a, dict) and isinstance(a.get("autonomous_system_number"), int):
        out["asn"] = a["autonomous_system_number"]
        out["as_nom"] = str(a.get("autonomous_system_organization") or "")[:60] or None
    iso = ((c or {}).get("country") or {}).get("iso_code") if isinstance(c, dict) else None
    if isinstance(iso, str) and len(iso) == 2 and iso.isalpha():
        out["pays"] = iso.upper()
    return out


@app.get("/signatures", dependencies=[Depends(require_jwt)])
def signatures(limite: int = 200):
    limite = max(1, min(limite, 1000))
    sigs = [dict(s) for s in (_rapport().get("signatures") or []) if isinstance(s, dict)][:limite]
    lecteur = _lecteur_asn()
    try:
        for s in sigs:
            srcs = [a for a in (s.get("sources") or []) if isinstance(a, str)]
            s["sources"] = len(srcs)
            if lecteur is None:
                s["as"] = None
                continue
            asn = set()
            for a in srcs:
                try:
                    v = lecteur.get(a)
                except ValueError:
                    continue
                if isinstance(v, dict) and v.get("autonomous_system_number"):
                    asn.add(int(v["autonomous_system_number"]))
            s["as"] = len(asn)
    finally:
        if lecteur is not None:
            lecteur.close()
    return {"observation": True, "signatures": sigs}


@app.get("/campagnes", dependencies=[Depends(require_jwt)])
def campagnes():
    return {"campagnes": _rapport().get("campagnes") or []}


@app.get("/indicateurs", dependencies=[Depends(require_jwt)])
def indicateurs():
    return {"observation": True, "indicateurs": _rapport().get("indicateurs") or []}


@app.get("/echantillons", dependencies=[Depends(require_jwt)])
def echantillons(limite: int = 200):
    """Charges collectées (#4428), par empreinte, la plus récente d'abord. Aucun contenu, seulement les fiches.
    #4489 : celles des sites remontés aussi, marquées `site` ; une charge vue ici et ailleurs garde la fiche locale et
    liste tous ses sites dans `sites`."""
    limite = max(1, min(limite, 2000))
    local = _site_local()
    par_sha: dict = {}
    for e in _fiches_locales(limite):
        par_sha[e["sha256"]] = dict(e, site=local, sites=[local])
    for d in _sites():
        fiches = _site_json(d, "echantillons.json").get("echantillons") or {}
        for sha, e in (fiches.items() if isinstance(fiches, dict) else []):
            if not (isinstance(e, dict) and SHA256.fullmatch(str(sha)) and e.get("sha256") == sha):
                continue
            if sha in par_sha:
                par_sha[sha]["sites"].append(d.name)
            else:
                par_sha[sha] = dict(e, site=d.name, sites=[d.name])
    fiches = sorted(par_sha.values(), key=lambda e: str(e.get("derniere") or ""), reverse=True)[:limite]
    return {"reels": sum(1 for e in fiches if not e.get("test")), "mot_de_passe_zip": "infected", "echantillons": fiches,
            "dernier_echec": _dernier_echec()}


def _fiches_locales(limite: int) -> list:
    ix = _index_collecte().get("echantillons") or {}
    fiches = [e for e in ix.values() if isinstance(e, dict) and SHA256.fullmatch(str(e.get("sha256") or ""))]
    fiches.sort(key=lambda e: str(e.get("derniere") or ""), reverse=True)
    origines = _origines()
    essais = _sessions_test()
    decors = _decors_sessions()
    fiches = [dict(e) for e in fiches[:limite]]
    for e in fiches:
        o = origines.get(e["sha256"], [])
        e["origines"] = [dict(x, decor=decors.get(x["session"]), arch_demandee=_arch_demandee(x["url"], decors.get(x["session"])))
                         for x in o[:16]]
        # Essai de l'administrateur : marqué, exclu des compteurs (et jamais proposé en indicateur).
        e["test"] = bool(o) and all(x["session"] in essais for x in o)
    return fiches


# Suffixes d'architecture usuels des charges (x.mips, bins.arm7…) ; sinon l'architecture est celle du décor servi.
ARCH_SUFFIXES = {"mips", "mpsl", "mipsel", "arm", "arm4", "arm5", "arm6", "arm7", "arm64", "aarch64", "x86", "x86_64", "i686",
                 "i586", "i486", "x64", "ppc", "ppc440", "sh4", "m68k", "spc", "sparc", "arc"}


def _arch_demandee(url: str, decor) -> str | None:
    """Architecture demandée par le robot : suffixe du nom de fichier s'il est connu, sinon le décor servi."""
    nom = str(url).rsplit("/", 1)[-1].split("?", 1)[0].lower()
    suffixe = nom.rsplit(".", 1)[-1] if "." in nom else ""
    if suffixe in ARCH_SUFFIXES:
        return suffixe
    return decor if isinstance(decor, str) else None


def _decors_sessions() -> dict:
    """identifiant de session → décor servi (sessions d'essai comprises, la vue les marque à part)."""
    out = {}
    for x in _rapport().get("sessions") or []:
        if isinstance(x, dict) and isinstance(x.get("id"), str) and isinstance(x.get("decor"), str):
            out[x["id"]] = x["decor"][:16]
    return out


@app.get("/decors", dependencies=[Depends(require_jwt)])
def decors():
    """Répartition par décor servi : sessions réelles, sessions acceptées, échantillons réels (#4459)."""
    rep: dict = {}
    def ligne(d):
        return rep.setdefault(str(d or "?")[:16], {"sessions": 0, "acceptees": 0, "echantillons": 0})
    decs = {}
    for x in _rapport().get("sessions") or []:
        if not isinstance(x, dict) or x.get("test") is True:
            continue
        decs[x.get("id")] = x.get("decor")
        l = ligne(x.get("decor"))
        l["sessions"] += 1
        l["acceptees"] += 1 if x.get("accepte") else 0
    for sha, o in _origines().items():
        reels = [y for y in o if y.get("session") in decs]
        if reels:
            ligne(decs[reels[0]["session"]])["echantillons"] += 1
    return {"decors": [dict(decor=k, **v) for k, v in sorted(rep.items(), key=lambda kv: -kv[1]["sessions"])]}


def _origines() -> dict:
    """sha256 → [{url, session}] d'après l'historique (2 Mo de fin au plus)."""
    out: dict = {}
    try:
        fd = os.open(ECHANTILLONS / "historique.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return out
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return out
        f.seek(max(0, st.st_size - 2 * 1024 * 1024))
        lignes = f.read().splitlines()
    for ligne in lignes:
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        sha = e.get("sha256") if isinstance(e, dict) else None
        if not (isinstance(sha, str) and SHA256.fullmatch(sha)):
            continue
        o = {"url": str(e.get("url") or "")[:512], "session": str(e.get("session") or "")[:64]}
        if o not in out.setdefault(sha, []):
            out[sha].append(o)
    return out


def _sessions_test() -> set:
    """Sessions d'essai (source non publique, marquées par l'hôte) et essais de l'administrateur."""
    t = {"essai-administrateur"}
    for x in _rapport().get("sessions") or []:
        if isinstance(x, dict) and x.get("test") is True and isinstance(x.get("id"), str):
            t.add(x["id"])
    return t


def _dernier_echec() -> dict | None:
    """Dernière tentative non aboutie de l'historique (« active mais rien ne vient » doit se voir)."""
    try:
        fd = os.open(ECHANTILLONS / "historique.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None
        f.seek(max(0, st.st_size - 64 * 1024))
        lignes = f.read().splitlines()
    essais = _sessions_test()
    for ligne in reversed(lignes):
        try:
            e = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("session") in essais:
            continue  # session de l'hôte ou d'essai : jamais « dernier échec » (#4453)
        if isinstance(e, dict) and e.get("resultat") != "collectee":
            return {"t": str(e.get("t") or "")[:32], "url": str(e.get("url") or "")[:512], "resultat": str(e.get("resultat") or "")[:300]}
        if isinstance(e, dict):
            return None
    return None


@app.get("/echantillons/{sha}.zip", dependencies=[Depends(require_jwt)])
def echantillon_zip(sha: str):
    """Zip AES-256 (mot de passe « infected ») : fichier malveillant, jamais servi par nginx, téléchargement d'administrateur."""
    if not SHA256.fullmatch(sha):
        raise HTTPException(status_code=400, detail="empreinte invalide")
    return _servir_zip(sha, [ECHANTILLONS] + [d / "echantillons" for d in _sites()])


def _servir_zip(sha: str, dossiers: list):
    fd = None
    for dossier in dossiers:
        try:
            fd = os.open(dossier / f"{sha}.zip", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            break
        except OSError:
            continue
    if fd is None:
        raise HTTPException(status_code=404, detail="échantillon inconnu")
    f = os.fdopen(fd, "rb")
    st = os.fstat(f.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_size > 64 * 1024 * 1024:
        f.close()
        raise HTTPException(status_code=404, detail="échantillon inconnu")

    def lire():
        with f:
            while bloc := f.read(256 * 1024):
                yield bloc

    return StreamingResponse(lire(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{sha}.zip"',
        "Content-Length": str(st.st_size),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "X-Avertissement": "fichier malveillant, zip chiffre (mot de passe infected)",
    })


# --- Remontée vers la box d'analyse (#4489) --------------------------------------------------------------------------
# LECTURE SEULE, compte de service `sas-lecture` (Ed25519, GET + chemin exact, ≤ 60 s, jti unique, audience = CE site) ;
# publiées sur l'écouteur maillé :8799 (10.10.0.0/24) par nginx/sas-telnet-maillage.conf. Seules les captures de CE
# site sortent (jamais celles qu'il aurait lui-même tirées d'ailleurs). Aucun paramètre de requête : le jeton ne lie
# que le chemin.

@app.get("/remontee/sessions", dependencies=[Depends(require_sas_lecture)])
def remontee_sessions():
    r = _rapport()
    us = _index_collecte().get("url_sha")
    return {"site": _site_local(), "sessions": [x for x in (r.get("sessions") or []) if isinstance(x, dict)][:5000],
            "url_sha": us if isinstance(us, dict) else {},
            "signatures": [x for x in (r.get("signatures") or []) if isinstance(x, dict)][:1000],
            "campagnes": [x for x in (r.get("campagnes") or []) if isinstance(x, dict)][:1000]}


@app.get("/remontee/session/{ident}", dependencies=[Depends(require_sas_lecture)])
def remontee_session(ident: str):
    if not ID_SESSION.fullmatch(ident):
        raise HTTPException(status_code=400, detail="identifiant invalide")
    ev = _lire_evenements(SESSIONS / f"{ident}.jsonl")
    if ev is None:
        raise HTTPException(status_code=404, detail="session inconnue")
    return {"id": ident, "site": _site_local(), "evenements": ev}


@app.get("/remontee/echantillons", dependencies=[Depends(require_sas_lecture)])
def remontee_echantillons():
    return {"site": _site_local(), "echantillons": {e["sha256"]: e for e in _fiches_locales(2000)}}


@app.get("/remontee/echantillon/{sha}", dependencies=[Depends(require_sas_lecture)])
def remontee_echantillon(sha: str):
    if not SHA256.fullmatch(sha):
        raise HTTPException(status_code=400, detail="empreinte invalide")
    return _servir_zip(sha, [ECHANTILLONS])


# --- Gestes de la webui (#4399, décision du propriétaire du 06/12) -------------------------------------------------
# L'API ne touche ni nft ni la configuration : elle dépose une demande que root applique (secubox-sas-telnetctl geste,
# unité déclenchée par chemin), qui refuse toute activation sans preuve d'isolement et écrit audit.log.
GESTES = Path("/run/secubox-sas-telnet-geste")
RESULTATS = Path("/run/secubox-sas-telnet-geste-r")
ACTEUR = re.compile(r"[^A-Za-z0-9._@-]")


def preuve_ok(p: dict | None) -> bool:
    import calendar
    import time
    try:
        t = calendar.timegm(time.strptime(p["t"], "%Y-%m-%dT%H:%M:%SZ"))
        return p.get("prouve") is True and p.get("fuites") == 0 and int(p.get("essais", 0)) >= 6 and time.time() - t < 7200
    except Exception:
        return False


async def _geste(request: Request, cle: str, utilisateur, preuve_requise: bool = True) -> dict:
    import asyncio
    import secrets
    import tempfile
    if request.headers.get("x-sbx-geste") != "1":
        raise HTTPException(status_code=403, detail="geste requis (X-SBX-Geste: 1)")
    try:
        corps = await request.json()
    except ValueError:
        corps = None
    if not isinstance(corps, dict) or not isinstance(corps.get("actif"), bool):
        raise HTTPException(status_code=422, detail="corps attendu : {\"actif\": true|false}")
    actif = corps["actif"]
    if actif and preuve_requise and not preuve_ok(_json(PREUVE, None, 64 * 1024)):
        raise HTTPException(status_code=409, detail="isolement non prouvé : activation refusée")
    sub = utilisateur.get("sub") if isinstance(utilisateur, dict) else None
    acteur = (ACTEUR.sub("", str(sub or "admin")) or "admin")[:64]
    ident = secrets.token_hex(16)

    def deposer():
        fd, tmp = tempfile.mkstemp(dir=GESTES, prefix=".d.")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"id": ident, "cle": cle, "valeur": "on" if actif else "off", "acteur": acteur}, f)
            os.replace(tmp, GESTES / "demande.json")
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    await asyncio.to_thread(deposer)
    resultat = RESULTATS / f"resultat-{ident}.json"
    for _ in range(100):
        await asyncio.sleep(0.1)
        r = await asyncio.to_thread(_json, resultat, None, 64 * 1024)
        if isinstance(r, dict):
            if not r.get("ok"):
                raise HTTPException(status_code=409, detail="refusé : " + str(r.get("motif") or "")[:300])
            return {"cle": cle, "actif": actif, "applique": True}
    raise HTTPException(status_code=504, detail="geste non appliqué dans les 10 s")


# --- Catalogue des modules du leurre (#4525) ----------------------------------------------------------------------
# Boîte à outils extensible : un module = un service imité dans le sas, un geste root (clé de _bascule du ctl), ses
# champs dans etat.json. Ajouter un leurre (bases de données, RDP…) = une entrée ici + sa clé dans le ctl ; la vue
# Captures rend chaque entrée sans autre changement.
MODULES_LEURRE = {
    "telnet": {"libelle": "Telnet (BusyBox simulé)", "ports": [23], "geste": "redirection",
               "demande": "redirection_demandee", "active": "redirection_active", "sonde": "sonde_ok", "issue": 4396},
    "ssh": {"libelle": "SSH (faux sshd)", "ports": [22], "geste": "ssh",
            "demande": "redirection_ssh_demandee", "active": "redirection_ssh_active", "sonde": "sonde_ssh_ok",
            "issue": 4509,
            "avertissement": "Le port 22 public part au leurre : l'administration SSH depuis une IPv4 publique y "
                             "arrive aussi (LAN et maillage intouchés). Vérifier le transfert du 22 par la Freebox."},
}


@app.get("/modules", dependencies=[Depends(require_lecture)])
def modules():
    etat = _json(ETAT, {}, 64 * 1024)
    return {"modules": [
        {"nom": nom, "libelle": m["libelle"], "ports": m["ports"], "issue": m["issue"],
         "avertissement": m.get("avertissement"),
         "demande": bool(etat.get(m["demande"])), "active": bool(etat.get(m["active"])),
         "sonde_ok": bool(etat.get(m["sonde"]))}
        for nom, m in MODULES_LEURRE.items()]}


@app.post("/module/{nom}")
async def module_geste(nom: str, request: Request, utilisateur=Depends(require_jwt)):
    m = MODULES_LEURRE.get(nom)
    if m is None:
        raise HTTPException(status_code=404, detail="module inconnu")
    return await _geste(request, m["geste"], utilisateur)


@app.post("/redirection")
async def redirection(request: Request, utilisateur=Depends(require_jwt)):
    return await _geste(request, "redirection", utilisateur)


@app.post("/banzai")
async def banzai(request: Request, utilisateur=Depends(require_jwt)):
    """Banzaï (#4428) : plusieurs ports telnet, identifiants courants au premier essai, pas de ban de fin de session."""
    return await _geste(request, "banzai", utilisateur)


@app.post("/protection")
async def protection(request: Request, utilisateur=Depends(require_jwt)):
    """Protection (#4681) : actif (ban de fin de session) ou observation. N'ouvre rien : pas de preuve d'isolement."""
    return await _geste(request, "protection", utilisateur, preuve_requise=False)


@app.post("/collecte")
async def collecte_geste(request: Request, utilisateur=Depends(require_jwt)):
    return await _geste(request, "collecte", utilisateur)
