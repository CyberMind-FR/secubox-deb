# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""File d'attente du banc (#4574) : modèle TIRÉ, le banc (gk6) initie tout, la box d'analyse (gk2) n'écrit jamais ici.

Un tour (`secubox-sas-banc-file.service`, minuterie 5 min ou demande de l'API locale) :
1. renvoie les rapports encore non acceptés par la box d'analyse ;
2. `GET /banc/file` → éléments en attente {type: echantillon|session, id} (analyseur automatique : chaque attaque
   capturée est mise en file par la box d'analyse) ; prend le PREMIER non refusé localement ;
3. échantillon : `GET /banc/echantillon/<sha256>.zip` (zip AES « infected ») ; déchiffré EN MÉMOIRE, empreinte
   revérifiée, écrit 0400 dans `entrants/` le temps du passage (jamais exécuté sur l'hôte : sbx-banc-passer le lit
   en octets) ;
   session : `GET /banc/session/<id>` (commandes seules) + `GET /banc/catalogue` ; les charges déjà collectées dont
   le NOM paraît dans les commandes (20 au plus) sont tirées, déchiffrées, empreinte revérifiée, posées dans un
   catalogue temporaire remis au chargeur rejoué ;
4. passage (`passage.passer`, verrou de l'orchestrateur : un seul passage à la fois, manuel ou tiré) ;
5. `rapport.ecrire` puis `POST /banc/rapport` : l'événement seul (≤ 16 Kio) + le résumé de décomptes ; le zip complet
   reste sur le banc.

Transport : écouteur maillé :8799 de la box d'analyse (10.10.0.0/24), compte de service Ed25519 `sas-banc` (méthode +
chemin exact, trois routes fermées, jeton à usage unique), clé privée par LoadCredential — comme la remontée #4489.

Configuration /etc/secubox/sas-banc.toml (aucun secret) :
    [analyse]
    nom = "gk2"              # nom court de la box d'analyse (audience du jeton)
    adresse = "10.10.0.1"    # son adresse sur le maillage
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import stat
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from . import sursis as su
from . import rapport, zipae
from .clone import Chemins, ErreurBanc

log = logging.getLogger("sas-banc-file")

CONF = Path(os.environ.get("SBX_SAS_BANC_CONF", "/etc/secubox/sas-banc.toml"))
COMPTE = "sas-banc"
PORT_MAILLAGE = 8799
MAILLAGE = ipaddress.ip_network("10.10.0.0/24")
NOM = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SESSION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
NOM_CHARGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SESSION_MAX = 8 << 20
CATALOGUE_TIRE_MAX = 20
LISTE_MAX = 256 * 1024
ZIP_MAX = zipae.ZIP_MAX
FILE_MAX = 1000
REFUSES_MAX = 5000
DELAI_S = 60


class Refus(Exception):
    pass


def lire_conf(chemin: Path = CONF) -> dict | None:
    try:
        a = tomllib.loads(chemin.read_text(encoding="utf-8")).get("analyse")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(a, dict) or not isinstance(a.get("nom"), str) or not NOM.fullmatch(a["nom"]):
        return None
    try:
        ip = ipaddress.ip_address(str(a.get("adresse")))
    except ValueError:
        return None
    return {"nom": a["nom"], "adresse": str(ip)} if ip in MAILLAGE else None


def site_local() -> str:
    try:
        nom = (socket.gethostname() or "").split(".")[0].strip().lower()
    except OSError:
        nom = ""
    return nom if NOM.fullmatch(nom) else "banc"


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 — la box d'analyse ne renvoie jamais ailleurs
        return None


_OUVREUR = urllib.request.build_opener(_SansRedirection, urllib.request.ProxyHandler({}))


class Transport:
    """Requêtes signées vers la box d'analyse ; `ouvrir` remplaçable (tests, aucun réseau)."""

    def __init__(self, analyse: dict, cle: bytes, ouvrir=None):
        self.a, self.cle, self.ouvrir = analyse, cle, ouvrir or _OUVREUR.open

    def _req(self, methode: str, chemin: str, corps: bytes, maxi: int) -> bytes:
        from secubox_core.compte_service import frapper_jeton  # noqa: PLC0415
        jeton = frapper_jeton(self.cle, COMPTE, aud=self.a["nom"], corps=corps, maintenant=time.time(),
                              methode=methode, chemin=chemin)
        url = f"http://{self.a['adresse']}:{PORT_MAILLAGE}/api/v1/sas-analyse{chemin}"
        h = {"Authorization": f"Bearer {jeton}", "User-Agent": "secubox-sas-banc"}
        if methode == "POST":
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=corps if methode == "POST" else None, headers=h, method=methode)
        try:
            with self.ouvrir(req, timeout=DELAI_S) as r:
                b = r.read(maxi + 1)
        except urllib.error.HTTPError as e:
            raise Refus(f"{chemin} : HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise Refus(f"{chemin} : {e}") from None
        if len(b) > maxi:
            raise Refus(f"{chemin} : réponse au-delà de {maxi} octets")
        return b

    def _json(self, chemin: str, maxi: int):
        try:
            return json.loads(self._req("GET", chemin, b"", maxi))
        except ValueError:
            raise Refus(f"{chemin} : réponse non JSON") from None

    def file(self) -> list[tuple[str, str]]:
        """[(type, id)] : (« echantillon », sha256) ou (« session », identifiant) ; tout autre élément est ignoré."""
        v = self._json("/banc/file", LISTE_MAX)
        f = v.get("file") if isinstance(v, dict) else None
        out = []
        for x in (f if isinstance(f, list) else [])[:FILE_MAX]:
            if isinstance(x, str) and SHA256.fullmatch(x):          # ancienne forme : empreinte nue
                out.append(("echantillon", x))
            elif isinstance(x, dict) and isinstance(x.get("id"), str):
                if x.get("type") == "echantillon" and SHA256.fullmatch(x["id"]):
                    out.append(("echantillon", x["id"]))
                elif x.get("type") == "session" and SESSION.fullmatch(x["id"]):
                    out.append(("session", x["id"]))
        return out

    def echantillon(self, sha: str) -> bytes:
        return self._req("GET", f"/banc/echantillon/{sha}.zip", b"", ZIP_MAX)

    def session(self, ident: str) -> bytes:
        return self._req("GET", f"/banc/session/{ident}", b"", SESSION_MAX)

    def catalogue(self) -> dict[str, str]:
        v = self._json("/banc/catalogue", LISTE_MAX)
        c = v.get("catalogue") if isinstance(v, dict) else None
        return {n: s for n, s in (c if isinstance(c, dict) else {}).items()
                if isinstance(n, str) and NOM_CHARGE.fullmatch(n) and ".." not in n
                and isinstance(s, str) and SHA256.fullmatch(s)}

    def rapport(self, corps: bytes) -> None:
        """POST du rapport. Compatibilité (#4574, 0.8.0) : une box d'analyse antérieure à sas-analyse 0.1.19 refuse
        `resume.analyse_resume` (422) ; le rapport est alors renvoyé une fois sans lui, jamais perdu."""
        try:
            self._req("POST", "/banc/rapport", corps, 64 * 1024)
        except Refus as e:
            d = json.loads(corps) if "HTTP 422" in str(e) else None
            res = d.get("resume") if isinstance(d, dict) else None
            if not (isinstance(res, dict) and "analyse_resume" in res):
                raise
            del res["analyse_resume"]
            self._req("POST", "/banc/rapport", rapport.h.canonique(d), 64 * 1024)


def _json(p: Path, defaut):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return defaut


def _refuses(c: Chemins) -> dict:
    r = _json(c.passages.parent / "file-refuses.json", {})
    return r if isinstance(r, dict) else {}


CHAINE_LUES_MAX = 12  # sessions candidates lues au plus pour former une chaîne (#4617)
DUREE_CHAINE = 120   # durée d'une chaîne (≤ DUREE_MAX = 240 du passage depuis #4657, inchangée)
ABSENT_S = 1800      # élément en file que la box d'analyse ne sert pas (404) : écarté 30 min, la file avance
ESSAIS_ABSENTS = 5   # éléments absents sautés au plus par tour


class _Absent(Exception):
    """Élément en file mais non servi (HTTP 404) : il ne doit jamais bloquer la file (terrain 09/12, 1 h bloquée)."""


def _absents(c: Chemins, maintenant: float | None = None) -> dict:
    r = _json(c.passages.parent / "file-absents.json", {})
    r = r if isinstance(r, dict) else {}
    m = time.time() if maintenant is None else maintenant
    return {k: v for k, v in r.items() if isinstance(v, (int, float)) and m - v < ABSENT_S}


def _marquer_absent(c: Chemins, cle: str) -> None:
    r = _absents(c)
    r[cle] = time.time()
    r = dict(list(r.items())[-REFUSES_MAX:])
    rapport._ecrire(c.passages.parent / "file-absents.json", json.dumps(r).encode())


def _servi(appel, cle: str):
    """Appel de tirage (échantillon, session) : un 404 devient _Absent, tout autre refus remonte tel quel."""
    try:
        return appel()
    except Refus as e:
        if "HTTP 404" in str(e):
            raise _Absent(cle) from e
        raise


def _refuser(c: Chemins, sha: str, raison: str) -> None:
    r = _refuses(c)
    r[sha] = raison
    r = dict(list(r.items())[-REFUSES_MAX:])
    rapport._ecrire(c.passages.parent / "file-refuses.json", json.dumps(r).encode())


def renvoyer(c: Chemins, t: Transport) -> int:
    """Rapports écrits mais pas encore acceptés par la box d'analyse (marque `envoye` absente)."""
    n = 0
    try:
        dossiers = sorted(p for p in c.passages.iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        return 0
    for d in dossiers:
        if (d / "envoye").exists() or not (d / "rapport.jsonl").exists():
            continue
        r = _json(d / "rapport.json", {})
        ev = _json(d / "rapport.jsonl", None)
        if not isinstance(r, dict) or not isinstance(ev, dict):
            continue
        rj = r.get("rejeu") if isinstance(r.get("rejeu"), dict) else None
        if rj is not None:
            if not SESSION.fullmatch(str(rj.get("session"))):
                continue
            corps = rapport.enveloppe(None, ev, rapport.resume(d), session=rj["session"])
        elif SHA256.fullmatch(str(r.get("sha256"))):
            corps = rapport.enveloppe(r["sha256"], ev, rapport.resume(d))
        else:
            continue
        # 0.35.3 (#4666) : chaque rapport à part. Constat gk6 13/12 : un 404 (session rejouée que gk2 avait vieillie
        # hors de sa file) remontait jusqu'au tour, rien n'était tiré et la file restait bloquée plus d'une heure.
        try:
            t.rapport(corps)
        except Refus as e:
            if str(e).endswith("HTTP 404"):  # refus définitif : abandonné, marqué, audité ; plus jamais renvoyé
                (d / "abandonne").touch()
                (d / "envoye").touch()
                from .passage import audit  # noqa: PLC0415
                audit("banc_refus", d.name if ID_PASSAGE.fullmatch(d.name) else "-", "rapport_404_abandonne")
                log.warning("rapport %s abandonné : %s", d.name, e)
                continue
            log.warning("renvoi des rapports suspendu pour ce tour : %s", e)  # réseau, 5xx : au tour suivant
            break
        (d / "envoye").touch()
        n += 1
    return n


def _ecrire_entrant(c: Chemins, sha: str, clair: bytes) -> Path:
    d = c.passages.parent / "entrants"
    d.mkdir(mode=0o700, exist_ok=True)
    p = d / sha
    p.unlink(missing_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(clair)
    return p


def _ecrire_0400(p: Path, b: bytes) -> None:
    p.unlink(missing_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(b)


def _vider(d: Path) -> None:
    try:
        for p in d.iterdir():
            p.unlink(missing_ok=True)
        d.rmdir()
    except OSError:
        pass


def _chaine(t: Transport, ident: str, brut: bytes, en_file: list[str]) -> tuple[bytes, list[str]]:
    """Sessions en file qui prolongent `ident` (#4617) : leurs JSONL mis bout à bout derrière la première.
    Une candidate illisible ou non servie est simplement ignorée (elle passera seule)."""
    from . import chaine as ch  # noqa: PLC0415
    from . import rejeu as rj  # noqa: PLC0415
    t0 = ch.instant(ident)
    if t0 is None:
        return brut, [ident]
    proches = [i for i in en_file if i != ident and (ch.instant(i) or 0) > t0
               and (ch.instant(i) or 0) - t0 <= ch.FENETRE_S][:CHAINE_LUES_MAX]
    bruts = {ident: brut}

    def commandes_de(i: str):
        if i not in bruts:
            try:
                bruts[i] = t.session(i)
            except Exception as e:  # noqa: BLE001 — 404, refus, réseau : la candidate passera seule
                log.info("session %s non lue pour la chaîne : %s", i[:40], str(e)[:80])
                return None
        try:
            return [x["commande"] for x in rj.lire_bruts(bruts[i])["commandes"]]
        except rj.SessionInvalide:
            return None
    suite = ch.suivantes(ident, proches, commandes_de)
    if not suite:
        return brut, [ident]
    log.info("chaîne de rejeu : %s suivie de %s", ident, ", ".join(suite))
    return b"".join(bruts[i].rstrip(b"\n") + b"\n" for i in [ident, *suite]), [ident, *suite]


def _preparer_session(c: Chemins, t: Transport, ident: str,
                      en_file: list[str] | None = None) -> tuple[Path, Path | None, int, list[str]]:
    """(session écrite dans entrants/, catalogue temporaire ou None, charges posées, chaîne). Lève Refus/SessionInvalide."""
    from . import rejeu as rj  # noqa: PLC0415
    brut = _servi(lambda: t.session(ident), "s-" + ident)
    brut, chaine = _chaine(t, ident, brut, en_file or [])
    d = c.passages.parent / "entrants"
    d.mkdir(mode=0o700, exist_ok=True)
    p = d / f"session-{ident}.jsonl"
    _ecrire_0400(p, brut)
    info = rj.lire_session(p)  # SessionInvalide si aucune commande
    texte = "\n".join(x["commande"] for x in info["commandes"])
    cat, n = _tirer_catalogue(t, d, ident, texte)
    return p, cat, n, chaine


def _est_script(octets: bytes) -> bool:
    """Échantillon script (chargeur shell) : shebang, ou texte sans octet nul."""
    tete = octets[:4096]
    return tete.startswith(b"#!") or (b"\0" not in tete and not tete.startswith(b"\x7fELF"))


def _tirer_catalogue(t: Transport, d: Path, ident: str, texte: str) -> tuple[Path | None, int]:
    """Charges collectées nommées par le texte (commandes rejouées ou script chargeur) → catalogue temporaire."""
    voulus = [(n, s) for n, s in t.catalogue().items() if _nomme(n, texte)][:CATALOGUE_TIRE_MAX]
    if not voulus:
        return None, 0
    d.mkdir(mode=0o700, exist_ok=True)
    cat = d / f"catalogue-{ident}"
    _vider(cat)
    cat.mkdir(mode=0o700)
    n = 0
    for nom, sha in voulus:
        try:
            _, clair = zipae.lire(t.echantillon(sha))
        except (Refus, zipae.ZipInvalide) as e:
            log.info("charge %s du catalogue non tirée : %s", nom, str(e)[:100])
            continue
        if hashlib.sha256(clair).hexdigest() != sha:
            continue
        _ecrire_0400(cat / nom, clair)
        n += 1
    return cat, n


def _nomme(nom: str, texte: str) -> bool:
    """Le nom de charge apparaît comme mot entier (fin d'URL, argument), pas comme sous-chaîne : « i » ne doit pas
    correspondre à chaque commande qui contient la lettre i."""
    return re.search(r"(?<![A-Za-z0-9_.-])" + re.escape(nom) + r"(?![A-Za-z0-9_.-])", texte) is not None


def tour(c: Chemins, t: Transport, site: str, passer=None) -> dict:
    """Un tour de file : renvoi des rapports en attente, puis UN élément au plus (échantillon ou session rejouée).
    Rend un bilan."""
    if passer is None:
        from .passage import passer  # noqa: PLC0415
    c.run.mkdir(parents=True, exist_ok=True)
    rejouer, acteur = _rejeu_demande(c)
    if not rejouer:
        (c.run / "demande-file").unlink(missing_ok=True)
    fd = os.open(c.run / "file.verrou", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"etat": "occupe"}
        # 0.35.0 (#4666) : clone gardé ALLUMÉ en sursis (C2 vivant) : la file attend, rien n'est tiré ni perdu
        # (la demande de rejeu reste déposée). La minuterie des sursis le libère à l'échéance.
        if su.allume(c.run):
            return {"etat": "sursis"}
        if rejouer:  # demande retirée seulement verrou tenu : un banc occupé ne la perd pas
            (c.run / "demande-file").unlink(missing_ok=True)
            return _tour_local(c, site, passer, rejouer, acteur, {"etat": "vide", "renvoyes": 0, "sha256": None})
        bilan = {"etat": "vide", "renvoyes": renvoyer(c, t), "sha256": None}
        refuses = _refuses(c)
        absents = _absents(c)
        sautes: list[str] = []
        file_ = t.file()
        en_file = [i for ty, i in file_ if ty == "session" and "s-" + i not in refuses and "s-" + i not in absents]
        for ty, i in file_:
            cle = i if ty == "echantillon" else "s-" + i
            if cle in refuses or cle in absents:
                continue
            try:
                if ty == "session":
                    return _tour_session(c, t, site, passer, i, dict(bilan, sha256=None, session=i, sautes=sautes),
                                         en_file)
                return _tour_echantillon(c, t, site, passer, i, dict(bilan, sautes=sautes))
            except _Absent:
                _marquer_absent(c, cle)
                sautes.append(cle)
                log.warning("file du banc : %s non servi (404), écarté %d min", cle[:40], ABSENT_S // 60)
                if len(sautes) >= ESSAIS_ABSENTS:
                    break
        return dict(bilan, sautes=sautes) if sautes else bilan
    finally:
        os.close(fd)


ID_PASSAGE = re.compile(r"[0-9]{14}-[0-9a-f]{8}")


def _rejeu_demande(c: Chemins) -> tuple[str | None, str]:
    """#4666 : `demande-file` peut nommer un passage du banc à rejouer LOCALEMENT (`{"rejouer": ID}`, déposé par
    l'API). Sans ce champ, ou illisible : tour de file ordinaire."""
    try:
        fd = os.open(c.run / "demande-file", os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            d = json.loads(f.read(4096) or b"{}")
    except (OSError, ValueError):
        return None, "-"
    if not isinstance(d, dict):
        return None, "-"
    r, a = d.get("rejouer"), d.get("acteur")
    a = (re.sub(r"[^A-Za-z0-9._@-]", "", a) or "-")[:64] if isinstance(a, str) else "-"
    return (r if isinstance(r, str) and ID_PASSAGE.fullmatch(r) else None), a


ZIP_GARDE = re.compile(r"[0-9a-f]{64}\.zip")


def _ouvrir_echantillon(c: Chemins, ident: str) -> bytes | None:
    """Échantillon gardé par le passage : `passages/<ID>/echantillon/<sha>.zip` (zip AES, une entrée), écrit par
    passage.py. Chaque composant ouvert SANS suivre de lien (le puits peut écrire sous `passages/`), sans bloquer sur
    un FIFO, fichier régulier exigé ; le clair doit avoir l'empreinte du nom. None : absent ou refusé."""
    fds: list[int] = []
    try:
        drap = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fds.append(os.open(c.passages, drap))
        fds.append(os.open(ident, drap, dir_fd=fds[-1]))
        fds.append(os.open("echantillon", drap, dir_fd=fds[-1]))
        noms = [n for n in os.listdir(fds[-1]) if ZIP_GARDE.fullmatch(n)]
        if len(noms) != 1:
            return None
        fd = os.open(noms[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fds[-1])
        fds.append(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        bouts, n = [], 0
        while n <= ZIP_MAX:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            bouts.append(b)
            n += len(b)
        z = b"".join(bouts)
        if n > ZIP_MAX:
            return None
        _, clair = zipae.lire(z)
        return clair if hashlib.sha256(clair).hexdigest() == noms[0][:64] else None
    except (OSError, zipae.ZipInvalide):
        return None
    finally:
        for f in fds:
            os.close(f)


def _tour_local(c: Chemins, site: str, passer, ident: str, acteur: str, bilan: dict) -> dict:
    """Rejoue l'échantillon GARDÉ par un passage du banc (`passages/<ID>/echantillon`), sans la box d'analyse :
    rien n'est tiré ni renvoyé, aucun contact avec elle pendant ce tour (elle ne l'attend pas en file). `envoye` posé
    d'office, sauf si le passage prouve un botnet (#4713) : son rapport part au tour suivant."""
    from .passage import audit  # noqa: PLC0415
    bilan["rejeu_local"] = ident
    clair = _ouvrir_echantillon(c, ident)
    if not clair or len(clair) > ZIP_MAX:
        raison = "echantillon_absent" if clair is None else "echantillon_taille"
        audit("banc_rejeu_refuse", ident, f"{acteur}:{raison}")
        return dict(bilan, etat="refuse", raison=raison)
    sha = hashlib.sha256(clair).hexdigest()
    bilan["sha256"] = sha
    audit("banc_rejeu", ident, f"{acteur}:{sha}")
    entrant = _ecrire_entrant(c, sha, clair)
    del clair
    # #4666 : les charges que le passage d'origine servait de son catalogue (chargeur rejoué) sont reprises ; sans
    # elles, le chargeur rejoué ne trouve plus son robot (serveur de distribution tombé) et rien ne s'exécute.
    cat = None
    try:
        cat, bilan["catalogue"] = _catalogue_local(c, ident, sha[:16])
        dossier = passer(entrant, chemins=c, catalogue=cat) if cat is not None else passer(entrant, chemins=c)
    except ErreurBanc as e:
        return dict(bilan, etat="reporte" if e.raison not in ("arch_inconnue", "echantillon_taille",
                                                              "echantillon_invalide") else "refuse", raison=e.raison)
    finally:
        entrant.unlink(missing_ok=True)
        if cat is not None:
            _vider(cat)
    rapport.ecrire(Path(dossier), site)
    # #4713 : un rejeu qui prouve un botnet est remonté (renvoyer, au tour suivant) : la box d'analyse n'en garde que
    # le botnet (échantillon hors de sa file). Sans botnet, rien à lui apprendre : `envoye` posé d'office.
    if not isinstance((rapport.resume(Path(dossier)) or {}).get("botnet"), dict):
        (Path(dossier) / "envoye").touch()
    return dict(bilan, etat="passe", passage=Path(dossier).name)


RAPPORT_REJEU_MAX = 4 * 1024 * 1024
EMPREINTE = re.compile(r"[0-9a-f]{64}")


def _lire_sans_lien(dfd: int, nom: str, maxi: int) -> bytes | None:
    """Fichier régulier `nom` sous le répertoire dfd, ouvert SANS suivre de lien ni bloquer sur un FIFO, un seul lien
    physique (jamais un fichier d'ailleurs lié dans le passage), lecture bornée à maxi. None : refusé ou absent."""
    try:
        fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > maxi:
            return None
        bouts, lu = [], 0
        while lu <= maxi:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            bouts.append(b)
            lu += len(b)
        return None if lu > maxi else b"".join(bouts)
    finally:
        os.close(fd)


def _catalogue_local(c: Chemins, ident: str, cle: str) -> tuple[Path | None, int]:
    """Catalogue du passage gardé → catalogue temporaire du rejeu. Seules les charges INSCRITES au rapport du passage
    (`rapport.json` → catalogue[] : nom, sha256, écrit par passage.py) sont reprises, et seulement si le fichier de
    `passages/<ID>/catalogue/` a exactement cette empreinte : le puits peut écrire sous `passages/`, une charge
    remplacée ou ajoutée n'est jamais servie au rejeu. Chaque composant ouvert sans suivre de lien. (None, 0) : rien."""
    fds: list[int] = []
    cat: Path | None = None
    n = 0
    try:
        drap = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fds.append(os.open(c.passages, drap))
        fds.append(os.open(ident, drap, dir_fd=fds[-1]))
        dpas = fds[-1]
        brut = _lire_sans_lien(dpas, "rapport.json", RAPPORT_REJEU_MAX)
        try:
            inscrits = json.loads(brut).get("catalogue") if brut else None
        except (ValueError, AttributeError):
            inscrits = None
        if not isinstance(inscrits, list):
            return None, 0
        voulus = {}
        for x in inscrits[:CATALOGUE_TIRE_MAX]:
            nom, sha = (x.get("nom"), x.get("sha256")) if isinstance(x, dict) else (None, None)
            if (isinstance(nom, str) and isinstance(sha, str) and NOM_CHARGE.fullmatch(nom) and ".." not in nom
                    and EMPREINTE.fullmatch(sha)):
                voulus[nom] = sha
        if not voulus:
            return None, 0
        try:
            fds.append(os.open("catalogue", drap, dir_fd=dpas))
        except FileNotFoundError:
            return None, 0
        dcat = fds[-1]
        for nom, sha in sorted(voulus.items()):
            clair = _lire_sans_lien(dcat, nom, ZIP_MAX)
            if clair is None or hashlib.sha256(clair).hexdigest() != sha:
                log.info("charge %s du passage %s non reprise (absente, refusée ou empreinte différente)", nom, ident)
                continue
            if cat is None:
                d = c.passages.parent / "entrants"
                d.mkdir(mode=0o700, exist_ok=True)
                cat = d / f"catalogue-{cle}"
                _vider(cat)
                cat.mkdir(mode=0o700)
            _ecrire_0400(cat / nom, clair)
            n += 1
    except OSError as e:
        log.info("catalogue du passage %s non repris : %s", ident, str(e)[:100])
    except BaseException:
        if cat is not None:
            _vider(cat)
        raise
    finally:
        for fd in reversed(fds):
            os.close(fd)
    return cat, n


def _tour_echantillon(c: Chemins, t: Transport, site: str, passer, sha: str, bilan: dict) -> dict:
    bilan["sha256"] = sha
    z = _servi(lambda: t.echantillon(sha), sha)
    try:
        _, clair = zipae.lire(z)
    except zipae.ZipInvalide as e:
        _refuser(c, sha, "zip_invalide")
        return dict(bilan, etat="refuse", raison=str(e)[:100])
    if hashlib.sha256(clair).hexdigest() != sha:
        _refuser(c, sha, "empreinte")
        return dict(bilan, etat="refuse", raison="empreinte")
    entrant = _ecrire_entrant(c, sha, clair)
    cat = None
    if _est_script(clair):  # #4574 : un chargeur rejoué reçoit les robots qu'il nomme, déjà collectés
        try:
            cat, bilan["catalogue"] = _tirer_catalogue(t, c.passages.parent / "entrants", sha[:16],
                                                       clair[:256 * 1024].decode("utf-8", "replace"))
        except Refus as e:
            log.info("catalogue non tiré pour %s : %s", sha[:12], str(e)[:100])
    del clair, z
    try:
        dossier = passer(entrant, chemins=c, catalogue=cat) if cat is not None else passer(entrant, chemins=c)
    except ErreurBanc as e:
        if e.raison in ("arch_inconnue", "echantillon_taille", "echantillon_invalide"):
            _refuser(c, sha, e.raison)
            return dict(bilan, etat="refuse", raison=e.raison)
        return dict(bilan, etat="reporte", raison=e.raison)  # passage en cours, isolement non prouvé : plus tard
    finally:
        entrant.unlink(missing_ok=True)
        if cat is not None:
            _vider(cat)
    ev = rapport.ecrire(Path(dossier), site)
    t.rapport(rapport.enveloppe(sha, ev, rapport.resume(Path(dossier))))
    (Path(dossier) / "envoye").touch()
    return dict(bilan, etat="passe", passage=Path(dossier).name)


def _tour_session(c: Chemins, t: Transport, site: str, passer, ident: str, bilan: dict,
                  en_file: list[str] | None = None) -> dict:
    from .rejeu import SessionInvalide  # noqa: PLC0415
    cle = "s-" + ident
    cat = None
    entrant = c.passages.parent / "entrants" / f"session-{ident}.jsonl"
    try:
        try:
            entrant, cat, n, chaine = _preparer_session(c, t, ident, en_file)
        except SessionInvalide as e:
            _refuser(c, cle, "session_invalide")
            return dict(bilan, etat="refuse", raison=str(e)[:100])
        bilan["catalogue"] = n
        if len(chaine) > 1:
            bilan["chaine"] = chaine
        try:
            # Une chaîne garde le même clone plus longtemps : durée maximale du banc (pas au-delà).
            dossier = passer(None, chemins=c, catalogue=cat, session=entrant,
                             **({"duree": DUREE_CHAINE} if len(chaine) > 1 else {}))
        except ErreurBanc as e:
            if e.raison in ("arch_inconnue", "echantillon_taille", "echantillon_invalide"):
                _refuser(c, cle, e.raison)
                return dict(bilan, etat="refuse", raison=e.raison)
            return dict(bilan, etat="reporte", raison=e.raison)
    finally:
        entrant.unlink(missing_ok=True)
        if cat is not None:
            _vider(cat)
    ev = rapport.ecrire(Path(dossier), site)
    # Un rapport par session de la chaîne (même passage) : chacune quitte la file de la box d'analyse.
    for s in chaine:
        t.rapport(rapport.enveloppe(None, ev, rapport.resume(Path(dossier)), session=s))
    (Path(dossier) / "envoye").touch()
    return dict(bilan, etat="passe", passage=Path(dossier).name)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    analyse = lire_conf()
    if analyse is None:
        log.info("aucune box d'analyse configurée (%s) : rien à tirer", CONF)
        return 0
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    try:
        cle = (Path(cred) / "cle").read_bytes() if cred else b""
    except OSError:
        cle = b""
    if not cle:
        log.error("clé sas-banc absente (LoadCredential=cle) : secubox-sas-bancctl cle-file")
        return 1
    try:
        b = tour(Chemins(), Transport(analyse, cle), site_local())
    except (Refus, OSError, ValueError) as e:
        log.warning("file du banc : %s", str(e)[:300])
        return 2
    log.info("file du banc : %s", json.dumps(b, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
