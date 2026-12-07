# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: secubox-ytsas
CyberMind — https://cybermind.fr

FastAPI control API for the YouTube / web-media SAS gateway. Sibling of the
torrent SAS (same downstream: kept-by-default library, opt-in ephemeral TTL,
disk-floor purge, host-mediated conserve — video to PeerTube, audio to
Lyrion, issue #967) with yt-dlp as the fetch engine and a cookie vault for
gated content.

Runs INSIDE the ytsas LXC on 0.0.0.0:8091 (auth is enforced upstream by the
nginx gate / sbxwaf, as with the torrent SAS in-LXC app). Never blocks the
event loop: yt-dlp is an async subprocess and blocking handlers are plain
`def` (FastAPI runs them in a threadpool).
"""

import asyncio
import hmac
import json
import os
import secrets
import shutil
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from cookies_verif import cookies_session_presents
from engine import AuthRequired, EngineError, Engine, PlaylistTimeout
import flux as _flux
from library import Library
from ytid import video_id as _video_id, is_playlist_url as _is_playlist

# --------------------------------------------------------------------- config
DOWNLOAD_DIR = os.environ.get("YTSAS_DOWNLOAD_DIR", "/data/ytsas")
DB_PATH = os.environ.get("YTSAS_DB", os.path.join(DOWNLOAD_DIR, "library.db"))
COOKIE_PATH = os.environ.get("YTSAS_COOKIES", "/var/lib/secubox/ytsas/cookies.txt")
WWW_DIR = os.environ.get("YTSAS_WWW", "/opt/secubox-ytsas/www")
MAX_ACTIVE = int(os.environ.get("YTSAS_MAX_ACTIVE", "2"))
PORT = int(os.environ.get("YTSAS_PORT", "8091"))
DISK_FLOOR = float(os.environ.get("YTSAS_DISK_FLOOR_GB", "5")) * 1e9
# Borne dure du dépliage d'une playlist collée dans /add (#1099) : on n'enfile
# jamais plus que ça de vidéos d'un coup sur une board déjà contrainte.
PLAYLIST_ADD_MAX = int(os.environ.get("YTSAS_PLAYLIST_ADD_MAX", "100"))
# Cookies older than this are flagged "stale" in /cookies/status (advisory).
COOKIE_STALE_SECS = int(os.environ.get("YTSAS_COOKIE_STALE_DAYS", "30")) * 86400

# Jeton de la garde d'ADMINISTRATION du Flux (#2714). Écrit à l'installation (install-lxc.sh) dans le volume partagé, lisible de
# root seul ; le même jeton est posé par nginx (en-tête X-Sbx-Garde-Admin) APRÈS auth_request sur /auth/verify?exige=admin.
GARDE_ADMIN_PATH = os.environ.get("YTSAS_GARDE_ADMIN", os.path.join(DOWNLOAD_DIR, ".garde-admin"))

# Conserve: the LXC drops a request on the shared /data volume, a HOST timer
# (secubox-ytsas-conserve) classifies the file and routes it — PeerTube for
# video, Lyrion for audio (issue #967) — with the creds/LXC-access it holds,
# then drops a result the LXC folds back in on /list. Same split as the
# torrent SAS — creds stay host-side.
CONSERVE_QUEUE = os.path.join(DOWNLOAD_DIR, ".conserve-queue")
CONSERVE_RESULTS = os.path.join(DOWNLOAD_DIR, ".conserve-results")

_MIME = {
    "mp4": "video/mp4", "m4v": "video/mp4", "webm": "video/webm",
    "mkv": "video/x-matroska", "mov": "video/quicktime", "avi": "video/x-msvideo",
    "flv": "video/x-flv", "ts": "video/mp2t",
    "mp3": "audio/mpeg", "m4a": "audio/mp4", "ogg": "audio/ogg",
    "flac": "audio/flac", "wav": "audio/wav",
}

os.makedirs(DOWNLOAD_DIR, exist_ok=True)
library = Library(DB_PATH)
# Proxy SOCKS du Tor de la box (#3618), écrit par install-lxc.sh ; vide = case « via Tor » refusée proprement.
TOR_PROXY = os.environ.get("YTSAS_TOR_PROXY", "").strip()
engine = Engine(DOWNLOAD_DIR, library, COOKIE_PATH, max_active=MAX_ACTIVE, tor_proxy=TOR_PROXY or None)
# Flux du compte YouTube (à regarder plus tard, propositions, abonnements, historique, chaînes, playlists) : lecture seule, avec les cookies du
# coffre. Le moteur reçoit le chemin des cookies À CHAQUE appel (un dépôt de cookies prend effet sans redémarrage).
flux_moteur = _flux.Flux(DOWNLOAD_DIR, COOKIE_PATH, ttl=int(os.environ.get("YTSAS_FLUX_TTL", "900")))

app = FastAPI(title="secubox-ytsas")

API = "/api/v1/ytsas"


# --------------------------------------------------------------------- helpers
def disk_free_bytes() -> int:
    """Free bytes on /data (the real disk-floor signal), else 'infinite'."""
    try:
        st = os.statvfs(DOWNLOAD_DIR)
        return st.f_bavail * st.f_frsize
    except OSError:
        return 1 << 62


def _mime_of(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return _MIME.get(ext, "application/octet-stream")


async def _read_body(request: Request) -> dict:
    """Tolerate an empty / non-JSON body: return {} instead of 400."""
    try:
        raw = await request.body()
    except Exception:
        return {}
    if not raw or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {"value": data}
    except (ValueError, TypeError):
        # A bare string body (e.g. a pasted URL) — expose it under "value".
        return {"value": raw.decode("utf-8", "replace").strip()}


def _drain_conserve_results():
    """Fold any host-written conserve results into the library (called on
    /list). A result's shape says which partner handled it: {"url": ...} came
    from PeerTube, {"library_path": ...} came from Lyrion (see
    secubox-ytsas-conserve) — each goes to its own column pair so a Lyrion
    result never gets misread as a stalled/failed PeerTube upload (or vice
    versa)."""
    try:
        files = [f for f in os.listdir(CONSERVE_RESULTS) if f.endswith(".json")]
    except OSError:
        return
    for f in files:
        vid = f[:-5]
        p = os.path.join(CONSERVE_RESULTS, f)
        try:
            r = json.loads(open(p, "r", encoding="utf-8").read())
            if "library_path" in r:
                library.set_lyrion(vid, r.get("status") or "done", r.get("library_path"))
            else:
                library.set_peertube(vid, r.get("status") or "done", r.get("url"))
        except (OSError, ValueError):
            pass
        try:
            os.unlink(p)
        except OSError:
            pass


def _item_file(row) -> str:
    """Resolve the on-disk video file for a row (path may be a dir or a file)."""
    path = row.get("path") if row else None
    if not path:
        return None
    if os.path.isfile(path):
        return path
    if os.path.isdir(path):
        return Engine._pick_file(path)
    return None


# ---------------------------------------------------------------------- routes
def _refus_auth(e):
    """401 d'un refus d'authentification : même message, et l'appelant sait qu'il doit attendre de NOUVEAUX
    cookies — réessayer avant n'y changera rien et ne relance d'ailleurs plus yt-dlp (cache négatif, #4055)."""
    return JSONResponse({"error": str(e), "auth_required": True, "cookies_a_renouveler": True},
                        status_code=401)


@app.get(API + "/health")
async def health():
    return {"status": "ok", "module": "ytsas"}


@app.post(API + "/add")
async def add(request: Request):
    """Queue a yt-dlp job. Tolerant input: url/link/magnet/value or bare string.

    400 only if empty. A gated failure returns a clear status (auth requise /
    cookies périmés), never a raw yt-dlp traceback.
    """
    b = await _read_body(request)
    url = (b.get("url") or b.get("link") or b.get("magnet")
           or b.get("value") or "").strip()
    if not url:
        return JSONResponse({"error": "url required"}, status_code=400)
    tor = b.get("tor") is True          # case « via Tor » (#3618) : booléen strict
    # Une URL de PLAYLIST pure (`playlist?list=…`) : on la déplie et on enfile
    # TOUTES ses vidéos (bornées), au lieu de n'en prendre que la première —
    # `engine.add` force `--no-playlist` (#1099). `watch?v=X&list=Y` n'est PAS
    # une playlist ici : la vidéo X est isolée par la voie normale ci-dessous.
    if _is_playlist(url):
        try:
            return await engine.add_playlist(url, limit=PLAYLIST_ADD_MAX, tor=tor)
        except AuthRequired as e:
            return _refus_auth(e)
        except EngineError as e:
            return JSONResponse({"error": str(e)}, status_code=502)
    try:
        return await engine.add(url, tor=tor)
    except AuthRequired as e:
        return _refus_auth(e)
    except EngineError as e:
        return JSONResponse({"error": str(e)}, status_code=502)


@app.post(API + "/retry/{id}")
async def retry(id: str, request: Request):
    """Réessaie un téléchargement en échec : on relit l'URL de l'item et on
    ré-enfile le job (engine.add relance yt-dlp depuis zéro). L'erreur ANALYSÉE
    (cookies périmés / auth requise / queue de stderr yt-dlp) est remontée telle
    quelle si l'échec persiste — jamais un code opaque."""
    row = library.get(id)
    if not row or not row.get("url"):
        return JSONResponse({"error": "item introuvable ou sans URL enregistrée"},
                            status_code=404)
    b = await _read_body(request)          # {"tor": true} : réessai par Tor (#3618)
    try:
        return await engine.add(row["url"], tor=b.get("tor") is True)
    except AuthRequired as e:
        return _refus_auth(e)
    except EngineError as e:
        return JSONResponse({"error": str(e)}, status_code=502)


@app.get(API + "/list")
def list_items():
    """Library rows enriched with live job progress; drains conserve results."""
    _drain_conserve_results()
    out = []
    for r in library.list():
        job = engine.job(r["id"])
        r = dict(r)
        if job:
            r["progress"] = job.get("progress", 0.0)
            r["job_status"] = job.get("status")
            r["job_error"] = job.get("error")
        else:
            r["progress"] = 100.0 if r.get("complete") else 0.0
            r["job_status"] = "complete" if r.get("complete") else "idle"
            r["job_error"] = None
        out.append(r)
    return out


@app.get(API + "/resolve")
async def resolve(url: str):
    """Rend la meilleure source LOCALE pour une URL YouTube, et enfile le
    rapatriement si rien n'est encore là. Ne bloque jamais sur un download."""
    vid = _video_id(url)
    if not vid:
        return {"video_id": None, "state": "unsupported"}
    for row in library.list():
        if row.get("id") == vid:
            if row.get("peertube_url"):
                return {"video_id": vid, "state": "mirror",
                        "peertube_url": row["peertube_url"], "title": row.get("title")}
            if row.get("complete"):
                return {"video_id": vid, "state": "cache",
                        "stream_url": API + "/stream/" + vid, "title": row.get("title")}
            return {"video_id": vid, "state": "pending", "title": row.get("title")}
    try:
        await engine.add(url)          # enfile fetch (asynchrone, non bloquant)
    except Exception:                  # noqa: BLE001 — 403/cookies (#1051) : reste pending
        pass
    return {"video_id": vid, "state": "pending"}


# Cache mémoire des titres sondés (borné — cf. leçon des caches non plafonnés).
_TITLES: dict = {}
_TITLES_MAX = 2000


@app.get(API + "/title")
async def title(url: str):
    """Titre SEUL, sans RIEN télécharger (yt-dlp -j --no-download).

    Sert à afficher un vrai nom pour un favori JAMAIS rapatrié. Contrairement à
    /resolve, n'enfile AUCUN download. Ordre : biblio (gratuit) -> cache -> sonde
    yt-dlp (réseau, ~1-3 s). En cas d'échec (auth/format), title:null et le client
    garde son libellé composé."""
    vid = _video_id(url)
    if vid:
        for row in library.list():        # déjà en biblio : titre connu, zéro yt-dlp
            if row.get("id") == vid and row.get("title"):
                return {"video_id": vid, "title": row["title"], "cached": True}
        if vid in _TITLES:
            return {"video_id": vid, "title": _TITLES[vid], "cached": True}
    try:
        v, t = await engine._probe(url)
    except (AuthRequired, EngineError) as e:
        return {"video_id": vid, "title": None, "error": str(e)[:160]}
    except Exception as e:                 # noqa: BLE001
        return {"video_id": vid, "title": None, "error": ("probe: " + str(e))[:160]}
    if len(_TITLES) >= _TITLES_MAX:
        _TITLES.clear()                    # cap simple : on repart à vide
    _TITLES[v] = t
    return {"video_id": v, "title": t}


@app.get(API + "/files/{id}")
def files(id: str):
    row = library.get(id)
    if not row:
        return JSONResponse({"error": "not found"}, status_code=404)
    f = _item_file(row)
    if not f:
        return {"files": []}
    try:
        length = os.path.getsize(f)
    except OSError:
        length = 0
    return {"files": [{"idx": 0, "name": os.path.basename(f), "length": length}]}


@app.get(API + "/stream/{id}")
def stream(id: str, request: Request):
    """HTTP Range streaming of the downloaded file. 206/416/404 (mirror stream.js)."""
    row = library.get(id)
    if not row:
        return Response("not found", status_code=404)
    f = _item_file(row)
    if not f or not os.path.isfile(f):
        return Response("not found", status_code=404)
    try:
        total = os.path.getsize(f)
    except OSError:
        return Response("not found", status_code=404)
    ctype = _mime_of(f)
    rng = request.headers.get("range")

    if not rng:
        def full():
            with open(f, "rb") as fh:
                while True:
                    chunk = fh.read(262144)
                    if not chunk:
                        break
                    yield chunk
        return StreamingResponse(
            full(), status_code=200, media_type=ctype,
            headers={"Content-Length": str(total), "Accept-Ranges": "bytes"})

    # bytes=start-end
    start, end = 0, total - 1
    try:
        spec = rng.split("=", 1)[1]
        s, _, e = spec.partition("-")
        if s.strip():
            start = int(s)
        if e.strip():
            end = int(e)
    except (ValueError, IndexError):
        start, end = 0, total - 1
    if end >= total:
        end = total - 1
    if start >= total or start > end:
        return Response(status_code=416,
                        headers={"Content-Range": f"bytes */{total}"})

    length = end - start + 1

    def ranged():
        remaining = length
        with open(f, "rb") as fh:
            fh.seek(start)
            while remaining > 0:
                chunk = fh.read(min(262144, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    return StreamingResponse(
        ranged(), status_code=206, media_type=ctype,
        headers={
            "Content-Range": f"bytes {start}-{end}/{total}",
            "Content-Length": str(length),
            "Accept-Ranges": "bytes",
        })


@app.post(API + "/keep/{id}")
async def keep(id: str):
    if not library.get(id):
        return JSONResponse({"error": "not found"}, status_code=404)
    library.keep(id)
    return {"status": "kept"}


@app.post(API + "/ephemeral/{id}")
async def ephemeral(id: str, request: Request):
    """Opt-in purge: {seconds} or {until}. Falsy/absent = cancel (conserve)."""
    if not library.get(id):
        return JSONResponse({"error": "not found"}, status_code=404)
    b = await _read_body(request)
    until = b.get("until")
    if until is None:
        try:
            secs = float(b.get("seconds"))
        except (TypeError, ValueError):
            secs = 0
        if secs and secs > 0:
            until = int(time.time()) + int(secs)
    else:
        try:
            until = int(until)
        except (TypeError, ValueError):
            until = 0
    if not until or int(until) <= int(time.time()):
        library.keep(id)
        return {"status": "conserved"}
    library.set_ephemeral(id, int(until))
    return {"status": "ephemeral", "ephemeral_until": int(until)}


@app.post(API + "/conserve/{id}")
async def conserve(id: str):
    """Drop a conserve request for the HOST processor, which classifies the
    file and routes it to PeerTube (video) or Lyrion (audio). The
    set_peertube(id, "queued", None) call below is a destination-agnostic
    "in flight" marker — the real partner isn't known until the host
    classifies the file; the panel just shows a generic pending state
    either way, and _drain_conserve_results() records the actual
    destination once the host writes a result."""
    row = library.get(id)
    if not row:
        return JSONResponse({"error": "not found"}, status_code=404)
    if not row.get("complete"):
        return JSONResponse({"error": "download not complete"}, status_code=409)
    f = _item_file(row)
    if not f or not os.path.isfile(f):
        return JSONResponse({"error": "file not ready"}, status_code=409)
    try:
        os.makedirs(CONSERVE_QUEUE, exist_ok=True)
        with open(os.path.join(CONSERVE_QUEUE, id + ".json"), "w",
                  encoding="utf-8") as fh:
            json.dump({
                "id": id,
                "url": row.get("url"),
                "title": row.get("title") or id,
                "name": row.get("title") or id,
                "file": f,
            }, fh)
    except OSError as e:
        return JSONResponse({"error": "queue write failed: " + str(e)},
                            status_code=500)
    library.set_peertube(id, "queued", None)
    return {"status": "queued", "file": os.path.basename(f)}


@app.post(API + "/remove/{id}")
async def remove(id: str):
    row = library.get(id)
    if row and row.get("path"):
        p = row["path"]
        try:
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
            elif os.path.isfile(p):
                # path is a file → remove its containing per-id dir if ours.
                d = os.path.dirname(p)
                if os.path.basename(d) == id:
                    shutil.rmtree(d, ignore_errors=True)
                else:
                    os.unlink(p)
        except OSError:
            pass
    engine.jobs.pop(id, None)
    library.remove(id)
    return {"status": "removed"}


@app.get(API + "/playlist")
async def playlist(url: str, limite: int = 50):
    """Enumere une playlist SANS RIEN TELECHARGER.

    POURQUOI CETTE ROUTE EXISTE (#1047). La radio doit pouvoir deplier une
    playlist proposee par un membre. Elle tourne sur l'hote, confinee, et n'a ni
    yt-dlp ni le coffre a cookies — les deux vivent ici. Lui faire appeler
    `lxc-attach` aurait demande de lui donner root sur la machine pour lire des
    titres de chansons.

    `--flat-playlist` NE TELECHARGE RIEN : une seule requete de metadonnees, la
    ou un `add` de playlist lancerait cinq cents telechargements sur une board
    dont le processeur est deja sature. C'est toute la difference entre
    enumerer et rapatrier.

    LA BORNE EST APPLIQUEE PAR yt-dlp LUI-MEME (`--playlist-end`), pas apres
    coup : tronquer une liste deja reconstruite en memoire aurait laisse le
    travail se faire pour rien.
    """
    if not url or not url.startswith(("https://", "http://")):
        return JSONResponse({"error": "url requise"}, status_code=400)
    # MÊME énumération que l'ajout de playlist (#1099) : une seule logique
    # `enumerate_playlist` sert la radio (cette route) ET /add. On préserve ici
    # les codes de cette route — 504 au dépassement, 404 sur playlist vide.
    try:
        morceaux = await engine.enumerate_playlist(url, limite)
    except PlaylistTimeout:
        return JSONResponse({"error": "enumeration trop longue"}, status_code=504)
    except EngineError as e:
        return JSONResponse({"error": "playlist vide ou illisible", "detail": str(e)},
                            status_code=404)
    return {"count": len(morceaux), "items": morceaux}


# ----------------------------------------------------------------------- flux
# Ces listes sont celles d'UNE PERSONNE : le Hall ne les relaie qu'APRÈS avoir vérifié la session (auth_request) et pose
# alors X-Sbx-Flux. Sans cet en-tête (accès direct au conteneur, autre vhost), on refuse : défense en profondeur.
def _flux_refuse(request: Request):
    if request.headers.get("x-sbx-flux") != "1":
        return JSONResponse({"error": "accès refusé"}, status_code=403)
    return None


async def _flux_repondre(appel):
    """Exécute une lecture du flux et traduit les erreurs de la même façon pour les listes ET les détails (#2708)."""
    # le chemin des cookies n'est transmis que s'ils existent : sans eux, 401 net, jamais un échec yt-dlp opaque
    flux_moteur.cookie_path = COOKIE_PATH if engine._has_cookies() else None
    try:
        resultat = await appel()
        if resultat.get("cause") == "cookies" and engine._has_cookies():
            engine.cookies_stale = True      # repli sur l'ancien résultat : le panneau doit quand même dire que les cookies sont périmés (#2633)
        return resultat
    except _flux.AuthRequise:
        return JSONResponse({"error": "auth requise — dépose tes cookies (panneau Authentification)"}, status_code=401)
    except _flux.CookiesRefuses:
        # le compte n'est pas reconnu : cookies périmés (ou exportés d'un navigateur non connecté). On le DIT, sans écho du détail.
        if engine._has_cookies():
            engine.cookies_stale = True
        return JSONResponse({"error": "cookies périmés ou sans compte connecté — ré-exporte ton cookies.txt depuis un navigateur "
                                       "connecté à YouTube (panneau Authentification)", "cookies_perimes": True}, status_code=401)
    except _flux.ErreurYoutube as e:
        return JSONResponse({"error": "YouTube n'a pas rendu ce flux", "detail": str(e)}, status_code=502)


@app.get(API + "/flux")
async def flux_liste(request: Request, type: str = "abonnements", limite: int = 24):
    refus = _flux_refuse(request)
    if refus:
        return refus
    if type not in _flux.TYPES:
        return JSONResponse({"error": "type inconnu", "types": sorted(_flux.TYPES)}, status_code=400)
    return await _flux_repondre(lambda: flux_moteur.lister(type, limite))


# Dernières vidéos d'une chaîne / contenu d'une playlist (#2708). L'identifiant suit un motif STRICT (jamais une URL) ;
# l'adresse transmise à yt-dlp est construite ici. Lecture seule, mêmes cache, repli périmé et erreurs que la liste.
@app.get(API + "/flux/chaine/{ident}")
async def flux_chaine(ident: str, request: Request, limite: int = 24):
    refus = _flux_refuse(request)
    if refus:
        return refus
    if not _flux.chaine_valide(ident):
        return JSONResponse({"error": "identifiant de chaîne invalide"}, status_code=400)
    return await _flux_repondre(lambda: flux_moteur.detail("chaine", ident, limite))


@app.get(API + "/flux/playlist/{ident}")
async def flux_playlist(ident: str, request: Request, limite: int = 24):
    refus = _flux_refuse(request)
    if refus:
        return refus
    if not _flux.playlist_valide(ident):
        return JSONResponse({"error": "identifiant de playlist invalide"}, status_code=400)
    return await _flux_repondre(lambda: flux_moteur.detail("playlist", ident, limite))


@app.get(API + "/flux/vignette/{vid}")
def flux_vignette(vid: str, request: Request):
    refus = _flux_refuse(request)
    if refus:
        return refus
    if not _flux.id_valide(vid):
        return JSONResponse({"error": "identifiant invalide"}, status_code=400)
    r = flux_moteur.vignette(vid)
    if not r:
        return JSONResponse({"error": "vignette indisponible"}, status_code=404)
    octets, mime = r
    return Response(octets, media_type=mime, headers={"Cache-Control": "private, max-age=86400"})


# ----------------------------------------------------------- flux : administration (#2714)
# Réservé à l'ADMINISTRATEUR de la box. Le LXC ne sait pas vérifier un jeton de session : c'est nginx (vhost admin) qui exige un
# administrateur réel (auth_request /auth/verify?exige=admin) PUIS pose le jeton partagé X-Sbx-Garde-Admin. Sans ce jeton on refuse :
# l'en-tête X-Sbx-Flux du Hall n'ouvre RIEN ici, et le Hall ne relaie pas ces routes. Pas de jeton installé = tout refusé (sûr par défaut).
def _jeton_garde():
    try:
        with open(GARDE_ADMIN_PATH, encoding="utf-8") as f:
            j = f.read().strip()
        return j if len(j) >= 32 else None
    except OSError:
        return None


def _admin_refuse(request: Request):
    attendu = _jeton_garde()
    recu = request.headers.get("x-sbx-garde-admin") or ""
    if not attendu or not hmac.compare_digest(recu.encode("utf-8", "replace"), attendu.encode("utf-8", "replace")):
        return JSONResponse({"error": "accès refusé"}, status_code=403)
    return None


def _cookies_admin(listes):
    """État des cookies SANS jamais les relire : présence, date du fichier, verdict déduit des refus vus."""
    present = engine._has_cookies()
    mtime = None
    if present:
        try:
            mtime = int(os.path.getmtime(COOKIE_PATH))
        except OSError:
            pass
    refus = bool(engine.cookies_stale) or any(
        l["cause"] == "cookies" and (l["derniere_tentative"] or 0) >= (mtime or 0) for l in listes)
    accepte = any(l["date"] is not None and l["cause"] is None and (l["derniere_tentative"] or 0) >= (mtime or 0) for l in listes)
    ancien = mtime is not None and (int(time.time()) - mtime) > COOKIE_STALE_SECS
    verdict = "absents" if not present else "refuses" if refus else "anciens" if ancien else "acceptes" if accepte else "inconnu"
    return {"present": present, "mtime": mtime, "stale": bool(engine.cookies_stale), "verdict": verdict}


@app.get(API + "/flux/etat")
async def flux_etat(request: Request):
    """État de chaque liste, cookies, diagnostic : cache fichier + métadonnées, AUCUNE lecture YouTube."""
    refus = _admin_refuse(request)
    if refus:
        return refus
    flux_moteur.cookie_path = COOKIE_PATH if engine._has_cookies() else None
    e = await flux_moteur.etat()
    e["cookies"] = _cookies_admin(e["listes"])
    return e


@app.post(API + "/flux/actualiser/{type}")
async def flux_actualiser(type: str, request: Request):
    refus = _admin_refuse(request)
    if refus:
        return refus
    if type not in _flux.TYPES:
        return JSONResponse({"error": "type inconnu", "types": sorted(_flux.TYPES)}, status_code=400)
    flux_moteur.cookie_path = COOKIE_PATH if engine._has_cookies() else None
    try:
        r = await flux_moteur.actualiser(type)
    except _flux.AuthRequise:
        return JSONResponse({"error": "pas de cookies — dépose-les d'abord", "cause": "absent"}, status_code=409)
    except _flux.Rafale as e:
        return JSONResponse({"error": "relance trop rapprochée pour cette liste", "cause": "rafale", "reessayer_dans": e.reste}, status_code=429,
                            headers={"Retry-After": str(e.reste)})
    except _flux.Occupe:
        return JSONResponse({"error": "une relance est déjà en cours", "cause": "occupe"}, status_code=409)
    except _flux.CookiesRefuses:
        if engine._has_cookies():
            engine.cookies_stale = True
        return JSONResponse({"error": "YouTube ne reconnaît pas le compte : cookies périmés", "cause": "cookies"}, status_code=502)
    except _flux.ErreurYoutube as e:
        return JSONResponse({"error": "YouTube n'a pas répondu", "cause": "youtube", "detail": _flux.assainir(str(e))}, status_code=502)
    if r.get("cause") == "cookies" and engine._has_cookies():
        engine.cookies_stale = True
    fiche = next((l for l in (await flux_moteur.etat())["listes"] if l["type"] == type), {})
    return {"ok": not r.get("perime"), "type": type, "videos": len(r["items"]), "date": r["date"], "perime": bool(r.get("perime")),
            "cause": r.get("cause"), "duree_s": fiche.get("duree_s")}


@app.post(API + "/flux/vider/{type}")
async def flux_vider(type: str, request: Request):
    refus = _admin_refuse(request)
    if refus:
        return refus
    if type not in _flux.TYPES:
        return JSONResponse({"error": "type inconnu", "types": sorted(_flux.TYPES)}, status_code=400)
    return {"ok": True, "type": type, "vide": flux_moteur.vider(type)}


@app.get(API + "/status")
async def status():
    return {
        "status": "ok",
        "active": engine.active(),
        "disk_free": disk_free_bytes(),
        "jobs": len(engine.jobs),
        "cookies": engine._has_cookies(),
        **library.counts(),
    }


@app.post(API + "/cookies")
async def upload_cookies(request: Request):
    """Store a Netscape cookies.txt to the vault, 0600. NEVER logged.

    Geste d'ADMINISTRATION (#1048) : même garde que l'administration du Flux. nginx (vhost admin) exige un administrateur réel
    (auth_request /auth/verify?exige=admin) puis pose X-Sbx-Garde-Admin ; le vhost public et le Hall ne le posent jamais. Sans
    jeton valable : 401, AVANT toute lecture du corps. Pas de jeton installé = dépôt refusé (fermé par défaut)."""
    if _admin_refuse(request):
        return JSONResponse({"error": "administrateur requis"}, status_code=401)
    raw = await request.body()
    # Accept either a raw text body or a JSON {cookies|value: "..."} envelope.
    text = None
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                text = data.get("cookies") or data.get("value")
        except (ValueError, TypeError):
            text = raw.decode("utf-8", "replace")
    if not text or not text.strip():
        return JSONResponse({"error": "cookies body required"}, status_code=400)
    # Refuse un export sans session : on ne touche PAS au coffre existant (il peut
    # encore être valide), et on dit clairement quoi refaire. Aucun nom/valeur n'est journalisé.
    if not cookies_session_presents(text):
        return JSONResponse(
            {"error": "aucun cookie de session YouTube dans ce fichier — "
                      "refais l'export en étant connecté à ton compte "
                      "(le fichier doit contenir par ex. __Secure-1PSID, SAPISID ou LOGIN_INFO)",
             "cause": "sans_session"},
            status_code=400)
    try:
        os.makedirs(os.path.dirname(COOKIE_PATH), exist_ok=True)
        # Write 0600 atomically (never widen the vault).
        fd = os.open(COOKIE_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, text.encode("utf-8", "replace"))
        finally:
            os.close(fd)
        os.chmod(COOKIE_PATH, 0o600)
    except OSError as e:
        # Do NOT echo the cookie content; only the errno-level reason.
        return JSONResponse({"error": "vault write failed: " + e.strerror},
                            status_code=500)
    engine.cookies_stale = False
    engine.oublie_refus()            # de nouveaux cookies lèvent le cache négatif aussitôt (#4055)
    return {"status": "stored"}


@app.get(API + "/cookies/status")
async def cookies_status(request: Request):
    """Présence du coffre pour tous ; date et péremption (état d'exploitation) pour la seule administration (#1048)."""
    present = engine._has_cookies()
    if _admin_refuse(request):
        return {"present": present}
    mtime = None
    stale = engine.cookies_stale
    if present:
        try:
            mtime = int(os.path.getmtime(COOKIE_PATH))
            if (int(time.time()) - mtime) > COOKIE_STALE_SECS:
                stale = True
        except OSError:
            pass
    return {"present": present, "mtime": mtime, "stale": bool(stale)}


# ----------------------------------------------------------------- purge loop
def _run_purge():
    """Reap expired ephemerals + disk-floor safety valve. NEVER touch conserved."""
    now = int(time.time())
    victims = set(library.expired_ephemeral(now))
    if disk_free_bytes() < DISK_FLOOR:
        # Disk-floor safety valve: reclaim EVERY user-marked-ephemeral item,
        # even before its time — never conserved (kept) content.
        victims |= set(library.marked_ephemeral())
    for vid in victims:
        row = library.get(vid)
        if row and row.get("path"):
            p = row["path"]
            try:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    d = os.path.join(DOWNLOAD_DIR, vid)
                    shutil.rmtree(d, ignore_errors=True)
            except OSError:
                pass
        engine.jobs.pop(vid, None)
        library.remove(vid)
    return victims


@app.on_event("startup")
async def _startup():
    import asyncio

    async def purge_loop():
        while True:
            try:
                await asyncio.to_thread(_run_purge)
            except Exception:
                pass
            await asyncio.sleep(300)

    asyncio.create_task(purge_loop())
    # #3036 : les téléchargements laissés incomplets par un arrêt reprennent sans relancement à la main.
    try:
        n = engine.reprend_incomplets()
        if n:
            print(f"ytsas: {n} téléchargement(s) incomplet(s) remis en file", flush=True)
    except Exception as e:  # noqa: BLE001 — ne jamais empêcher le démarrage de l'API
        print(f"ytsas: reprise des incomplets impossible : {e}", flush=True)


# Serve the webui static from the app root, AFTER the API routes so /api/v1/...
# is matched first (StaticFiles at "/" otherwise catches everything). Guarded so
# a missing www dir doesn't crash the app in dev.
if os.path.isdir(WWW_DIR):
    app.mount("/", StaticFiles(directory=WWW_DIR, html=True), name="www")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
