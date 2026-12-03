# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: Surf — le serveur de relais (POC vivant)
CyberMind — https://cybermind.fr

Le harnais `mesure` disait SI un site est relayable. Ceci le relaie POUR DE
VRAI, en lecture, tracker-strippé, sur une origine par site.

    surf-www-lemonde-fr.gk2.secubox.in  →  www.lemonde.fr

L'hôte cible se lit dans l'en-tête `Host` de la requête : chaque origine proxy
ne sert qu'UN site, et c'est ce qui fait l'isolation (§piège structurant de
`docs/POC-SURF.md`). Une origine de pisteur — `surf-connect-facebook-net…` —
répond 204 et ne relaie rien.

CE SERVICE RESTE HORS DE LA CHAÎNE D'INSPECTION. Il relaie du contenu externe,
possiblement hostile ; le faire passer par sbxwaf reviendrait à demander à
notre WAF d'avaler Facebook. D'où le `waf_bypass` du vhost.

ASGI pur, sans cadre : un POC n'a pas à traîner Starlette pour trois routes.
Lancé par uvicorn sur un port loopback, derrière nginx (TLS terminé par
HAProxy, wildcard `*.gk2.secubox.in`).
"""

from __future__ import annotations

import asyncio

import httpx

from pathlib import Path

from urllib.parse import parse_qs, unquote

from . import relais
from . import egress
from . import moisson
from . import jarre
from . import rendu

# SITES LOURDS (#1235). Ceux qui ne se rendent pas dans le contexte tiers de
# l'overlay (consentement/first-id qui n'aboutit pas). On les sert en copie
# carbone : rendu headless top-level fige. Par domaine enregistrable. A terme,
# declaratif (comme waf_bypass) ; pour l'instant, la liste connue + `?_sbxr`.
_SITES_LOURDS = {"bfmtv.com"}

# Le lecteur prete aux pages figees (cf. relais.ranime_media).
_HLS_JS = Path("/usr/lib/secubox/surf/hls.min.js")

# Ce qu'on accepte d'attendre AVANT de rendre la voie légère figée. HAProxy
# coupe à 30 s ; il faut de la marge pour aller chercher l'amont et le figer.
_ATTENTE_CARBONE = 18.0
# Combien de copies carbone peuvent cuire EN MÊME TEMPS. Chaque rendu est un
# Chromium ; `rendu.rends` les sérialise déjà par un verrou, mais rien
# n'empêcherait d'empiler cent threads en attente de ce verrou. Sur une carte
# arm64 c'est le genre d'empilement qui ne se voit qu'une fois la RAM pleine.
_MAX_RENDUS = 3
# Les rendus en cours, par URL : deux visiteurs de la même page n'en lancent
# qu'un seul, et le second profite du travail du premier.
_rendus: dict[str, "asyncio.Task"] = {}


def _tache_rendu(url_surf: str):
    """La tâche de rendu pour cette URL — celle en cours, ou une nouvelle.

    Rend None quand trop de rendus cuisent déjà : l'appelant sert alors la voie
    légère figée. Refuser une copie coûte une page moins belle ; l'accepter
    sans limite coûte la board.
    """
    t = _rendus.get(url_surf)
    if t is not None and not t.done():
        return t
    if len(_rendus) >= _MAX_RENDUS:
        return None
    t = asyncio.ensure_future(asyncio.to_thread(rendu.rends, url_surf))
    _rendus[url_surf] = t
    t.add_done_callback(lambda _t: _rendus.pop(url_surf, None))
    return t


# Un seul client async par mode, réutilisé : ouvrir une connexion par requête
# jetterait le bénéfice du keep-alive vers l'amont.
_clients: dict[str, httpx.AsyncClient] = {}


def _client(mode: str) -> httpx.AsyncClient:
    if mode not in _clients:
        # UN SEUL ATELIER : egress. Il porte la poignee de main du systeme
        # (#1323 : httpx imposerait sinon sa propre liste de suites TLS) ET la
        # sortie gardee (#1609 : ni la box, ni son reseau). Aucun client du
        # relais ne se fabrique ailleurs.
        _clients[mode] = egress.client_async(mode)
    return _clients[mode]


_EXT_MEDIA = (".m3u8", ".mpd", ".mp4", ".m4v", ".webm", ".m4a", ".mp3", ".ogg", ".oga")
_CT_MEDIA = ("application/x-mpegurl", "application/vnd.apple.mpegurl",
             "application/dash+xml", "audio/mpegurl", "audio/x-mpegurl")
# Les SEGMENTS d'un flux : ce sont eux qu'il ne faut PAS noter.
_EXT_SEGMENT = (".ts", ".m4s", ".aac", ".vtt")


def _est_media(ct: str, chemin: str) -> bool:
    c = chemin.lower().split("?")[0]
    if c.endswith(_EXT_SEGMENT):
        return False
    if any(t in ct for t in _CT_MEDIA):
        return True
    if c.endswith(_EXT_MEDIA):
        return True
    # `video/mp4` sur une URL sans extension : un fichier servi par une API.
    return ct.startswith(("video/", "audio/")) and "mp2t" not in ct


def _est_manifeste(ct: str, chemin: str) -> bool:
    """Un manifeste de flux : HLS ou DASH, par type déclaré ou par extension."""
    c = chemin.lower().split("?")[0]
    return (any(t in ct for t in _CT_MEDIA) or c.endswith((".m3u8", ".mpd")))


# ROBOTS (#4290). Le relais est public (origines `surf-*`) : les robots d'aperçu de Meta (facebookexternalhit,
# meta-externalagent) y suivaient ~4 000 liens par heure sur gk2, 2/3 sur /robots.txt, presque tous abandonnés (499)
# pendant que le relais allait quand même chercher l'amont. Un relais de lecture n'a rien à offrir à un robot :
# /robots.txt est répondu ICI (tout interdit), et un agent qui se déclare robot est refusé avant toute sortie.
# Le rendu headless (MARQUEUR_UA) et les navigateurs ne sont jamais concernés.
_ROBOTS_TXT = b"User-agent: *\nDisallow: /\n"
_UA_ROBOTS = ("facebookexternalhit", "meta-externalagent", "facebookcatalog", "bot", "crawler", "spider",
              "slurp", "bingpreview", "embedly", "whatsapp", "telegram", "skypeuripreview", "python-requests",
              "curl/", "wget/", "go-http-client", "httpx", "scrapy", "headlesschrome")
_ENTETES_ROBOTS = [("x-robots-tag", "noindex, nofollow, noarchive"), ("cache-control", "public, max-age=86400")]


def est_robot(ua: str) -> bool:
    """Vrai si l'agent se DÉCLARE robot (ou client d'outillage). Jamais pour un agent vide ni pour le rendu headless."""
    u = (ua or "").lower()
    if not u or rendu.MARQUEUR_UA.lower() in u:
        return False
    return any(m in u for m in _UA_ROBOTS)


def reponse_robot(chemin: str, ua: str):
    """(code, en-têtes, corps) à servir SANS sortir vers l'amont, ou None si la requête suit son cours."""
    if chemin.split("?", 1)[0] == "/robots.txt":
        return 200, [("content-type", "text/plain; charset=utf-8")] + _ENTETES_ROBOTS, _ROBOTS_TXT
    if est_robot(ua):
        return 403, [("content-type", "text/plain; charset=utf-8")] + _ENTETES_ROBOTS, b"relais en lecture : robots refuses\n"
    return None


async def _lire_corps(receive) -> bytes:
    corps = b""
    while True:
        ev = await receive()
        corps += ev.get("body", b"")
        if not ev.get("more_body"):
            break
    return corps


def _bannette(cible: str, message: str, code: int = 502) -> bytes:
    return (
        "<!doctype html><meta charset=utf-8>"
        "<style>body{background:#0a0a0f;color:#e8e6d9;font:15px/1.6 system-ui;"
        "margin:0;display:grid;place-items:center;height:100vh;text-align:center}"
        "div{max-width:32rem;padding:2rem}b{color:#00d4ff}"
        "small{color:#6b6b7a}</style><div>"
        "<p>🛰️ <b>SecuBox Surf</b></p>"
        "<p>" + message + "</p>"
        "<p><small>" + cible + " · relais en lecture, pisteurs coupés</small></p>"
        # UN BOUTON RETOUR, PAS UN CUL-DE-SAC (#1357). Beaucoup de « injoignable »
        # viennent d'un portail de consentement (first-id.fr et consorts) que le
        # DNS de la box bloque a dessein : ce n'est pas une panne, c'est une
        # protection. On offre le retour au Hall plutot qu'un mur.
        "<p style=\"margin-top:1.4rem\">"
        "<button onclick=\"parent.postMessage({sbx:'surf-vide'},'*')\" "
        "style=\"background:#00d4ff;color:#04222a;border:0;border-radius:8px;"
        "padding:.5rem 1rem;font-weight:700;cursor:pointer\">← Revenir</button></p>"
        "<p><small>Ce domaine est souvent un pisteur de consentement, "
        "coupé par le pare-feu de la box.</small></p>"
        "</div>"
    ).encode()


async def app(scope, receive, send):
    if scope["type"] != "http":
        return

    entetes_in = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
    hote_proxy = entetes_in.get("host", "").split(":")[0]
    cible = relais.cible_de(hote_proxy)

    async def repond(code, entetes, corps):
        await send({"type": "http.response.start", "status": code,
                    "headers": [(k.encode(), v.encode()) for k, v in entetes]})
        await send({"type": "http.response.body", "body": corps})

    # STREAMING (#2962) : pour le passthrough brut (images, polices, médias —
    # jamais réécrits), on envoie l'amont morceau par morceau au lieu de le
    # bufferiser entier en RAM. Un flux vidéo complet chargé via `r.content`
    # a vidé la RAM+swap de la box le 2026-10-19 (pic 3.2G + swap 4.9G).
    async def repond_stream(code, entetes, octets):
        await send({"type": "http.response.start", "status": code,
                    "headers": [(k.encode(), v.encode()) for k, v in entetes]})
        async for morceau in octets:
            if morceau:
                await send({"type": "http.response.body", "body": morceau,
                            "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    chemin0 = scope.get("raw_path", scope["path"].encode()).decode()

    # ── APPRENDRE UNE FOIS (#1366) ──────────────────────────────────────────
    # `POST surf-<site>.../_sbx/jarre` avec {cookies:{nom:valeur}} seme le bocal
    # pour CE site ; `GET .../_sbx/jarre` rend l'etat. C'est ainsi qu'on franchit
    # un portail qui, sinon, ne pose jamais son cookie (il redirige avant) : on
    # colle une fois les cookies d'une session reelle, et le relais les rejoue.
    if cible and chemin0.startswith("/_sbx/jarre"):
        if scope["method"] == "POST":
            corps0 = await _lire_corps(receive)
            try:
                import json as _json
                d = _json.loads(corps0 or b"{}")
                n = jarre.pose_manuel(cible, d.get("cookies", {}))
                await repond(200, [("content-type", "application/json")],
                             _json.dumps({"ok": True, "cookies": n}).encode())
            except Exception as e:  # noqa: BLE001
                await repond(400, [("content-type", "application/json")],
                             ('{"ok":false,"detail":"%s"}' % type(e).__name__).encode())
        else:
            import json as _json
            await repond(200, [("content-type", "application/json")],
                         _json.dumps({"ok": True, "jarre": jarre.etat()}).encode())
        return

    # ── LE LECTEUR DE LA COPIE CARBONE (#1323) ─────────────────────────────
    # Une page figee n'a plus son lecteur : on lui en prete un. hls.js est
    # servi par le relais, sur l'origine du site — le charger depuis un CDN
    # ferait sortir le navigateur du relais pour lire une video qui, elle, y
    # reste. Servi par nous, il ne trahit rien.
    if chemin0 == "/_sbx/hls.js":
        try:
            octets = _HLS_JS.read_bytes()
        except OSError:
            await repond(404, [("content-type", "text/plain")], b"lecteur absent")
            return
        await repond(200, [("content-type", "application/javascript"),
                           ("content-length", str(len(octets))),
                           ("cache-control", "public, max-age=86400")], octets)
        return

    # ── MOISSON (#1323) : garder chez soi ce qu'on a ecoute ─────────────────
    # `POST surf-<site>.../_sbx/moisson` avec {url, titre} va CHERCHER le media
    # par l'egress du relais — pas depuis le navigateur — et en garde une copie
    # locale. C'est un GESTE, jamais un passage automatique : rien n'est
    # moissonne sans qu'on le demande. `GET` rend ce qui est garde ;
    # `GET .../_sbx/moisson/<cle>` sert la piece, sans ressortir.
    if cible and chemin0.startswith("/_sbx/moisson"):
        import json as _json
        reste = chemin0[len("/_sbx/moisson"):].strip("/")
        if scope["method"] == "GET" and reste:
            p = moisson.chemin_de(reste)
            if not p:
                await repond(404, [("content-type", "application/json")],
                             b'{"ok":false,"detail":"piece inconnue"}')
                return
            fiche = next((e for e in moisson.liste() if e["cle"] == reste), {})
            # `Accept-Ranges: none` : on sert la piece entiere. Le Range
            # partiel viendra quand un lecteur le reclamera vraiment ; annoncer
            # un support qu'on n'a pas ferait echouer la lecture en silence.
            await repond(200, [("content-type", fiche.get("mime", "application/octet-stream")),
                               ("content-length", str(p.stat().st_size)),
                               ("accept-ranges", "none"),
                               ("cache-control", "private, max-age=3600")],
                         p.read_bytes())
            return
        if scope["method"] == "GET":
            await repond(200, [("content-type", "application/json")],
                         _json.dumps({"ok": True, "moisson": moisson.liste()},
                                     ensure_ascii=False).encode())
            return
        if scope["method"] == "DELETE" and reste:
            ok = moisson.oublie(reste)
            await repond(200 if ok else 404, [("content-type", "application/json")],
                         _json.dumps({"ok": ok}).encode())
            return
        if scope["method"] == "POST":
            corps0 = await _lire_corps(receive)
            try:
                d = _json.loads(corps0 or b"{}")
                url = str(d.get("url") or "").strip()
                titre = str(d.get("titre") or "").strip()
                if not url.startswith(("http://", "https://")):
                    raise ValueError("adresse non http(s)")
                deja = moisson.deja(url)
                if deja:
                    # Deja garde : on rend la fiche existante plutot que de
                    # retelecharger. Un second clic ne doit pas couter un media.
                    await repond(200, [("content-type", "application/json")],
                                 _json.dumps({"ok": True, "deja": True, "piece": deja},
                                             ensure_ascii=False).encode())
                    return
                # MÊME SORTIE QUE LE RELAIS. Un média servi depuis un
                # `.onion` doit être moissonné DANS le tunnel : sortir en
                # direct le rendrait injoignable, et trahirait la visite.
                cl = _client("tor" if egress._onion(cible) else "direct")
                r = await cl.get(url, follow_redirects=True,
                                 headers={"user-agent": "SecuBox-Surf/moisson"})
                if r.status_code >= 400:
                    raise ValueError(f"source en {r.status_code}")
                mime = (r.headers.get("content-type") or "").split(";")[0].strip()
                piece = moisson.range_media(url, titre, mime, r.content, origine=cible)
                await repond(200, [("content-type", "application/json")],
                             _json.dumps({"ok": True, "piece": piece},
                                         ensure_ascii=False).encode())
            except Exception as e:  # noqa: BLE001 — la cause exacte aide l'operateur
                await repond(400, [("content-type", "application/json")],
                             _json.dumps({"ok": False, "detail": str(e)[:160]},
                                         ensure_ascii=False).encode())
            return
        await repond(405, [("content-type", "application/json")],
                     b'{"ok":false,"detail":"methode refusee"}')
        return

    # ── JARRE D'ETAT (#1235) ────────────────────────────────────────────────
    # `POST surf-<site>.../_sbx/etat` avec {local:{…}, session:{…}} retient le
    # storage capture par le script de tete ; `GET` rend l'etat retenu. Le rejeu
    # se fait par INJECTION inline dans la tete (voir reecris_html), pas ici.
    if cible and chemin0.startswith("/_sbx/etat"):
        import json as _json
        if scope["method"] == "POST":
            corps0 = await _lire_corps(receive)
            try:
                d = _json.loads(corps0 or b"{}")
                n = jarre.apprend_etat(cible, d.get("local"), d.get("session"))
                await repond(200, [("content-type", "application/json")],
                             _json.dumps({"ok": True, "n": n}).encode())
            except Exception as e:  # noqa: BLE001
                await repond(400, [("content-type", "application/json")],
                             ('{"ok":false,"detail":"%s"}' % type(e).__name__).encode())
        else:
            await repond(200, [("content-type", "application/json")],
                         _json.dumps({"ok": True, "etat": jarre.etat_pour(cible)}).encode())
        return

    # Origine mal formée : on ne devine pas une cible, on le dit.
    if not cible:
        await repond(400, [("content-type", "text/html; charset=utf-8")],
                     _bannette(hote_proxy or "?",
                               "Cette adresse ne nomme aucun site à relayer.", 400))
        return

    # ROBOTS (#4290) : réponse locale, aucune sortie vers l'amont.
    _rob = reponse_robot(chemin0, entetes_in.get("user-agent", ""))
    if _rob is not None:
        await repond(*_rob)
        return

    # PRÉFLIGHT CORS (#1235). Un fetch cross-origine entre hôtes relayés (avec
    # identifiants ou en-tête non simple) déclenche un OPTIONS préalable : on y
    # répond nous-mêmes, sans aller à l'amont — qui ne connaît pas nos origines
    # `surf-*` et renverrait un refus.
    if scope["method"] == "OPTIONS" and entetes_in.get("origin"):
        acrh = entetes_in.get("access-control-request-headers", "*")
        await repond(204, [
            ("access-control-allow-origin", entetes_in["origin"]),
            ("access-control-allow-credentials", "true"),
            ("access-control-allow-methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS"),
            ("access-control-allow-headers", acrh),
            ("access-control-max-age", "600"),
            ("vary", "Origin"),
        ], b"")
        return

    chemin = scope.get("raw_path", scope["path"].encode()).decode()
    qs = scope.get("query_string", b"").decode()

    # ORIGINE DE PISTEUR / PORTAIL DE CONSENTEMENT.
    #
    # On ne le relaie pas — mais avant de fermer, on regarde s'il porte une URL
    # de RETOUR dans sa query (redirect=, return=, r=, url=...). Ces portails
    # (first-id, etc.) y mettent toujours la page d'ou l'on vient. Plutot que de
    # laisser le site en carafe (« bfmtv perdu »), on SAUTE le portail : on
    # renvoie le navigateur directement a cette page, relayee. Sinon, 204.
    def _saut_portail():
        """L'URL de retour d'un portail, relayee — ou None.

        Deux formes : soit un parametre porte l'URL de retour COMPLETE, soit —
        cas de first-id — l'hote et le chemin sont SEPARES (redirectHost +
        redirectUri). On gere les deux.
        """
        q = parse_qs(qs)
        # Forme separee : redirectHost + redirectUri.
        hote_r, uri_r = None, ""
        for k, v in q.items():
            kl = k.lower()
            if v and kl in ("redirecthost", "host", "returnhost"):
                hote_r = unquote(v[0])
            if v and kl in ("redirecturi", "uri", "returnuri", "path"):
                uri_r = unquote(v[0])
        if hote_r and hote_r.startswith(("http://", "https://")):
            rp = relais.urlsplit(hote_r)
            if rp.hostname and not relais.est_pisteur(rp.hostname):
                chemin = uri_r if uri_r.startswith("/") else (rp.path or "/")
                return "https://" + relais.origine_de(rp.hostname) + chemin
        # Forme complete : une URL http(s) dans un parametre.
        for vals in q.values():
            for cand in vals:
                c = unquote(cand)
                if c.startswith(("http://", "https://")):
                    rp = relais.urlsplit(c)
                    if rp.hostname and not relais.est_pisteur(rp.hostname):
                        return ("https://" + relais.origine_de(rp.hostname)
                                + (rp.path or "/") + (("?" + rp.query) if rp.query else ""))
        return None

    if relais.est_pisteur(cible):
        dest = _saut_portail()
        if dest:
            await repond(302, [("location", dest)], b"")
            return
        await repond(204, [("content-type", "text/plain")], b"")
        return
    schema = egress.schema_pour(cible)
    base = schema + "://" + cible + "/"
    cible_url = schema + "://" + cible + chemin + (("?" + qs) if qs else "")
    mode = "tor" if egress._onion(cible) else "direct"

    # On transmet la méthode et le corps (formulaires de recherche, etc.), mais
    # on filtre les en-têtes qui trahiraient l'origine proxy ou casseraient la
    # négociation. `Host` est réécrit vers la vraie cible.
    methode = scope["method"]
    corps_req = await _lire_corps(receive) if methode in ("POST", "PUT", "PATCH") else None
    entetes_req = dict(egress.ENTETES_NAV)
    entetes_req["Host"] = cible
    # LE BOCAL A COOKIES REJOUE CE QU'ON A APPRIS (#1366) : consentement,
    # session. On fusionne avec ce que le navigateur presente (lui prioritaire).
    ck = jarre.entete(cible, entetes_in.get("cookie", ""))
    if ck:
        entetes_req["Cookie"] = ck
    if "content-type" in entetes_in and corps_req is not None:
        entetes_req["Content-Type"] = entetes_in["content-type"]

    rap = relais.Rapport(cible=cible, egress=mode)

    def sur_hote(h: str):
        if relais.est_pisteur(h):
            return None
        return relais.origine_de(h)

    # ── COPIE CARBONE (#1235) : rendu headless figé pour les sites lourds ────
    # BFM/Altice & co. ne se rendent pas dans le contexte tiers de l'overlay
    # (ballet consentement/first-id qui n'aboutit pas -> écran noir). On les rend
    # en headless TOP-LEVEL (qui passe le ballet et coupe les pisteurs comme
    # d'habitude), on FIGE le DOM et on le sert statique. GET seulement. Le rendu
    # headless requête lui-même le relais avec un UA marqué -> on ne re-déclenche
    # pas de rendu (garde anti-récursion). Si le rendu manque/échoue, on retombe
    # sur la voie légère normale.
    ua = entetes_in.get("user-agent", "")
    # DOCUMENTS SEULEMENT. La copie carbone ne vaut que pour la PAGE : l'appliquer
    # aux sous-ressources (CSS/JS/images) les ferait « rendre » par Chromium et
    # servir en text/html -> Firefox les bloque (OpaqueResponseBlocking), et un
    # Chromium par sous-ressource ferait exploser le cout (502). On se limite aux
    # navigations : Sec-Fetch-Dest=document, ou a defaut un Accept qui veut du HTML.
    dest = entetes_in.get("sec-fetch-dest", "")
    accept = entetes_in.get("accept", "")
    # LE CONTENU SURF VIT DANS UNE IFRAME (l'overlay du Hall) : le navigateur
    # envoie Sec-Fetch-Dest=iframe (ou frame), PAS document. Il faut donc les
    # accepter, sinon la carbone ne se declenche jamais pour l'utilisateur (elle
    # ne marchait qu'en acces direct). On EXCLUT les sous-ressources
    # (style/script/image/font/empty) qui ne doivent jamais etre « rendues ».
    est_document = (dest in ("document", "iframe", "frame", "nested-document")
                    or (dest == "" and "text/html" in accept))
    veut_carbone = ("_sbxr" in qs) or (jarre._domaine(cible) in _SITES_LOURDS)
    _figer_leger = False
    if (methode == "GET" and veut_carbone and est_document
            and rendu.MARQUEUR_UA not in ua and rendu.disponible()):
        url_surf = "https://" + hote_proxy + chemin + (("?" + qs) if qs else "")
        # LE RENDU NE TIENT PAS DANS UNE REQUETE, ET N'AVAIT PAS A ESSAYER.
        # Chromium met ~40 s ; HAProxy coupe a 30 (`timeout client/server` de
        # la section defaults — le `proxy_read_timeout 120s` de nginx ne s'y
        # oppose pas, il est EN AVAL du plus court). Attendre la copie carbone
        # dans la requete, c'etait donc garantir la page « Service recovering »
        # au PREMIER visiteur d'un article, a chaque fois.
        #
        # On attend maintenant un budget BORNE, puis on rend la voie legere
        # FIGEE — lisible, sans ballet de consentement — pendant que la copie
        # se termine en fond et se met en cache. Le visiteur suivant, lui, a la
        # carbone immediatement. Personne n'attend plus pour rien.
        rendu_fait = None
        tache = _tache_rendu(url_surf)
        if tache is not None:
            try:
                # `shield` : le delai d'attente ne doit pas ANNULER le rendu.
                # Sans lui, on jetterait a 18 s un travail de 40 s deja engage,
                # et le visiteur suivant le relancerait de zero.
                rendu_fait = await asyncio.wait_for(asyncio.shield(tache),
                                                    _ATTENTE_CARBONE)
            except asyncio.TimeoutError:
                # La copie n'est pas prête : elle se termine en fond et servira
                # au visiteur suivant. Celui-ci a la voie légère figée.
                rendu_fait = None
            except Exception:  # noqa: BLE001 — un rendu qui casse ne casse pas la page
                rendu_fait = None
        if rendu_fait:
            dom, medias_vus = rendu_fait
            # Le DOM rendu porte DEJA des origines surf (le relais les a
            # reecrites pour Chromium). fige() ne doit pas les re-reecrire
            # (surf-surf--… casse le CSS) : on laisse les hotes deja surf, on ne
            # rabat vers surf que les URL BRUTES ajoutees par le JS.
            def sur_hote_fige(h):
                if h.endswith("." + relais.SUFFIXE):
                    return None
                if relais.est_pisteur(h):
                    return None
                return relais.origine_de(h)
            corps = (await asyncio.to_thread(relais.fige, dom, base, sur_hote_fige, medias_vus)).encode()
            # NO-STORE (#1235) : sinon le navigateur garde une version (parfois la
            # legere d'avant) et ne re-fetche pas la carbone. On veut toujours du
            # frais pour un site lourd.
            sortie = [("content-type", "text/html; charset=utf-8"),
                      ("content-length", str(len(corps))),
                      ("cache-control", "no-store, must-revalidate"),
                      ("x-surf-cible", cible), ("x-surf-rendu", "carbone")]
            org = entetes_in.get("origin", "")
            if org:
                sortie += [("access-control-allow-origin", org),
                           ("access-control-allow-credentials", "true"),
                           ("vary", "Origin")]
            await repond(200, sortie, corps)
            return
        # RENDU ECHOUE (timeout, contention arm64, page maigre) : on NE sert PAS
        # la voie legere BRUTE — son JS rejouerait le ballet first-id -> écran
        # noir. On FIGE la voie legere : la coquille SSR stylee, sans scripts,
        # sans ballet. L'utilisateur ne voit jamais first-id ; au pire un article
        # sans son corps JS (mais lisible et propre).
        _figer_leger = True

    # STREAM (#2962) : l'amont s'ouvre en flux, jamais en corps déjà chargé.
    # Le passthrough brut (plus bas) relaie chaque morceau sans jamais le
    # tenir en entier en RAM ; les branches qui réécrivent (HTML/CSS/JS/
    # manifeste — toujours du texte, jamais quelques centaines de Mo) lisent
    # le corps explicitement via `r.aread()` une fois le type connu.
    _cm = _client(mode).stream(methode, cible_url, headers=entetes_req,
                               content=corps_req)
    try:
        r = await _cm.__aenter__()
    except httpx.HTTPError as e:
        # LA SORTIE NE MENE QU'A L'EXTERIEUR (#1609) : une destination de la
        # box ou de son reseau est refusee net — pas de saut de portail, pas
        # de repli, et on le dit comme un refus, pas comme une panne.
        if egress.refus_de(e):
            await repond(403, [("content-type", "text/html; charset=utf-8"),
                               ("cache-control", "no-store")],
                         _bannette(cible, "Cette adresse mène à la box ou à son "
                                   "réseau local : le relais ne l'ouvre pas.", 403))
            return
        # Un portail injoignable (DNS bloque par la box) porte souvent l'URL de
        # retour : on saute le portail plutot que d'echouer.
        dest = _saut_portail()
        if dest:
            await repond(302, [("location", dest)], b"")
            return
        await repond(502, [("content-type", "text/html; charset=utf-8")],
                     _bannette(cible, "Injoignable (%s)." % type(e).__name__))
        return

    try:
        # ON APPREND CE QUE L'AMONT POSE, avant de le reecrire pour le navigateur.
        try:
            set_cookies = r.headers.get_list("set-cookie")
        except AttributeError:
            sc = r.headers.get("set-cookie")
            set_cookies = [sc] if sc else []
        if set_cookies:
            # #3355 : verrou threading + écriture disque : hors de la boucle asyncio
            await asyncio.to_thread(jarre.apprend, cible, set_cookies)

        entetes_out = relais.reecris_entetes(dict(r.headers), base, rap, sur_hote,
                                             origine_req=entetes_in.get("origin", ""))
        ct = r.headers.get("content-type", "").lower()

        # ── L'ARDOISE DU RENDU (#1323) ──────────────────────────────────────
        # Quand c'est le Chromium de la copie carbone qui demande, et qu'on lui
        # sert un MEDIA, on le note : la page figee n'aura plus de JS pour aller
        # le chercher, et c'est cette trace qui lui rendra une source jouable.
        #
        # ON NE NOTE QUE LES MANIFESTES ET LES FICHIERS ENTIERS. Un flux HLS, ce
        # sont des centaines de segments `.ts` : les enregistrer noierait le seul
        # renseignement utile — l'adresse du manifeste, qui les liste tous.
        if rendu.MARQUEUR_UA in ua and r.status_code < 400 and _est_media(ct, chemin):
            rendu.observe(cible_url)

        # ── PASSTHROUGH SANS BUFFER (#2962) ──────────────────────────────────
        # Images, polices, médias, JSON : jamais réécrits, donc jamais besoin
        # du corps entier en mémoire. On relaie directement les morceaux de
        # l'amont — c'est LÀ que vivait la fuite (`corps = r.content` sur un
        # fichier vidéo complet de plusieurs centaines de Mo).
        est_recrit = (("text/html" in ct) or _est_manifeste(ct, chemin)
                      or ("css" in ct) or ("javascript" in ct or "ecmascript" in ct))
        if not est_recrit:
            sortie = list(entetes_out.items())
            sortie.append(("x-surf-cible", cible))
            await repond_stream(r.status_code, sortie, r.aiter_bytes())
            return

        await r.aread()
        # #3355 : la réécriture est du CPU pur (regex sur tout le corps) : hors de la boucle asyncio, sinon une grosse page
        # bloque toutes les autres requêtes du relais pendant des centaines de ms.
        if "text/html" in ct and _figer_leger:
            # REPLI FIGÉ (#1235) : le rendu carbone a echoue, mais c'est un site
            # lourd : on FIGE la voie legere (scripts retires) pour ne pas rejouer le
            # ballet first-id. r.text est le HTML BRUT amont -> sur_hote normal
            # (raw -> surf), pas de double-reecriture.
            corps = (await asyncio.to_thread(relais.fige, r.text, base, sur_hote)).encode()
            # ON DIT LAQUELLE DES DEUX ON SERT. Les deux voies rendent du HTML figé
            # d'apparence voisine ; sans cet en-tête, diagnostiquer « pourquoi cette
            # page n'a pas sa copie carbone » demande de deviner.
            entetes_out["x-surf-rendu"] = "leger-fige"
        elif "text/html" in ct:
            # JARRE D'ETAT (#1235) : on REINJECTE le storage retenu pour cet hote,
            # inline dans la tete, AVANT les scripts du site (pendant du Cookie
            # rejoue pour les cookies). Le script de tete le pose dans
            # localStorage/sessionStorage et capture ensuite les mutations.
            import json as _json
            etat_js = _json.dumps(jarre.etat_pour(cible), ensure_ascii=False)
            etat_js = (etat_js.replace("<", "\\u003c").replace(">", "\\u003e")
                              .replace("&", "\\u0026"))
            corps = (await asyncio.to_thread(relais.reecris_html, r.text, base, rap, sur_hote,
                                             etat_js=etat_js)).encode()
        elif _est_manifeste(ct, chemin):
            # LE FLUX AUSSI PASSE PAR LA BOX. Un manifeste laissé tel quel cite ses
            # pistes en direct : la page viendrait de la box, la vidéo du CDN — et
            # c'est la vidéo qui pèse et qui trace. Cf. relais.reecris_manifeste.
            try:
                corps = (await asyncio.to_thread(relais.reecris_manifeste, r.text, base, sur_hote)).encode()
            except Exception:  # noqa: BLE001 — un manifeste illisible passe tel quel
                corps = r.content
        elif "css" in ct:
            corps = (await asyncio.to_thread(relais.reecris_css, r.text, base, rap, sur_hote)).encode()
        else:
            # "javascript" in ct or "ecmascript" in ct — seule autre branche
            # réécrite, cf. `est_recrit` plus haut.
            # ON NE REECRIT PAS LE JS EN GENERAL (indecidable), MAIS SI : les URL
            # ABSOLUES DES PORTAILS DE CONSENTEMENT (#1362). BFM/Altice cite
            # « https://gate.first-id.fr/... » en dur dans son bundle ; sans cette
            # passe, la navigation partait vers le vrai portail (CSP + DNS de la box
            # la bloquent) et le site restait coince. On remplace ces hotes-la, et
            # eux seuls, par leur origine surf — le relais capte alors la redirection
            # et renvoie a la page de retour.
            try:
                corps = (await asyncio.to_thread(relais.reecris_portails, r.text)).encode()
            except Exception:  # noqa: BLE001 — un JS binaire/exotique reste tel quel
                corps = r.content
    finally:
        await _cm.__aexit__(None, None, None)

    sortie = [(k, v) for k, v in entetes_out.items()
              if k.lower() not in ("content-length",)]
    sortie.append(("content-length", str(len(corps))))
    sortie.append(("x-surf-cible", cible))
    await repond(r.status_code, sortie, corps)
