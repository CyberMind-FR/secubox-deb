<!-- SPDX-License-Identifier: LicenseRef-CMSD-1.0 -->
# secubox-ytsas

YouTube/web-media SAS for SecuBox (LXC-native).

Paste a YouTube (or any yt-dlp-supported site) link, pull it into a staging space and watch it in the browser (HTTP Range) — then decide: Garder (conserve) or leave ephemeral with an opt-in purge TTL. The yt-dlp fetch engine runs isolated in a dedicated LXC (cookie vault for age-gated/private videos stays inside it); the host only proxies an authenticated vhost and mediates the conserve pipeline — video to PeerTube, audio (mp3/flac/…) to Lyrion; ffmpeg (ffprobe) lets the host resolve ambiguous containers precisely.

Paquet Debian : version `0.2.12-1~bookworm1`, architecture `all`.

## Contenu

- `conf/` : configuration livrée
- `lxc/` : fichiers du module
- `menu.d/` : entrée de menu
- `nft/` : fichiers du module
- `nginx/` : route nginx
- `sbin/` : exécutables
- `systemd/` : unités systemd
- `tests/` : tests
- `www/` : interface web

## Exécution

Socket Unix : `/run/secubox/aggregator.sock`.
- `secubox-ytsas-conserve.service` : SecuBox ytsas → PeerTube conserve queue processor, lance `secubox-ytsas-conserve`
- `secubox-ytsas-conserve.timer` : SecuBox ytsas conserve — drain the PeerTube upload queue
- `secubox-ytsas.service` : SecuBox YouTube SAS (yt-dlp fetch + FastAPI), lance `python3`

## Dépendances SecuBox

`secubox-core`.

## Tests

4 fichier(s) de test. Lancer : `python3 -m pytest packages/secubox-ytsas`.

## Refus d'authentification mis en cache (0.8.13)

Un `POST /add` (ou `/retry`, `/title`) refusé faute de cookies valables rend `401 {error, auth_required: true,
cookies_a_renouveler: true}`. Le refus est mémorisé par adresse : tant que le coffre de cookies n'a pas changé (inode, taille,
mtime) et pendant `YTSAS_REFUS_AUTH_MIN` minutes (30 par défaut), la même adresse reçoit aussitôt le même 401 **sans relancer
yt-dlp**. Un dépôt `POST /cookies` lève le cache immédiatement. Chaque yt-dlp est lancé dans son propre groupe de processus et,
au délai (sonde 120 s, playlist 90 s, flux 90 s, téléchargement `YTSAS_DELAI_TELECHARGEMENT_S`, 3 h par défaut), le groupe
entier est tué : deno et bgutil compris, aucun orphelin (#4055).

## Flux du compte YouTube (0.4.0, chaînes et playlists 0.7.0)

`GET /api/v1/ytsas/flux?type=envie|propositions|abonnements|historique|chaines|playlists&limite=24` : les listes que YouTube tient pour le compte dont
les cookies sont dans le coffre (`/var/lib/secubox/ytsas/cookies.txt`). **Lecture seule**, une requête à plat (`yt-dlp --flat-playlist`),
rien n'est téléchargé ni modifié. Cache 15 min (`YTSAS_FLUX_TTL`), un appel à la fois par flux, repli sur la dernière lecture si YouTube
refuse (`perime: true`). `GET /api/v1/ytsas/flux/vignette/<id>` sert la vignette par la box (hôtes ytimg / ggpht seulement).
`chaines` (chaînes suivies : nom, handle, abonnés, vidéos, avatar, seulement s'ils sont fournis) et `playlists` (id, titre, chaîne,
miniature ; le nombre de vidéos n'est pas fourni par la lecture à plat) lisent `feed/channels` et `feed/playlists`.
`GET /api/v1/ytsas/flux/chaine/<id>` (dernières vidéos ; `UC` + 22 caractères ou `@handle`) et `GET /api/v1/ytsas/flux/playlist/<id>`
(`PL|UU|LL|FL|OL` + 10 à 40 caractères) : motif strict, 400 sinon, l'adresse transmise à yt-dlp est construite par le service, jamais
fournie. Mêmes cache, repli `perime` + `cause`, erreurs et en-tête que la liste ; réponse `{type, id, titre, items, en_cache, perime, date}`.
Les avatars et miniatures de ces listes passent par `/flux/vignette/<clé opaque de 11 caractères>`.
Sans cookies : 401. Ces routes exigent l'en-tête `X-Sbx-Flux: 1`, posé uniquement par le Hall après `auth_request` ; elles sont
refusées en accès direct. Carte du Hall : `secubox-webos` « Flux YouTube ».

## Administration du flux (0.8.0)

Onglet « Administration du flux » de la page admin (`www/ytsas/index.html`), à côté de la carte du Hall. Routes de l'application du LXC,
réservées à l'administrateur :

- `GET /api/v1/ytsas/flux/etat` : cookies (`present`, `mtime`, `stale`, `verdict` ; jamais le contenu), état de chaque liste
  (`date`, `age_s`, `videos`, `perime`, `cause` = `cookies` | `youtube` | `absent`, `derniere_tentative`, `duree_s`, `relance_dans_s`) et
  diagnostic (`ytdlp`, `js` = moteurs trouvés dans le PATH, `cache`, `echecs` assainis, 10 au plus). Lecture du cache fichier et de
  `.flux/_etat.json` : aucune lecture YouTube. Seule la version de yt-dlp (`--version`, argv fixe) est lue, mémorisée 10 minutes.
- `POST /api/v1/ytsas/flux/actualiser/<liste>` : relance forcée d'UNE liste. Une relance à la fois (409), au plus une par liste toutes les
  30 s (429 + `reessayer_dans`), 409 sans cookies, 502 avec `cause` si YouTube refuse sans ancien cache ; avec un ancien cache : 200,
  `ok: false`, `perime: true` et la cause. Lecture seule du compte.
- `POST /api/v1/ytsas/flux/vider/<liste>` : supprime le cache de cette liste seulement.
- `POST /api/v1/ytsas/cookies` : dépose un `cookies.txt` Netscape dans le coffre (0600). **Refusé (400, `cause: "sans_session"`)**
  si le fichier ne contient aucun cookie de session Google/YouTube (`__Secure-1PSID`, `SAPISID`, `LOGIN_INFO`… sur un domaine
  google/youtube) — un export fait déconnecté ou tronqué est rejeté sans écraser le coffre existant (#3837). Validation par les
  seuls NOMS des cookies, jamais leurs valeurs (`lxc/app/cookies_verif.py`).
  **Administration seule (#1048)** : même garde que le Flux ci-dessous ; sans jeton de garde, 401 avant toute lecture du corps,
  et le vhost public rend 404 sur cette route.
- `GET /api/v1/ytsas/cookies/status` : `present`, `mtime`, `stale` sous session vérifiée (vhost admin) ; sans jeton de garde
  (vhost public, Hall), `{"present"}` seulement (#1048).

Garde : nginx (`nginx/ytsas-routes.conf`) exige `auth_request /auth/verify?exige=admin` puis pose `X-Sbx-Garde-Admin`, dont le jeton est
tiré par `install-lxc.sh` (hôte : `/var/lib/secubox/ytsas/garde-admin.jeton` et `/etc/nginx/snippets/secubox-ytsas-garde.conf`, root seul ;
LXC : `/data/ytsas/.garde-admin`). Sans jeton installé, l'application refuse tout. Ces routes ne passent ni par le Hall ni par le vhost public.
