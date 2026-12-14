<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🛡️ secubox-waf-ng — Go WAF engine (`sbxwaf`)

> **WIP / not yet cut over.** This package ships the new host-native Go WAF
> engine that replaces the Python `mitmproxy` inspection layer. The binary and
> package are built and parity-tested; production cutover is **gated** — follow
> [`docs/CUTOVER.md`](docs/CUTOVER.md). See issue #744.

**Category:** Security

## What it is

`sbxwaf` is a single host-native Go binary that reverse-proxies the HAProxy
`mitmproxy_inspector` backend to the internal vhosts while inspecting, blocking,
and banning — a drop-in, perf-first replacement for the `mitmproxy 11` + Python
addons WAF. It shares an extracted core (`internal/forge`, `internal/httpcodec`,
`internal/relay`, `internal/reload`) with the toolbox R3 engine `sbxmitm`.

## Features

- **Vhost routing** — `haproxy-routes.json`, hot-reloaded (mtime); unmapped host → 421 ; adresse isolée par secubox-garde (`/run/secubox/garde/isoles.json`, `--garde-isoles` ; cru seulement si sûr — pas de lien, à secubox-garde ou root, non inscriptible par d'autres — et frais, < 600 s ; adresses publiques jamais exemptées) → page d'explication 200 `no-store`, sans anomalie ni ban, une ligne `isolé-servi` par adresse et par minute (#3800)
- **Regex WAF engine** — `waf-rules.json` (SQLi/XSS/LFI/RCE/CVE…), case-insensitive, hot-reload
- **CMS probes (`cms_wordpress`, `cms_drupal`, `cms_joomla`, `cms_defauts_web`, rules 1.9.0, #4019)** — default paths of a CMS (`wp-login.php`, `wp-admin`, `wp-json`, `?rest_route=`, `xmlrpc.php`, `wlwmanifest.xml`, `wp-includes/`, `wp-content/`, Drupal `core/CHANGELOG.txt`, `sites/default/`, Joomla `administrator`, `components/com_`, `?option=com_`, plus `/.DS_Store`, `cgi-bin/`, `vendor/phpunit/`, `.aws/`, `.svn/`…) on a vhost that does not host that CMS are a probe: banned on the first request (escalate, `ban_seuil` 1), 24 h, then 7 days on a repeat within 30 days (ban store, prefix `cms_sonde:`), logged in `waf-threats.log` as `cms_sonde:<cms>` (`epargne` when the address is protected). Paths are anchored at the start of the path, one leading folder at most (`/blog/wp-login.php`), end of segment; never the body, the query (except the three routing keys) or the UA. A more precise rule hitting the same request (AI CVE filter, block category) names the ban instead. **Exception**: `cms_vhosts` in `vhost_profiles.json` (`{"blog.example.org": ["wordpress"]}`, hot-reloaded): on that vhost, that CMS's category never bans (a more precise rule still applies). `/user/login` is deliberately not a Drupal probe (Gitea). LAN and 127.0.0.1 are never inspected. Rollback: `"enabled": false` on the category.
- **PHP2Shell (`php2shell`, rules 1.7.0)** — multipart bodies sent to a PHP vhost are captured as a stream and checked by structural signatures (`php2shell-001` to `-008`), `detect` mode only: logged, never blocked or banned. A vhost is PHP when its service is listed in `php_services` (`vhost_profiles.json`: nextcloud, roundcube) **or** its normalised host matches a `php_hotes` pattern (shipped: `^(nc|nextcloud|cloud)\.`, `^(webmail|roundcube)\.`; an invalid pattern is rejected alone). Every client is analysed, LAN and 127.0.0.1 included (logged as `local`, never sent to actord). The body is read the way PHP 8.2 reads it: `main/rfc1867.c` transcribed (not `mime/multipart`), sticky `skip_upload` included, and checked against a C oracle built from `rfc1867.c` (reviewer probes, 300 000 random bodies and differential fuzzing, no divergence). Assumed PHP settings: defaults (`max_file_uploads=20`, `file_uploads=On`, `upload_max_filesize` ≥ 1 MiB, no mbstring encoding translation). The capture window is **min(`--max-body-inspect`, 1 MiB)**, whatever the text-inspection cap; up to 16 concurrent multipart captures plus 8 urlencoded ones, so at worst 24 MiB. Log statuses: `multipart-tronque`, `multipart-malforme`, `multipart-limite`, `capture-concurrence` (#3273: full semaphore, 16 multipart or 8 urlencoded captures, signal `genre` 1 or 2; written after the response, at most one line per second per `genre`, the next one carrying `supprimees`, the number of lines dropped meanwhile) (severity `audit` = 10, counted as *states*, not threats, by the panel); every multipart line carries `ja4` and `tool`. `vhost_profiles.json` is read at start only: after editing `php_services` or `php_hotes`, restart `secubox-waf-ng` and check the line `sbxwaf: vhosts PHP armés : N explicites, M motifs`. **Rollback**: set `"enabled": false` on the `php2shell` category of `/etc/secubox/waf/waf-rules.json` (hot reload): no category with a structural signature means no capture at all, and a body kind (XML prologue, start of a WebDAV `PUT`, urlencoded) is captured only while an enabled category reads it. `waf-rules-sync` keeps an operator's `"enabled": false` across upgrades (audited when the shipped copy enables the category); a `true` follows the shipped copy, so a package can still disable a category, and `waf-profils-fusion` never re-adds a `php_services`/`php_hotes` entry the operator removed. Or install the previous package.
- **Equivalent PHP signatures (`roundcube`, `nextcloud`, `php_requete`, rules 1.7.0, #3273)** — three more categories, `"mode": "detect"` and `"enabled": true`, inserted before `php2shell` (which stays last). Same guarantee as PHP2Shell: logged with the real severity of the signature, never blocked, banned or escalated, and the relayed request is untouched. Each signature carries `cve`, `confidence`, `desc` and `source`; thresholds without a primary source carry `"seuil": "provisoire, non sourcé (2026-10-29)"` (`php2shell-002`, `-003`, `-006`, `-007`).
  - `roundcube` (`"services": ["roundcube"]`): `rc-001` `_from` outside the characters the fix accepts (CVE-2025-49113, CVE-2026-114724; critical); `rc-002` session-serialisation markers in a multipart `filename` (high); `rc-003` CR/LF/NUL in IMAP parameters (`_uid`, `_flag`, `_q`, `_filter`, …) or an invalid `_flag` (high); `rc-004` CR/LF/NUL in mail header fields on send (medium; `_to`, `_cc`, `_bcc`, `_message` are deliberately not read); `rc-005` markasjunk `POST` with `_uid` in the query string (low); `rc-006` non-raster image (SVG, EPS, PS, PDF, MVG magic bytes) uploaded as a contact photo or settings image (high).
  - `nextcloud` (`"services": ["nextcloud"]`): `nc-001` anonymous `POST` on a federated-share path while federation is unused (medium); `nc-002` more than 5 such calls per 1 200 s and per IP (high); `nc-003` `PROPPATCH` on `calendar-proxy-read|write` (medium); `nc-004` same, with a Basic user different from the `<uid>` of the path (high); `nc-005` WebDAV `PUT` of a raster name whose first 64 bytes are a non-raster format (medium).
  - `php_requete` (every PHP vhost, no service): `php-001` more than 1 020 parts, `php-002` `DOCTYPE`/`ENTITY` in an XML prologue, `php-003` cookie name that PHP normalises into `__Host-`/`__Secure-`, `php-004` and `php-005` multipart boundary above 70 / 5 120 characters (the status becomes `malforme` above 70 while the PHP counters are kept), `php-006` `PHP_SESSION_UPLOAD_PROGRESS` present, `php-007` PHP-CGI `-d` option probe. `php2shell-005` to `-008` complete PHP2Shell: body without usable length, parts with 9 headers or more, 21 empty file fields or more, more than 1 000 urlencoded variables.
  - Services: a signature with `services` only fires on vhosts of that service; a host recognised only by a `php_hotes` pattern (service empty) gets every family. `federation_vhosts` (in `vhost_profiles.json`, shipped empty, read at start only) lists the Nextcloud hosts whose operator uses federation: absent, every anonymous federated share is a medium signal.
  - What is read per check: the query string and the capture window (`min(--max-body-inspect, 1 MiB)`) already captured by #3257, for each retained name its first and last occurrence plus at most one suspicious middle one (CR, LF, NUL or an invalid IMAP flag character), so a `_uid[]` array cannot hide a CRLF between two clean values, 64 bytes of magic number per file, the XML prologue (4 096 bytes) and the start of a WebDAV `PUT` (64 bytes) captured without a token, the `Cookie` lines, and headers only for the rest. Never a body, file name or parameter value in the log. Tool labels (`behavior_traits` `outil:<label>`, and the `tool` field when empty) aggravate a line but never raise its severity.
  - Rollback: `"enabled": false` per category in `/etc/secubox/waf/waf-rules.json` (hot reload); with no active structural category nothing is captured. `waf-rules-sync` keeps that `false` across upgrades. The panel (`/php/signaux`, cached, flagged `perime` after 10 minutes) shows counts per family, rule, vhost and public address.
  - Known limits: IPv6 addresses are not grouped by /64 for the `nc-002` counter (4 096 IPs at most, so a /64 can fill it); Nextcloud chunking v1 (`/remote.php/dav/uploads/…` v1 layout) is not covered; `nc-004` is a false positive when a client logs in with its e-mail address (identifier different from the `<uid>`), accepted in `detect` and to be measured; `/php/signaux` reads only the current threat log and its `.1` rotation, not older `.N.gz` files. Roundcube `1.6.5+dfsg-1+deb12u12` stays vulnerable to 113386, 114720, 114724, 114725 and 114727: these signatures spot attacks, they do not fix them.
- **Graduated ban** — sliding window (300 s / threshold 3) → WARNING then BAN, append-only threat log
- **sbx-actord load (#3320, 1.33.0)** — in-memory actor graph pruned at the event retention; consolidation incremental through the index every 10 min; proposals recomputed every 90 s (file rewritten only when changed, at least every 5 min for sbxwaf freshness), measures kept at 30 s (event cache 25 s); `--workers` defaults to 1; a rejected batch is replayed event by event; ingestion and evidence ledger written in batches (≤ 256 events / 200 ms per transaction); prune in batches of 5 000 keys; bbolt `NoFreelistSync` + map freelist; unit: `--workers 1`, `GOMEMLIMIT=180MiB GOGC=50`, `MemoryHigh=450M` under `MemoryMax=512M` (1.44.1: steady anonymous memory is ~7 MB, the rest is bbolt page cache, reclaimable; at 200M the 1.28 GB of bases kept being re-read at startup), free-page list written once on clean stop so the next start does not scan the whole bases (#3919). The evidence ledger still has no retention (it is a proof): follow-up.
- **Native nftables bans** — `inet secubox` sets `waf_ban`/`waf_ban6` (4 h), decisions emitted to `sbx-actord` (campaigns, decoys); external blocking bridge removed (#1218)
- **Campagnes et populations (#3919)** — `/waf/campagnes.html` ouvre sur une carte par population d'attaquants (`GET /api/v1/waf/populations`, relevé de fond de 7 jours) : état, types de réseau, pays, cible, 7 jours ; rendu partagé `cartes-campagnes.js` + `reperes.js` (textContent seul), relevé absent → « Relevé indisponible »
- **RGPD cookie-audit** — per `Set-Cookie` JSONL, values SHA-256-hashed (raw value never stored)
- **Media-cache** — 16 MB/obj, 2 GB total, per-vhost keyed, `Flusher` passthrough for progressive media
- **Themed error pages** — 502/503/504 (Host HTML-escaped — no reflected XSS)
- **Hardened** — dedicated `secubox-waf` user, `NoNewPrivileges`, `ProtectSystem=strict`, seccomp, AppArmor enforce, `RuntimeDirectoryPreserve=yes`

## Architecture

```
Internet ──TLS1.3──▶ HAProxy :443 ──▶ backend mitmproxy_inspector
                                         │  (cutover: server → host sbxwaf)
                                         ▼
                       sbxwaf workers (secubox-waf-ng-worker@1..2, 127.0.0.1:808x)
                       ├─ routes → rules → ban (nft) → sbx-actord
                       ├─ cookie-audit · media-cache · error pages
                       ▼
                       backends 10.100.0.0/24
```

## Installation

```bash
sudo apt install secubox-waf-ng
# provision the WAF CA at /etc/secubox/waf/ca/ and the rules at
# /etc/secubox/waf/waf-rules.json (COMPLETE corpus — must contain log4shell),
# then: systemctl enable --now secubox-waf-ng-worker@1 secubox-waf-ng-worker@2
```

## Configuration

- `/etc/secubox/waf/haproxy-routes.json` — vhost → backend map (hot-reload)
- `/etc/secubox/waf/waf-rules.json` — WAF regex rules (hot-reload)
- `/etc/secubox/waf/vhost_profiles.json` — per-vhost adaptive rules (#1080, read at start only):
  `services.<name>.legit_paths`, optional `services.<name>.suppress_categories` (applied to that
  service's legit paths only, #3193 — e.g. `livekit`: `credential_harvest` on `/rtc/v1`), `vhosts`
  (host → service), global `suppress_categories`, `anti_robots`, `cms_vhosts` (host → CMS really hosted, #4019). Conffile edited at runtime: on
  upgrade `waf-profils-fusion` adds the shipped services/vhosts that are missing
  (reference copy `/usr/share/secubox/waf/vhost_profiles.json`), never an operator value.
- `/etc/secubox/waf/ca/` — forge CA (cert + key)
- Logs: `/var/log/secubox/waf/waf-threats.log`, `/var/log/secubox/cookie-audit/server.jsonl`
- Cache: `/var/cache/secubox/waf/media`

## Bans de bloc /24 et compte de service `ai-ban` (#3716, 1.35.0)

Une box d'IA (POC sur gk0) propose des bans à partir des alertes ; elle n'écrit dans le pare-feu de la box que par
trois routes gardées, et un bloc /24 ne se bannit que par `waf-blocs`, en root.

**Table `inet secubox_waf_blocs`** (à part de `inet secubox`, que sbxwaf vide et recrée) : ensemble `blocs4`
(`ipv4_addr`, `interval, timeout`, compteur), chaîne `entree` (crochet `input`, priorité -101, juste avant `waf_drop`),
règle `ct direction original ip saddr @blocs4 counter drop` : seuls les flux ouverts par le bloc sont coupés, les
réponses aux connexions que la box ouvre (DNS, apt, ACME) passent. Fichier livré : `/usr/share/secubox/waf/blocs.nft`.
État root : `/var/lib/secubox-waf-blocs/blocs.json` (dossier root 0700, fichier 0600), fin de chaque bloc. L'unité
`secubox-waf-blocs` rejoue la table et ses blocs (temps **restant**) au démarrage et à chaque rechargement de
`nftables.service` ; la minuterie `secubox-waf-blocs-veille` (60 s, `waf-blocs reparer`) remet ce qui manque après
un `nft -f` direct. IPv4 seulement.

**Gardes de `waf-blocs`** (pour tout ban, adresse ou bloc) : jamais le privé, une plage de
`/etc/secubox/waf/protegees.env` (`SECUBOX_WAF_PROTEGEES=…`, une ligne, virgules), une adresse d'une interface de la
box, ni un point de terminaison WireGuard, ni le CGNAT `100.64.0.0/10`. sbxwaf applique ces plages et le CGNAT à **tous** ses
bans et lève au démarrage ceux qui y sont (#3932). Une source illisible refuse (`garde_illisible`). **Un bloc est refusé tant
que `protegees.env` n'a aucune ligne `SECUBOX_WAF_PROTEGEES`** : derrière un NAT l'adresse publique n'est sur aucune
interface, et le paquet ne la devine pas. Le postinst sème un fichier **commenté** s'il est absent (jamais écrasé) ;
l'administrateur y écrit l'IPv4 publique en /32 et le préfixe IPv6 de la box (ou la ligne vide
`SECUBOX_WAF_PROTEGEES=` s'il n'y a rien de plus à protéger), puis redémarre `secubox-waf-ng` pour sbxwaf.

**Verbes `wafctl`** (le compte `secubox` les a par sudo ; `ban-bloc` et `unban-bloc` passent par `systemd-run`) :

| Verbe | Effet |
|---|---|
| `wafctl ban-bloc <a.b.c.0/24> <durée>` | bannit un /24 canonique, 1 h à 7 j ; un rebannissement ne raccourcit jamais |
| `wafctl unban-bloc <a.b.c.0/24>` | retire le bloc (table et état) |
| `wafctl blocs` | liste JSON des blocs non échus, temps restant, présence dans nft |
| `wafctl ban <ip> <durée> --exiger-protegees` | ban d'adresse d'office du compte `ai-ban` (#3723) : la garde exige `protegees.env` et sa ligne `SECUBOX_WAF_PROTEGEES`, comme pour un bloc |
| `wafctl unban <ip> [fin_max]` | #3930 : ligne `unban` au journal de sbxwaf (`bans.jsonl`, adresse normalisée) **avant** le retrait nft, sinon la ré-affirmation (2 min) remettait le ban ; journal présent mais lien, d'un autre compte ou non inscriptible : `refus:journal`, rien n'est levé ; audit `waf-unban`. Avec `fin_max` (ai-ban, indices, garde défont LEUR ban) : rien au journal ; un ban de sbxwaf plus court revient à la ré-affirmation |
| `wafctl unban-liste <fichier>` | **root seul**, hors sudoers : une adresse par ligne (invalides comptées et sautées), une écriture au journal puis nft par lots de 1 000 ; audit `waf-unban-liste` |
| `wafctl leurre <ip> <N>s` / `wafctl leurre-lever <ip>` | #3723 : redirection d'une adresse publique IPv4 ou IPv6 vers le théâtre de sbxwaf (1 h à 7 j, sinon `refus:duree`) : remplacement atomique de `/var/lib/secubox/waf/leurres-ip.json` sous verrou ; sortie `{"fin": <epoch>}` ou `refus:<motif>` (`plein` au-delà de 2 048) ; garde d'office ; sudoers `SBX_WAF_LEURRE` |
| `wafctl limiter <ip> <N>s` / `wafctl limiter-lever <ip>` | #3723 : limite de débit d'une adresse publique IPv4 ou IPv6 (1 h à 24 h, sinon `refus:duree`) dans `limite_ia_v4`/`limite_ia_v6` ; ajout et nouveau délai en UNE transaction nft ; sortie `{"fin": <epoch>}` ou `refus:<motif>` ; garde d'office ; sudoers `SBX_WAF_LIMITER` |
| `wafctl prolonger <ip> <N>s` | #3723 : prolonge une adresse DÉJÀ dans `waf_ban` par UNE transaction `nft -f` (`delete element` puis `add element … timeout`), jamais un simple `add` dont le délai ne serait pas rafraîchi ; absente : `refus:absent` ; garde d'office ; IPv4 ; sudoers `SBX_WAF_PROLONGER` |
| `wafctl cle-ai-ban ajouter <fichier.pub>` | **root seul**, hors sudoers : pose une clé publique Ed25519 sous `/etc/secubox-comptes-service/ai-ban/<empreinte>.pub` (root 0644 ; empreinte = SHA-256 hex du DER, le `kid` des jetons) ; deux clés au plus |
| `wafctl cle-ai-ban retirer <empreinte>` / `retirer --toutes` | **root seul** : révoque une clé, ou toutes (effet à la requête suivante) |
| `wafctl cle-ai-ban lister` | empreintes posées, et si le nom de fichier est la vraie empreinte |
| `wafctl cle-ai-filtres ajouter\|retirer\|lister` | **root seul**, même code pour le compte `ai-filtres` (#3732, 1.37.0) : `/etc/secubox-comptes-service/ai-filtres/` |

Réponse : une ligne JSON `{"ok", "motif", …}` ; codes de sortie `invalide` 1, `privee` 2, `protegee` 3, `box` 4,
`pair` 5, `garde_illisible` 6, `nft` 7, `duree` 8, `etat` 9, `audit` 10, `incoherent` 11, `usage` 64. Chaque geste
est une ligne de `/var/log/secubox/audit.log`.

**Rotation de la clé** : générer la nouvelle paire **sur la box de l'IA** (la privée ne la quitte jamais), copier la
`.pub` sur la box, `sudo wafctl cle-ai-ban ajouter /tmp/nouvelle.pub` (deux clés valent le temps de la bascule),
basculer le relais sur la nouvelle privée, puis `sudo wafctl cle-ai-ban retirer <ancienne empreinte>`. Une troisième
clé est refusée. **Révocation d'urgence** : `sudo wafctl cle-ai-ban retirer --toutes` — plus aucun jeton `ai-ban`
n'est accepté. Une mise à jour du paquet ne vide jamais ce dossier.

**Routes `/api/v1/waf/ai/*`** — garde `require_ai_ban` (`secubox_core.compte_service`), exception écrite à
`RULES-CODE` § 3 : en-tête `Authorization: Bearer <jeton EdDSA>` (`kid`, `sub="ai-ban"`, `aud` = nom court de la box,
`portee="waf-ban"`, `exp - iat` ≤ 60 s, `jti` à usage unique, `corps` = SHA-256 hex du corps brut, `b""` pour un GET).
Jeton absent, invalide, échu ou rejoué : 401 ; audience d'une autre box, sujet ou portée : 403 ; corps de plus de
16 Kio : 413.

| Route | Corps | Réponse |
|---|---|---|
| `POST /ai/ban` | `{"geste": "ban", "cible": "198.51.100.7" ou "203.0.113.0/24", "duree_s": 3600…604800, "mode": "clic"\|"auto", "conseil": "<id>", "motif": "<200 car.>"}` | 200 `{id, cible, fin, duree_s, audit}` |
| `POST /ai/prolonger` | `{"geste": "prolonger", "id": "<32 hex>", "duree_s": <s>, "mode": "auto"\|"clic", "conseil": "<id>", "motif": "<200 car.>"}` (#3723, 1.43.0) | 200 `{id, cible, fin, audit}` |
| `POST /ai/limiter` | `{"geste": "limiter", "cible": "<IPv4 ou IPv6 publique>", "duree_s": 3600…86400, "mode": "auto"\|"clic", "conseil": "<id>", "motif": "<200 car.>"}` (#3723) | 200 `{id, cible, fin, audit}` |
| `POST /ai/leurre` | `{"geste": "leurre", "cible": "<IPv4 ou IPv6 publique>", "duree_s": 3600…604800, "mode": "auto"\|"clic", "conseil": "<id>", "motif": "<200 car.>"}` (#3723) | 200 `{id, cible, fin, audit}` |
| `POST /ai/partager` | `{"geste": "partager", "cible": "<IPv4 ou IPv6 publique BANNIE>", "duree_s": 3600…604800, "mode": "auto"\|"clic", "conseil": "<id>", "famille": "<[a-z0-9_-], 64 car.>"}` (#3723) | 200 `{id, cible, fin, audit}` |
| `POST /ai/unban` | `{"geste": "unban", "id": "<32 hex>"}` (un id du journal, jamais une adresse ; 30/h, 100/j) | 200 `{id, etat}`, `etat` ∈ `annule`, `echu`, `deja_annule`, `couvert` ; avec `annule`, `ban_waf_restant: {fin}` si un ban plus court de sbxwaf reste ou revient (#3932 ; `fin` null : inconnue) ; 404 `inconnu` ; 409 `couvert` (allongé par SADE depuis), `plafond_heure`, `plafond_jour` |
| `POST /ai/lever` | `{"geste": "lever", "cible_geste": "limiter"\|"leurre", "id": "<32 hex>"}` (#3724 : seulement une entrée ai-ban du type annoncé ; 30/h, 100/j ; audit `ai-lever-demande` puis `ai-lever`) | 200 `{id, etat}`, `etat` ∈ `annule`, `echu`, `deja_annule` ; 404 `inconnu` ; 409 `geste`, `couvert`, `plafond_heure`, `plafond_jour` |
| `GET /ai/etat` | aucun | 200 `{actifs, compteurs, plafonds, plafonds_par_geste, sade_mode}` |

**Jamais d'écrasement (revue finale #3723 I4).** `wafctl ban`, `prolonger`, `limiter` et `leurre` gardent la fin la plus
tardive d'un élément déjà posé (SADE, WAF, administrateur) ; `limiter` et `leurre` rendent `{"fin", "demandee"}` et le
journal ai-ban retient `demandee` (la sienne). `wafctl unban|limiter-lever|leurre-lever <ip> <fin_max>` ne lève que si
la fin réelle ne dépasse pas `fin_max` de plus de 60 s (`refus:couvert` sinon, `refus:etat` si nft est illisible) ;
ai-ban passe sa fin à chaque levée et à chaque retour arrière. La garde root de waf-blocs refuse aussi les préfixes
IPv6 globaux on-link de la box (jamais un préfixe IPv4 : LAN privé, WAN public aux voisins bannissables) (`ip -j addr`, portée globale : motif `lan`, code 12, I3). Un ban par clic passe la garde des
pairs du maillage (M1) ; `non_vue` est tranché avant toute requête DNS (M5).

**Gestes d'office du compte `ai-ban` (#3723, 1.43.0).** Le journal `/var/lib/secubox/waf/ai-ban.jsonl` porte un champ
`geste` par ligne (`ban`, `ban_bloc`, `prolonger`, `unban`) ; une ligne d'avant 1.43.0 sans lui est classée par la
forme de sa cible.

- **Porte du mode SADE**, avant tout autre contrôle de tout geste posé (ban, prolonger, limiter, leurre, partager ;
  chaque corps porte `mode`) : gk2 lit `/run/secubox/sade-mode.json`, publié par secubox-soc (`{"mode", "depuis",
  "liste_blanche"}`), jamais la base du SOC. Fichier absent : `observe` si secubox-soc est installé (sa base
  `defense.db` ou son unité, revue finale I1), aucune porte sinon. `observe` : 409 `sade_observe` pour TOUT geste,
  clic compris (revue finale I2, spec SADE « zéro action ») ; `reactive` : tous les clics passent, d'office `limiter`
  seul, 409 `sade_reactive` sinon ; `active` / `aggressive` : ouverte. Les levées (`unban`, `lever`) ne sont pas
  gardées par le mode. `depuis` est l'instant de la PUBLICATION (l'API SOC
  republie toutes les 60 s) : un fichier illisible, d'un mode inconnu ou dont `depuis` date de plus de 15 min vaut
  `observe`. `/run/secubox` étant 1777, le fichier n'est cru que s'il appartient à root ou au compte `secubox` et
  n'est modifiable ni par le groupe ni par les autres ; sinon `observe` et liste vide (journal en erreur, une fois).
  Limite : tout processus qui tourne sous le compte `secubox` peut l'écrire. La `liste_blanche` publiée est une liste de cibles protégées pour TOUT geste,
  clic compris (409 `protegee`) ; illisible : 503 `etat`.
- **Ban d'adresse d'office** : admis seulement si l'adresse a une ligne de menace (`client_ip` ou `ip` exact) de moins
  de 24 h dans la fin de `/var/log/secubox/waf/waf-threats.log` (16 Mio lus au plus), 409 `non_vue` sinon. **La durée
  est calculée par gk2 et le `duree_s` du client est ignoré** : 24 h, × 4 par ban ai-ban précédent de la même adresse
  dans le journal (hors bans annulés pour `audit` ou `unban`), 7 j au plus (24 h, 96 h, puis 7 j) ; la réponse la
  rend (`duree_s`). « Vue » se lit au champ `timestamp` des lignes de sbxwaf (RFC 3339 avec décalage ; sbxwaf
  n'écrit pas de champ `at`). Cibles jamais visées d'office (409 `protegee`) : pair du maillage
  (`/var/lib/secubox/p2p/wg_mesh.json` et threatmesh `GET /peers`, mêmes sources que `sade_auto` de secubox-soc),
  robot d'indexation vérifié (DNS inverse confirmé par le direct, mêmes domaines que sbxwaf `crawlers.go`, 4 s au
  plus), liste blanche SADE ; une source muette, illisible, ou un DNS en doute ⇒ 409 `protegee_inconnue` (jamais un
  geste à l'aveugle ; la socket threatmesh absente compte comme muette). `wafctl ban … --exiger-protegees` : la garde
  root exige `protegees.env` (Freebox, adresse publique) ; privé, box et pairs WireGuard : leur motif.
- **`prolonger`** : un `id` d'un ban ai-ban ACTIF du journal seulement (409 `inconnu` sinon : jamais un ban d'une autre
  source ni un ban levé ou échu) ; nouvelle fin = maintenant + `duree_s`, 409 `duree` au-delà de 7 j, 409
  `raccourcit` si elle tombe avant la fin actuelle ; mêmes cibles protégées que le ban d'office. `wafctl prolonger
  <ip> <N>s` pour une adresse (une transaction nft ; 409 `absent` si elle n'est plus dans `waf_ban`), `wafctl
  ban-bloc <cidr> <N>s` pour un bloc (waf-blocs ne raccourcit jamais : sa fin enregistrée fait foi). Audit `ai-prolonger-demande`
  (sans elle, rien n'est fait) puis `ai-prolonger` ; une ligne `prolonge` au journal, qui fait foi pour la fin.
- **Plafonds par geste** (fenêtres glissantes, sommés sur tous les niveaux) :

  | Geste | Plafond | Refus |
  |---|---|---|
  | `ban` d'adresse (d'office et clic) | 60/h, 400/j | `plafond_heure`, `plafond_jour` |
  | `ban_bloc` d'office | 5/h, 20/j | `plafond_auto` |
  | tout `ban_bloc` (d'office et clic) | 30/h, 100/j | `plafond_compte` |
  | `prolonger` | 30/h, 100/j | `plafond_heure`, `plafond_jour` |
  | `limiter` | 60/h, 400/j | `plafond_heure`, `plafond_jour` |
  | `leurre` | 30/h, 200/j | `plafond_heure`, `plafond_jour` |
  | `partager` | 30/h, 200/j | `plafond_heure`, `plafond_jour` |

- **`limiter`** (geste d'office, le seul admis en SADE `reactive`) : une adresse publique IPv4 ou IPv6 en forme
  canonique (jamais un bloc, ni une IPv6 porteuse d'IPv4) ; 1 h à 24 h (409 `duree`) ; 409 `deja_actif` si elle est
  déjà limitée (un ban reste possible) ; mêmes cibles protégées que le ban d'office (liste blanche SADE, pairs du
  maillage, robots vérifiés, gardes root avec `protegees.env` exigé). Audit `ai-limiter-demande` puis `ai-limiter`
  (limite levée si ce dernier échoue). Table `inet secubox_waf_ratelimit` (`/etc/secubox/secubox-waf-ratelimit.nft`) :
  ensembles `limite_ia_v4`/`limite_ia_v6` (`flags timeout`, 4096 éléments) et, après l'acceptation du LAN
  (`whitelist_v4`, jamais limité), `ip saddr @limite_ia_v4 tcp dport { 80, 443 } update @debit_ia_v4 { ip saddr limit
  rate over 5/second burst 20 packets } counter drop` (et l'équivalent IPv6) : un seau PAR adresse, les paquets au-delà
  sont **jetés**, jamais `reject` ni redirection. **Un rechargement du fichier** (`systemctl restart
  secubox-waf-ratelimit`, ou la mise à jour du paquet, qui redémarre l'unité) recrée la table : **les limites en cours
  sont perdues** (choix assumé : gestes courts) ; le journal ai-ban les montre encore jusqu'à leur fin. `/ai/unban` de
  l'id d'une limite la lève (`wafctl limiter-lever`) ; `/ai/prolonger` la refuse (`inconnu`).

- **`leurre`** (geste d'office, refusé en SADE `observe` et `reactive`) : une adresse publique IPv4 ou IPv6 en forme
  canonique est redirigée vers le théâtre de sbxwaf (#1290) ; 1 h à 7 j (409 `duree`) ; 409 `deja_actif` si elle est
  déjà leurrée ; mêmes cibles protégées que le ban d'office ; **409 `deja_banni`** si elle est déjà bannie (ban ai-ban
  actif, bloc ai-ban ou de l'administrateur, `waf_ban`/`waf_ban6`) : un attaquant banni n'atteint pas le leurre, et ce
  geste ne lève jamais un ban ; état illisible : 503 `etat`. Audit `ai-leurre-demande` puis `ai-leurre` (leurre levé
  si ce dernier échoue). `wafctl leurre <ip> <N>s` remplace atomiquement `/var/lib/secubox/waf/leurres-ip.json`
  (`{"format": 1, "entrees": {ip: {fin, motif}}}`, root, 0644, entrées échues purgées, 2 048 au plus : `refus:plein`).
  sbxwaf (`--leurres-ip`) relit ce fichier au plus toutes les 5 s, ne le croit qu'à root (ordinaire, un seul lien,
  sans écriture de groupe ni d'autres) et ignore le LAN : chaque requête d'une adresse listée reçoit une scène du
  théâtre, jamais le vhost réel (une méthode autre que GET, HEAD ou POST : 405), et une ligne `leurre_redirige`
  (gravité `audit`) au journal des menaces, sans émission vers sbx-actord : ni ban, ni escalade, ni anomalie d'hôte.
  L'unité `secubox-waf-ng` ne rend plus ce fichier à `secubox-waf` au démarrage. `/ai/unban` de l'id d'un leurre le
  lève (`wafctl leurre-lever`) ; `/ai/prolonger` le refuse (`inconnu`).

- **`partager`** (geste d'office, refusé en SADE `observe` et `reactive`) : publie au maillage une adresse publique
  IPv4 ou IPv6 **bannie sur gk2 à cet instant** selon le pare-feu (`waf_ban`, `waf_ban6`, ou un bloc actif de
  waf-blocs qui la couvre ; le journal ai-ban seul ne suffit pas) : sinon **409 `non_bannie`**, rien de non vérifié ne
  part ; état illisible : 503 `etat`. `famille` (`[a-z0-9_-]`, 64 au plus, pas de `motif` libre) ; 1 h à 7 j (409
  `duree`) ; 409 `deja_actif` si elle est déjà partagée ; mêmes cibles protégées que le ban d'office. Audit
  `ai-partager-demande` puis `ai-partager` (indicateur retiré si ce dernier échoue). `wafctl indice-partager <ip> <N>s
  <famille>` remplace atomiquement `/var/lib/secubox/waf/ip-indices-publication.json` : contenu exact `{"format": 1,
  "jeu": "ip-indices", "indicateurs": [{ip, famille, expire}], "revus": [ip]}`, root, 0644, échus purgés, 500
  indicateurs (`refus:plein`) et 500 revus au plus ; secubox-mirrornet (0.7.0) ne le croit qu'à root et le publie
  comme jeu `ip-indices`. `/ai/unban` de l'id le retire (`wafctl indice-retirer`, le ban reste).

- **Pairs : `secubox-waf-indices`** (oneshot, minuterie de 5 min, compte `secubox`, profil AppArmor enforce, exception
  § 10 écrite) : lit `/var/lib/secubox-mirrornet-partage/livraisons/ip-indices/` (64 producteurs, 2 Mio et 500
  indicateurs chacun, schéma exact). Une adresse reçue est notée avec l'instant de sa réception ; elle n'est bannie
  24 h (`sudo -n wafctl ban <ip> 86400s --exiger-protegees`, motif d'audit `indice-maillage:<famille>`) **que si le
  journal des menaces local la montre hostile APRÈS cette réception** (famille hors des neutres, ni `leurre_redirige`,
  ni gravité `audit`) ; jamais une cible protégée (privé, box, LAN, pairs `wg_mesh.json` et threatmesh si sa socket
  existe, robots vérifiés, liste blanche SADE, `protegees.env` exigé par la garde root), porte SADE `ban` si le mode
  est publié ; 30 bans par heure glissante ; un indicateur échu est oublié. Déjà dans `waf_ban`/`waf_ban6` de la
  box (lecture `sudo -n nft -j list set …`, droit SBX_WAF_NFTLIST) : rien n'est posé, l'adresse est seulement revue
  (`waf-indice-deja-bannie`), et aucun retour arrière ne retire le ban du WAF local ; ensemble illisible : elle attend. Audit `waf-indice-demande` puis
  `waf-indice` (ban retiré si ce dernier échoue), `waf-indice-refus`. L'adresse bannie entre dans les `revus` de la
  publication de la box (`wafctl indice-revu`). État : `/var/lib/secubox-waf-indices/etat.json` (0700). Mesure pour
  SADE : `/run/secubox/waf-indices-etat.json` (0644, `{maj, partages, revus_chez_pairs, contenus_chez_pairs, recus}`),
  lue par `indices_ip.indices_etat()` (None si absente, d'un autre compte que root/secubox, modifiable par d'autres
  ou de plus de 30 min). `partages` : indicateurs non échus de la publication locale ; `revus_chez_pairs` : adresses
  partagées ici qu'au moins un pair a revues ; `contenus_chez_pairs` : couples pair × adresse partagée et revue.
  Jamais un zéro inventé : publication locale absente ou illisible ⇒ relevé indisponible (None) ; index des
  livraisons illisible ⇒ comptes des pairs None. Réception bornée : échéance reçue ramenée à 7 j au plus, 500
  adresses retenues au plus par producteur, une adresse qu'aucune livraison actuelle ne porte plus est oubliée (index
  illisible : rien n'est oublié). Le dossier `/var/log/sudo-io` est créé par le postinst (log_output sous
  ProtectSystem=strict).
  Limite connue : un indicateur publié vit jusqu'à son échéance (7 j au plus) même si le ban de l'adresse sur gk2
  prend fin plus tôt ou est levé ; seul `/ai/unban` de l'id du partage le retire de la publication.

  `GET /ai/etat` rend `plafonds_par_geste` (`{geste: {heure, jour, restant_heure, restant_jour}}`) et `sade_mode`
  (`null` si le fichier est absent), `limites` et `leurres` (`[{id, cible, fin}]`), `partages` (`[{id, cible, fin,
  famille}]`) ; `compteurs` et `plafonds` ne portent plus
  que les blocs.

**Compte de service `ai-filtres` (#3732, 1.37.0)** — garde `require_ai_filtres` : même jeton que ci-dessus avec
`sub="ai-filtres"` et `portee="waf-filtres"`, clés à part (un jeton `ai-ban` y est refusé, et inversement), même
processus désigné. Écriture par `sudo -n /usr/sbin/secubox-cvectl filtres-ia appliquer|retirer --apply --json`
(entrée sur STDIN, acteur `ai-filtres:<kid>`), lecture par `filtres-ia lister --json` ; délai de 60 s. Chaque appel
est audité (`ai-filtres-appliquer`, `ai-filtres-retirer`, `ai-filtres-lister`) ; un changement fait dont l'audit ne
s'écrit pas rend 500.
Code 5 de cvectl (erreur interne) → 503 `ctl` (le relais le retente après 24 h ; 3 → 409 est un refus définitif).
Les catégories `ia_filtres_*` (mode `escalate`, `ban_seuil`/`ban_duree` propres) ne bannissent que si le compteur
escalate global de sbxwaf existe : `-escalate-threshold`/`-escalate-window` actifs (défauts 3 et 24 h) ; sans lui,
elles observent seulement, comme `detect`.

| Route | Corps | Réponse |
|---|---|---|
| `POST /ai/filtres` | `{"filtres": [1 à 50 objets]}` (tri et bornes par cvectl) | 200 `{appliques, rejets, inchanges, …}` ; 409 `rejete` si rien n'est appliqué ni inchangé |
| `DELETE /ai/filtres/{id}` | aucun ; `id` = `ia-…` | 200 bilan de cvectl ; 404 id inconnu |
| `GET /ai/filtres` | aucun | 200 `{filtres}` |

Codes de cvectl : 2 → 422, 3 → 409, 4 → 404 ; autre code, délai dépassé ou binaire absent → 503 `ctl`.

### Ban de secubox-garde (#3794)

Compte de service `garde` (portée `garde-ban`, mêmes règles de jeton que `ai-ban`) ; clé privée
`/etc/secubox/secrets/garde-ban.pem` (root:secubox-garde 0640), créée par `wafctl cle-garde-ban generer`.

| Route | Corps | Réponse |
|---|---|---|
| `POST /garde/ban` | `{"geste": "ban", "cible": "<IPv4 ou IPv6 publique>", "duree_s": 3600…2592000, "motif": "<200 car.>"}` | 200 `{id, cible, fin, audit}` ; 409 `{"detail": {"motif"}}` : `forme`, `privee`, `deja_actif`, `plafond`, ou motif de `wafctl` |
| `POST /garde/unban` | `{"geste": "unban", "cible": "<ip>"}` (champs en trop : 422) | 200 `{cible, ids, etat: "annule"}` ; 200 `etat: "deja_leve"` si l'élément n'est plus dans `waf_ban`/`waf_ban6` (journal `note: déjà levé`, sans wafctl) ; 409 `etranger` si l'échéance restante de l'élément (ou un élément permanent) dépasse la `fin` notée par la garde de plus de 120 s — ban repris par un autre, jamais levé ; 503 `etat` si l'ensemble ou une échéance est illisible ; 409 `pas_garde` (aucun ban de la garde actif pour cette adresse dans `garde-ban.jsonl` : ban étranger, inconnu, échu ou déjà levé — jamais de wafctl), `plafond` (60/h), ou motif de `wafctl` |


Plafonds 120/h et 1000/j (journal `/var/lib/secubox/waf/garde-ban.jsonl`) ; application par `wafctl ban`
(`waf_ban`/`waf_ban6` avec timeout), audit `garde-ban-demande` puis `garde-ban`. Le champ `audit` de la réponse
vaut l'`id` de l'entrée du journal. Une cible déjà présente dans l'ensemble vivant (`waf_ban`/`waf_ban6`, lu avant
`wafctl`) est refusée en 409 `deja_actif`, et un ensemble illisible donne 503 `etat` : un ban posé par quelqu'un d'autre
n'est jamais touché. `unban` : même garde (compte `garde`, portée `garde-ban`), audit `garde-unban` avant
`wafctl unban` sans `fin_max` (geste de l'administrateur : levée entière, écrite au journal de sbxwaf), puis ligne `{"type": "annule", "geste": "unban"}` au journal. Les plages IPv4 de documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) sont
acceptées, comme pour l'ai-ban (banc et essais).

Bornes vérifiées sur la box : IPv4 publique ou /24 exact (422 sinon) ; `mode: "auto"` = bloc seulement, 24 h au plus,
**cas sûr recontrôlé** (≥ 20 adresses du bloc dans `waf_ban`, toutes de familles sûres : `scanners`,
`recon_crawler`, `host_anomaly`, `leurre`, `product_absent_probes`, `honeypot`, `waf_fingerprint` ; les attaques — `xss`,
`lfi`, `sqli`, `rce`, `api_abuse`, `campagne`, `mesure`, toute autre, et `waf` inconnue — restent en un clic). Famille
d'une adresse : celle de son **dernier** enregistrement `ban` de `/var/lib/secubox/waf/bans.jsonl` (`cat` coupé au
premier `|` puis au premier `:` : `host_anomaly:unrouted` → `host_anomaly`, `scanners|prolonge` → `scanners`), lu par
sa fin (16 Mio au plus : au-delà, les plus anciens ne sont plus lus ; depuis #3816 le journal ne garde que 31 jours
plus les bans actifs, voir « Journal des bans ») ; à défaut, le motif du journal des menaces
(≈ 6 h), puis `waf`. `bans.jsonl` illisible : 503 `etat`, jamais « sans catégorie ». `GET /bans` porte la même
`famille` par ban (lue par le relais du POC, qui applique le même ensemble) ;
plafonds glissants d'office 5/h et 20/j, du compte 30/h et 100/j. Refus 409 `{"detail": {"motif"}}` : `deja_actif`,
`duree`, `plafond_compte`, `plafond_auto`, `pas_sur`, et les gardes `privee`, `protegee`, `box`, `pair`,
`garde_illisible`, `nft` ; 503 `etat`, `journal`, `audit`, `wafctl`, `processus` ; 500 `incoherent`. Un débannissement
ne lève jamais un ban qu'une autre source couvre (sbxwaf, administrateur) : état `couvert`. Journal des gestes :
`/var/lib/secubox/waf/ai-ban.jsonl`. La `fin` d'un ban de bloc (réponse et journal) est celle que `waf-blocs` a
enregistrée.

**Journal des bans** (`/var/lib/secubox/waf/bans.jsonl`, #3816). sbxwaf y ajoute une ligne par ban/unban (`wafctl unban`
y ajoute les siennes, #3930) ; il le relit au démarrage et en ré-affirme toutes les 2 min les bans qui manquent à nft. Il le **compacte** au démarrage puis chaque heure (`--ban-store-compactage 1h`) : restent les lignes de moins
de `--ban-store-fenetre` (31 j d'office, jamais moins de 30 j : récidive leurre et campagne, plafond de chaîne de la
réévaluation, vue `/enforcement`), le dernier état de chaque ban actif et toute chaîne de bans qui atteint la fenêtre ; le
reste est ajouté à `bans-AAAAMM.jsonl.gz` (mois de `at`, gzip multi-membres, `zcat` le lit), archives purgées au-delà de
`--ban-store-archives` mois (6). Réécriture atomique (temporaire dans le dossier, fsync, rename, mode et ACL recopiés) ;
rien n'est réécrit sous `--ban-store-seuil` octets archivables (256 Kio). Un lecteur incrémental identifie le fichier
par le descripteur ouvert (`fstat`) : un nouvel inode veut dire « relire depuis le début ».

**Journaux de preuves** (`mesures.jsonl`, `reevaluations.jsonl`, #3820). Une ligne par décision de l'échelle de réponse
et par réévaluation ; seuls lecteurs : `/mesures` (8 Mio de fin au plus) et `/reevaluations` (5 000 dernières lignes).
sbxwaf les compacte au même rythme que `bans.jsonl` : il garde un **suffixe** du fichier (octets et ordre inchangés)
qui commence à la première ligne de moins de `--preuves-fenetre` (8 j d'office, 24 h au moins), reculé pour toujours
garder plus de 8 Mio de `mesures.jsonl` et au moins 5 000 lignes de `reevaluations.jsonl` : les deux routes rendent
exactement la même chose qu'avant. Le reste va dans `mesures-AAAAMM.jsonl.gz` / `reevaluations-AAAAMM.jsonl.gz`
(mois de `ts`, `zcat` les lit), purgées au-delà de `--preuves-archives` mois (6) ; rien n'est réécrit sous
`--preuves-seuil` octets archivables (1 Mio). Mêmes garanties de réécriture que `bans.jsonl` ; les écrivains de sbxwaf
prennent un verrou d'ajout par chemin que le compactage tient pour recopier la fin et renommer.

**Le cas sûr, deux contrôles** : la règle effective est **relais ∧ gk2**. Le relais vérifie chaque adresse du bloc
dans ses propres relevés ; le recontrôle de la box ne regarde, pour chaque adresse de `waf_ban`, que la **dernière**
catégorie de ban de cette adresse (journal des menaces), pas son historique. Ni l'un ni l'autre ne connaît les pairs
hors site ou itinérants (box en déplacement, postes nomades, adresse publique d'un pair derrière un autre FAI) : leurs
adresses ou blocs **doivent** être écrits dans `protegees.env`, sinon rien n'empêche leur /24 d'être banni.

**Un seul processus sert `/ai/*`** : la mémoire des jetons vus, le verrou et les plafonds sont par processus. C'est
`secubox-waf.service` : uvicorn mono-processus (sans `--workers`, `User=secubox`) sur `/run/secubox/waf.sock`, où le
serveur d'administration (`webui.conf` de secubox-hub) envoie déjà `/api/v1/waf/` — aucune route nginx à part. Le
paquet y pose `SECUBOX_WAF_GESTES_IA=1` (drop-in `/usr/lib/systemd/system/secubox-waf.service.d/secubox-waf-gestes-ia.conf`),
pris au redémarrage de `secubox-waf.service` que le postinst fait à chaque mise à jour ; l'agrégateur n'est jamais
relancé. Tout autre importateur du module (un agrégateur qui monterait `waf`) rend 503 `processus` avant de lire le
jeton. L'unité livrée porte `NoNewPrivileges=false` : les gestes passent par `sudo -n` (droits exacts de
`/etc/sudoers.d/secubox-waf`, compte `secubox`). Les premières 1.35.0 livraient une route
`/etc/nginx/secubox-routes.d/waf-ai.conf` et un drop-in de l'agrégateur : la mise à niveau les retire
(`debian/maintscript`, `rm_conffile`).

**AppArmor** : `/etc/apparmor.d/usr.sbin.waf-blocs` est livré en **complain** ; il passe en enforce après relecture
des journaux au banc gk6.

### Bannir un acteur depuis sa fiche (#3960)

Garde `require_jwt` sur les quatre routes ; détail dans `composants/waf/api/acteurs.py`.

| Route | Effet | Réponse |
|---|---|---|
| `GET /acteurs/{id}/etat` | rien | `{vues_48h, bannies, partiel, gestes: [{id, at, fin, nombre, par, incertain, ici}]}` |
| `GET /acteurs/{id}/apercu` | rien | `{apercu, expire, a_bannir (200 au plus), deja_bannies, epargnees: [{ip, motif}], reste, partiel}` |
| `POST /acteurs/{id}/bannir` `{"apercu"}` | ban 24 h de la liste montrée (5 min, usage unique, 10 par heure) | `{id, posees, presentes, refusees, fin}` ; 409 `apercu_perime`, `plafond`, `vide` ; 503 `protegee_inconnue`, `etat`, `wafctl`, `audit` ; 500 `incoherent` |
| `POST /acteurs/gestes/{id}/lever` | retire les adresses de ce geste | `{levees, gardees}` |

Verbes root : `wafctl ban-lot 86400s`, `wafctl unban-lot <fin> [incertain]` et `waf-blocs verifier-lot`, adresses sur
l'entrée standard. Journal : `/var/lib/secubox/waf/acteur-ban.jsonl`.

## Lectures de la veille V2 et compte `ai-lecture` (#3720, 1.41.0)

Garde `require_lecture_ou_compte("ai-lecture")` (secubox-core ≥ 1.8.35) : **sans porteur**, `require_lecture`
inchangé (session, tableau de bord LAN) ; **porteur EdDSA** ⇒ jeton du compte `ai-lecture` (portée `waf-lecture`,
clé publique posée par `wafctl cle-ai-lecture ajouter`), lié à `GET` et au **chemin exact vu par l'application**, ou
401 (jamais de repli anonyme). Les paramètres de requête ne sont pas liés : chaque route les borne (hors bornes ⇒ 422).

**Chemin à signer (réclamation `chemin`)** : le serveur d'administration (`location /api/v1/waf/ { proxy_pass
http://unix:/run/secubox/waf.sock:/; }`) retire le préfixe ; uvicorn (`api.main:app`, sans `root_path`) voit le
chemin SANS `/api/v1/waf`. gk3 appelle `https://<gk2>/api/v1/waf/menaces/flux?…` et signe `chemin = "/menaces/flux"`.

| Appel (gk3) | Chemin signé | Paramètres (bornes) |
|---|---|---|
| `GET /api/v1/waf/menaces/flux` | `/menaces/flux` | `depuis=<inode>:<octet>` (début de ligne, sinon 422), `max` 1–2000 (500) |
| `GET /api/v1/waf/enforcement` | `/enforcement` | `depuis` époque 0–4102444800, `limite` 1–1000 (200), `statut` ∈ {`active`,`expired`,`released`} |
| `GET /api/v1/waf/campaigns` | `/campaigns` | `limite` 1–1000 (20) |
| `GET /api/v1/waf/populations` | `/populations` | — (#3919) |
| `GET /api/v1/waf/mesures` | `/mesures` | `depuis` époque (0), `limite` 1–2000 (500) |
| `GET /api/v1/waf/actord/propositions` | `/actord/propositions` | — |
| `GET /api/v1/waf/alerts` | `/alerts` | `limit` 1–500 (50), `aggregate` |
| `GET /api/v1/waf/bans` | `/bans` | — |
| `GET /api/v1/waf/decisions` | `/decisions` | — |
| `GET /api/v1/waf/reevaluations` | `/reevaluations` | `limite` 1–1000 (100) |
| `GET /api/v1/waf/stats` | `/stats` | — |
| `GET /api/v1/waf/geoip/<ip>` | `/geoip/<ip>` (l'adresse comprise) | `ip` 2–45 car. `[0-9A-Fa-f:.]` |
| `GET /api/v1/waf/ai/etat` | `/ai/etat` | — (ouvert à `ai-ban` et `ai-lecture` ; aiguillage par `kid`) |

`/menaces/flux` rend `{"lignes": [{"position": "<inode>:<octet>", "ligne": {…}|null, ["motif"]}], "suivant",
"rotation", "trou"}` : lecture par `seek`, 1 Mio au plus par réponse, jamais de ligne partielle (la dernière ligne
en cours d'écriture attend l'appel suivant) ; ligne illisible ⇒ `ligne: null, motif: illisible`, ligne > 64 Kio ⇒
`motif: trop_longue` (sautée). Leurres de service (#3728, lignes `tool: authwatch` de sbx-authwatch, #3795) : contacts
(`client_ip`, `agent`, `user_agent`, `host`, `path`) rendus tels quels, mais chaque `essais[]` sans le mot de passe en
clair — `{compte, mot_de_passe_hmac, mot_de_passe_longueur}` : HMAC-SHA256 à clé locale de gk2
(`/etc/secubox/secrets/leurres-hmac.key`, 32 octets, root:secubox 0640, LUE DIRECTEMENT par l'API, jamais tournée
automatiquement ; créée si absente par l'oneshot root `secubox-waf-leurres-cle.service` — `Wants=`/`After=` du drop-in,
jamais `Requires=` ni `LoadCredential=` : la clé ne bloque jamais l'API — et par le postinst, qui remet une clé 0600
d'une installation antérieure en root:secubox 0640 sans la régénérer et signale une clé absente sur stderr et dans
`audit.log`) ; clé absente, illisible ou courte (journalisé au plus toutes les 10 min),
`mot_de_passe_hmac: null` (jamais le clair ni un SHA-256 nu). Sur ces lignes, les champs bruts (`message`, `ligne`,
`payload`…) sont retirés et toute chaîne qui contient un mot de passe tenté devient `[masqué]`. Le journal de gk2 garde
le clair (décision du propriétaire). À inode changé : fin de `waf-threats.log.1` (en clair, `delaycompress`) puis le courant
depuis 0 (`rotation: true`) ; inode inconnu ou fichier raccourci ⇒ reprise au début de `.1` puis du courant,
`trou: true`. `/enforcement?depuis=` relit `bans.jsonl` par la **fin** (16 Mio au plus, arrêt 10 min avant
`depuis`), plus anciens d'abord, `complet` faux si coupé. `/mesures` lit `mesures.jsonl` par la fin (8 Mio au plus).
`/actord/propositions` : `{"available": false, "motif": "absent"|"illisible"|"invalide"}` si le fichier manque, est
refusé (droits) ou n'est pas du JSON (> 2 Mio compris) ; une ligne de journal par motif toutes les 10 min.
**Droits** : sbx-actord (`secubox-actord.service`, `SupplementaryGroups=actord-lecture`) publie
`actord-propositions.json` et `actord-mesures.json` en 0640 au groupe `actord-lecture` (repli `actord-ingest` si le
groupe manque). `actord-lecture` est un groupe en **lecture seule** (créé par le postinst, membres `secubox` et
`secubox-waf`, aucun fichier inscriptible par lui) : sbxwaf et l'API du WAF lisent ; sbx-actord n'entre jamais dans
`secubox-waf` (écriture de `waf-threats.log`) et `secubox` jamais dans `actord-ingest`.
Non ouvertes au compte : `/history`, `/bans/history`, `/info`, `/rules`, toute route POST.

## Populations d'attaquants (#3919, 1.44.0)

**Réseau de chaque alerte** : sbxwaf (et sbx-authwatch) ajoute `asn`, `asn_org` et `reseau_classe` aux lignes de
`waf-threats.log`, et l'ASN à l'enveloppe de sbx-actord. Lecture locale seule, jamais un appel réseau ; base absente :
champs vides. Le réseau qualifie, il ne bannit jamais.

| Option (sbxwaf, sbx-actord, sbx-authwatch) | Défaut |
|---|---|
| `--geoip-asn` | `/var/lib/GeoIP/GeoLite2-ASN.mmdb` (`""` = désactivé) |
| `--reseaux-classes` | `/usr/share/secubox/waf/reseaux-classes.toml,/etc/secubox/waf/reseaux-classes.toml` |

**Catalogue** : classes `acces`, `mobile_partage`, `hebergeur`, `proxy_loue`, `cdn`, `relais_vie_privee`,
`scanner_recherche` ; un ASN absent est `inconnu`, jamais déduit du nom de l'opérateur. Surcharge de l'opérateur :
`/etc/secubox/waf/reseaux-classes.toml` (0644), même format, gagne ASN par ASN. Rechargement : toutes les 24 h, ou
`systemctl reload secubox-actord` et `systemctl kill -s HUP --kill-whom=main secubox-authwatch` (sbxwaf : au plus 12 h,
son unité le recycle ; jamais de signal à la main, #2629).

```toml
[classes]
hebergeur = [64496, 64497]
```

**Relevé** : toutes les 30 min, l'API lance `python3 -m api.populations` (compte `secubox`, `nice` 10, `ionice` best-effort 7, tué à 540 s, jamais deux à la fois) sur
7 jours de `waf-threats.log*` ; cache `/var/lib/secubox/waf/populations.json` (0640, groupe secubox ; `secubox-waf-ng.service` ne le re-possède plus à son démarrage, 1.47.0), double tampon : une passe
partielle n'écrase pas un relevé complet de moins d'une heure.
Réserve `/var/lib/secubox/waf/populations-agregats/` (2770, groupe secubox-waf, fichiers 0640) : agrégat de chaque journal tourné, nommé par
(st_dev, st_ino, taille, mtime), et réseau et pays des adresses déjà cherchées (valables tant que les bases GeoIP ne changent
pas) ; jamais un compte en clair ; effaçable sans risque, elle se refait. Un relevé de 30 à 40 min est normal.
`GET /api/v1/waf/populations` (`require_lecture_ai`) rend ce cache : `{"disponible": false}` s'il manque, sinon
`disponible`, `age_s`, `genere_le`, `complet`, `manques`, `duree_s`, le recouvrement et `populations` (`id` stable,
`famille`, `nom_cible`, `cibles`, `adresses` et `reseaux` (nombres), `classes`, `pays_top`, `une`, `le3`, `rotation`,
`etat`, `bans`, `actives_24h`, `bannies_24h`, `premier`, `dernier`, `reseaux_top`, `serie` sur 7 jours, `cves`, `campagne_actord`).
`etat` : `bannie` si la moitié au moins des adresses actives depuis 24 h ont été bannies depuis 24 h, sinon `observee`,
`inactive` sans activité depuis 24 h. `rotation` d'une population de famille (`famille:…`) : 50 adresses, 80 % à trois
tentatives ou moins, et une même cible pour la moitié des tentatives au moins. Jamais une adresse, un compte en clair ni un mot de
passe. Sources facultatives, absentes sans erreur : `/run/secubox-authwatch/campagnes.json`,
`/var/lib/secubox/waf/rotation-etat.json` (détecteur de rotation, ci-dessous), sbx-actord.

**Profil déduit et ruptures (#4005)**, calculés dans la même passe (`api/profil.py`, règles déterministes, aucune IA) :
chaque population de famille ou de rotation porte `profil` (`requetes`, `ua_distincts`, `ua_premier`, `ua_premier_part`,
`ua_premier_cible`, `methodes`, `pages` — chemins réduits à leur classe : `/<compte>/<dépôt>/src/commit/…` → `src/commit` —,
`vhosts`, parts en %), `retours` (`relachees`, `retours`, `delai_median_s` : relâches RELEASE de `reevaluations.jsonl`
puis ban NEUF — pas `|prolonge` — dans `bans.jsonl`, 30 jours, archives mensuelles `.jsonl.gz` comprises), `blocs24` et
`lecture` : liste de `{code, valeur, texte}`, phrases en français produites par règles, chacune adossée à un chiffre,
jamais une adresse (empreinte unique/dominante/majoritaire/ciblée, lecture seule, pages visées, cible unique,
infrastructure louée, dispersion, adresses jetables/retours fréquents, vague éteinte/en cours). Une population du
profileur n'a pas de profil (ses compteurs ne sont pas séparés de ceux de sa famille). Le relevé porte `ruptures` :
`couches` (bans posés et adresses bannies neuves depuis `bans.jsonl`, adresses, /24 et ASN neufs, alertes par famille,
alertes des 8 premiers vhosts depuis le journal), chacune avec `jours` (7 totaux de 24 h) et `fenetres` `1h`/`8h`/`1j`/`7j` :
`courant`, `mediane` des 6 fenêtres précédentes de même longueur (3 au moins, sinon `sens: insuffisant`), `sens`
(`hausse` ≥ ×3 et au-dessus d'un volume minimal, `baisse`, `stable`), `facteur`. Double lecture : `double` sur les couches
de bans, mêmes mesures comptées dans `bans.jsonl` (`a`) et dans le journal (`b`), `ecart` au-delà de max(5, 20 %).
`bans.jsonl` ou `reevaluations.jsonl` présents mais illisibles : `manques` les nomme et le relevé est partiel (double
tampon). Agrégats de la réserve en version 3 (profils, séries par quart d'heure) : recalculés une fois après mise à jour.

**Campagnes d'actord** (`/api/v1/actor/campaigns`) : `famille`, `cibles_noms` (vue complète, comptes masqués),
`classes`, `pays_top`, `une`, `le3`, `rotation`. Les parts portent sur les adresses vues depuis moins de 48 h
(`sources` compte toutes les adresses) ; aucune : `classes`, `pays_top`, `une` et `le3` sont **absents**. `rotation`
exige 50 adresses mesurées, dont 80 % à trois tentatives ou moins. Un service d'authwatch (`smtp`, `ssh`…, liste fermée)
s'affiche, un compte reste masqué, un hôte qui est une adresse n'est pas retenu. **L'ASN ne sert qu'aux vues** : il n'entre
pas dans la corrélation d'actord (`signatureDe`), donc ni dans la confiance, ni dans les mesures, ni dans les bans.

**Détail et activité d'un acteur** (#3936, vue réduite comprise : ni adresse, ni cible, ni numéro de réseau) :

| Route d'actord | Rend |
|---|---|
| `GET /actors` | ajoute `premier` et `dernier` (epoch ; `first`/`last`, des heures sans date, restent) |
| `GET /actors/{id}` | ajoute `detail` : `couverture_depuis` (celle de l'acteur), `totaux_depuis` (début du graphe : adresses, pays, cibles et bans ne comptent qu'à partir de là), `premier_borne`, `heures` (24 h), `semaine` (168 h), `jours` (15 jours UTC), `series` (bans, adresses, pays, cibles nouveaux par heure), `tendance` (24 h pleines contre les 24 d'avant), `modules`, `techniques`, `pays` et `reseaux` (parts), `dernier_ban`, `mesure`, `campagnes` (signature opaque) ; `null` si les deux places de calcul sont prises |
| `GET /activite?ids=…` | 24 compteurs horaires de 60 acteurs au plus, et la série d'ensemble ; `campagnes=1` : ceux des 60 premières campagnes. Non relayée par le Hall |

Les compteurs sont tenus à l'ingestion, en mémoire (environ 1,4 Ko par acteur, plafond 20 000 ; aucune lecture du magasin par
requête) et écrits toutes les heures et à l'arrêt dans `/var/lib/secubox/actor/activite.json` (0600), repris au démarrage
s'ils rejoignent le rejeu ; une entrée sans acteur attend 15 jours le retour d'une de ses adresses. Une tranche d'avant `couverture_depuis`, ou démon arrêté, vaut `null`, jamais 0 ; une tranche
mesurée en partie est listée dans `partielles` (`partielles_acteurs`, `partielles_campagnes` quand une ligne diffère). « Nouveau » n'est dit qu'après 24 h de graphe. Ces compteurs lisent le
graphe sans rien lui rendre : `TestCorrelationInchangee3936` fige la corrélation octet pour octet.

**Droits** : `secubox-actord` traverse `/etc/secubox/waf` par une ACL nommée « x » (postinst), jamais par le groupe
`secubox-waf`. **DataScope n'a pas accès à `populations.json` dans ce lot** : le remplacement atomique fait perdre une
ACL de fichier, une ACL par défaut ouvrirait tous les fichiers à venir du dossier, et la traversée seule ouvrirait ses
autres fichiers lisibles par tous. Accès à concevoir dans #3921 (copie publiée dans un dossier à part).

### Détecteur de campagnes à rotation web (1.45.0)

Une campagne à rotation fait tourner une même requête sur des milliers d'adresses louées, une à trois visites chacune : aucune
ne franchit seule un seuil. sbxwaf la reconnaît à sa **signature** (navigateur déclaré exact, JA4, hôte) : 50 sources sans
preuve de navigateur en 1 h, dont 80 % à trois pages ou moins et 60 % en `proxy_loue`/`hebergeur`. Sans base ASN : jamais.

| Option | Livré | Sens |
|---|---|---|
| `--rotation` | `propose` | `off`, `propose` (tout est établi, compté, écrit ; **aucun ban, aucune ligne de menace**), `auto` |
| `--rotation-verdict` | `differe` | `differe` : adresse jugée 10 s après une page servie, si aucune preuve (ressource, cookie, référent…) n'est venue d'elle, ni dans les 7 jours ; `immediat` |
| `--rotation-etat` | `/var/lib/secubox/waf/rotation-etat.json` | état, verrou (`.verrou`) ; mémoire des navigateurs `rotation-navigateurs.bin` à côté (0640, condensés salés, 7 j) |
| `--rotation-max-heure` | 1500 | verdicts par heure glissante |
| `--rotation-sorties-tor` | `/var/lib/secubox/ipblock/lists/TOR Exit Nodes.txt` | jamais bannies ; illisible : `tor_garde: false` dans l'état |

Seules les classes `proxy_loue` et `hebergeur` sont bannissables (24 h, `rotation:<8 hex>`) ; jamais une adresse privée ou
protégée, un robot vérifié ou invérifiable, une sortie Tor, une source d'établissement. Passer en `auto` est une décision du
propriétaire, à écrire dans l'unité **et** dans `conf/honeypot.conf` (miroir, testé). **Un seul processus** porte le détecteur :
le verrou l'impose, un second sbxwaf le laisse désactivé et le dit dans son journal. Un verdict ne nourrit rien d'autre : ni actord,
ni récidive, ni indices partagés, ni riposte de SecuBox AI, ni tentatives du SOC.

**Rejeu hors ligne** (lecture seule, sans privilège, sans réseau ; rapport JSON sur la sortie) :

```
sbxwaf --rotation-rejeu [--rotation-rejeu-adresses] [--rotation-rejeu-sans-grace=false] copie/secubox-hosts.log*
```

Majorant (approximations dans le rapport). Ne pas donner `secubox-hosts.log` **et** les journaux par vhost : double compte.
`suspects_faux_positifs` : seul `preuve_apres` informe ; `structurels` est nul par construction.

## Graphiques vivants (#3945, 1.47.0)

Cartes et mini-séries des pages Actor et WAF : au présent elles battent, puis reculent sur leurs mesures **réelles** (date écrite) et
reviennent. Composant `/shared/pouls.js` (secubox-hub ≥ 1.13.0), chargé par la page ; absent, la page reste fixe.

| Page | Donnée du recul |
|---|---|
| Actor, carte | `GET /overview` → `top_pays_passe` `[{t, pays:[{code,n}]}]` : un relevé toutes les 10 min tant que l'aperçu est lu, douze en mémoire d'actord (2 h), jamais écrits ; moteur plus ancien : relevés de l'onglet |
| Actor, bloquées / tentatives / événements | séries horaires de 24 h déjà lues (`/activite`) ; le total affiché ne bouge pas, la date porte la valeur de l'heure |
| WAF vue, menaces, surfaces, tableau, visites : cartes | relevés successifs de l'onglet (`sessionStorage`, pays et comptes seulement, 12 au plus, 3 h) : l'API ne compte pas les pays par heure et aucun balayage n'a été ajouté. Premier affichage : fixe, puis vivante dès le second relevé distant d'une minute |
| WAF vue, trois tuiles | mini-série par jour de `/history` |

## Défi de calcul par vhost (#4021, 1.57.0)

Avant les chemins coûteux déclarés, un navigateur sans laissez-passer reçoit une page minimale (≈ 3 Kio, CSP stricte, aucune
ressource externe) qui résout une preuve de travail SHA-256 puis repose la requête d'origine. Code : `cmd/sbxwaf/defi_calcul.go`.

- **Configuration** : `/etc/secubox/waf/defi-calcul.json` (conffile, relu à chaud, `--defi-calcul`). Lieu choisi plutôt que
  `vhost_profiles.json` (règles de détection) ou `haproxy.toml` (exposition) : le défi est une décision du WAF, par vhost et par
  chemin, qui doit s'armer et se désarmer seule. Un fichier invalide est rejeté entier, la configuration précédente reste.
  `etat` : `desarme` (rien), `observe` (compte, journalise `propose`, ne sert rien), `arme`. `chemins` / `exclus` : expressions
  régulières ; `non_navigateur` : `laisser` (défaut) ou `compter`.
- **Laissez-passer** : cookie `sbx_calcul` (HMAC-SHA256, 6 h), lié à l'empreinte UA + préfixe /24 (IPv4) ou /48 (IPv6), jamais
  l'adresse en clair. Compromis : un mobile qui change de réseau est redéfié (une page, ~100 ms) ; deux clients derrière le même
  NAT avec le même UA partagent l'empreinte. Clé : `/etc/secubox/secrets/waf-defi-calcul.key` (postinst, `secubox-waf` 0600).
- **Jamais défiés** : méthodes autres que GET/HEAD, API (`/api/`, Accept JSON), git en HTTP (`info/refs`, `git-upload-pack`,
  UA `git/`), APT, agents `secubox-*`, webhooks, robots vérifiés, LAN/maillage/plages protégées, `exclus` du vhost. Un UA d'outil
  ou un Accept JSON n'exempte que SANS demande `text/html` (un aspirateur qui se dit `git/` en demandant une page reste défié).
  Un robot déclaré non vérifié (aperçus de liens) reçoit la page mais n'est jamais compté.
- **Solution** : POST `/__sbx/calcul` refusé (403) s'il vient d'un autre site (`Sec-Fetch-Site`, `Origin`) ; une solution
  fausse n'est jamais comptée (personne ne peut faire bannir un visiteur par un formulaire forgé).
- **Ban** : seulement par insistance (20 requêtes défiées sans solution en 10 min) — 24 h puis 7 j, par la pose nft (Epargne).
  La catégorie `aspirateur_ua` (ban à la 1re requête) n'est pas changée : le défi passe après les règles.
- **Indice** : la page renvoie une empreinte d'automatisation (`navigator.webdriver`, navigateur sans interface, incohérences
  UA/plateforme) ; journalisée dans `waf-threats.log` (catégorie `defi_calcul_indice`, champ `indice`, sévérité `audit`) et
  versée à actord en étiquettes. Jamais motif de ban seule.

## Fichiers publics par défaut, robots d'IA et robots.txt (#4157, 1.71.0)

- `GET|HEAD /robots.txt`, `/humans.txt`, `/.well-known/security.txt` : sbxwaf sert un défaut **seulement si le site
  répond 404** (#4163 : ou 410, ou un 200 HTML, page d'accueil d'une application à repli « tout chemin →
  index.html », reconnue au `Content-Type: text/html` ou à un corps commençant par `<!DOCTYPE`/`<html`, 512 octets lus ;
  un vrai fichier texte du site reste prioritaire et intact). Défauts : `/usr/share/secubox/waf/publics/` ; surcharge : `/etc/secubox/waf/publics/` (même nom de
  fichier, relu à chaud depuis #4159). `{host}` est remplacé par l'hôte demandé.
- `robots.txt` par défaut : les robots d'IA (liste `robotsIA`, `cmd/sbxwaf/publics.go`, insérée à la place de
  `{robots_ia}`) en `Disallow: /`, puis `User-agent: *` / `Disallow: /api/`.
- `security.txt` : servi seulement si `/etc/secubox/waf/publics.toml` déclare un contact
  (`contact = ["mailto:…"]`, `langues = "fr, en"` ; exemple : `/usr/share/secubox/waf/publics.toml.exemple`).
  `Expires` = maintenant + 180 jours.
- Journal des menaces, **sans ban** : `ai_crawler` / `ia` / `info` (robot d'IA vu, une ligne par adresse, robot et
  hôte et par heure) ; `robots_contournement` / `detect` / `low` (robots.txt lu puis chemin interdit demandé, une ligne
  par adresse et règle sur 24 h, preuve dans `traits`). Ces lignes ne comptent pas comme menaces.
- Désactiver : `--publics-dossiers ""`.

### Annonce publique : réglages relus à chaud (#4159, 1.72.0)

- `/etc/secubox/waf/publics.toml` (0640 root:secubox-waf), sous-ensemble strict de TOML documenté dans
  `publics.toml.exemple` : `ia = "refuser"|"admettre"`, `moteurs = "admettre"|"refuser"`, `contact`, `langues`,
  `humains`, exceptions `[vhost."nom"]` (`ia`, `moteurs`). Fichier invalide = refusé en entier, ancien réglage gardé.
- robots.txt : IA admises → plus de groupe `Disallow: /` pour elles ; moteurs refusés → `User-agent: *` /
  `Disallow: /` ; les deux → IA nommées avec `Disallow: /api/`. Le traçage `ai_crawler` reste actif.
- Dérivés : `Content-Signal` dans le groupe `*` de robots.txt ; IA refusées → `/.well-known/tdmrep.json` (TDMRep,
  `tdm-policy` si `politique_tdm`) et en-tête `tdm-reservation: 1` sur le HTML (jamais écrasé). Pas de llms.txt (voulu).
- Relecture à chaud (date de modification, au plus toutes les 2 s) de `publics.toml` et des modèles, surcharges comprises.
- Écriture : `wafctl publics ecrire` (double tampon, copie `publics.toml.precedent`, retour arrière, audit).
- API : `GET /api/v1/waf/publics` (réglages + compteurs 7 j du relevé stats7j), `GET /api/v1/waf/publics/apercu?hote=…&reglages=<json>`
  (texte exact), `POST /api/v1/waf/publics` (`require_jwt`). Page : `/vhost/`, onglet « Annonce publique » (secubox-haproxy).
- La génération Python (aperçu) et Go (service) sont tenues égales par `composants/waf/tests/donnees/publics-rendu/`
  (`SBX_MAJ_RENDUS=1 go test ./cmd/sbxwaf/ -run RendusDeReference` régénère les références).

### Visibilité des sites publics (#4160, 1.73.0)

- Passe `secubox-waf-visibilite` (oneshot, compte `secubox` + groupe `secubox-waf`, profil AppArmor enforce, réseau
  limité à localhost et 10.100.0.0/24) : minuterie hebdomadaire (`secubox-waf-visibilite.timer`, activée par le
  postinst) ou bouton « relancer ». Verrou `flock` : un seul exemplaire.
- Sites publics : clés FQDN de `haproxy-routes.json`, moins `waf_bypass` / désactivés de `haproxy.toml`, moins
  `admin.*`, `.local`, `.onion`, adresses IP.
- Fichiers servis : requêtes locales à sbxwaf (127.0.0.1:8085, `Host:` du site, SANS X-Forwarded-For : adresse locale,
  jamais bannie ni comptée comme robot) : robots.txt (Content-Signal conforme à `publics.toml`), tdmrep.json et en-tête
  `tdm-reservation` (IA refusées), security.txt (si contact), plan du site (`Sitemap:` ou `/sitemap.xml`).
- Indexation : une requête `site:<domaine public>` par site au SearXNG local (`[lxc].ip` / `[searxng].port` de
  `/etc/secubox/searxng.toml`, ou `searxng_url` de `/etc/secubox/waf/visibilite.toml`), moteurs google, bing,
  duckduckgo, qwant, brave. `visibilite.toml` (facultatif) : `pause_s` (≥ 3, défaut 5), `delai_s` (20), `plafond`
  (40 requêtes par passe), `historique_semaines` (12–104, défaut 26). Moteur muet = `null` (« — »), jamais 0.
- Fuite : résultat sur un hôte non public (table de routes, sous-domaine non routé, `admin.` d'un domaine parent) ou
  sur un chemin `/api/`, `/login`, `/admin`.
- Score (0–100) : indexation 40 (moteurs admis : part des moteurs ayant répondu qui montrent le site ; refusés : part
  qui ne le montrent pas), fichiers 30 (robots 15, tdmrep 5, security 5, en-tête 5 ; « sans objet » acquis), fuites 20
  (−10 par fuite), plan 10. Partie non mesurée exclue, total ramené sur 100 et marqué « partiel ».
- Sorties : `/var/lib/secubox/waf/visibilite.json` (double tampon ; une passe partielle ou dégradée n'écrase jamais un
  relevé complet, elle n'y ajoute que `tentative`) et `visibilite-historique.json` (une entrée par semaine ISO).
- Rotation (#4163, 1.74.0) : les sites les moins récemment interrogés passent d'abord (`interroge_le` par site dans
  le relevé) ; chacun l'est au moins une fois en ceil(N / plafond) passes. Un site non interrogé reprend ses dernières
  valeurs connues avec leur date (`reprise_du`, « reprise du … » dans la page), jamais présentées comme fraîches. Les
  fichiers (locaux) restent vérifiés pour tous les sites à chaque passe.
- Nœud injoignable (#4163) : au premier délai dépassé (ou 504) les autres fichiers du site ne sont plus demandés ;
  après 2 délais consécutifs sur un même amont (`ip:port` de la table de routes), ses autres sites sont sautés pour la
  passe et marqués `noeud_injoignable` (« — », recommandation claire).
- Moteurs muets (#4163) : la raison donnée par SearXNG (`unresponsive_engines`, ex. CAPTCHA, accès refusé, délai) est
  gardée telle quelle dans `raisons_muets` et affichée (« Google : CAPTCHA ») ; aucune raison inventée, aucun
  contournement de captcha.
- API : `GET /api/v1/waf/visibilite` (`require_lecture`, lecture du cache seule, compteurs IA du relevé stats7j),
  `POST /api/v1/waf/visibilite/relancer` (`require_jwt`, `sudo -n systemctl start --no-block
  secubox-waf-visibilite.service`, alias sudoers `SBX_WAF_VISIBILITE`, intention et issue dans audit.log).

## Migration / cutover

Shadow → parity → **go/no-go gate** (bench `>5×` req/s·core, `p99 < ⅓`, `RSS < ¼`;
`TestWAFParity` 0-fail) → HAProxy `server` re-point → rollback = re-point back.
Pre-cutover **BLOCKING gates** (see `docs/CUTOVER.md`): complete rules WITH
log4shell, `\u0000→\x00` null-byte fix, goform false-positive fix,
`--max-body-inspect` sized for upload routes.

## Known limitations (documented gaps)

- Body inspection is prefix-bounded (`--max-body-inspect`, default 1 MiB) vs Python full-body scan — truncation is audit-logged; raise the cap or route large-upload vhosts around the WAF.
- 5 null-byte CVE patterns need `\u0000→\x00` in the rules file to compile under RE2.
- **WebUI not yet wired:** `sbxwaf` writes the threat log but not the aggregate `waf-stats.json` the WAF dashboard reads — the `/api/v1/waf` metrics feed needs porting before cutover (issue #747).

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).

## Mémoire des leurres de service (#3734)

`sbx-authwatch` écrit une ligne `leurre:<service>` par connexion à un leurre (#3728). L'API du WAF les range dans
`/var/lib/secubox-waf-leurres/leurres.db` (SQLite, répertoire 0700 `secubox`, 30 jours, ingestion à curseur toutes les 60 s et avant chaque lecture).
Toutes les routes sont en `require_jwt` : les mots de passe tentés par les robots y sont **en clair**.

| Route | Rend |
|---|---|
| `GET /api/v1/waf/leurres/resume` | `attaquants`, `couples`, `rejeux`, `touches`, `bans_actifs`, `par_leurre`, `premiere` |
| `GET /api/v1/waf/leurres/attaquants?filtre=&profil=&limite=` | une ligne par adresse : `services`, `profil`, `client`, `essais` (5 premiers), `nb_essais`, `rejeu`, `visites`, `premiere`, `derniere`, `ban` |
| `GET /api/v1/waf/leurres/attaquant/<ip>` | chaque visite de l'adresse et ses couples |
| `GET /api/v1/waf/leurres/dictionnaire` | `mots_de_passe` (essais, comptes, adresses), `comptes`, `couples` |
| `GET /api/v1/waf/leurres/rejeux` | `mot_de_passe_plusieurs_comptes`, `couple_plusieurs_adresses`, `client_plusieurs_leurres` |
| `POST /api/v1/waf/leurres/ban` | `{"ip", "duree": "4h"\|"24h"\|"7d"}` — adresse vue par un leurre seulement, jamais interne ; audit `leurre-ban` |
| `POST /api/v1/waf/leurres/unban` | `{"ip"}` ; audit `leurre-unban` |

Page : `/waf/leurres.html` (onglet « Leurres » de `/waf/`).

## Onglet Filtres IA (#3748)

Filtres de l'IA en vigueur sur la box (catégories `ia_filtres_critique|haute|moyenne`), leurs touches, les bans et
le recoupement avec la mémoire des leurres. Une tâche de fond (toutes les 5 min) lit `secubox-cvectl filtres-ia
lister --json`, le journal des menaces (7 j), les bans nft, la mémoire des leurres et les rejets audités de cvectl,
puis écrit `/var/lib/secubox/waf/filtres-ia.json` par remplacement atomique ; les routes ne lisent que ce cache.
Ce que la box ne sait pas (vulnérabilités connues, candidats du relais gk0, KEV quand il n'est pas gardé) vaut `null`.

| Route | Garde | Rend |
|---|---|---|
| `GET /api/v1/waf/filtres-ia/resume` | `require_lecture` | `resume` (`actifs`, `par_gravite`, `kev`, `ecartes`, `touches_24h`, `filtres_touches_24h`, `faux_positifs_24h`, `bans_actifs`, `bans_aussi_leurre`, `vulnerabilites_connues`, `candidats_relais`), `leurres_communs`, `genere_le`, `etat` |
| `GET /api/v1/waf/filtres-ia/touches` | `require_lecture` | `filtres` : `id`, `cve`, `produit`, `famille`, `gravite`, `motif`, `kev`, `epss`, `touches_24h`, `touches_7j`, `adresses_24h`, `bannies`, `faux_positifs`, `leurres`, `derniere` |
| `GET /api/v1/waf/filtres-ia/radar` | `require_lecture` | `points` : `ip`, `ia`, `touches`, `filtres`, `leurres`, `banni` (300 au plus) |
| `POST /api/v1/waf/filtres-ia/{id}/retirer` | `require_jwt` | bilan de `cvectl filtres-ia retirer --apply` (acteur = l'administrateur) ; audit `waf-filtres-ia-retirer` intention puis issue ; 404 id inconnu, 422 id invalide |

Page : `/waf/filtres-ia.html` (onglet « Filtres IA » de `/waf/`), `?demo=1` : adresses de documentation, aucune écriture.

## Dossiers par site (#3963, 1.49.0)

Page `/waf/sites.html` (onglet « Sites », premier de `/waf/` ; `/waf/#sites:<nom>` ouvre un dossier). Lecture seule.

| Route | Garde | Rend |
|---|---|---|
| `GET /api/v1/waf/dossiers/sites` | `require_lecture` | `genere_le`, `couverture_depuis`, `age_s`, `perime`, `journal`, `heures_mesurees`, `partielles`, `sauts_24h`, `routes`, `chiffres`, `sites` (par urgence, série de 24 h), `calmes` (noms : administrateur réel seulement) et `calmes_total`, `cibles_servies`, `decisions` (rotation, campagnes, acteurs : des comptes) |
| `GET /api/v1/waf/dossiers/sites/{id}` | `require_lecture` | le dossier : `phrase`, `couches`, `robots`, `chaine`, `categories`, `origine`, `faits`, `geste` ; 404 si le nom n'est pas servi, ou s'il est sans événement et le lecteur non administrateur |

- **Aucune adresse** n'est gardée ni rendue. Les noms non servis forment un seul dossier, `noms-inconnus`.
- **Couches** : `banned` = arrêté ; `warning` = refusé (page 403, 421 pour un nom non servi) ; `leurre_redirige` = détourné (champ `servies`) ;
  `detect` = laissé passer ; `robot` à part. Les lignes d'état ne comptent pas ; celles de sbx-authwatch sont dans `chiffres.hors_web`.
- **Couverture à la minute** : une ligne couvre sa minute, deux lignes à 10 min au plus couvrent l'entre-deux, deux passes rapprochées où le moteur
  vit (`nft-etat.json` de moins de 3 min) et le journal est lu jusqu'au bout aussi. 55 minutes : heure complète ; moins : partielle (un compte y est
  un minimum, un zéro vaut `null`) ; aucune : `null`. `heures_mesurees` ne compte que les complètes.
- **Retard** : au-delà de 4 Mio par minute, `journal` vaut `retard` et les chiffres de synthèse valent `null` ; au-delà de 8 Mio de retard, saut au
  plus récent (`sauts_24h`), les minutes sautées restent non couvertes. Après un arrêt, rattrapage jusqu'à 32 Mio.
- **Suivi** : inode et empreinte de la première ligne ; un journal supprimé, recréé, recopié ou tronqué n'est pas compté deux fois. Une passe s'ajoute sur
  une copie : le lot entier ou rien. Table de routes illisible : tout va dans `noms-inconnus`.
- **Coût** : tâche de fond, une passe par minute, seulement les octets neufs (curseur de `veille_lecture`, rotation et troncature suivies) ;
  premier départ borné à 24 Mio. Plafonds : 300 sites, 24 motifs par site et par heure, 40 000 cellules. État
  `/var/lib/secubox/waf/dossiers.json`, écrit toutes les 5 min par remplacement atomique (0640).
- **Requêtes reçues par site sur 24 h** (#4651) : la tâche de fond relève toutes les 5 min le compteur cumulé `by_vhost` de `visits-stats.json` (requêtes
  SERVIES : ni 403 arrêté/refusé, ni 421, ni leurre d'IP détourné) dans `/var/lib/secubox/waf/debit-sites.jsonl` (gardé ≈ 26 h) et en fenêtre les écarts sur
  24 h glissantes (un compteur qui recule = sbxwaf redémarré, l'écart vaut la nouvelle valeur). `recues` = servies fenêtrées + arrêtées + refusées + détournées
  (jamais servies, hors `by_vhost`) : ensembles disjoints, jamais de double compte, toujours ≥ `hostiles`. `null` (« — ») tant que les relevés ne couvrent pas
  24 h pour le site : jamais inventé.
- « Sous attaque » : 30 requêtes hostiles ou plus depuis le début de l'heure précédente (60 à 120 min, durée écrite), et trois fois le rythme des
  heures complètes (six au moins) à durée égale ; `null` si ces heures sont mal couvertes ou la lecture en retard. Heures de Paris.

## Bibliothèque figée OWASP CRS / Nuclei (#4020, 1.58.0)

Motifs RE2 tirés d'OWASP CRS (Apache-2.0) et des modèles Nuclei (MIT), utilisés comme **sources de motifs**
seulement : seul `sbxwaf` les évalue. Bibliothèque figée dans le paquet (`/usr/share/secubox/waf/bibliotheque/` :
`categories.json`, `rapport.json`, `NOTICE.md`, `LICENCES/`), aucun téléchargement sur la box ; mise à jour par
publication d'une nouvelle version.

- **Construction (dépôt seulement)** : `composants/waf/bibliotheque/construire.py --crs <clone> --nuclei <clone>
  --crs-version vX --nuclei-version vY --rejeu <journal.tsv>`. Chaîne des filtres IA (#3732) : candidats →
  vérificateur (`hors_re2` de cve-triage, pages de SecuBox) → rejeu → bornes → émission. Écartés et comptés : règle
  chaînée, paranoïa > 1, cible TX (anomalie cumulée), transformation non équivalente, opérateur autre que
  `@rx`/`@pm`/`@pmFromFile`, regex hors RE2, chemin Nuclei variable, générique, ambigu ou avec requête. Les familles
  RCE, SQLi et XSS sont converties mais différées (coût au banc).
- **Rejeu** : TSV anonymisé `hôte, client haché, méthode, URI, statut, UA` (aucune adresse). Un motif qui touche une
  réponse 2xx/3xx légitime est rejeté (sonde évidente exclue : UA de CRS 913100, ≥ 10 réponses 404 ou ≥ 3 motifs
  pour le même client ; 3xx d'un vhost qui redirige ≥ 80 % de ses chemins).
- **Dans waf-rules.json** : `waf-rules-sync` ajoute les catégories `bib_<famille>` (`"bibliotheque": true`) en fin
  des règles livrées ; mode `detect` par défaut, le mode choisi depuis la page tient (`mode_choisi`).
- **sbxwaf** : champ `champ` d'un motif (`chemin`, `requete`, `ua`, `corps` ; absent = texte joint historique) ;
  `^littéral$` sur le chemin en table ; verdicts des motifs d'UA mémoïsés (4 096 UA, table vidée pleine). Touche
  étiquetée `bib:<famille>:<techno>` (champ `category` de waf-threats.log, outil déduit dans `tool`). Jamais
  appliqué sur un vhost qui héberge la techno : `VhostProfiles.hebergeTechno` (`cms_vhosts` de vhost_profiles.json, #4019 ;
  à défaut le service du vhost).
- **Page** : WAF › Modes › Bibliothèque. Identifier seulement = `detect` ; bannir = `escalate` (N touches, durée) ou
  `block`, par famille, écrit par `POST /api/v1/waf/categories/modes` (cvectl waf-modes, double tampon, audit).

| Route | Garde | Rend |
|---|---|---|
| `GET /api/v1/waf/bibliotheque` | `require_lecture` | `familles` : `categorie`, `mode`, `identifier_seulement`, `regles`, `regex`, `chemins_exacts`, `importees`, `rejetees_rejeu`, `touches_rejouees`, `touches_7j` (`touches`, `par_jour`, `technos`) ; `sources`, `rejeu`, `total_regles` |

## Deception Center (#4105)

Onglet « Deception » (`/waf/#deception`, page `deception.html`) et API en session d'administrateur :

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/waf/deception` | propositions d'actord, décors (`/etc/secubox/waf/decors.json`), adresses détournées, pages servies, crans d'actord, faux positifs |
| `POST` | `/api/v1/waf/deception/detourner` | `{ip, duree_s}` (3 600 à 604 800) → `wafctl leurre` ; adresse publique seulement |
| `POST` | `/api/v1/waf/deception/lever` | `{ip}` → `wafctl leurre-lever` |
| `POST` | `/api/v1/waf/deception/faux-positif` | `{ip}` → `/var/lib/secubox/waf/deception-faux-positifs.jsonl` |

Chaque geste est écrit dans `/var/log/secubox/audit.log`.

## Journal d'accès des amonts directs (#4529, 1.76.32)

Les vhosts relayés par sbxwaf **directement** vers leur amont (DMZ : `10.6.2.30:8080`…), sans nginx, n'avaient aucun
journal d'accès. sbxwaf écrit désormais une ligne par requête relayée vers un amont qui n'est pas le nginx local dans
`/var/log/secubox/waf/direct-access.log` (0640 `secubox-waf`), au format exact de `/var/log/nginx/secubox-hosts.log` :

    hote ip - - [07/Dec/2026:10:11:12 +0100] "GET /chemin HTTP/1.1" 200 1234 "referent" "agent"

- `ip` = adresse cliente réelle (même `clientIP` que le reste du WAF) ; champs bornés (chemin 2 048, référent/agent
  512) et échappés à la manière de nginx (`\xHH`).
- Non bloquant : file de 4 096 lignes, écrivain de fond par lots (1 s ou 64 Kio), fichier rouvert à chaque lot ;
  file pleine ou écriture refusée = ligne perdue et comptée, jamais d'attente du proxy.
- Amont « nginx local » = adresse de bouclage sur un port de `--direct-access-nginx-ports` (défaut `80,9080`) :
  non journalisé, nginx le fait déjà. `--direct-access-log ""` coupe le journal.
- Rotation : `/etc/logrotate.d/secubox-waf` (quotidienne, 50 Mo, 7 jours). Lu par secubox-metrics (`vhost_stats.py`).

## Page « Botnets » (#4713, 1.76.45)

Onglet Défense après Captures (`/waf/#botnets`, page `waf/botnets.html`), lecture seule : registre des botnets reçu
du banc gk6 par `GET /api/v1/sas-analyse/botnets` — état prouvé (mort, vivant, attaquant), C2 masqués, noms résolus
par Tor, sessions du leurre reliées, rafales WAF dans les 5 minutes après chaque ordre capté. Détail, réglages et
PDF restent sur le banc (`/sas-banc/#pBotnets`).
