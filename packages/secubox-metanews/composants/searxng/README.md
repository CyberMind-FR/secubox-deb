<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# SearXNG — métamoteur interne (composant de secubox-metanews)

Remplace YaCy (#3581). SearXNG interroge plusieurs moteurs et rend une page de résultats ; il tourne dans un conteneur
LXC et **n'est exposé nulle part** : ni vhost, ni nom public, ni route WAF. La page d'administration `/searxng/` et l'API
`/api/v1/searxng/` passent par le vhost d'administration.

## Architecture

| Couche | Où | Qui |
|---|---|---|
| Conteneur LXC `searxng` | `/data/lxc/searxng` (`lxc.path` du TOML, dossier root:root 0755, `rootfs` à l'idmap), non privilégié (idmap 0 → 100000), Debian de l'hôte (trixie), `lxc.start.auto = 1`, mémoire 384 Mio | root |
| SearXNG | commit figé `ac80ddb03269` (2026.11.30+ac80ddb), venv `/usr/local/searxng/venv`, unité `searxng.service`, écoute **10.100.0.85:8888** seulement | utilisateur `searxng` du conteneur |
| API hôte | `secubox-searxng.service` (`NoNewPrivileges`, socle de durcissement complet, aucune capacité), socket `/run/secubox/searxng.sock`, AppArmor `secubox-searxng-api` (enforce) | `secubox-searxng` (dédié, groupe `secubox-searxng` en plus) |
| Reload | `secubox-searxng-reload.path` → `secubox-searxng-reload.service` (oneshot, `searxngctl reload --demandes`) | root |
| Contrôleur | `/usr/sbin/searxngctl` | root (lectures : n'importe qui) |

Serveur d'application : celui que fournit `requirements-server.txt` (granian, sinon uwsgi), à défaut `python -m searx.webapp`
— choisi à l'installation, noté dans `/usr/local/searxng/.serveur` du conteneur.

Dépendances Python **figées avec empreintes** : `/usr/share/secubox/lib/searxng/exigences-searxng.txt` (requirements.txt et
requirements-server.txt du commit, dépendances transitives comprises ; roues CPython 3.13 arm64 et amd64), installées par
`pip install --require-hashes --only-binary :all:` ; pip, setuptools et wheel restent ceux du venv Debian. Une seconde passe
`pip install --no-index -r requirements*.txt` vérifie que le fichier couvre bien les exigences du commit. Dans le conteneur,
`/usr/local/searxng` est root:root 0755 : seuls `searxng-src` et `venv` appartiennent à `searxng`, les marques `.commit` et
`.serveur` sont écrites par root.

## Installation sur une box

```bash
apt-get install secubox-metanews          # API, page, contrôleur ; ne crée PAS le conteneur
searxngctl install                        # root : conteneur, SearXNG, secret, settings.yml (long au premier passage)
searxngctl status                         # sans privilège
```

`searxngctl install` est idempotent : un second appel ne retélécharge rien et ne redémarre rien. Il exige le pont
`br-lxc` (secubox-netmodes / secubox-core) ; la sortie du conteneur vers Internet est celle de `secubox-lxc-reseau`.

## Configuration — `/etc/secubox/searxng.toml`

Modèle : `/usr/share/secubox/searxng/searxng.toml.example` (copié au premier passage, root:secubox 0640). `searxngctl`
l'ouvre sans suivre de lien et le refuse s'il n'appartient pas à root ou s'il est inscriptible par le groupe ou les autres.
Sections `[lxc]` (nom, adresse,
passerelle, pont, chemin, mémoire, DNS) et `[searxng]` (port, nom de l'instance, `contact_url` — `general.contact_url`, exigé depuis
ac80ddb par wikipedia, wikidata et openstreetmap, défaut `https://secubox.in/` —, langue, safe_search, délais sortants,
suspension des moteurs en échec, `moteurs_desactives`) et `[sortie]` (sortie Tor, ci-dessous). Une clé inconnue est refusée.

`settings.yml` est **généré** (`use_default_settings: true`, `limiter: false`, `public_instance: false`, `image_proxy: false`,
`enable_metrics: false`, `formats: [html, json]`, `default_locale: fr`, `request_timeout` 3 s, `max_request_timeout` 6 s,
`ban_time_on_fail` 5 s → `max_ban_time_on_fail` 120 s). Aucune vérification anti-robot des moteurs n'est contournée.

**Secret** : `server.secret_key` n'est jamais dans le TOML ni dans `settings.yml`. `searxngctl install` le crée une fois dans
`/etc/secubox/secrets/searxng/secret_key` (root 0600) et l'écrit dans `/etc/searxng/searxng.env` du conteneur (0600), lu par
systemd (`SEARXNG_SECRET`).

Après une modification : `searxngctl reload` ou le bouton « Recharger la configuration » de la page. Double tampon :
`settings.yml.nouveau` écrit, relu et validé (YAML, clés attendues, aucun secret), l'ancien gardé en `settings.yml.precedent`,
remplacement atomique, relance, sonde `/healthz` (30 s) ; si SearXNG ne répond plus, l'ancien fichier revient. Chaque issue
(`applique`, `refuse`, `retour-arriere`, `echec`, `conteneur-arrete`) est une ligne JSON de `/var/log/secubox/audit.log`.
Si la relance échoue ou dépasse son délai après le remplacement, le même retour arrière s'applique.

### Sortie par Tor des moteurs bloqués — `[sortie]` (#4169)

Google, DuckDuckGo, Qwant et Brave bloquent l'adresse publique de la box (CAPTCHA, « accès refusé », « trop de
requêtes ») : ils sortent par Tor, Bing et les autres restent en direct. Clés : `tor` (défaut `true`), `moteurs_tor`
(défaut `["google", "duckduckgo", "qwant", "brave"]`), `port_socks` (défaut 9052), `delai_moteur` (défaut 12 s).

- La sortie n'est **effective** que si Tor est installé sur l'hôte et que `lxc.gateway` est posée sur le pont ; sinon
  ces moteurs restent en direct et `settings.yml` est celui d'avant #4169.
- Hôte : `/etc/tor/torrc.d/70-secubox-searxng-socks.conf` (`SocksPort <lxc.gateway>:<port_socks> IsolateDestAddr`, et
  `%include /etc/tor/torrc.d/*.conf` ajouté au torrc s'il manque) et `/etc/nftables.d/zz-secubox-searxng-tor.nft`
  (table `inet secubox_searxng_tor`, priorité filter - 10 : seul `br-lxc` / `lxc.ip` → `lxc.gateway:port_socks` passe,
  tout autre paquet vers ce port est jeté). **Pas de `SocksPolicy`** : elle est globale dans Tor et refuserait les clients
  des SocksPort du maillage et du LAN. nft est posé avant le port ; Tor n'est **rechargé** (jamais redémarré) que si son
  drop-in change, après `tor --verify-config` (refus : ancien état remis). Chaque changement est audité (`sortie-tor`).
- `settings.yml` : pour ces moteurs seulement, `proxies: {all://: socks5h://<lxc.gateway>:<port_socks>}` (format par
  moteur de SearXNG, `docs/admin/settings/settings_engines.rst` du commit figé ; `socks5h` : le nom est résolu par Tor) et
  `timeout: <delai_moteur>` ; `outgoing.max_request_timeout` relevé au moins à `delai_moteur` (une page peut alors
  attendre jusqu'à ce délai le moteur le plus lent).
- `searxngctl reload` et `install` mettent la sortie en état avant `settings.yml` ; le postinst lance
  `searxngctl sortie-tor` (SearXNG relancé seulement si `settings.yml` change). Le retrait du paquet retire les deux
  fichiers et la table.

Depuis la page, aucun sudo : l'API dépose `<id>.demande` (`{"acteur": …}`) dans `/run/secubox/searxng-reload`
(root:secubox-searxng 1770) ; `secubox-searxng-reload.path` démarre le contrôleur root, qui revalide la demande (sans suivre de
lien, fichier du compte de l'API, 512 octets au plus, JSON strict) et pose `<id>.json` dans
`/run/secubox/searxng-reload-resultats` (root:secubox-searxng 0750). L'API attend ce résultat 30 s ; au-delà elle répond 202
et l'issue est au journal d'audit.

## API — `/api/v1/searxng/`

| Route | Garde | Rôle |
|---|---|---|
| `GET /health` | publique | sonde |
| `GET /status` | `require_lecture` | `overall` (green/yellow/red), `conteneur`, `service`, `api`, `adresse` |
| `GET /components` | `require_lecture` | `lxc`, `searxng`, `host-api` |
| `GET /engines` | `require_lecture` | moteurs actifs (`/config` de SearXNG), désactivés (TOML), sans réponse à la dernière recherche |
| `GET /rechercher?q=&page=` | `require_jwt` | `q` 1-256 caractères, `page` 1-50 ; au plus 20 `{titre, url, extrait, moteur}`, URL http(s) seulement |
| `POST /reload` | `require_jwt` | demande déposée pour le contrôleur root ; 200 appliqué, 409 refusé/défait/occupé, 202 toujours en cours après 30 s (issue à l'audit), 503 dépôt impossible |

Les sondes ne demandent aucun privilège (connexion TCP vers le conteneur, `/healthz`), partent en parallèle et sont bornées
(< 5 s au total) ; une sonde en retard vaut `unknown`, jamais une 500. Le relevé est gardé 10 s (`/var/cache/secubox-searxng`).

## Tests

```bash
python3 -m pytest -q packages/secubox-metanews/composants/searxng/tests
```

Hors réseau (boucle locale seulement) ; la page est testée dans Chromium si Playwright est présent.

## Licence

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2026. Voir [LICENCE-CMSD-1.0.md](../../../../LICENCE-CMSD-1.0.md).
