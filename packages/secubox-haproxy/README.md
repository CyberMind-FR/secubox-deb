<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# ⚡ HAProxy

Load balancer with TLS 1.3

**Category:** Network

## Screenshot

![HAProxy](../../docs/screenshots/vm/haproxy.png)

## Features

- Backend management
- Stats
- ACLs
- SSL termination
- Health checks

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-haproxy
```

## Configuration

Configuration file: `/etc/secubox/haproxy.toml`

### Onions (#3112, #3123)

`haproxyctl generate` émet toujours le frontal `onion-in`, lié à `127.0.0.1:<onion_in_port>`
(clé facultative de `haproxy.toml`, défaut **9180** ; jamais 80 ni 9080). C'est la cible de **tout**
service onion (webui, vhosts, metablogizer : `HiddenServicePort 80 127.0.0.1:9180`), à la place de
nginx :9080 ou du frontal public `http-in` :80 en direct.

Ce frontal :

1. refuse (404) tout Host qui ne finit pas en `.onion` : un nom clair (`admin.<box>`, un vhost public)
   ne se joint pas par un onion, et l'on ne relie pas un onion aux domaines de la box ;
2. efface `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Client-IP`, `X-Forwarded-Host` et tout
   `X-SecuBox-*` du client ;
3. pose l'adresse marqueur **192.0.2.80** (TEST-NET-1, RFC 5737, « client onion », hors de toute
   plage LAN) par `set-src` et `X-Forwarded-For`, et ajoute `X-SecuBox-Onion: 1` ;
4. passe par `sbxwaf_inspector`.

nginx voit donc 192.0.2.80, et `$lan_client` vaut 0. sbxwaf route par Host `<onion>.onion`. La route
de l'onion du webui (vers nginx :9080) est posée par le composant exposure via `secubox-waf-route` ;
un onion sans route reçoit 421. Les frontaux publics `http-in` et `https-in` refusent (404) un Host
`.onion` venu d'ailleurs que la boucle locale.

### Relais vers un autre nœud du LAN (#4213)

Trois réglages, **absents par défaut** : sans eux, `haproxy.cfg` est identique octet pour octet.
Toute cible doit être une IPv4 privée (RFC 1918), sinon `generate` ou la commande refuse.

```toml
[acme]
relais = ["192.168.1.9", "10.10.0.8:9080"]   # gk2 : « IP » (port 80) ou « IP:port », essayés dans l'ordre

[[tls_relais]]
suffixe = ".gk3.secubox.in"
cible = "192.168.1.9:443"
actif = true
proxy = false                     # true : send-proxy-v2 (le nœud doit porter accept-proxy)
```

- **Relais ACME** (#4213, plusieurs nœuds #4231) : chaque entrée est `IP` (port 80) ou `IP:port`, IPv4
  privée (RFC 1918 ; le maillage WireGuard 10.10.0.0/24 est dans 10/8), port 1-65535, sans doublon ; une
  valeur refusée arrête `generate`. `backend acme_challenge` essaie d'abord le serveur local
  (:`acme_port`), puis chaque relais dans l'ordre jusqu'à un 200 : un 404 ou un échec de connexion passe
  au suivant, le 404 du dernier revient au client. Mécanisme HAProxy seul : un backend n'a jamais que deux
  serveurs (`balance first`, `retry-on 404 conn-failure empty-response`, `retries 1`, `option redispatch 1`),
  le second étant le maillon suivant d'une chaîne (`frontend acme-relais-K` sur `abns@secubox-acme-relais-K`
  → `backend acme_relais_K`). Un seul relais en port 80 : configuration identique à celle d'avant #4231.
  Relais en port 80 (HAProxy du nœud) : Host inchangé. Relais sur un autre port (nginx `:9080` du nœud, joint
  par le maillage) : Host remplacé par `secubox-acme-relais.invalid`, nom que personne ne déclare, pour tomber
  sur le `default_server` `:9080` de `secubox-hub` (`webui.conf`) qui sert
  `/.well-known/acme-challenge/` depuis `/usr/share/secubox/www` quel que soit le domaine demandé ; le Host
  d'origine est rendu au maillon suivant.
- **tls_relais** (au moins une entrée active) : un frontal `https-sni` en `mode tcp` prend le 443
  public, lit le SNI et transmet sans déchiffrer les noms finissant par le suffixe ; tout le reste va
  à `https-in`, déplacé sur `abns@secubox-https-in` avec `accept-proxy` (adresse réelle du client
  conservée pour sbxwaf). Interrupteur : `haproxyctl tls-relais list|on <.suffixe> [ip:port]|off <.suffixe>`
  (TOML en double tampon, `generate` donc `haproxy -c`, retour arrière si refus, audit).
- **Domaine racine vers un nœud** : `haproxyctl noeud on <domaine> <ip:port>` / `off <domaine>` / `list`
  change la route sbxwaf (`/etc/secubox/waf/haproxy-routes.json`, relue à chaud) ; la route locale
  est mémorisée dans `/etc/secubox/waf/noeud-origines.json` et rétablie par `off`. Le TLS reste
  terminé ici, avec le certificat de cette box.

### Serveur des défis ACME et vhosting « à la gk3 » (#4223)

Le paquet livre `/usr/share/secubox/haproxy/nginx-acme-challenge.conf`, que le postinst pose en
`/etc/nginx/sites-available/secubox-acme-challenge` et active : nginx écoute `127.0.0.1:8880` et sert le
webroot `/usr/share/secubox/www/.well-known/acme-challenge/` (celui de
`certbot certonly --webroot -w /usr/share/secubox/www -d <domaine>`). C'est la cible locale du
`backend acme_challenge` généré par `haproxyctl` (`acme_port`, 8880 par défaut). `nginx -t` avant
rechargement ; un refus retire le lien et rien d'autre ne change. Un site déjà présent sur `:8880`
(posé à la main avant ce paquet) est laissé tel quel et le nôtre n'est pas activé.

Un nœud du LAN qui héberge ses propres vhosts derrière la box exposée (gk3 derrière gk2) :

1. sur le nœud : ce paquet installé (serveur :8880 ci-dessus, HAProxy sur son :80) ;
2. sur la box exposée, `haproxy.toml` : `[acme]` `relais = ["<IP LAN du nœud>", "<IP maillage>:9080"]` puis
   `haproxyctl generate` : un défi inconnu ici (404 local) est redemandé à chaque nœud, dans l'ordre ;
3. sur la box exposée : `haproxyctl noeud on <domaine> <IP du nœud>:<port>` pour envoyer un domaine
   racine au nœud (TLS terminé sur la box exposée), `haproxyctl noeud off <domaine>` pour revenir à la
   route locale, `haproxyctl noeud list` pour l'état ; ou `[[tls_relais]]` pour transmettre une
   sous-zone entière sans déchiffrer (le nœud porte alors ses certificats).

### Hôtes amont exclus de l'administration (#4244)

L'accès LAN par IP ou nom `.local` (source privée) mène à l'administration. Un hôte routé par sbxwaf
(`/etc/secubox/waf/haproxy-routes.json`, `amonts-tls.json`) en est exclu : un pair qui relaie en
masquerade arrive d'une source privée avec pour Host l'IP publique du client. `generate` écrit
`/etc/haproxy/hotes-amont.lst` (un hôte validé par ligne) et pose `acl hote_amont` / `!hote_amont` ;
liste vide, cfg inchangée. `secubox-relais-maillage amont` régénère d'office.

### Entrée maillée dédiée (#4246)

#4244 ne suffit pas : le visiteur choisit son Host (`Host: 1.2.3.4` depuis le pair => administration). Le trafic
qu'un pair renvoie (`secubox-nac-partages renvoi-poser`, #4239) doit arriver sur un frontal **à part** :

```toml
[[entree_maillage]]
port = 8443                 # 1024-65535, libre (ni 80/443/stats/onion/acme/WAF, ni 8085/9080/9443, ni cfg.d)
pairs = ["10.10.0.2"]       # IPv4 de 10.10.0.0/24, au moins une
```

`generate` rend `frontend entree-maillage-<port>` : `bind <IP wg-mesh>:<port> freebind ssl crt … ssl-min-ver TLSv1.3`
(adresse lue sur l'interface, validée dans 10.10.0.0/24), `tcp-request connection reject unless { src <pairs> }`,
effacement des verdicts internes, `X-Forwarded-Proto https`, `.onion` refusé, `default_backend sbxwaf_inspector`.
Aucune règle d'administration, d'ACME ni de redirection. Une entrée invalide arrête `generate` (cfg vivante
intacte) ; `haproxy -c` avant bascule. Pare-feu : `/etc/nftables.d/secubox-haproxy-entree-maillage.nft`
(refus en tête sur wg-mesh hors pairs, accept des pairs), appliqué à chaud (`nft -c` d'abord) et audité ;
table retirée du TOML = drop-in et règles retirés. Sans table : cfg identique à l'octet.

## API Endpoints

- `GET /api/v1/haproxy/status` - Module status
- `GET /api/v1/haproxy/health` - Health check

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
