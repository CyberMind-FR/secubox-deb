<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🛡️ DNS Guard

DNS-based threat protection

**Category:** DNS

## Screenshot

![DNS Guard](../../docs/screenshots/vm/dns-guard.png)

## Features

- Malware blocking
- Phishing protection
- Analytics
- Whitelist

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-dns-guard
```

## Configuration

Configuration file: `/etc/secubox/dns-guard.toml`

## API Endpoints

- `GET /api/v1/dns-guard/status` - Module status
- `GET /api/v1/dns-guard/health` - Health check

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).


## Métriques du panneau (#1978)

`GET /status` (`require_lecture`) porte `queries_24h`, `blocked_24h` et `blocklist_size`. Sources : les compteurs DNS d'ad-guard
(`/var/lib/secubox/ad-guard/dnstv/dnstv.db`, ouvert en lecture seule, fenêtre « aujourd'hui (UTC) ») et l'état du puits
(`/var/lib/secubox/ad-guard/sinkhole-status.json`) : le blocage réel vit dans Unbound, pas dans la liste propre au module. Un chiffre
indisponible vaut `null` (le panneau écrit « — »). `malware_blocked` et `phishing_blocked` valent toujours `null` : le puits ne distingue pas ces
catégories. `GET /top-blocked?limit=1..50` (`require_lecture`, aucun client dans la réponse) et `GET /threats?limit=1..100` (`require_jwt`, porte
l'adresse du client).

## Pièges DNS (#4591)

Un serveur de commande connu (d'office `ipv4update.st`, TCP/38, robot de type Mirai de #4574) répond l'adresse LAN de la box,
ses sous-domaines compris ; un enregistreur note chaque essai, sans jamais répondre au robot.

| Élément | Chemin | Rôle |
|---|---|---|
| configuration | `/etc/secubox/dns-pieges.toml` (défaut : `/usr/share/secubox/dns-guard/dns-pieges.toml`, posé une fois) | `[reglages]` `ipv6`, `octets_max` (64-65536, défaut 4096), `delai_s` (1-30, défaut 5), `hex_max` (0-256, défaut 64) ; `[[piege]]` `domaine`, `ports` (1 à 8, ports de la box refusés), `source`, `raison`, `ajoute` |
| ctl root | `/usr/sbin/secubox-dns-pieges appliquer\|retirer\|etat` (`secubox-dns-pieges.path` sur le TOML, minuterie 15 min) | drop-in `/etc/unbound/unbound.conf.d/91-secubox-pieges.conf` (`local-zone "<d>." redirect` + `local-data` A, AAAA seulement si une ULA est sur l'interface LAN), posé par `secubox_unbound.poser_vue` (checkconf, `fast_reload`, retour arrière) sous le verrou des listes DNS ; table nft `inet secubox_pieges_dns` (`/etc/nftables.d/zz-secubox-pieges-dns.nft`) qui jette tout accès à ces ports hors LAN privé et maillage ; état `/var/lib/secubox-dns-pieges/etat.json` |
| enregistreur | `secubox-dns-pieges-enregistreur.service` (compte `secubox-dns-pieges`, `CAP_NET_BIND_SERVICE` seule, AppArmor) | écoute l'adresse du piège sur les ports déclarés (rien tant que la table nft n'est pas posée), lit au plus `octets_max` en `delai_s` puis ferme ; suit `journalctl -u unbound` (`log-local-actions`) pour les requêtes ; `journal/evenements.jsonl` (4 Mio, 2 anciens) et `journal/appareils.json` (512 appareils) ; audit une fois par heure et par (appareil, nom ou port), par sa sortie standard ouverte en ajout sur `audit.log` |

Adresse du piège : même règle que `secubox_core.reseau.lan_ip` (192.168.255.x en mode routeur, puis source de la route par défaut,
puis adresse privée d'une interface réelle), jamais une adresse publique. Le fichier est nommé `91-` : lu avant `92-secubox-listes.conf`,
et le compilateur des listes (secubox-core ≥ 1.8.62) ne réémet jamais un nom qu'un fichier de contexte déclare lui-même.

Routes : `GET /pieges` (`require_lecture` : pièges, état d'application), `POST /pieges` `{domaine, ports, source, raison}`,
`DELETE /pieges/{domaine}`, `POST /pieges/retablir` (`require_jwt`, double tampon avec `.precedent`, audit avant écriture),
`GET /pieges/appareils` (`require_lecture` : par appareil, `niveau` « infection » s'il a tenté la connexion, « suspect » s'il n'a
que résolu le nom), `GET /pieges/evenements?limit=1..500` (`require_lecture`).
