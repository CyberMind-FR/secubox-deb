<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🔒 System Hardening

Kernel and system hardening for ANSSI CSPN compliance

**Category:** Security

## Screenshot

![System Hardening](../../docs/screenshots/vm/hardening.png)

## Features

- Sysctl hardening
- Module blacklist
- Security score
- AppArmor
- Garde des ports de backend côté eth2 et, depuis 1.6.2, côté LAN du mode routeur `br-lan` (même liste, imposée par un
  test : netmodes 1.7.0 accepte br-lan en entrée comme eth2) (`/etc/nftables.d/secubox-wan-guard.nft`, #1306, #3206)
- Leurres de messagerie d'authwatch (#3924) : sous la base en `policy drop`, ports locaux acceptés par sa redirection
  seulement (`/etc/nftables.d/secubox-leurres-mail.nft`) ; 110 et 143 listés comme leurres

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-hardening
```

## Configuration

Configuration file: `/etc/secubox/hardening.toml`

### Limites anti-flood (`secubox-antiflood`, #4091)

Table `inet secubox_antiflood`, à part de la base, rendue depuis `/etc/secubox/antiflood.toml` :

| Clé | Défaut | Rôle |
|---|---|---|
| `mode` | `observe` | `observe` compte sans jeter, `enforce` jette, `off` retire la table |
| `seuils.icmp_echo_par_s` / `icmp_echo_rafale` | 20 / 40 | écho ICMP et ICMPv6 par source (voisinage et PMTU jamais limités) |
| `seuils.udp_nouveaux_par_s` / `udp_nouveaux_rafale` | 50 / 100 | nouveaux flux UDP par source publique (IPv6 : par /64) |
| `seuils.tcp6_connexions` | 256 | connexions TCP simultanées par /64 IPv6 |
| `seuils.conntrack_alerte_pct` | 80 | seuil d'alerte de l'occupation de conntrack |

```bash
secubox-antiflood etat        # mode, compteurs de dépassement, conntrack
secubox-antiflood appliquer   # après modification du fichier : valide, garde le rendu précédent, écrit l'audit
secubox-antiflood retirer     # retire la table
```

Ne sont jamais limités : la box elle-même, le LAN (adresses privées, et en IPv6 les préfixes directement connectés,
publics chez une Freebox), le maillage, la boucle locale et le DHCP. Retour arrière : remettre
`mode = "observe"` (ou `off`) puis `secubox-antiflood appliquer`.

### Garde IPv6 (`secubox-ipv6-garde`, #4095)

Table `inet secubox_ipv6_garde` (`/etc/nftables.d/zz-secubox-ipv6-garde.nft`) : SSH (22) et ports internes (53, 3306,
5432, 6379, 8404, 9080, 9200, 9443, 27017) jamais joignables depuis l'Internet IPv6. Passent : la box, la boucle, le lien
local, les ULA, les préfixes IPv6 directement connectés (LAN) et `confiance` de `/etc/secubox/ipv6-garde.toml` (préfixe
délégué entier, réseau d'administration distant). `secubox-ipv6-garde etat` / `appliquer`. Le port 22 ne peut pas être
retiré de la liste.

## API Endpoints

- `GET /api/v1/hardening/status` - Module status
- `GET /api/v1/hardening/health` - Health check
- `GET /api/v1/hardening/wan-guard` - Ports gardés côté eth2 (la même liste vaut pour br-lan) et ports de backend encore en écoute (lecture ; la table chargée : `hardeningctl wan-guard`, root)

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
