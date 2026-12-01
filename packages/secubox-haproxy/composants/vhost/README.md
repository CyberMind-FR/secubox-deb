<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🏗️ Virtual Hosts

Nginx virtual host management

**Category:** Network

## Screenshot

![Virtual Hosts](../../docs/screenshots/vm/vhost.png)

## Features

- Site management
- SSL certificates
- Reverse proxy
- Let's Encrypt

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-vhost
```

## Configuration

Configuration file: `/etc/secubox/vhost.toml`

## API Endpoints

- `GET /api/v1/vhost/status` - Module status
- `GET /api/v1/vhost/health` - Health check

## Onglet « Annonce publique » (#4159)

`/vhost/annonce.html`, encadrée par `/vhost/` : réglages de robots.txt, security.txt et humans.txt servis par le WAF
(robots d'IA, moteurs, contact, langues, humans.txt, exceptions par site), aperçu exact et compteurs 7 j. Appelle
`GET|POST /api/v1/waf/publics` et `GET /api/v1/waf/publics/apercu` (secubox-waf-ng ≥ 1.72.0), même origine.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
