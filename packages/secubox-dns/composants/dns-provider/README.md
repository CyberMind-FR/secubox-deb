<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🌐 DNS Provider

External DNS provider integration

**Category:** DNS

## Screenshot

![DNS Provider](../../docs/screenshots/vm/dns-provider.png)

## Features

- Cloudflare
- Route53
- DigitalOcean
- Dynamic DNS

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-dns-provider
```

## Configuration

Configuration file: `/etc/secubox/dns-provider.toml`

## API Endpoints

- `GET /api/v1/dns-provider/status` - Module status
- `GET /api/v1/dns-provider/health` - Health check

## Joker DNS des pairs du maillage (`secubox-dns-joker`, 1.6.3, #3206)

`secubox-dns-joker assurer <domaine-du-pair> <ipv4-publique> <zone-autorisée>` (root) assure `*.<nœud> A <ip>` dans
une zone gérée par un fournisseur **Gandi activé**. Appelé par `secubox-relais-maillage` avant le certificat joker
d'un pair (son défi DNS-01 masquait le joker parent). Idempotent ; refuse une zone non autorisée (le relais passe sa
zone parente), un libellé déjà utilisé dans la zone (sauf son `*.<nœud> A` et son `_acme-challenge.<nœud> TXT`), une
IP non publique ; n'écrase jamais ; relit après création ; sortie JSON, codes 0 (créé ou déjà juste), 2 (usage),
3 (refus), 1 (échec du fournisseur). L'adaptateur Gandi rend désormais les refus de Gandi (502) au lieu d'un succès.

## Publication multi-A HISPER (`secubox-dns-joker publier`, 1.6.9, #4536)

```
secubox-dns-joker publier <nœud>.<zone> <ip1,ip2,…> <zone-autorisée>
secubox-dns-joker publier --nom <sous>.<nœud>.<zone> <ip1,…> <zone-autorisée>
```

Écrit les rrsets A `<nœud>` et `*.<nœud>` = la liste (TTL 300), par l'adaptateur Gandi (`set_rrset`, PUT du rrset
entier). Avec `--nom`, seul le rrset A du nom exact est écrit (ex. `livekit.gk1.secubox.in` → IP de gk2 seule) : un
seul libellé sous le nœud (jamais le nœud seul, `www`, `mail` ni plus profond), et `*.<nœud>` doit exister avec toutes
ses valeurs dans le parc.

**Parc** : `/etc/secubox/hisper/hisper.toml` (conffile, dossier `/etc/secubox/hisper/` root:root 0755 vérifié, root, `[parc] ips_wan = […]`, `zones = ["secubox.in"]`), jamais
l'appelant ; absent, illisible ou inscriptible par un autre compte = aucune IP connue. **Adoption** : un rrset existant
n'est remplacé que si toutes ses valeurs sont dans `ips_wan` (les IP publiées n'y comptent pas) ; sinon refus « jamais
écrasé ». La zone passée doit figurer dans `zones`. Refuse aussi une liste vide, une IP non IPv4 publique, un nom
étranger sous le libellé. Tout est vérifié avant la première écriture ; une écriture en échec ou une relecture fausse
(valeurs, TTL) rétablit les rrsets lus avant (ou efface les neufs) puis rend un échec. Course connue : lecture puis
PUT sans verrou chez Gandi. Sortie JSON, codes 0 / 2 / 3 / 1 comme `assurer` ; audit `dns_publier`
(`dns_publier_refuse`, `dns_publier_echec`) aux valeurs normalisées, jamais de clé.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).

## Noms partagés (`publier --partage`, `lire --partage`, 1.6.11, #4762)

`secubox-dns-joker publier --partage <nom> <ip1,…> <zone>` remplace le seul rrset A d'un nom servi par plusieurs box
(`secubox.in` = apex, rrset `@` ; `live.secubox.in`), TTL 300 ; MX/TXT/NS de l'apex jamais touchés. Le nom doit
figurer dans `[parc] noms_partages` de `hisper.toml` (vide par défaut), chaque IP dans `ips_wan` ; refus d'une liste
vide, d'un rrset existant hors parc, d'un CNAME. `lire --partage <nom> <zone>` rend les valeurs publiées (lecture
seule). Appelé par `secubox-sites-miroir-partage bascule` sur le maître.
