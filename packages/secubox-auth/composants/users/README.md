<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 👥 User Management

Unified identity management

**Category:** Access

## Screenshot

![User Management](../../docs/screenshots/vm/users.png)

## Features

- User CRUD
- Groups
- Service provisioning
- RBAC

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-users
```

## Configuration

Configuration file: `/etc/secubox/users.toml`

## API Endpoints

- `GET /api/v1/users/status` - Module status
- `GET /api/v1/users/health` - Health check

## Mot de passe à changer, mot de passe effacé (#4533)

- `POST /user` : `doit_changer` (booléen, **vrai par défaut**) ; toujours vrai sans mot de passe.
- `PUT /user/{u}` : `doit_changer` (lever/baisser « changer le mot de passe à la prochaine connexion » ; refusé
  sans mot de passe, et pour lever celui du dernier administrateur configuré) ; `effacer_mdp: true` (geste explicite :
  empreinte retirée, compte « à définir » ; jamais son propre compte ni le dernier administrateur configuré).
  Chaque changement est audité dans `/var/log/secubox/audit.log` avant l'écriture ; les sessions du compte sont révoquées.
- `POST /user/{u}/password` : posé par un administrateur sur le compte d'un autre, il est à changer (sauf
  `doit_changer: false`) ; pour son propre compte, jamais. Mot de passe vide : 400.
- Réponses : `must_change_password` et `mdp_defini` (booléen, jamais l'empreinte).
- Connexion (secubox-auth) : un compte « à changer » n'obtient que le jeton à portée `set-password` (changement,
  depuis le LAN/kiosque/maillage) ; un compte sans mot de passe n'ouvre jamais de session sur une box configurée
  (même 401 qu'un compte inconnu).

## `usersctl` et comptes sans mot de passe (#3708)

`usersctl semer [--machine NOM]`, `usersctl desactiver-admins-sans-mot-de-passe`,
`usersctl renommer-compte-machine ANCIEN NOUVEAU` : voir le README de secubox-auth. Retour arrière d'une désactivation :
`usersctl set-password NOM` puis `usersctl enable NOM`.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
