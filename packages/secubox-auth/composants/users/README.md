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

## Notifications par utilisateur (#4548)

Trois clés plates de l'enregistrement `users.json`, absentes = défauts (aucune migration, aucune réécriture) :
`alertes_mail` (bool, défaut faux), `alertes_categories` (liste, vide = toutes), `avis_connexion` (canaux parmi
`mail`, `sms`, `ntfy`, défaut vide). Acceptées par `POST /user` et `PUT /user/{u}` (`users.edit`), renvoyées par toutes
les routes utilisateur ; `GET /notifications/catalogue` donne catégories et canaux (`disponible`). Un canal inconnu ou
« courriel » sans adresse : 400, rien n'est écrit ; chaque changement est audité (`notifications_reglees`, avant/après,
jamais l'adresse). Point d'extension : `api/notifications.py` (`CATEGORIES_ALERTE`, `CANAUX_AVIS`).

Avis de connexion (secubox-auth, `api/avis_connexion.py`) : après l'émission du jeton, un fil d'arrière-plan envoie
un courriel (utilisateur, date UTC, adresse source, navigateur abrégé, second facteur oui/non) par le relais de la
box (`secubox_core.courriel`, réglage `[rapport]` de `/etc/secubox/metrics.toml`). Jamais bloquant ni fautif ; au plus
4 envois simultanés et 10 avis par compte et par heure ; ni console du kiosque ni délégation. `sms` et `ntfy` sont
mémorisés mais RIEN n'est envoyé (« bientôt »). Audit : `avis_connexion_envoye|echec|limite|abandonne|sans_adresse`.

## Changer le rôle d'un compte (#4735)

Rôle unique d'un compte système : `admin`, `operator`, `viewer` (le garde d'administration lit `role == "admin"`).

- Page : **Utilisateurs → Comptes système → Modifier → Rôle**, puis « Enregistrer ». Le rôle est appliqué avant le
  reste du formulaire ; un refus s'affiche et rien d'autre n'est changé. La liste montre le rôle sous le courriel.
- API : `PUT /api/v1/users/user/{username}/role` `{"role": "operator"}`, permission `roles.assign` et administrateur réel
  (`est_admin_reel` : ni appareil, ni jeton plafonné ; sinon 403). 400 rôle inconnu, 404 compte inconnu, 409 son propre rôle ou dernier administrateur configuré.
- CLI : `usersctl set-role NOM ROLE`. usersctl ne révoque pas les sessions : il le signale, les fermer depuis
  l'onglet Sessions.
- Administrateur = `role == "admin"` ou « admin » dans `roles` ; quitter l'administration retire aussi « admin »
  de `roles`. Un échec d'écriture est audité (`role_change_echec`).
- Audit `role_change` (ancien, nouveau, par) dans `/var/log/secubox/audit.log` avant l'écriture ; rétrograder un
  administrateur révoque ses sessions.

## `usersctl` et comptes sans mot de passe (#3708)

`usersctl semer [--machine NOM]`, `usersctl desactiver-admins-sans-mot-de-passe`,
`usersctl renommer-compte-machine ANCIEN NOUVEAU` : voir le README de secubox-auth. Retour arrière d'une désactivation :
`usersctl set-password NOM` puis `usersctl enable NOM`.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
