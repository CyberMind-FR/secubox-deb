<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-dmz

Une box mise en DMZ d'un routeur reprend les redirections qu'il faisait, protégées (#4484), et les montre dans une
page de suivi (#4482).

## Réglage

`/etc/secubox/dmz-redirections.toml` (root, 0640) : `[general]` (actif, interface_wan, mode `observation|protection`,
passerelle, débits, durée de ban, `jamais_bannis`), `[certificats]`, une entrée `[[redirection]]` par redirection
(`web`, `http_port`, `dnat`). Le paquet ne crée **jamais** ce fichier : le modèle est dans
`/usr/share/secubox-dmz/dmz-redirections.toml`. Sans lui, la box est inerte (aucune règle, aucun certificat). Toute
modification du fichier déclenche `secubox-dmz-appliquer` (unité `.path`) ; l'installation ne réapplique rien.

## Contrôleur `secubox-dmzctl` (root)

| Verbe | Rôle |
|---|---|
| `verifier` | valide le réglage |
| `appliquer` | pose nftables, routes sbxwaf, frontal HAProxy, garde publique ; inactif et jamais posé : ne fait rien |
| `domaines` | noms reçus → certificat Let's Encrypt si leur DNS public pointe ici (minuteur 5 min) |
| `etat` | état JSON |
| `retirer` | retire tout (garde publique gardée, vide) |
| `releve` | relevé LECTURE SEULE pour la page : compteurs et ensembles nftables, sondes TCP des destinations, certificats, journal des menaces (WAF, AuthWatch, 24 h, sans adresse de client), audit de la DMZ |
| `modifier <acteur>` | geste JSON sur l'entrée standard : `ajouter` (`http_port`/`dnat`, arrive coupée), `activer`, `couper`, `mode` ; double tampon (ombre, validation entière, copie dans `/var/lib/secubox-dmz/precedents/`, remplacement atomique), audité |
| `revenir <acteur>` | remet la dernière version gardée, auditée |

## Page et API

- Page `/dmz/` (Aurora, menu « DMZ — redirections », espace Protection), `?demo=1` pour la démonstration.
- API `secubox-dmz-api` : socket `/run/secubox/dmz.sock`, utilisateur `secubox-dmz`, AppArmor `secubox-dmz-api`,
  route nginx `/api/v1/dmz/`.

| Route | Garde | Rôle |
|---|---|---|
| `GET /releve` | `require_lecture` | dernier relevé (cache, tâche de fond 60 s) et mini-séries 24 h ; lecteur non administrateur : agrégats seulement |
| `POST /modifier` | `require_jwt` | `{"geste": "ajouter"\|"activer"\|"couper"\|"mode", ...}` |
| `POST /revenir` | `require_jwt` | retour à la version précédente |

Sudoers `/etc/sudoers.d/secubox-dmz` : `releve`, `modifier *`, `revenir *` seulement.

Non repris de la maquette : modifier la destination d'une redirection (dans le fichier), « passer le WAF en blocage »
(réglage du WAF), liste noire partagée, AuthWatch par redirection (le courrier s'authentifie sur la destination).
