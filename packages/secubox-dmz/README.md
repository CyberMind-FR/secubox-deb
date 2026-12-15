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
(`web`, `nom`, `http_port`, `dnat`). Le paquet ne crée **jamais** ce fichier : le modèle est dans
`/usr/share/secubox-dmz/dmz-redirections.toml`. Sans lui, la box est inerte (aucune règle, aucun certificat). Toute
modification du fichier déclenche `secubox-dmz-appliquer` (unité `.path`) ; l'installation ne réapplique rien.

## Portée d'un vhost (#4550)

Chaque redirection par nom porte `portee`, liste non vide parmi `wan`, `lan`, `maillage` (défaut `["wan"]`, donc
aucune migration) ; refusée sur un autre type, refusée si valeur inconnue, vide ou en double.

| Portée | Effet |
|---|---|
| `wan` | nom admis par la garde publique (`/etc/haproxy/hotes-dmz.lst`) ; sur un port dédié, port ouvert côté WAN dans nftables |
| sans `wan` | nom absent de la garde : 403 depuis Internet et depuis la passerelle du routeur, servi aux sources privées (LAN du site, maillage 10.10.0.0/24). Sur un port dédié, le frontal refuse hors sources privées ; le port n'est ouvert côté WAN que si un autre nom du port a `wan` |
| `maillage` | nom déclaré dans `/var/lib/secubox-dmz/services-maillage.json` (`publication: a_faire`) |

Limites connues : le garde de HAProxy ne distingue pas le LAN du maillage (un nom `maillage` sans `lan` reste joignable
depuis le LAN) ; un nom https sans `wan` demande toujours son certificat par le chemin existant (DNS public) ; la
publication effective aux pairs par l'annuaire est à faire (#4551). Changement de portée : geste `portee` de la page
(double tampon, retour arrière), `dmz_portee_modifiee` dans `audit.log`.

## Redirections par nom (#4495)

Une entrée `type = "nom"` envoie un ou plusieurs noms DNS (vhost) vers une cible, sur un port source choisi :

```toml
[[redirection]]
id = "atelier"
type = "nom"
noms = ["atelier.exemple.fr", "www.atelier.exemple.fr"]
protocole = "https"          # https (port 443 par défaut) ou http (port 80 par défaut)
port = 8444                  # port source ; plusieurs entrées « nom » peuvent le partager
cible = "https://10.6.2.50:443"
verifier_certificat = false  # amont auto-signé (cible https seulement)
actif = true
```

- Le nom trie (Host en HTTP, SNI en TLS) ; nom inconnu sur ce port : 403, ou poignée TLS refusée (`strict-sni`).
  Jamais de cible par défaut. En TLS, SNI et Host doivent être identiques (sinon 421).
- Chemin facultatif dans la cible (#4623) : `cible = "https://10.6.2.41:443/kforum/"`. Seule la racine `/` du nom
  est redirigée (302, `Location: /kforum/`) ; tout autre chemin passe tel quel à l'amont, sous le même Host.
  Caractères admis `A-Z a-z 0-9 . _ ~ / -` (128 au plus) ; `..`, segment `.`, `//`, requête et fragment refusés ;
  un `/` final seul vaut « sans chemin ». Cible normalisée `schéma://ip:port/chemin` (`chemin` dans le relevé).
  80/443 : `secubox-dmzctl` écrit `/etc/haproxy/racines-dmz.map` (`nom chemin`, absente sans chemin), lue par
  `haproxyctl generate` dans le frontal HTTPS (secubox-haproxy ≥ 1.14.14) ; port dédié : règle dans `dmz-noms-<port>`.
  Audit `dmz_racines_modifiees`.
- 80/443 : frontaux principaux de HAProxy (vhost, garde publique `hotes-dmz.lst`). Autre port : frontal dédié
  `dmz-noms-<port>` dans `cfg.d/40-secubox-dmz.cfg` (TLS 1.3, certificats des seuls noms de ce port), ouvert dans
  nftables (`dmz_entree`, interface WAN seulement) une fois au moins un certificat obtenu.
- `[general] noms_propres` (HISPER #4536) : liste explicite de labels (`false`/vide = désactivé). La garde publique
  `hotes-dmz.lst` admet `<label>.<[global] domain>` (domaine d'au moins 3 labels, sans repli) seulement si cette clé
  exacte de `haproxy-routes.json` vise la boucle locale (127.0.0.0/8). Labels toujours refusés, même listés (audit
  `dmz_nom_propre_refuse`) : admin, ssh, auth, sso, login, console, terminal, webssh, ttyd, api, waf, identity, pgp,
  vault, coffre. Tout changement de la liste est audité (`dmz_garde_modifiee`).
- DNS : `domaines` relève A et AAAA de chaque nom (résolveur public) et les compare à l'IP publique du site ; l'état
  (et l'enregistrement à créer) est montré dans la page. Aucune zone externe n'est modifiée.
- Certificat Let's Encrypt par nom (HTTPS seulement), HTTP-01 par le port 80, plafonds de `[certificats]`,
  renouvellement par certbot (crochet de secubox-haproxy).
- Chaque nom a sa route sbxwaf (`haproxy-routes.json`, amont TLS dans `amonts-tls.json`) : WAF, filtres et bans par
  vhost ; mode observation/protection de `[general]` appliqué aux ports source par nom (débit, bans nftables).
- Refusés au chargement : un nom déclaré deux fois, un port source pris par `dnat`/`http_port`, un port réservé ou
  occupé (22, 23, 25, 110, 143, 465, 587, 993, 995, 4190, 8080, 8404, 8443, 8880, 9180, 9443…), deux protocoles sur un
  même port ; à `verifier`/`appliquer` (root) : un port déjà écouté par un autre programme que HAProxy.

## Noms partagés avec le maître (`partage = true`, 0.5.1, #4762)

Une redirection `type = "nom"` peut porter `partage = true` : noms servis aussi par le maître gk2 (`secubox.in`,
`live.secubox.in`), servis ici par le vhost local du miroir signé (`secubox-sites-miroir`, `noms_partages = true`).
Seule cible en boucle locale admise : `http://127.0.0.1:9080`, et seulement avec `partage`. Le DNS public peut
nommer le maître seul (actif/passif) : au lieu de « A = mon IP », le certificat exige un A public, aucun AAAA, et la
sonde HTTP-01 publique (toujours faite) qui revient ici, relais `[acme]` du maître compris.

```toml
[[redirection]]
id = "sites-partages"
type = "nom"
noms = ["secubox.in", "live.secubox.in"]
cible = "http://127.0.0.1:9080"
partage = true
```

## Contrôleur `secubox-dmzctl` (root)

| Verbe | Rôle |
|---|---|
| `verifier` | valide le réglage |
| `appliquer` | pose nftables, routes sbxwaf, frontal HAProxy, garde publique ; inactif et jamais posé : ne fait rien |
| `domaines` | noms reçus → certificat Let's Encrypt si leur DNS public pointe ici (minuteur 5 min) ; écrit au passage le relevé des accès L4 (#4642) |
| `etat` | état JSON |
| `retirer` | retire tout (garde publique gardée, vide) |
| `releve` | relevé LECTURE SEULE pour la page : compteurs et ensembles nftables, sondes TCP des destinations, certificats, journal des menaces (WAF, AuthWatch, 24 h, sans adresse de client), audit de la DMZ |
| `modifier <acteur>` | geste JSON sur l'entrée standard : `ajouter` (`nom`/`http_port`/`dnat`, arrive coupée), `editer` (champs d'une redirection existante, #4597 : type, état et portée gardés ; audit `champs_avant`/`champs_apres`), `activer`, `couper`, `mode` ; double tampon (ombre, validation entière, copie dans `/var/lib/secubox-dmz/precedents/`, remplacement atomique), audité |
| `sonder` | geste admin (root, ligne de commande) : sonde toutes les destinations tout de suite (#4642) |
| `revenir <acteur>` | remet la dernière version gardée, auditée |
| `reexaminer <acteur> <nom>` | nom refusé remis en candidat (sans attendre 6 h), audit `dmz_reexamen`, examen lancé (#4558) |

## Accès L4 des redirections dnat (#4642)

Pour chaque redirection `dnat` active, la table `inet secubox_dmz` porte, en **observation seulement** (aucun verdict) :
un compteur nommé `acces_<id>` des nouvelles connexions (`ct state new`, avant la règle dnat) et un ensemble
`src_<id>` des sources vues (expiration 24 h, 65 536 au plus). Les compteurs repartent de zéro à chaque `appliquer`
(la table est recréée). Le minuteur de 5 min (`domaines`) écrit `/var/cache/secubox-dmz/acces-l4.json` (0644) :
par redirection `connexions`, `sources`, `sources_locales` (RFC 1918, CGNAT), `ports`, `description` — **aucune
adresse**. Table illisible : l'ancien relevé est gardé (double tampon). Lu par secubox-metrics (« accès L4 »).

## Sondes de joignabilité (#4642)

Le relevé ne sonde une destination qu'au plus toutes les 10 min (cache root `/var/lib/secubox-dmz/sondes.json`,
0600, réécrit atomiquement) ; entre deux, il relit le cache. Sonde polie selon le port : 465/993/995 poignée de main
TLS complète puis close_notify (certificat non vérifié, 3 s) ; 25/587 bannière 220 puis `QUIT` ; 143 bannière puis
`LOGOUT` ; 110 bannière puis `QUIT` ; autres ports connexion TCP simple. Jamais d'authentification.

## Page et API

- Page `/dmz/` (Aurora, menu « DMZ — redirections », espace Protection), `?demo=1` pour la démonstration.
- API `secubox-dmz-api` : socket `/run/secubox/dmz.sock`, utilisateur `secubox-dmz`, AppArmor `secubox-dmz-api`,
  route nginx `/api/v1/dmz/`.

| Route | Garde | Rôle |
|---|---|---|
| `GET /releve` | `require_lecture` | dernier relevé (cache, tâche de fond 60 s) et mini-séries 24 h ; lecteur non administrateur : agrégats seulement |
| `POST /modifier` | `require_jwt` | `{"geste": "ajouter"\|"editer"\|"activer"\|"couper"\|"mode", ...}` ; `editer` : `id` + au moins un champ parmi `description`, `destination`, `port`, `port_destination`, `ports`, `noms`, `protocole`, `cible`, `verifier_certificat` (seulement ceux du type de la redirection ; `type`, `mode`, `portee` refusés, entrée web non modifiable ici ; refus du contrôleur renvoyé en 409, réglage inchangé) ; `ajouter` : `type` `nom` (`noms`, `protocole`, `port`, `cible`, `verifier_certificat`), `http_port` ou `dnat` |
| `POST /revenir` | `require_jwt` | retour à la version précédente |
| `POST /reexaminer` `{"nom": ...}` | `require_jwt` | réexamen immédiat d'un nom refusé (#4558) |

Sudoers `/etc/sudoers.d/secubox-dmz` : `releve`, `modifier *`, `revenir *`, `reexaminer * *` seulement.

Non repris de la maquette : changer le type d'une redirection (supprimer puis ajouter), modifier l'entrée web (dans le fichier), « passer le WAF en blocage »
(réglage du WAF), liste noire partagée, AuthWatch par redirection (le courrier s'authentifie sur la destination).
