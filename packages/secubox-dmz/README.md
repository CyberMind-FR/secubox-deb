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

## Contrôleur `secubox-dmzctl` (root)

| Verbe | Rôle |
|---|---|
| `verifier` | valide le réglage |
| `appliquer` | pose nftables, routes sbxwaf, frontal HAProxy, garde publique ; inactif et jamais posé : ne fait rien |
| `domaines` | noms reçus → certificat Let's Encrypt si leur DNS public pointe ici (minuteur 5 min) |
| `etat` | état JSON |
| `retirer` | retire tout (garde publique gardée, vide) |
| `releve` | relevé LECTURE SEULE pour la page : compteurs et ensembles nftables, sondes TCP des destinations, certificats, journal des menaces (WAF, AuthWatch, 24 h, sans adresse de client), audit de la DMZ |
| `modifier <acteur>` | geste JSON sur l'entrée standard : `ajouter` (`nom`/`http_port`/`dnat`, arrive coupée), `activer`, `couper`, `mode` ; double tampon (ombre, validation entière, copie dans `/var/lib/secubox-dmz/precedents/`, remplacement atomique), audité |
| `revenir <acteur>` | remet la dernière version gardée, auditée |

## Page et API

- Page `/dmz/` (Aurora, menu « DMZ — redirections », espace Protection), `?demo=1` pour la démonstration.
- API `secubox-dmz-api` : socket `/run/secubox/dmz.sock`, utilisateur `secubox-dmz`, AppArmor `secubox-dmz-api`,
  route nginx `/api/v1/dmz/`.

| Route | Garde | Rôle |
|---|---|---|
| `GET /releve` | `require_lecture` | dernier relevé (cache, tâche de fond 60 s) et mini-séries 24 h ; lecteur non administrateur : agrégats seulement |
| `POST /modifier` | `require_jwt` | `{"geste": "ajouter"\|"activer"\|"couper"\|"mode", ...}` ; `ajouter` : `type` `nom` (`noms`, `protocole`, `port`, `cible`, `verifier_certificat`), `http_port` ou `dnat` |
| `POST /revenir` | `require_jwt` | retour à la version précédente |

Sudoers `/etc/sudoers.d/secubox-dmz` : `releve`, `modifier *`, `revenir *` seulement.

Non repris de la maquette : modifier la destination d'une redirection (dans le fichier), « passer le WAF en blocage »
(réglage du WAF), liste noire partagée, AuthWatch par redirection (le courrier s'authentifie sur la destination).
