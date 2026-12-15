<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-sites-miroir

Miroir signé des sites publics du maître (gk2) sur les nœuds du maillage (#4757, étape 1 ; le round robin DNS
est l'étape 2). Paquet `0.1.2-1~trixie1`, architecture `all`.

## Ce qui est copié

| Site | Source sur le maître | Servi sur le nœud |
|---|---|---|
| accueil 3D du nœud (`gk2.secubox.in`) | `/usr/share/secubox/www/noeud` (secubox-core) | `<nœud>.secubox.in` |
| `secubox.in` | `/srv/metablogizer/sites/wall/public` | `secubox.in` si `noms_partages = true` |
| `live.secubox.in` | `/usr/share/secubox/www/live` + `/var/cache/secubox/live/etat.json` figé | `live.secubox.in` si `noms_partages = true` |

Fichiers réguliers seulement : liens, fichiers cachés, `*.avant*`, `*~`, `*.bak|orig|swp|tmp` ignorés.

## Fonctionnement

- **Maître** (`role = "maitre"`) : chaque fichier devient un objet `publie/objets/<sha256>` ; le manifeste
  (chemin → sha256, taille ; série croissante) est signé Ed25519 par `/etc/secubox/secrets/sites-miroir-signature.key`
  (root 0600, remise au service par `LoadCredential`). Servi en lecture seule par l'écouteur du maillage :8799
  (`/etc/nginx/secubox-mesh.d/sites-miroir.conf`, 10.10.0.0/24), jamais sur Internet.
- **Nœud** (`role = "noeud"`) : tirage par le maillage seulement (adresse IP du maillage exigée, pas de redirection,
  pas de mandataire, unité bornée à `IPAddressAllow=10.10.0.0/24`), signature vérifiée avec la clé publique
  ÉPINGLÉE `/etc/secubox/sites-miroir/maitre.pub`, série plus ancienne refusée, chemins absolus, `..`, noms hors
  liste et « fichier et dossier à la fois » refusés, sha256 et taille de chaque objet vérifiés, garde d'espace disque.
  La version est écrite dans un dossier NEUF (création exclusive, `O_NOFOLLOW`), recontrôlée, puis le lien `courant`
  est échangé atomiquement. Courante + 2 précédentes gardées.
- Anti-retour : `serie-max` (fichier à part) garde la plus haute série basculée ; `revenir` ne la baisse jamais ;
  un manifeste de série inférieure est refusé, sauf ordre explicite `secubox-sites-miroir tirer --accepter-serie N`
  (audité).
- nginx : `disable_symlinks if_not_owner from=/var/lib/secubox-sites-miroir` dans chaque server : `courant` et le
  contenu appartiennent au compte du service, un lien vers un fichier d'un autre propriétaire n'est jamais suivi.
- Modes : `UMask=0027`, groupe primaire `www-data` (nginx lit), `secubox` et `adm` en supplément.
- Maître : plafond total et garde d'espace disque AVANT toute copie, refus audités.
- Pas d'archive tar : les objets par empreinte sont l'archive, rien n'est extrait (RULES-CODE § 1 non engagé).
- Chaque publication, bascule, refus, retour arrière est écrit dans `/var/log/secubox/audit.log`.
- Statistiques : journal nginx `/var/log/nginx/secubox-sites-miroir.log` (date, nom, statut — aucune adresse),
  compté par jour et par nom dans `/var/lib/secubox-sites-miroir/stats.json` (90 jours).

## Commandes

| Commande | Compte | Effet |
|---|---|---|
| `secubox-sites-miroir cle` | root, maître | crée la clé si absente, écrit et affiche la clé publique |
| `secubox-sites-miroir poser` | root (`secubox-sites-miroir-poser.service`) | maître : location du maillage ; nœud : vhost `:9080`, puis `secubox-noeud.service` relancé (qui cède le nom) |
| `secubox-sites-miroir cycle` | `secubox-sites-miroir` (minuterie 15 min) | maître : publier ; nœud : tirer puis compter |
| `secubox-sites-miroir revenir` / `reprendre` | `secubox-sites-miroir` | version précédente et tirage suspendu / reprise |
| `secubox-sites-miroir etat` | lecture | version, série, versions gardées, requêtes des 7 derniers jours |

Unités : `secubox-sites-miroir.timer` → `secubox-sites-miroir.service` (compte dédié, AppArmor `secubox-sites-miroir`
enforce, socle § 10, aucune capacité) ; `secubox-sites-miroir-poser.service` (root, oneshot : nginx).

Rôle vide par défaut = **détecté** (0.1.2, consigne du 15/12) : à chaque tour, si `10.10.0.1:8799` (le maître, pas
une adresse de cette box) répond par un manifeste signé par la clé du maître (épinglée dans `/etc`, sinon celle de gk2
livrée par le paquet), la box se reconnaît pair local du maître : rôle `noeud`, écrit dans `role-detecte.json`
(audit `detection` à chaque changement) ; `secubox-sites-miroir-poser.path` relance alors la pose du vhost. Le rôle
déclaré dans le TOML prime toujours ; le fichier détecté ne peut porter que `noeud`. Domaine : `[noeud] domaine`,
sinon `secubox-domaine`, sinon `<nom d'hôte>.secubox.in`. Une box derrière la même Freebox que gk2 (gk6) est servie
au public par le WAF de gk2 (`secubox-relais-maillage relayer gk6.secubox.in 10.10.0.11`), comme secubox.in.

## Noms partagés et bascule DNS (0.2.0, #4762)

`secubox.in` et `live.secubox.in` peuvent être servis par le maître (gk2) et par un nœud (gk1) qui sert sa copie
signée. Réglage : `[partage]` de `/etc/secubox/sites-miroir.toml` (`actif = false`, `observation = true` par défaut).

- **Priorité au maître** (mode `secours`, défaut) : seul gk2 est publié. Un nœud de secours ne le remplace que si
  gk2 est déclaré en panne (`retrait_apres` échecs consécutifs, 3 à 1 min) ; gk2 reprend sa place après
  `retour_apres` succès. Mode `tourniquet` (round robin, tous les nœuds sains) en option.
- **Sonde** (`secubox-sites-miroir-partage sonder`, toutes les box, compte `secubox-sites-miroir`, minuteur 1 min) :
  `GET https://<nom>/` en joignant l'IP du nœud avec SNI (comme `curl --resolve`), certificat vérifié, HTTP 200,
  page HTML ; d'un nœud autre que le maître, l'empreinte de la page doit être celle d'un manifeste signé connu.
  - **santé publique** : IP publique du nœud (la box elle-même : `127.0.0.1:443`, même HAProxy → sbxwaf). C'est ce
    que sert le DNS : seule elle décide.
  - **santé du maillage** : IP du nœud sur `10.10.0.0/24`. Elle prouve que le service vit, pas qu'Internet le
    joint. Public KO + maillage OK = « public non prouvé » (routeur du site, NAT, filtrage) ; les deux KO =
    « en panne ». Le 15/12, gk1 répondait par le maillage mais 80/443 de son IP publique étaient fermés depuis gk2.
- **Bascule** (`… bascule`, maître seul, root) : lit les IP publiées (`secubox-dns-joker lire --partage`), décide,
  publie par `secubox-dns-joker publier --partage` (TTL 300). Jamais une liste vide (le dernier nœud reste),
  jamais une IP hors de `hisper.toml ips_wan`, aucune décision sur une santé de plus de 5 min. Observation :
  `bascule_simulee` audité une fois par décision, rien n'est écrit. Chaque transition de santé et chaque écriture
  vont dans `audit.log`.
- **Santé lue par root** : `sante.json` est écrit par le compte `secubox-sites-miroir` et lu par la bascule
  (root). Il n'est accepté que s'il n'est pas un lien, est un fichier régulier du propriétaire du dossier d'état,
  sans écriture de groupe ni d'autrui, de 4 Mo au plus ; sinon rien n'est décidé (`sante_refusee` audité au
  changement de motif). **Limite qui reste** : ce compte, s'il était compromis, peut écrire une santé fausse. Il ne
  peut alors que faire publier des IP du parc (`hisper.toml ips_wan`, root), jamais une liste vide ni un autre nom :
  au pire gk2 remplacé par gk1, ou l'inverse. La décision repose sur la sonde de gk2 lui-même, pas sur une preuve
  signée.
- **État** : `secubox-sites-miroir-partage etat` (IP publiées, santé publique et maillage par nœud, dernier changement).
- **Limite assumée** : seul gk2 détient les accès Gandi. gk2 entièrement hors service = aucune écriture possible.
  En mode secours, le DNS reste alors sur gk2 seul et les noms tombent avec lui ; seul le mode tourniquet garde
  gk1 dans les enregistrements pour que les navigateurs essaient d'eux-mêmes l'adresse restante. La bascule
  `secours` couvre donc la panne du service web de gk2 (HAProxy, WAF, nginx), pas celle de la box entière.
- **Exception RULES-CODE § 10** (écrite dans `.claude/RULES-CODE.md` § Exceptions) : `secubox-sites-miroir-bascule.service`
  tourne en root sans profil AppArmor propre, parce que `secubox-dns-joker` exige root (clés d'API en 0600). Bornes :
  `ProtectSystem=strict`, écriture limitée à l'état du miroir, au journal du fournisseur DNS et à `audit.log`,
  `SystemCallFilter=@system-service`, `ProtectProc=invisible`, capacités `CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH
  CAP_CHOWN` ; sortie immédiate hors du maître. Sortie IP non restreinte par adresse : l'API Gandi est derrière un
  CDN aux adresses changeantes, une liste figée couperait la bascule en silence.
- **Côté nœud** : le service web des noms partagés passe par la DMZ (`secubox-dmz`, redirection `type = "nom"`,
  `partage = true`, cible `http://127.0.0.1:9080`) et `noms_partages = true` ici ; aucun vhost HAProxy en parallèle.
