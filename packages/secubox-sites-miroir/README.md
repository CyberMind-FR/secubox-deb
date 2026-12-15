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
