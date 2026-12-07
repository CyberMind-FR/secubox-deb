<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Suivi interne — leurres et sas de capture des robots

Document de suivi interne du projet « honeypots » (épopée #4393). Il rassemble l'état réel, les chiffres relevés sur les
box et ce qui reste à faire. À mettre à jour à chaque livraison ou relevé ; chaque chiffre porte sa date et sa source.

Spécifications : `docs/superpowers/specs/2026-12-06-sas-telnet-capture-design.md`,
`docs/superpowers/specs/2026-12-07-sas-ssh-design.md` (PR #4518).

## 1. Ce que fait le dispositif

| Brique | Rôle | Paquet |
|---|---|---|
| Leurre d'identifiants `sbx-authwatch` | Écoute des ports de services courants, relève les identifiants tentés, bannit la source en quelques secondes. Ne voit pas la suite de l'attaque. | `secubox-toolbox-ng` |
| Sas telnet | Faux telnet (BusyBox simulé, Go) dans un conteneur LXC **sans aucune sortie réseau**. Le port 23 du WAN y est redirigé ; repli vers le leurre d'identifiants si le sas tombe. Enregistre chaque commande (JSONL). | `secubox-sas-telnet` |
| Collecteur | Hors du sas : télécharge les charges annoncées par les robots, les range en zip chiffrés. Ports hauts, User-Agent du robot, une collecte par architecture. | `secubox-sas-telnet` |
| Analyse | Locale : ClamAV, YARA (dont règles Mozi maison), lecture ELF, réparation UPX, réputation par empreinte, statut de famille, campagnes, identifiant d'évidence commun (EVID), ban total source + chargeur. | `secubox-sas-analyse` |
| Vue « Captures » | Onglet du WAF (famille Défense) : sessions par signature, rejeu, rapport SOC, interrupteurs. | `secubox-waf-ng` |
| Multi-sites | Une box du maillage collecte et remonte ses captures vers le maître (gk2) toutes les 5 min. | `secubox-sas-telnet` |

Règles permanentes : rien n'est jamais exécuté ; le conteneur n'a aucune sortie ; toute protection neuve démarre en
observation sur gk2 ; aucune adresse d'attaquant ni nom d'échantillon dans un contenu public ; les routeurs locaux ne
sont jamais bannis.

## 2. Chiffres relevés (gk2, 2026-12-07, lecture seule)

Période : depuis la mise en service le 2026-12-06.

| Mesure | Valeur |
|---|---|
| Fichiers de session | 67 |
| Sources distinctes | 20 |
| Sessions (début / fin) | 66 / 66 |
| Tentatives de connexion | 34 |
| Commandes tapées | 125 |
| Téléchargements de binaires vus | 9 (6 MIPS, 3 ARM) |
| Échantillons distincts conservés | 3 |
| Campagnes regroupées | 3 |
| Bans totaux sur malware livré | 2 |
| Preuves d'isolement du conteneur | 8, toutes sans sortie |

### Échantillons

| Empreinte (début) | Famille | Indices | Statut |
|---|---|---|---|
| `12013662…` | Mozi | YARA maison : configuration + propagation (fichier) | à confirmer |
| `4293c1d8…` | Mozi | YARA maison sur le décompressé + UPX trafiqué (`p_info` mis à zéro, réparé) | à confirmer |
| `195dbc91…` | non identifiée | — | — |

Règle de confirmation : au moins 2 indices techniques **et** 1 source externe. Aucune source externe n'a encore rendu
de résultat : les deux Mozi restent « à confirmer ».

### gk1 (collecte seule)

`secubox-sas-telnet` 0.7.2 en place depuis le 2026-12-06 ; remontée vers gk2 validée sur une session d'essai ;
**aucune session réelle** reçue au 2026-12-07.

## 3. Ports écoutés par le leurre d'identifiants (gk2, 2026-12-07)

| Port | Service imité | Traitement |
|---|---|---|
| 23 | telnet | sas interactif (repli : leurre d'identifiants) |
| 110 / 143 | POP3 / IMAP | identifiants + ban |
| 1433 | MSSQL | identifiants + ban |
| 3306 | MySQL | identifiants + ban |
| 3389 | RDP | identifiants + ban |
| 5432 | PostgreSQL | identifiants + ban |
| 5900 | VNC | identifiants + ban |
| 6379 | Redis | identifiants + ban |
| 9200 | Elasticsearch | identifiants + ban |
| 27017 | MongoDB | identifiants + ban |
| 22 | — | vrai sshd, administration LAN/maillage seulement ; **aucun leurre** avant #4509 |

## 4. Extension des leurres (décidée le 2026-12-07)

Principe arrêté par le propriétaire : **chaque leurre interactif est un simulateur écrit en Go** dont le but premier est
de capter les scripts de chargement des robots, puis de les passer au collecteur et à l'analyse existants.

| Ordre | Leurre | Ce qu'il doit capter | État |
|---|---|---|---|
| 1 | SSH (#4509) | identifiants, empreinte de clé, version du client, commandes `exec`/`shell`, scripts écrits en ligne | PR #4518 prête, non fusionnée ; interrupteur coupé par défaut |
| 2 | Bases de données (Redis, PostgreSQL, MySQL, MongoDB, Elasticsearch) | répondre au niveau du protocole jusqu'à l'envoi de la charge | à ouvrir |
| 3 | RDP / VNC | identifiants + empreinte du client seulement | à ouvrir |

Points à vérifier avant d'allumer le SSH sur gk2 : transfert du port 22 par la Freebox, chaîne forward réelle.
Limites connues de #4518 : port 22 en IPv6 non traité ; bibliothèque SSH v0.23.0 sans le correctif CVE-2025-22869
(atténué par délais et plafonds) ; une administration SSH depuis une IPv4 publique arrive au leurre une fois allumé.

## 5. Archive et regroupements (#4519, en cours)

- Les scripts reçus par les leurres seront archivés comme les binaires (zip chiffré, empreinte, origine, campagne).
- Un dossier par campagne regroupera toutes les architectures proposées (binaires collectés, adresses non collectées
  marquées comme telles) et ses scripts.
- Constat à expliquer : `/data/secubox/sas/analyse/regroupements` est vide sur gk2 alors que 3 campagnes existent.

## 6. Issues

| Issue | Objet | État au 2026-12-07 |
|---|---|---|
| #4393 | Épopée | ouverte |
| #4394 | Spécification et relecture sécurité | fermée |
| #4396 → #4399 | Paquet, émulateur, reconstitution, vue Captures | livrées, ouvertes jusqu'à observation de vrais robots |
| #4428 | Collecteur des charges | livré, ouvert (observation) |
| #4435 | Exemption étroite vers le sas | fermée |
| #4439, #4447 | Redirections Freebox (23, mode banzaï) | livrées, écriture réelle jamais exercée |
| #4453, #4455, #4466, #4468, #4475 | Essais, ports hauts, ban total, analyse UPX/Mozi, collecte par architecture | fermées |
| #4457, #4459, #4460, #4463, #4473, #4481 | Signatures, décors, analyse, EVID, vue Captures, zip par campagne | livrées, ouvertes (observation) |
| #4489 | Multi-sites (gk1 collecte) | livrée, attend une session réelle de gk1 |
| #4509 | Faux SSH | PR #4518 |
| #4519 | Scripts archivés, dossier par campagne | en cours |
| #4513 | Banc d'attaque contre gk5/gk6 (LXC, hors produit) | ouverte |
| #4515 | Détecteur d'outils de reconnaissance automatisés | ouverte |

## 7. Écarts de version

| Box | `secubox-sas-telnet` | Écart |
|---|---|---|
| gk2 | 0.7.1 | en retard sur 0.7.2 (gk1) |
| gk1 | 0.7.2 | à jour |

Aucune mise à jour automatique n'existe sur le parc (voir #4517, déclenchement par TR-369).

## 8. Prochaines étapes

1. Monter gk2 en `secubox-sas-telnet` à jour (et 0.8.0 une fois #4518 fusionnée).
2. Fusionner #4518, installer interrupteur coupé, vérifier la Freebox, puis `secubox-sas-telnetctl ssh on` en
   observation.
3. Livrer #4519 et vérifier que les regroupements se remplissent.
4. Attendre des sessions réelles sur gk1 et la première charge remontée et analysée sur gk2.
5. Ouvrir les issues des leurres bases de données puis RDP/VNC.
6. Relevé hebdomadaire des chiffres de la section 2 dans ce fichier.

## 9. Évolutions (journal du projet)

Les plus récentes en haut. Une ligne par étape livrée, décidée ou constatée.

| Date | Évolution | Réf. |
|---|---|---|
| 2026-12-07 | Faux SSH : déploiement sur gk2 demandé par le propriétaire | #4509, PR #4518 |
| 2026-12-07 | Scripts reçus archivés avec les binaires, dossier par campagne pour toutes les architectures (en cours) | #4519 |
| 2026-12-07 | Principe arrêté : chaque leurre interactif est un simulateur Go qui capte les scripts de chargement | #4509 |
| 2026-12-07 | Extension des leurres décidée : SSH d'abord, puis bases de données, puis RDP/VNC (empreinte seule) | #4509 |
| 2026-12-07 | Banc d'attaque hors produit en LXC contre gk5/gk6 ; détecteur d'outils automatisés | #4513, #4515 |
| 2026-12-07 | Constat : regroupements vides sur gk2 malgré 3 campagnes ; gk2 en retard (0.7.1) sur gk1 (0.7.2) | #4519 |
| 2026-12-06 | Multi-sites : gk1 en collecte seule, remontée vers gk2 par le maillage | #4489 |
| 2026-12-06 | Zip de regroupement multi-architectures par campagne ou chargeur | #4481 |
| 2026-12-06 | Analyse : réparation UPX `p_info`, YARA Mozi maison, statut de famille, réputation sans clé | #4468 |
| 2026-12-06 | Ban total des sources et chargeurs sur malware livré | #4466 |
| 2026-12-06 | EVID, chaîne de preuve, suivi des campagnes | #4463 |
| 2026-12-06 | Analyse des échantillons (ClamAV, YARA, ELF, réputation) | #4460 |
| 2026-12-06 | Décors de 11 architectures, rotation par source | #4459 |
| 2026-12-06 | Signatures comportementales des sessions | #4457 |
| 2026-12-06 | Collecteur : User-Agent du robot, une collecte par architecture ; ports TCP hauts | #4475, #4455 |
| 2026-12-06 | Redirections Freebox du sas (23, mode banzaï 2323/23231) | #4439, #4447 |
| 2026-12-06 | Collecteur des charges hors du sas (zip chiffré) | #4428 |
| 2026-12-06 | Vue Captures du WAF (famille Défense) | #4399 |
| 2026-12-06 | Reconstitution, campagnes, indicateurs en observation, API de lecture | #4398 |
| 2026-12-06 | Émulateur BusyBox simulé, capture JSONL | #4397 |
| 2026-12-06 | Paquet `secubox-sas-telnet` : LXC sans sortie, DNAT 23 avec repli | #4396 |
| 2026-12-06 | Conception B arbitrée (« go B for poc ») : faux telnet réactif confiné | #4393 |
| 2026-12-06 | Spécification et relecture sécurité | #4394 |
| avant | Constat de départ (gk2, 24 h) : 73 touches sur le leurre telnet, identifiants captés, script d'infection jamais vu | #3728 |
