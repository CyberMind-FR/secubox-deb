<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SBX Adaptive Deception & Defense — étude et intégration progressive (#4091)

Statut : **étude (phase A)**. Aucun code, aucun changement des protections en production. Ce document dit ce qui existe
déjà, ce qui manque, et comment l'ajouter par étapes sans réécrire un module.

## Intention

Ne pas toujours bloquer une menace persistante tout de suite : la ralentir, la défier, puis la détourner vers un décor
qui ne contient rien de réel, pour protéger les services et apprendre ce qu'elle cherche. Le parcours visé :
limite de débit → défi → faux service (Nextcloud, Gitea) → bac à sable jetable → renseignement.

Rappel : un leurre ne protège pas d'une saturation du lien Internet. Le volume se traite avant (nftables, amont).

## Ce qui existe déjà

| Étage du schéma SADD | Déjà dans SecuBox | Fichier |
|---|---|---|
| N0 filtrage | nftables, bans de sbxwaf, limite SYN par source, `secubox-antiflood` | `secubox-hardening/`, `secubox-waf-ng/config/` |
| N1 qualification | règles sbxwaf, empreinte comportementale, JA4, rotation, volume | `secubox-toolbox-ng/cmd/sbxwaf/` |
| N2 évaluation | `sbx-actord` : score d'acteur et échelle OBSERVE → DELAY → CHALLENGE → TARPIT → DENY, QUARANTINE pour le LAN | `cmd/sbx-actord/mesures.go` |
| Friction | DELAY, CHALLENGE (preuve de travail), TARPIT appliqués par sbxwaf | `cmd/sbxwaf/mesures.go`, `defi_calcul.go` |
| Leurre L1 | « théâtre » : scènes à mémoire courte (faux `/.env`, faux panneaux), servies sans rien lire ni exécuter | `cmd/sbxwaf/theatre.go`, `leurrehttp.go` |
| Détournement d'une adresse | geste `leurre` : toute requête d'une adresse reçoit le théâtre, quel que soit l'hôte demandé, jamais le service réel | `cmd/sbxwaf/leurresip.go` |
| Traçage de ce qu'on donne | filigrane : jeton auto-vérifiable dans les faux secrets, reconnu s'il revient | `cmd/sbxwaf/filigrane.go` |
| Leurres de ports | faux services de messagerie, capteur de balayage | `sbx-authwatch`, `scansensor.go` |
| Renseignement | familles, campagnes, populations, Graphe, émissions | `rapports.py`, relais IA |

Conséquence : cinq des sept états demandés existent. NORMAL, OBSERVE, FRICTION et BAN sont l'échelle d'actord ;
DECEIVE existe comme geste manuel ou d'IA (`wafctl leurre`), pas encore comme cran automatique.

## Ce qui manque

1. **DECEIVE comme cran de l'échelle** : actord ne sait pas décider « cette adresse va au leurre ».
2. **Leurre par service (L2)** : le théâtre joue des scènes génériques ; il n'imite pas *le* service visé (un faux
   Nextcloud derrière le vrai nom d'hôte).
3. **Bac à sable (L3)** : aucun conteneur jetable et isolé pour observer une compromission.
4. **Centre de pilotage** : les événements de leurre sont journalisés, sans page qui montre le parcours.
5. **Leurre distant** : rien entre box.

## Décisions de conception proposées

**Pas de second moteur de score.** L'état d'une source reste celui d'actord. Les états SADD sont des crans de son
échelle : `DECEIVE` et `DEEP_DECEIVE` s'insèrent entre TARPIT et DENY. L'hystérésis, les durées et les plafonds horaires
d'actord s'appliquent tels quels.

**Le routeur adaptatif est sbxwaf, pas HAProxy.** sbxwaf est déjà le mandataire qui choisit le service par nom d'hôte,
qui connaît l'état de la source et qui sait répondre lui-même (théâtre). Router dans HAProxy demanderait de lui
recopier l'état des acteurs (tables, API d'exécution) : un deuxième endroit où une erreur enverrait un vrai visiteur
au leurre. Le « SBX Adaptive Router » est donc une fonction de sbxwaf : *si la source est au cran DECEIVE et que le
nom d'hôte a un leurre déclaré, servir le leurre*.

**Le « Deception Engine » est petit.** Ce qui est réellement nouveau tient en un paquet, `secubox-leurres` :
le cycle de vie des leurres L2 et L3 (création, quotas, expiration, reconstruction) et leur télémétrie. Il ne note
pas, ne route pas, ne bannit pas.

| Brique du schéma | Réalisation |
|---|---|
| Policy Engine, Threat Session Tracker | `sbx-actord` (existant, deux crans de plus) |
| Adaptive Router | sbxwaf (existant, table hôte → leurre) |
| Decoy Manager, Honeypot Orchestrator | `secubox-leurres` (nouveau) |
| Telemetry Collector | journal des menaces de sbxwaf + journal du paquet |
| Remote Decoy Connector | phase E, par le maillage |

## Routage par session : ce qu'il faut tenir

| Sujet | Règle |
|---|---|
| Clé de décision | l'adresse (IPv4, /64 IPv6), comme les mesures d'actord. Jamais un cookie posé par le client seul. |
| Vraies sessions | une requête qui porte une session valide du service réel n'est **jamais** détournée : le doute profite au visiteur. sbxwaf ne lit pas la session ; il lui faut un signal de l'application (cookie signé de première partie) ou, à défaut, l'exclusion de toute adresse ayant donné une preuve de navigateur dans les 7 jours (mémoire de `rotation_memoire.go`). |
| Cookies | le leurre pose ses propres cookies sous un nom distinct ; sbxwaf retire à l'aller tout cookie du service réel et au retour tout cookie que le leurre tenterait de poser sous un nom réel. |
| Bascule | une fois détournée, une source le reste jusqu'à l'échéance du cran : pas d'aller-retour entre réel et leurre dans une même visite. Retour au réel seulement par expiration ou levée manuelle. |
| TLS | terminé par HAProxy comme aujourd'hui : même certificat, même nom, rien de visible. |
| HTTP/2 | HAProxy multiplexe ; sbxwaf décide par requête : sans objet. |
| WebSocket | jamais relayé vers un leurre L2 en phase B (refus propre) ; à étudier ensuite. |
| Authentification | le leurre n'a aucun annuaire : tout identifiant échoue ou ouvre un compte factice. Aucun mot de passe saisi n'est gardé en clair (condensé seulement), comme le fait déjà authwatch. |

Faux positifs : mode `propose` par défaut (la décision est écrite, rien n'est détourné) ; LAN, maillage, plages
protégées et robots vérifiés jamais détournés ; plafond horaire ; levée par `wafctl`.

## Niveaux de leurre

| Niveau | Contenu | Où | Risque |
|---|---|---|---|
| L1 | scènes du théâtre : faux fichiers, formulaires, panneaux, API | dans sbxwaf, constantes compilées | nul : rien n'est exécuté |
| L2 | faux service statique par nom d'hôte : pages de connexion et arborescences factices de Nextcloud, Gitea | fichiers servis par sbxwaf ou un nginx dédié en lecture seule, sans code du service réel | faible : pas d'application vivante |
| L3 | conteneur LXC jetable avec un vrai service volontairement exposé | `secubox-leurres`, réseau à part | réel : à traiter comme une machine hostile |

L2 recommandé : une **imitation statique**, pas une seconde instance de Nextcloud. Une vraie instance demande des mises
à jour, une base, et devient une surface d'attaque de plus.

## Exigences de sécurité des leurres L3

- Conteneur non privilégié (`lxc.idmap`), AppArmor `generated`, seccomp de `common.conf`, capacités retirées.
- Pont dédié, sans route vers le LAN, le maillage, l'hôte ni les autres conteneurs ; sortie Internet fermée par défaut
  (`policy drop` en sortie du pont), liste blanche explicite par leurre.
- Aucun montage de l'hôte en écriture, aucun socket de l'hôte, aucun secret, aucun certificat réel.
- Quotas cgroup : processeur, mémoire, disque, nombre de processus ; nombre de leurres plafonné par box.
- Durée de vie bornée ; destruction et reconstruction depuis une image de référence signée par condensé.
- Preuves (journaux, captures) extraites par l'hôte en lecture, jamais poussées par le conteneur.
- Prérequis : le cloisonnement du constat A1/E6 de l'audit (`forward` filtré). **Pas de L3 avant.**

Un leurre compromis ne doit pouvoir joindre que ce qui lui est explicitement ouvert, c'est-à-dire rien par défaut.

## Leurre distant (phase E)

Une box peut confier ses leurres à une autre box autorisée du maillage.

- Transport : le tunnel WireGuard du maillage ; identité du nœud par la clé Ed25519 de l'annuaire.
- Autorisation explicite et par couple : la box d'origine déclare *quel* nœud peut recevoir *quels* noms d'hôte ; le
  nœud de leurre n'accepte que les origines qu'il a admises. Rien d'autre n'est relayé : pas de mandataire ouvert.
- Le nœud distant ne reçoit que la requête détournée, jamais de données réelles ; il renvoie des événements signés.
- Le bannissement reste local à la box d'origine.
- Prérequis : les garde-fous des bans fédérés (constats F2 à F8 de l'audit).

## Phases

| Phase | Contenu | Livrable | Risque en production |
|---|---|---|---|
| A | cette étude ; interfaces actord ↔ sbxwaf ↔ `secubox-leurres` | spécification | aucun |
| B | cran `DECEIVE` dans actord (mode `propose`) ; table hôte → leurre dans sbxwaf ; un leurre L2 statique de test ; essais de maintien de session | POC local sur gk0 ou banc | aucun en `propose` |
| C | leurres L2 Nextcloud et Gitea ; filigranes par leurre ; page « Deception Center » | paquet `secubox-leurres` | faible, mode `propose` puis accord |
| D | L3 isolé, quotas, nettoyage, essai de compromission du leurre | après le lot d'architecture A1/E6 | à valider au banc |
| E | leurre distant par le maillage | après le lot des bans fédérés | à valider |

Chaque phase : tests, documentation, mode observation, désactivation et retour arrière.

## Validation de la phase B : un benchmark, pas une démonstration

Décision du propriétaire (2026-11-30) : le routage adaptatif doit être **mesuré** avant toute autre brique. La phase B
n'est validée que si ces critères sont relevés et publiés dans `SBX-DECEPTION-ROUTING.md`, sur un banc reproductible.

| Critère | Mesure | Comment |
|---|---|---|
| Latence ajoutée aux visiteurs légitimes | médiane et 99e centile, avec et sans le routeur | même charge, deux passes |
| Temps de décision | durée de la décision de routage par requête | banc Go (`testing.B`) sur le chemin chaud |
| Débit maximal | requêtes par seconde tenues sans erreur | montée en charge par paliers |
| Coût | processeur et mémoire de sbxwaf sous charge | relevé pendant les paliers |
| Faux positifs | visiteurs légitimes détournés | trafic rejoué d'un journal réel, sessions valides comprises |
| Faux négatifs | sources hostiles non détournées | jeu de sources connues du journal des menaces |
| Tenue | comportement à la déconnexion du leurre et en surcharge | le service réel ne doit jamais en pâtir : repli sur la réponse ordinaire |
| Qualité des événements | chaque décision retrouvable, avec sa raison | relecture du journal après l'essai |

Règle de repli : si le leurre ne répond pas, la source reçoit la mesure du cran précédent (défi ou tarpit), jamais le
service réel par défaut et jamais une erreur qui révélerait le détournement.

## Suite de la feuille de route

1. SAD : phases B à E ci-dessus, la phase B d'abord, avec son benchmark.
2. Inventaire des sources de données existantes (journaux, API, états JSON, compteurs).
3. SBX-SIEM : composant natif et léger — observer, normaliser, corréler, diagnostiquer, rapporter — qui réutilise les
   capteurs existants et dit aussi **ce qu'il ne voit pas** (capteur muet, protection absente, angle mort). Conception
   seulement après la validation du SAD. Wazuh sert de référence fonctionnelle, jamais de dépendance ; aucun déploiement
   de Wazuh sur une box.
4. Premier rapport de sécurité produit par la box elle-même, puis intégration au SOC.

## Documents à venir

`SBX-DECEPTION-ROUTING.md` (phase B, interfaces exactes), `SBX-HONEYPOT-SECURITY.md` (phase D, matrice de flux et
essais), `SBX-REMOTE-DECOY-ARCHITECTURE.md` (phase E). Ils seront écrits avec la phase qu'ils décrivent, pas avant.

## Décisions attendues du propriétaire

1. Le routeur dans sbxwaf plutôt que dans HAProxy.
2. L2 en imitation statique plutôt qu'en seconde instance du service.
3. La règle « une vraie session n'est jamais détournée » et le signal retenu pour la reconnaître.
4. L3 et le leurre distant conditionnés aux lots de cloisonnement et de bans fédérés.
