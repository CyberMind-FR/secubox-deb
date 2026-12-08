<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HG-06 — Banc simulateur éphémère (conception)

Épopée #4569, lot HG-06. Statut : proposition, à valider par le propriétaire.

## Intention

Les leurres capturent des échantillons qu'on ne voit qu'en statique (ClamAV, YARA, UPX, EVID). Le banc les fait
tourner dans un simulateur : un LXC très léger mais réel, cloné d'un modèle prêt, en mémoire seulement, détruit après
chaque passage. Il cartographie tout ce que fait l'échantillon (appels système, fichiers, réseau) et rend un rapport.

Le banc **est** le simulateur : la règle de l'épopée « rien n'est jamais exécuté hors simulateur » est tenue telle quelle.

## Objectifs

- Modèle LXC minimal prêt (rootfs en lecture seule, busybox), clonage en < 2 s, écritures en tmpfs plafonné.
- Exécution par qemu-user (ARM, MIPS, x86…) avec `-strace` : trace des appels système sans outil dans l'invité.
- Durée bornée (60-120 s), puis arrêt et destruction ; rien ne survit hors du rapport et des artefacts.
- Fichiers créés ou modifiés relevés (diff du tmpfs), empreintes SHA-256.
- Réseau entièrement journalisé : pcap complet + contenu de chaque échange.
- Rapport HoneyEvent (HG-01) lié à l'échantillon par son EVID ; visible dans la vue Captures.

## Sortie réseau : par le collecteur seulement

- Aucune route directe vers Internet.
- Téléchargements de la suite (HTTP, HTTPS, FTP, TFTP) : faits par le collecteur, chaque charge rangée en zip
  `infected` (SHA-256, EVID) avant d'être remise au banc. Débit (1 Mo/s) et nombre par passage plafonnés.
- Tout le reste (balayage, attaque de tiers, courriel, inondation, commande et contrôle) : vers un puits qui accepte et
  journalise (DNS, IRC, telnet, HTTP). Aucun tiers n'est jamais atteint.
- Échanges stockés en zip `infected`, joints au rapport.

## Non-objectifs

- Pas d'émulation système complète (qemu-system) ni de Windows en première version.
- Pas de passage automatique sur chaque capture : file d'attente, déclenchement par règle ou à la main.

## Contraintes

- LXC seulement ; utilisateur dédié, AppArmor enforce ; nftables DEFAULT DROP sur le pont du banc.
- Preuve d'isolement du sas réutilisée avant chaque passage ; échec = pas de passage.
- Aucune IP d'attaquant ni nom d'échantillon en public ; routeurs locaux jamais bannis.
- Hôte : gk6 (banc) par défaut pour la validation ; gk2 envoie les échantillons et reçoit les rapports.

## Laissé au constructeur

Format exact du rapport au-delà du HoneyEvent, choix du puits (Go natif recommandé, comme sas-telnet), quotas tmpfs.
