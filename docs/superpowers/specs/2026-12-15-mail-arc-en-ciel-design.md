<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Messagerie « arc-en-ciel » : réputation graduée, Sieve à deux niveaux, collecte labo

*Conception du 2026-12-15, issue parente à créer. Point de départ : listes mlmmj (#4719) jugées « bon début ».*

## Intention

Deux buts de même poids :

- **Améliorer la vie des utilisateurs** : courrier trié selon leurs affinités, règles simples (dossier, archivage,
  renvoi, alerte SMS) qu'ils règlent eux-mêmes, comme la protection TV.
- **Protéger les communications** : usurpations et agressions repérées, retenues ou refusées ; pièces malveillantes
  collectées pour le labo ; réputation partagée entre les box du maillage.

Le blanc/noir et le greylisting deviennent des cas particuliers d'une **liste arc-en-ciel** : chaque expéditeur
(adresse, domaine, IP) a une couleur graduée.

| Couleur | Sens | Traitement par défaut |
|---|---|---|
| vert | connu de l'utilisateur (écrit, répondu) | livré |
| bleu | bonne réputation (box, DMARC aligné) | livré |
| jaune | inconnu | livré, greylisting possible |
| orange | douteux | marqué, dossier « À vérifier » |
| rouge | spam | quarantaine |
| violet | malveillant ou usurpation | refus SMTP ou quarantaine, échantillon au labo, alerte |

## Deux sources, deux portées

- **Agressions et usurpations : partagées entre box.** Indicateurs = empreintes (HMAC du maillage) d'expéditeur, de
  domaine, d'IP, de pièce jointe, avec couleur et date. Jamais d'adresse en clair ni de contenu. Même chemin que
  les indices TV partagés (#3666). Un indicateur reçu d'un pair pèse moins qu'un constat local et vieillit.
- **Affinités et comportements : locales, par utilisateur.** Correspondants écrits ou répondus, classements
  « spam / pas spam », dossiers. Ne quittent jamais la box.

## Approche retenue (A : rspamd au centre)

Écartées : tout-Sieve avec programmes externes (décision après acceptation, pas de refus SMTP, coût par
message sur gk2) ; milter maison (refait rspamd, une brique de plus).

- **rspamd** (déjà dans le LXC mail) : module Lua `sbx_arc_en_ciel` qui calcule la couleur depuis le score
  rspamd, SPF/DKIM/DMARC, la base locale et les indicateurs partagés ; pose `X-SBX-Couleur` et `X-SBX-Score` ;
  refus SMTP du violet seulement après la phase d'observation.
- **Sieve à deux niveaux** (dovecot-sieve et ManageSieve déjà installés) : script global (`sieve_before`)
  écrit par l'administrateur, puis script de chaque utilisateur. L'utilisateur ne peut pas faire livrer un
  violet hors quarantaine.
- **`secubox-mail-reputation`** : service dédié (utilisateur `secubox-mail-reputation`, socket Unix), base
  SQLite ; apprend les affinités (envois, réponses, classements IMAP) ; échange les indicateurs avec les pairs ;
  dépose les échantillons dans la file de `sas-analyse` (jamais d'exécution sur gk2, détonation sur gk6 seulement) ;
  déclenche les alertes par `secubox-alertes-sms` ou par renvoi, avec plafond.
- **Interfaces** : page Aurora administrateur « Réputation mail » (politique, seuils, file de quarantaine,
  indicateurs partagés, mesures) ; page utilisateur simple (ses couleurs, ses règles toutes faites, ses
  correspondants de confiance), aussi accessible depuis le webmail.

## Lots (chacun validé sur gk2 avant le suivant)

1. **Couleurs locales en observation** : module rspamd + affinités de base + en-têtes ; aucun tri, mesure d'une
   semaine (répartition des couleurs, faux positifs).
2. **Sieve à deux niveaux** : script global + page utilisateur (dossier, archivage, renvoi, alerte SMS).
3. **Collecte labo** : pièces violettes ou repérées par ClamAV → sas-analyse.
4. **Réputation partagée** entre box du maillage.
5. **Listes de diffusion** (#4719) : la modération utilise la couleur de l'expéditeur.

## Contraintes

- AGENTS.md : utilisateur dédié, AppArmor enforce, socket Unix, audit de chaque décision de sécurité, double
  tampon pour la politique globale, aucun secret en clair.
- Une protection neuve démarre en observation (pas de refus SMTP avant mesure).
- Les routeurs et pairs locaux ne sont jamais bannis ; les SMS sont plafonnés.
- Mémoire de gk2 juste : pas de nouveau démon lourd ; rspamd et ClamAV existent déjà.

## Laissé au constructeur

Schéma SQLite, formule exacte du score et seuils initiaux (à caler sur la mesure du lot 1), format de
l'indicateur partagé, textes des pages.
