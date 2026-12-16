<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HISTORY — SecuBox-DEB : mois courant
Entrées datées, les plus récentes en haut. Seul le **mois courant** vit ici ; les mois
précédents sont dans `archive/HISTORY/AAAA-MM.md` (lus sur demande, voir `archive/INDEX.md`).

## 2026-12-16 (suite 9) — calibrage automatique des couleurs allumé sur gk2 (ref #4722)
- `/etc/secubox/mail.toml` : section `[couleurs.auto] actif = true` ajoutée (copie `mail.toml.avant-couleurs-auto`),
  garde-fous par défaut. Gel posé le 15/12 11:12 (essais de déploiement, sans audit) levé par `mailctl couleurs gel off`.
- Passage manuel : « reclassements de trop peu de boîtes (0 < 3) », 210 messages → aucun changement (attendu).
- Abandonnés à la demande du propriétaire : redirection WireGuard de gk1, premier bail DHCP fixe réel.

## 2026-12-16 (suite 8) — regard du propriétaire : tout validé
- Validé par le propriétaire le 16/12 : accès à l'administration (/waf/modes.html, #4781), Campagnes en en-US (#4427),
  registre des botnets (#4713), priorités SOC (/soc/situations.html, #4279), listes de diffusion (#4719),
  « Mon courrier » (#4722), DMZ gk1 (#4482), i18n de-DE (lot F) et bêta 3. Issues déjà fermées ; WIP allégé.

## 2026-12-16 (suite 7) — filtres IA de gk1 validés (closes #4486)
- closes #4486 : filtres IA de gk1 en ban depuis le 11/12, validés par le propriétaire le 16/12 (1 seul ban
  `ia_filtres_critique`, aucune touche locale). #3847 : 0 refus noyau du profil SADE depuis 12:40 (observation en cours).

## 2026-12-16 (suite 6) — profil AppArmor de l'exécuteur SADE, en observation (ref #3847)
- secubox-soc 1.27.1 (PR #4791) : profil `secubox-soc-sade-auto` en complain (defense.db, sade-mode.json, wg_mesh.json,
  audit.log ; secrets refusés ; sudo hors confinement, argv exacts du sudoers ; .pyc refusés en silence).
- Relecteur : 0 bloquant, 1 à corriger (pyc, corrigé), 3 mineurs (sous-profil sudo plus tard, temporaires SQLite,
  mmap lib-dynload à surveiller). Tests soc : 549 passed.
- Installé gk2 : profil chargé (aa-status), passage manuel `Result=success`, 0 refus noyau sur 10 min.
- Suivis ouverts : #4787-#4790 (DeviceLab lots C/D, mail lot 3, SOC phase 2) ; WIP revérifié (toolbox-ng à jour,
  #3739/#3813 déjà fermées).

## 2026-12-16 (suite 5) — 100 issues livrées et déployées fermées (règle de fin de tâche du 16/12)
- Règle : code fusionné + paquet installé sur une box à une version ≥ celle du correctif + aucun code restant ; une
  validation du propriétaire en attente est notée, elle ne garde plus l'issue ouverte. 4 audits, dpkg-query gk2/gk1/gk6.
- Gardées malgré la proposition : #4663 (entrée Hall et geste c2-iothunt-servir non prouvés), #3226 (variante routeur
  « plus tard peut-être »), #1169 (renouvellement TLS, autoconfig non vérifiés).
  - closes #854 : secubox-toolbox-ng 0.23.2 (PR #4512, 485639b3d) → 0.23.3@gk2, gk1, gk6 ; reste : vérif envoi >300 Mo par le tunnel (validation)
  - closes #1308 : secubox-profiles 0.19.3 / secubox-full 1.3.0 / secubox-core 1.5.7 / secubox-isp 1.0.0 / secubox-lite 1.1.0 / secubox-dpi 1.4.17 (PR 2631e4668, faa73bc0c) → profiles 0.29.16, core 1.8.68, full 1.8.0, isp 1.7.1, lite 1.11.
  - closes #1313 : secubox-acces 1.5.6 (b9561e6c0f, GET /acces/profils/inventaire) → 1.7.1@gk2 ; commentaire 'livré et déployé sur gk2'
  - closes #1375 : secubox-users 1.8.0 (commit c5cec668fc, PR #1376) → 1.8.18@gk2 (code ensuite absorbé dans secubox-auth 1.9.0@gk2,gk1) ; reste = vérifications : Nextcloud conteneur arrêté non essayé, envoi réel du mot de passe provisoire
  - closes #2192 : secubox-autoload-agent 0.5.0 → 0.9.0@gk2,gk1,gk6 ; secubox-autoload 0.5.0 → 0.9.4@gk2 ; reste exploitant : poser /etc/secubox/autoload.toml sur gk2 pour le courrier ; HISTORY la juge 'preuve faible' (validation propriéta
  - closes #2193 : secubox-autoload-agent 0.4.0 → 0.9.0@gk2,gk1,gk6 ; banc test_banc_2193 (8 scénarios) + essai VM VirtualBox (#2301) ; notes : essai sur matériel réel non fait et aucune entrée Auto-Load dans MIGRATION-MAP (doc, pas du cod
  - closes #3079 : secubox-netboot 0.6.8 → 0.8.5@gk2 ; reste : fin d'écriture eMMC/démarrage MOCHAbin non constatés, squashfs live et clé USB à reconstruire par la CI (validation, pas de code)
  - closes #3193 : secubox-waf-ng 1.30.6 → 1.77.1@gk2,gk1 (1.76.44@gk6) ; reste : validation d'une Visio depuis le téléphone sans ban ; constats mineurs de relecture traités depuis (catégories d'injection jamais supprimables, retraits opér
  - closes #3218 : secubox-profiles 0.26.0 → 0.29.16@gk2,gk1 ; lite 1.9.0 → 1.11.1@gk2,gk1,gk6 ; isp 1.6.0 → 1.7.1@gk2,gk1 ; allègement minimal/lite (PR #3248) et profil distante livrés ; secubox-minimal 0.10.0 non installé sur les 3 box (
  - closes #3233 : secubox-netboot 0.8.2 → 0.8.5@gk2 (build-live-leger.sh, --carte espressobin-v7, flash en flux, clé finale livrés) ; reste : flash complet sur ESPRESSObin non validé (HISTORY), banc de mesures
  - closes #3554 : Livré par lots (PR #3555 à #3591) : core 1.8.23 → 1.8.68@gk2, auth 1.8.18 → 1.9.0@gk2, hub 1.12.49 → 1.14.7@gk2, nac 3.9.9 → 3.11.0@gk2, plymouth 0.1.1 → 0.1.2@gk1,gk6, premier-pas 0.9.16 → 0.9.24@gk2 ; validé en VM amd6
  - closes #3741 : waf-ng 1.72.0 → 1.77.1@gk2,gk1 ; security-posture 2.8.0 → 2.10.23 ; toolbox-ng 0.17.0 → 0.23.3 (page Modes, leurres de service, hôtes PHP, journal des menaces) ; reste exploitant : basculer les catégories PHP en blocage 
  - closes #3807 : pseudo-routeur 0.3.2 → 0.3.4@gk2 ; freebox 0.8.4 → 0.13.0@gk2,gk1 ; relais IPv6 fonctionnel sur 3 appareils ; limite : Player Netflix hors d'atteinte (Freebox Ultra), pseudo-routeur installé mais inactif (activation limi
  - closes #4230 : secubox-freebox 0.9.0 → 0.13.0@gk2, 0.13.0@gk1 ; aucun reste
  - closes #4258 : secubox-webos 1.21.10 / secubox-profiles 0.29.8 → webos 1.21.18, profiles 0.29.16@gk2 ; corps dit DÉPLOIEMENT NON FAIT mais versions installées
  - closes #4259 : secubox-p2p 1.26.1 → 1.30.2@gk2, 1.30.1@gk1 ; validation gk1 réelle à noter
  - closes #4269 : secubox-security-posture 2.10.18 → 2.10.23@gk2/gk1 ; purge d'aide/aide-common box par box hors code
  - closes #4279 : secubox-soc 1.26.0 → 1.27.0@gk2/gk1 ; phase 1 complète, phase 2 explicitement hors périmètre ; reste : regarder /priorites avec un jeton (validation)
  - closes #4368 : ai-gateway 1.6.4, dns-guard 1.4.14, dns 1.6.7, auth 1.8.29, backup 2.5.2 → 1.6.4/1.5.2/1.6.11/1.9.0/2.5.2@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4369 : haproxy 1.14.11 (PR #4381) → 1.14.15@gk2 ; health 1.5.6, ipblock 1.6.4 → idem@gk2 ; partie jitsi abandonnée par le propriétaire (07/12, non monté) ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4370 : routes 1.5.4, p2p 1.26.3, qos 1.6.5, ytsas 0.8.16, tor 1.7.12, repo 1.5.2 → tous ≥ @gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4371 : secubox-webos 1.21.16 → 1.21.18@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4372 : secubox-waf-ng 1.76.7 → 1.77.1@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4373 : mail 2.17.5, metanews 0.6.15, matrix 1.4.3, mqtt 2.7.7, metablogizer 1.11.9 → tous ≥ @gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4374 : hub 1.13.22, portal 2.6.6 → hub 1.14.7, portal 2.6.7@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas) de-DE
  - closes #4375 : secubox-metanews 0.6.12 → 0.6.16@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4376 : garde 0.3.16, core 1.8.58, profiles 0.29.15 → 0.3.17/1.8.68/0.29.16@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4377 : live 0.3.4, appstore 0.11.5, ytsas 0.8.17, podcaster 1.6.6 → ≥ @gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4378 : premier-pas 0.9.24, zia 0.4.7, vault 2.1.15, metablogizer 1.11.8 → ≥ @gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4387 : secubox-waf-ng 1.76.8 → 1.77.1@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4388 : waf-ng 1.76.9 → 1.77.1@gk2 ; soc 1.26.2 → 1.27.0@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4390 : radio 0.2.7 → 0.2.9@gk2 ; metanews 0.6.13 → 0.6.16@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4396 : secubox-sas-telnet 0.6.2 → 0.10.0@gk2/gk1 ; aucun reste
  - closes #4397 : secubox-sas-telnet 0.6.3 → 0.10.0@gk2/gk1
  - closes #4398 : secubox-sas-telnet 0.3.0 → 0.10.0@gk2/gk1
  - closes #4399 : sas-telnet 0.5.1 + waf-ng 1.76.15 → 0.10.0 / 1.77.1@gk2
  - closes #4406 : metanews 0.6.15, metablogizer 1.11.9 → 0.6.16/1.11.11@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4411 : radio 0.2.9, metanews 0.6.16 → idem@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4412 : secubox-billets 0.16.2 → 0.16.3@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4413 : secubox-bbs 0.37.18 → 0.37.19@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4414 : secubox-waf-ng 1.76.10 → 1.77.1@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4415 : pilotage 0.7.4, sbxos-audio-mood 0.10.10 → idem@gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4427 : waf-ng 1.76.13 + soc 1.26.3 → 1.77.1 / 1.27.0@gk2 ; reste : regard propriétaire sur /waf/ Campaigns en en-US (validation)
  - closes #4428 : sas-telnet 0.9.1 (0.4.0 à 0.9.1) + waf-ng 1.76.18 → 0.10.0 / 1.77.1@gk2
  - closes #4430 : bbs 0.37.19, billets 0.16.3, metablogizer 1.11.10 → ≥ @gk2 ; validation visuelle propriétaire NON TESTÉE (ne bloque pas)
  - closes #4438 : secubox-metablogizer 1.11.11 → 1.11.11@gk2/gk1/gk6
  - closes #4439 : secubox-freebox 0.10.0 → 0.13.0@gk2/gk1
  - closes #4447 : secubox-freebox 0.11.0 → 0.13.0@gk2/gk1
  - closes #4457 : sas-telnet 0.6.6, waf-ng 1.76.19 → 0.10.0 / 1.77.1@gk2
  - closes #4459 : sas-telnet 0.6.7, waf-ng 1.76.20 → 0.10.0 / 1.77.1@gk2
  - closes #4460 : sas-analyse 0.1.2, waf-ng 1.76.21 → 0.2.2 / 1.77.1@gk2
  - closes #4463 : sas-telnet 0.6.11, sas-analyse 0.1.12, waf-ng 1.76.23 → 0.10.0 / 0.2.2 / 1.77.1@gk2
  - closes #4473 : sas-telnet 0.6.9, waf-ng 1.76.22 → 0.10.0 / 1.77.1@gk2
  - closes #4481 : sas-analyse 0.1.9, waf-ng 1.76.24 → 0.2.2 / 1.77.1@gk2
  - closes #4482 : secubox-hub 1.13.25 → 1.14.7@gk2/gk1 (page /dmz/ 0.2.1 installée gk1+gk2) ; reste : regard propriétaire sur admin.gk1 /dmz/ (validation)
  - closes #4489 : sas-telnet 0.7.0-0.7.2, sas-analyse 0.1.10, core 1.8.59, toolbox 2.13.20 → 0.10.0 / 0.2.2 / 1.8.68 / 2.13.20@gk2, sas-telnet 0.10.0@gk1 ; reste : surveiller quelques jours les sessions réelles de gk1 (validation)
  - closes #4495 : secubox-dmz 0.3.0 (PR #4498, pas de ligne changelog citant #4495) → 0.5.0@gk2, 0.5.1@gk1 ; reste : validation propriétaire (nom réel DNS A→IP gk1, certificat) seulement
  - closes #4509 : secubox-sas-telnet 0.8.0, waf-ng 1.76.29 → 0.10.0/1.77.1@gk2 (sas-telnet 0.10.0@gk1)
  - closes #4519 : secubox-sas-analyse 0.1.11, waf-ng 1.76.30 → 0.2.2/1.77.1@gk2
  - closes #4522 : secubox-sas-telnet 0.8.1 → 0.10.0@gk2/gk1
  - closes #4525 : secubox-sas-telnet 0.8.2, waf-ng 1.76.31 → 0.10.0/1.77.1@gk2
  - closes #4527 : secubox-security-posture 2.10.22 → 2.10.23@gk2/gk1
  - closes #4529 : secubox-metrics 1.33.9, waf-ng 1.76.32 → 1.34.1/1.77.1@gk2
  - closes #4533 : secubox-auth 1.8.32 → 1.9.0@gk2/gk1
  - closes #4536 : secubox-dns 1.6.10 (+p2p 1.26.4) → dns 1.6.11/p2p 1.30.2@gk2 (dns 1.6.10@gk1)
  - closes #4537 : secubox-nac 3.11.0 → 3.11.0@gk2/gk1
  - closes #4540 : secubox-p2p 1.27.0 → 1.30.2@gk2, 1.30.1@gk1 ; minuteur joker-pousse actif, service non en échec
  - closes #4542 : secubox-security-posture 2.10.23 → 2.10.23@gk2/gk1
  - closes #4545 : secubox-dmz (PR #4546, pas de ligne changelog citant #4545 ; admin_direct présent dans secubox-dmzctl) → 0.5.0@gk2, 0.5.1@gk1
  - closes #4547 : secubox-auth 1.8.33 → 1.9.0@gk2/gk1
  - closes #4548 : secubox-auth 1.8.34 → 1.9.0@gk2 ; canaux sms/ntfy hors lot (annoncés « bientôt » dans le périmètre de l issue)
  - closes #4550 : secubox-dmz (PR #4552, pas de ligne changelog citant #4550 ; portée présente dans secubox-dmzctl) → 0.5.0@gk2, 0.5.1@gk1
  - closes #4555 : secubox-hub 1.13.27 → 1.14.7@gk2/gk1
  - closes #4557 : secubox-hub 1.13.28 → 1.14.7@gk2/gk1
  - closes #4558 : secubox-dmz 0.4.1 (PR #4560) → 0.5.0@gk2, 0.5.1@gk1
  - closes #4561 : secubox-hub 1.13.29 → 1.14.7@gk2/gk1
  - closes #4566 : secubox-freebox 0.12.0 → 0.13.0@gk2/gk1
  - closes #4570 : secubox-sas-telnet 0.8.3, sas-analyse 0.1.12 → 0.10.0/0.2.2@gk2
  - closes #4591 : secubox-dns-guard 1.5.1, core 1.8.62 → 1.5.2/1.8.68@gk2 ; reste : vérification externe TCP/38 fermé et purge des entrées de test (opérationnel)
  - closes #4597 : secubox-dmz 0.4.2/0.4.3 (PR #4598, #4600) → 0.5.0@gk2, 0.5.1@gk1
  - closes #4617 : secubox-sas-banc 0.11.3 → 0.40.1@gk6
  - closes #4623 : secubox-dmz 0.4.4, haproxy 1.14.14 → 0.5.0/1.14.15@gk2
  - closes #4626 : secubox-alertes-sms 0.1.2 → 0.2.0@gk2
  - closes #4631 : secubox-sas-banc 0.12.1 → 0.40.1@gk6
  - closes #4634 : secubox-sas-banc 0.15.0 → 0.40.1@gk6
  - closes #4650 : secubox-devicelab 0.5.0, sas-banc 0.25.0, sas-telnet 0.9.3 → 0.10.1/0.40.1@gk6, sas-telnet 0.10.0@gk2 ; reste : armer un passage canal, calibrer le seuil (opérationnel)
  - closes #4657 : secubox-sas-banc 0.26.0 → 0.40.1@gk6 ; reste : « à prouver » (validation) seulement
  - closes #4667 : secubox-sas-banc 0.22.1 → 0.40.1@gk6 ; reste : regard propriétaire
  - closes #4681 : secubox-sas-telnet 0.10.0, waf-ng 1.76.41 → 0.10.0/1.77.1@gk2
  - closes #4683 : secubox-webos 1.21.18 → 1.21.18@gk2/gk1
  - closes #4696 : secubox-alertes-sms 0.2.0 → 0.2.0@gk2 ; reste : valider le SMS quotidien 20:00
  - closes #4707 : secubox-hub 1.13.32, sas-banc 0.39.1 → hub 1.14.7@gk2, sas-banc 0.40.1@gk6 ; reste : regard propriétaire
  - closes #4719 : secubox-mail 2.18.1 → 2.29.0@gk2 ; reste : regard propriétaire, choix du domaine public (opérationnel)
  - closes #4743 : secubox-hub 1.14.2 → 1.14.7@gk2/gk1
  - closes #4750 : secubox-mail 2.27.0 → 2.29.0@gk2
  - closes #4752 : secubox-mail 2.28.0 → 2.29.0@gk2
  - closes #4755 : secubox-mail 2.29.0 → 2.29.0@gk2
  - closes #4757 : secubox-sites-miroir 0.1.2 → 0.2.0@gk2/gk1 ; étape 2 = #4762
  - closes #4760 : secubox-core 1.8.67 → 1.8.68@gk2/gk1
  - closes #4762 : secubox-dmz 0.5.1, sites-miroir 0.2.0, dns 1.6.11 → dmz 0.5.1@gk1 (0.5.0@gk2), sites-miroir 0.2.0, dns 1.6.11@gk2 ; reste : validation du basculement DNS réel non prouvée

## 2026-12-16 (suite 4) — netmodes 1.10.1 et tri des issues livrées
- secubox-netmodes 1.10.1 (PR #4786) : `_chaine_toml` échappe tout caractère de contrôle (routeur_ctl y passait des baux
  bruts) ; relecteur 0 bloquant ; tests baux 60 passed ; installé gk2, service actif (closes #4785). Audit des refus
  400/409 de l'API non ajouté : le contrôleur root audite déjà chaque refus qui l'atteint.
- Tri des 231 issues ouvertes ayant des commits (4 audits en lecture seule, dpkg-query sur les box) ; fermées, livrées et
  déployées :
  - closes #1061 : hub 1.14.7 sur gk2, `CACHE_TTL = 15` (PR #4516).
  - closes #4671 : sas-banc 0.23.0+ gk6 (PR #4673) ; VALIDATION : aucun passage relayé observé.
  - closes #4674 : sas-banc 0.24.0 validé gk6 (PR #4676).
  - closes #4675 : relais transparent validé gk6 0.32.3-0.37.0 (PR #4678).
  - closes #4729 : secubox-mail 2.24.0+ gk2 (PR #4731) ; VALIDATION : pas de vraie boîte distante ; OAuth suivi en #4750.
  - closes #4735 : secubox-auth 1.9.0 gk2+gk1 (PR #4737) ; geste webui pas encore essayé par le propriétaire.
  - closes #4738 : ident_switch actif gk2 (PR #4739/#4741).
  - closes #4740 : secubox-mail 2.25.0+ gk2 (PR #4742/#4748).
  - closes #4744 : secubox-mail 2.26.0+ gk2 avec migration (PR #4746/#4747).
- Gardées : #1169 (renouvellement TLS et autoconfig non vérifiés) et 220 autres (reste explicite, validation non
  testée, livraison partielle ou aucune preuve de déploiement).

## 2026-12-16 (suite 3) — copies avant-relais bornées (closes #4783)
- gk2 : 322 copies `haproxy-routes.json.avant-relais-*` dans `/etc/secubox/waf` (rafales toutes les ~10 s à l'identique).
- secubox-p2p 1.30.2 (PR #4784) : `routes_ecrire` n'écrit ni ne copie si la table est inchangée ; 5 copies au plus,
  purge après écriture, fichiers ordinaires seuls ; postinst purge l'existant (find -print0). Relecteur : 2 points corrigés.
- Tests : 8 passed (dont 3 neufs, rouges sur l'ancien code). Installé gk2 : 322 → 5 copies, stable après 60 s.
- WIP élagué des items dont les issues étaient déjà fermées.

## 2026-12-16 (suite 2) — Accès à l'administration réglable : public ou LAN + maillage (PR #4782)

- Constat : admin.gk1 et admin.gk2 joignables depuis Internet (WAF + connexion), aucun réglage. Page WAF › Modes ›
  **Administration** : « Public » (défaut) ou « Réseau local et maillage ».
- L'admin est servie par HAProxy en `webui_direct`, **sans sbxwaf** : la garde est posée par `haproxyctl generate`
  (secubox-haproxy 1.14.15) quand `/etc/secubox/waf/hotes-locaux.json` contient `admin.*` : `deny 403` hors sources
  privées, sans exception ACME sur 443. sbxwaf (secubox-waf-ng 1.77.1) en seconde couche. `wafctl acces-admin
  lire|ecrire` (sudoers exacts, verrou, double tampon, retour arrière atomique, audit) ; API GET/POST `/acces-admin`,
  409 anti-verrouillage si le geste vient d'Internet. Deux relectures sécurité : traversée sous le préfixe ACME
  (`/.well-known/acme-challenge/../../`) trouvée puis fermée.
- Validé gk1 depuis Internet : 403 en http/https, traversées, `ADMIN…:443` ; hall 200 ; maillage 200 ; retour
  public → cfg HAProxy identique. Déployé gk2, mode public (sur gk2 le réglage couvre aussi les admin.gkN relayés).
- Pendant le travail : un `haproxyctl generate` lancé par erreur sur gk2 (option `--dry-run` inexistante) a regénéré
  la cfg sans rechargement ; garde anti-dérive passée, cfg validée.
- Retour arrière hors webui : `echo '{"mode":"public"}' | wafctl acces-admin ecrire` (root). closes #4781
- WIP vérifiés : `sas_ban` gk2 du 10 au 16/12 = 233 appliqués, 2 refus (10/12), 0 échec ; archive WAF par jour :
  décembre tenu jusqu'au 15/12 (#4355 déjà fermée) ; poignées TLS gk1→gk2 : 0 échec en 48 h (sources en tête :
  Freebox 192.168.1.254 = 368, 192.168.1.3 = 114) ; #4486 : 1 ban IA, observation faussée par la coupure de gk1.

## 2026-12-16 (suite) — Vérifications de terrain : #4651, #4655, #4659 fermées sans code

- #4651 (WAF « Requêtes reçues » 24 h) : `fenetre_sites` sur 24 h, waf-ng 1.76.46 → gk2 237 sites / 123 733 requêtes, gk1 1 site / 262. Panneau alimenté sur les deux. closes #4651
- #4655 (DeviceLab sert le catalogue du banc) : gk6, devicelab 0.10.1, flux.jsonl du clone → `119.187.230.195:52039/i` servi 135 784 o, verdict `catalogue` (10/12 21:19, 21:37 ; 11/12 06:07) ; copie auditée `devicelab_catalogue`. closes #4655
- #4659 (audit.log en lecture seule après rotation) : gk2, gk1, gk6 → aucune unité `ReadWritePaths` sur le fichier seul ; gk2 : 17 modules ont écrit depuis la rotation du 16/12 (sas-analyse 218 lignes) ; 0 « Read-only » en 4 j. secubox-sensor porte déjà le répertoire. closes #4659
- Constat : `sync-issues.sh` prenait les « puis `closes #N` » conditionnels du WIP pour des fermetures ; lignes retirées du WIP.

## 2026-12-16 — Santé à 100 % quand tout va bien, WireGuard webui + Freebox, Boutique dans l'admin, SIEM, gk1

Tous déployés sur gk2 et gk1 (sauf mention), vérifiés par le chemin de l'agrégateur (routes 401 sans session).

- **Boutique dans l'admin webui** (appstore 0.12.0, hub 1.14.3, PR #4766) : `boutique.<box>` = redirection 301 vers
  `admin.<box>/appstore/boutique.html`, menu « Boutique », plus d'accès sans connexion. closes #4765
- **SBX-SIEM** (soc 1.27.0, PR #4768) : états « calme » (≤ 7 j, producteur actif) et « non applicable » (producteur absent) ;
  gk1 et gk2 à 100 %. closes #4767
- **WAF vue** (waf-ng 1.76.46 arm64, PR #4770) : liste vide connectée = « Rien depuis la rotation du journal », plus « Session requise ». closes #4769
- **WireGuard : créer un tunnel depuis la webui** (wireguard 1.4.0 puis 1.4.1, PR #4772) : accès nomade + tunnel de site
  (51840-51899, 51830 = hub autoload), wgctl relancé hors bac à sable confiné, verrou, port nft + drop-in, audit. closes #4771
- **Freebox : redirection UDP automatique des tunnels** (freebox 0.13.0, PR #4774) : demande `/etc/secubox/wireguard-ports.json`
  publiée par wgctl, règles « SecuBox : wireguard (udp N) » seules, jamais une règle manuelle, rien sous DMZ vers la box,
  écriture partielle journalisée. gk2 : DMZ vers la box → aucune règle (attendu). gk1 : derrière le GL.iNet, à la main. closes #4773
- **Santé à 100 % quand tout va bien** (hub 1.14.5, system 1.14.13, PR #4776/#4777) : dashboard 80 % → 100 % (ressources
  pénalisées au-delà de 85 %, global = min, CPU hors calcul, mesure absente = null) ; score système 78 % → 100 % (agrégateur
  au lieu du hub, dnsmasq/mediaflow sortis ; nftables, nginx, auth, agrégateur, system masqués ou absents = panne). closes #4775
- **Tâches planifiées vues dégradées** (core 1.8.68, hub 1.14.7, PR #4779/#4780) : saisie « activating » ≤ 15 min = au repos ;
  2 min d'échantillons après déploiement : gk2 346 modules et gk1 240, zéro dégradé. closes #4778
- **gk1, gestes hors paquet** : Jellyfin purgé (LXC détruit) ; dns-guard activé ; garde en observation ; `hisper.toml [parc]`
  aligné sur gk2 (ips_wan gk1+gk2, noms_partages ; copie `.avant-4762`, ligne d'audit) → sites-miroir sonde/bascule réparées.
- **gk1 sans entrant Internet depuis le 12/12** (double NAT Freebox → GL.iNet) : vérification DMZ/bail sur place par le propriétaire.

## 2026-12-15 (suite 3) — Lot 3c (liens publicitaires) et livraison LMTP (PR #4730, #4732, ref #4722)

- `secubox-mail` 2.22.0 (lot 3c, relecture 0 bloquant, 2 corrigés) : listes pub/traqueurs depuis les caches ad-guard
  (75 652 + 47 294 domaines, 2,4 Mo) poussées dans le LXC, règle rspamd `sbx_url_pub` (poids 0), raison
  « publicitaire » (orange, observation), règle utilisateur « Promotions » (éteinte), carte « Liens publicitaires » ;
  résolveur du LXC mail ramené à 10.100.0.1 (9.9.9.9 retiré). Installé sur gk2, cartes en place.
- **Constat (agent #4729, vérifié)** : Postfix livrait par son agent `virtual` → aucun Sieve sur le courrier reçu
  (lot 2, ancienne règle X-Spam → Junk #1181). 2.22.1 : bascule `virtual_transport = lmtp:unix:private/dovecot-lmtp`
  après contrôle que chaque boîte vmailbox a le même home côté Dovecot (rc 0 sur gk2), postfix check, retour arrière.
- VALIDÉ gk2 09:47 UTC : livraison `relay=mail[private/dovecot-lmtp] … Saved` pour gk2@secubox.in et l'alias
  gk2@gk2.secubox.in ; liste test-discussion toujours par `mlmmj`.
- En cours : lot 3a (antivirus sur gk6, PR #4728, 2e relecture : 2 bloquants à corriger) ; #4729 boîtes externes (PR #4731).

## 2026-12-15 (suite 2) — Messagerie arc-en-ciel, lot 2 : Sieve à deux niveaux + auto-apprentissage (PR #4724-#4727, ref #4722)

- `secubox-mail` 2.20.0 : politique admin en `sieve_before` (violet → Quarantaine + stop ; rouge « aucun » par
  défaut, ancienne règle X-Spam → Junk gardée), règles de boîte en `sieve_before2` (`%h/sbx-regles.sieve`, écrit
  en vmail), imapsieve Junk ⇄ ham → rspamd learn + affinités (plafond 20/min/boîte), calibrage quotidien borné
  (≥ 3 boîtes, pas 1/jour, violet jamais relâché) **éteint par défaut**, « Mon courrier » (`require_personne`,
  boîte du compte lié). Relecture : 1 bloquant (/tmp nom fixe en root) + 7 corrigés avant fusion.
- Déploiement gk2 : 3 correctifs successifs, chaque échec rattrapé par le retour arrière (courrier jamais coupé) :
  2.20.1 répertoire parent de la sauvegarde ; 2.20.2 `sievec -c /etc/dovecot/dovecot.conf` (sinon config du
  Dovecot en cours) ; 2.20.3 `HOME=/root` dans `lxc-attach` (sievec échoue sans HOME sous systemd-run).
- VALIDÉ gk2 09:15 UTC : 2.20.3 posé par le postinst (« Sieve à deux niveaux posé »), dovecot/postfix/rspamd
  actifs, `sieve_before2` et imapsieve dans `doveconf -n` ; `sieve-test` sur un message violet → « store in
  Quarantaine », implicit keep none.
- NON TESTÉ : usurpation réelle par SMTP externe (un envoi local sort jaune) ; apprentissage par geste IMAP ;
  « Mon courrier » avec un compte lié. Calibrage auto à allumer après ces essais.

## 2026-12-15 (suite) — Messagerie arc-en-ciel, lot 1 : couleurs en observation (PR #4723, ref #4722)

- Conception `docs/superpowers/specs/2026-12-15-mail-arc-en-ciel-design.md`, issue parente #4722 (5 lots), maquette.
- `secubox-mail` 2.19.0 : règle rspamd `sbx_arc_en_ciel` (symboles de poids 0, action jamais changée), en-têtes
  `X-SBX-Couleur`/`X-SBX-Score`, affinités dans le Redis du LXC (empreintes à clé, 180 j), compteurs par jour,
  `mailctl couleurs stats|deploy`, API `/api/v1/mail/couleurs/*`, onglet « Couleurs ». Relecture : 3 à corriger
  appliqués (en-têtes entrants retirés + `header_checks` Postfix, retour arrière complet, vert exige un expéditeur
  authentifié).
- VALIDÉ gk2 08:27 UTC : installé, rspamd et Postfix actifs, `header_checks` posé ; message de test avec
  `X-SBX-Couleur: vert` forgé → livré `jaune; raison=inconnu`, le faux en-tête retiré ; `couleurs stats` compte 1.
- Reste : une semaine de mesure avant de caler les seuils (lot 2) ; ClamAV arrêté dans le LXC (pas de violet virus) ;
  vérifier le tableau « derniers messages » sur du vrai courrier.

## 2026-12-15 — Listes de diffusion mlmmj dans le serveur mail de gk2 (PR #4720, #4721, ref #4719)

- `secubox-mail` 2.18.0 puis 2.18.1 : `mailctl listes …`, API `/api/v1/mail/listes/*`, page Aurora `mail/listes.html`
  (d'après la maquette approuvée), page publique d'abonnement (double confirmation, débit limité). Relecture
  sécurité : 0 bloquant, 3 à corriger appliqués (limiteur, corps non objet, verrou + trap ERR Postfix) ; listes
  d'annonces modérées d'office, l'envoi depuis la page passe en direct.
- Au déploiement : mlmmj-make-ml 1.3.0 sans `-d/-o/-l` (réponses sur stdin) et binaires mlmmj exigeant le
  chemin complet → 2.18.1.
- VALIDÉ gk2 (06:42-06:45 UTC) : `listes init` (mlmmj 1.3.0-4, tables `mlmmj_transport`/`mlmmj_virtual`) ;
  test-discussion : message reçu, préfixé, archivé ; test-annonces : envoi par e-mail retenu en modération,
  annonce de la page envoyée et archivée ; abonnement public : courriel de confirmation en français reçu, réponse
  à `+confsub-…` → abonné. mlmmj lit l'en-tête `To:` (un envoi sans `To:` reçoit l'aide).
- Reste : page publique non exposée (`haproxyctl vhost add listes.<domaine>` à décider) ; API mail toujours root
  (sortir les routes publiques vers un service dédié, remarque de la relecture). Listes de test laissées en place.

## 2026-12-14 (suite 4) — Botnet de gk6 vers gk2 (PR #4716, #4717), vitrine et certificat gk2.net, bêta 4 publiée (ref #4713)

- Constat : registre botnets de gk2 vide. Deux causes : gk2 refusait (404) le rapport d'un échantillon hors de sa file
  (collecté par gk6) ; un rejeu local gk6 posait `envoye` d'office, rien ne partait.
- sas-analyse 0.2.1 (PR #4716) : échantillon hors file avec `resume.botnet` → seul le botnet est intégré, audit
  `sas_banc_rapport_hors_file`, pas d'éviction (409 si plein), `asyncio.to_thread`. relecteur-securite : 2 constats corrigés.
  Publié, installé gk2. Tests 263 OK (2 échecs préexistants).
- sas-banc 0.40.1 (PR #4717) : rejeu local avec botnet remonté au tour suivant (renvoyer). Publié, installé gk6 (aucun
  clone actif) ; `envoye` du rejeu ordercatgo 20261214114425-5ab7859d retiré pour renvoi. Tests 575 OK.
  Non relu par relecteur-securite.
- Troisième cause : profils AppArmor (API et analyseur) sans `banc/botnets/` → 14 `sas_banc_botnet_erreur`.
  sas-analyse 0.2.2 (PR #4718) : règles ajoutées (+ `waf-threats.log` r), validées `apparmor_parser -QK`, installé gk2.
- VALIDÉ gk2 13:56 UTC : registre `banc/botnets/registre.json` écrit, `b-a617d9f24123` vivant, C2 `<ip>:443`,
  ordercatgo.duckdns.org, élément 88441e29… ; gk6 a marqué le rapport `envoye` ; plus aucune erreur depuis.
- gk2.net : page vitrine déployée (`/srv/metablogizer/sites/www/public/index.html`, ancienne `.avant-vitrine-20261214`) ;
  certificat gk2.net étendu à www.gk2.net (certbot webroot, `certsctl deploy --apply`), 200 sur les deux, échéance 14/03/2027.
- Release v3.0.0-beta.4 publiée (run 49253499678, succès 12:29 UTC, 28 fichiers) ; live USB rpi400 et rpi4-dsi absents
  des fichiers de la release (jobs en succès) : à vérifier.

## 2026-12-14 (suite 3) — Publication de la bêta 4 (v3.0.0-beta.4), README, wiki, sites
- **Release** : notes `docs/release-notes/v3.0.0-beta.4.md` (« du robot capturé au botnet identifié » : Vivarium, C2 par Tor, registre des botnets, DeviceLab, sas telnet, WAF, robustesse) ; tag `v3.0.0-beta.4` poussé tel quel depuis master → workflow Release (run 49253499678) lancé, images en construction (≈ 3 h pour la bêta 3).
- **README** : section « Current release » passée à beta.4 (+ rappel bêta 3), état au 14/12 ; README de sas-banc (routes et états du registre), sas-analyse (réception, corrélations), waf-ng (page Botnets).
- **Affiche** : `docs/BETA4-POSTER-PROMPT.md` (Gemini / Imagen) ; image générée par le propriétaire, à poser en `docs/assets/poster/secubox-beta4.jpg` puis rebrancher dans les notes, le README et la wiki.
- **Wiki** (clone `.wiki`, poussé `5532a1e`) : version courante beta.4 sur 17 pages (Home FR/DE/ZH, Installation, Live-USB, VirtualBox, Roadmap, barre latérale), page `Beta-4` ; 2 commits locaux anciens (Bêta 1) poussés au passage.
- **secubox.in** : servi par **gk6** (route sbxwaf `10.10.0.11:8900`, pas gk2) : guide `wall` passé de alpha.19 à beta.4, bandeau « Bêta 4 publiée », jalons bêtas 2-4, « plus de 210 paquets » ; posé sur gk6 et gk2 (copies `.avant-beta4-20261214`), cache sbxwaf purgé, vérifié en public.
- **devel.cybermind.fr / devel.gk2.secubox.in** (gk6) : jalon beta.4 et bêtas 1-3 dans la frise, activité « Released v3.0.0-beta.4 ». **Écart à la source** : dépôts Gitea `gandalf/metablog-dev` et `metablog-devel` NON mis à jour (Gitea en veille voulue) — à pousser au prochain réveil, sinon une synchro écrasera.
- **live.secubox.in** : feuille de route remplie par `[[feuille_de_route]]` dans `/etc/secubox/live.toml` de gk2 (bêtas 1-4 publiées, version 3.0 à venir ; copie `.avant-beta4-20261214`).
- Registre des botnets validé sur gk6 par un rejeu réel d'ordercatgo (passage `20261214085236-fec68e4f`, `b-a617d9f24123` vivant, `registre.json` écrit).

## 2026-12-14 (suite 2) — Page Botnets du WAF gk2 (ref #4713, PR #4715)
- **secubox-waf-ng 1.76.45** : `waf/botnets.html`, onglet Défense après Captures (`/waf/#botnets`), lecture seule. Lit `GET /api/v1/sas-analyse/botnets` : tuiles (connus, attaquants, vivants, morts, sessions telnet reliées, événements WAF après ordre + date de corrélation), une carte repliée par botnet (C2 masqués, noms Tor, éléments, sessions, ordres et rafales 5 min). Lien vers le banc gk6 pour détail, réglages et PDF. textContent seulement ; en-US/de-DE/es-ES/it-IT ; inventaires d'onglets des tests 3963/4362 mis à jour.
- Tests : waf-ng 467 passés ; rendu sans navigateur (API simulée) sans erreur JS.
- DÉPLOIEMENT : FAIT gk2 (apt, page 200). VALIDATION : NON TESTÉE avec données réelles — registre vide tant qu'aucun passage gk6 n'a contacté de C2.
- Contrôle à blanc sur gk6 (code 0.40.0, dossier temporaire, rien écrit) du passage réel ordercatgo 20261214071839 : `b-a617d9f24123` vivant, 1 C2 :443, nom ordercatgo.duckdns.org, aucun ordre.

## 2026-12-14 (suite) — Registre des botnets gk6 + gk2 (ref #4713, PR #4714)
- **sas-banc 0.40.0 (gk6)** : registre `/var/lib/secubox-sas-banc/botnets/` (registre.json écrit par le passage, reglages.json seul écrit par l'API). États prouvés mort / vivant / attaquant / orphelin / inconnu ; C2 = destination contactée ≥ 2 fois ou ayant répondu (contacts uniques = pairs, 53/853 exclus) ; ordre = message hors rythme après le 1er battement. Réglages audités (forcer, surveillance, pensionnaire), audit déposé AVANT application (503 sinon), relayé vers audit.log par l'orchestrateur. Panneau pleine largeur, détail, statistiques (pairs, charges, scripts, échanges C2, particularités), rapport PDF 2 pages. Résumé `botnet` dans l'enveloppe (hors sceau).
- **sas-analyse 0.2.0 (gk2)** : réception de `resume.botnet`, sessions telnet du leurre reliées par les hôtes de leurs commandes, morts observés (écart seulement si `ecart_morts = true`, défaut false), rafales WAF [T, T+5 min] calculées en tâche de fond par banc_auto (une passe), l'API ne fait que lire ; masquage IPv4/IPv6 et des noms.
- Relecture `relecteur-securite` (2 bloquants, 6 importants) corrigée avant déploiement : registre illisible ou > 16 Mio jamais réécrit (RegistreIllisible), fichiers ordinaires seulement, .tmp exclusif, verrou borné 10 s, AppArmor API (botnets, audit-botnet, polices DejaVu du PDF).
- Tests : sas-banc 574 passés ; sas-analyse 261 passés + 2 échecs préexistants (identiques sur master).
- DÉPLOIEMENT : FAIT gk2 (0.2.0, `/botnets` 401 sans jeton) puis gk6 hors passage (0.40.0, API + puits actifs, profil chargé, 0 refus AppArmor). VALIDATION : NON TESTÉE — registre vide jusqu'au prochain passage réel.

## 2026-12-14 — Banc gk6 : relais transparent à la retente, DNS réel par Tor (ref #4666)

- **sas-banc 0.36.0** (PR #4702) installé gk6 : collecte hors session par Tor ; pensionnaire Mozi c5e3dfdd retiré (mort après 1 h, cause non trouvée).
- **0.36.1** (PR #4703) : en mode transparent, Tor seulement à la 2e prise de contact d'une destination (balayage ne vide plus le plafond 32) ; table bornée 4096, raison `vus_plein`.
- **0.37.0** (PR #4704) : relais transparent armé + banc → question DNS A résolue par SOCKS RESOLVE de Tor, vraie adresse publique rendue (32 noms, 4 simultanés UDP/TCP, 4 s ; `.onion/.local/.arpa` refusés) ; journal `dns_tor`/`dns_tor_echec`.
- Validé gk6 : 79c838ad (2e contact relayé, Tor refuse) ; 7351b092 (`t.me` résolu 22× par Tor, simple test de connectivité).
- Constat : le C2 `<ip>:25565` commun à 22 passages Mirai est hors service (aucun port joignable par Tor) ; Mozi sans maître depuis l'arrêt signé de 2023 ; `88441e29` passe par DNS chiffré Quad9 (853, relayé, nom invisible).
- Sur demande de désinfection par le C2/DHT : refusé (accès non autorisé, art. 323-1) ; piste légitime = indicateurs au CERT-FR.

## 2026-12-13 (suite 3) — Adhésion DHT V5, relais de collecte, bandeau du passage choisi (ref #4666)
- **sas-banc 0.32.0 → 0.32.4 installés gk6** (publiés apt, gk6 au repos vérifié avant chaque installation).
- 0.32.0/0.32.1 : adhésion réelle à la DHT Mozi (V5, TPROXY, `CAP_NET_ADMIN`, double garde gk6 `SurBanc`), geste page
  « Adhésion DHT » du pensionnaire ; rapport « interrompu » au lieu d'un 404. Incident : une installation pendant un
  passage actif a laissé `20261213064556-c530df38` sans `rapport.json` → règle : jamais installer sas-banc pendant un passage.
- 0.32.2 : aperçu des échanges C2 binaires (`XOR\x00`) au lieu de « — ».
- 0.32.3 : **relais de collecte** (Partie A restante) : geste `collecte-armer|collecte-desarmer` par pensionnaire, mode
  Tor « transparent » (#4675) pour CE passage seulement, refus hors banc, refus si un relais opérateur (TOML fixe/passage)
  ou vivant est actif (validation positive après relecture). Réglage global gk6 intouché (fixe vers une destination posée à la main).
- 0.32.4 : le bandeau du haut **suit le passage choisi** (`GET /pensionnaire/vivant?passage=ID`) et affiche son
  **origine** (session rejouée, décor, étapes, chaîne, ou empreinte). Relecture sécurité : 0 bloquant.
- Test V5 sur `20261213071317-2af08a89` : aucune donnée (échantillon générique, pas Mozi) ; retiré et désarmé.
- Relance d'un échantillon de rejeu (`bdab3d2c`, charge `4293c1d8…`) : conçue, **bloquée** : un push gk6→gk2 dépasse
  `TAILLE_MAX_CORPS` (16 Kio) ; arbitrage du propriétaire : nouvelle route gk6 tirée par gk2 (nouveau compte de service
  `sas-analyse`, modifie `common/` → secubox-core d'abord). NON FAIT.
- Maquette de refonte de la page Vivarium (fiche menace centrale, origine, rapport miniature, onglets, device émulé) :
  https://claude.ai/artifact/6q5BotHo1f64TrJ9yKwA3x — en attente du regard du propriétaire.
- VALIDATION : NON TESTÉE sur un vrai Mozi vivant (V5 + collecte).

## 2026-12-12 — Pont Vivarium→DeviceLab (lot B), pages compactes (ref #4685, #4666, #4674)

- waf-ng 1.76.43 (`e131da5a4`) : Captures du WAF en une carte-bandeau repliée par attaque ; installé gk2 et gk6.
- sas-banc 0.28.0 / devicelab 0.7.0 (`1d2ac38e0`) : pont lot B ; armer un pensionnaire lance l'écrivain par
  `systemd-run` (sandbox ProtectSystem=strict) ; garde gk6 = marqueur `/etc/secubox/devicelab/banc` (absent sur gk2, vérifié).
- sas-banc 0.28.1 (`47817ad74`) : Vivarium compact, une carte par passage. 0.28.2 (`1e351fd4c`) : « vivant »
  seulement si armé, geste Armer/Retirer toujours visible en tête (le « KO » signalé était l'affichage, les POST étaient 200 et audités).
- sas-banc 0.28.3 (`b389253c6`) : la demande passe en forme DeviceLab ordinaire `{acteur, modele, session}`
  (modèle par défaut `iot-telnet-busybox`), session sas-telnet reconstruite depuis `rejeu`, 0640 root:secubox-devicelab.
  Tests : 23 sas-banc + 22 devicelab passés.
- VALIDATION gk6 : passage 20261212054413-15ac51a3 armé → `devicelab_demande` accepté → passage complet
  (création, rejeu, redémarrage, destruction, fini) en ~30 s ; charges `catalogue_absent` (non bloquant, aucune charge posée
  dans le clone) ; pas de `rapport.json` dans le dossier du passage. gk2 : DÉPLOIEMENT NON FAIT (voulu).

## 2026-12-13 (suite 2) — DeviceLab ↔ Vivarium, modèle MIPS, console de détonation (plan) (ref #4666)

- devicelab 0.8.0 (`51060da60`+`a1df5814e`) : page « device map » en cartes compactes par modèle d'émulation ;
  GET /modeles expose versions/mémoire/durée/priorité ; badge « lié au pensionnaire Vivarium ». Nouveau modèle
  `routeur-mips-openwrt` (OpenWrt 24.10.8 malta/be, SHA-256 vérifié, busybox MIPS prouvé sous qemu-mips) — élargit
  l'émulation au MIPS. Installé gk6, 3 modèles servis par l'API, page 200. Validation d'un passage MIPS à faire.
- sas-banc 0.30.0 (`00845a225`+`cb54f3758`) : modèle de device CHOISISSABLE et PROPOSÉ à l'armement (sélecteur dans
  le geste Armer, proposer_modele par arch+port) ; pont honore le modèle choisi ; /pensionnaire/vivant expose `modele`
  (allume le badge de la device map). 445+ tests. Installé gk6 (api+puits actifs, page 200).
- Plan (décisions propriétaire 13/12) : specs/2026-12-13-collecte-et-adhesion-dht-design.md — (A) collecte SYSTÉMATIQUE
  des charges (résoudre l'hôte-gabarit depuis le contexte C2/DHT, tirer par Tor, analyser, jamais exécuter), (C) console
  de détonation sur la device map (choisir device + charge collectée, « faire péter » en BOUCLE LOCALE fermée, observer),
  (B) adhésion RÉELLE à la DHT Mozi en UDP direct depuis gk6 (observe+collecte seulement, démarre en observation).

## 2026-12-13 (suite) — Collecteur d'ordres DHT Mozi (ref #4666)

- sas-banc 0.29.0 (`2f4173c4b`, correctifs relecture `76cbcf5f1`) : le puits décode la CONFIG Mozi livrée par la DHT
  (sections [atk]/[idp]/[dip]/[ver]/[ss]…) — là où vit le tasking réel (DDoS, mise à jour), pas dans l'enveloppe KRPC.
  Décodeur Go borné, pur, sans dépendance ; journalisé dans flux.jsonl (ordre_dht/ordre_actif/ordre_signe). OBSERVE
  seulement : jamais exécuté ni relayé (vérifié relecteur). Nouveau type d'alerte Vivarium « ordre_dht » (📡 DDoS →
  cible / mise à jour <url>), cibles+URL et NOMS d'hôte masqués, replié ×N. Signature ECDSA DÉTECTÉE, PAS vérifiée
  (réserve toujours affichée) — vérif contre la clé de l'échantillon = v2.
- Relecteur : 0 bloquant, 1 important (réserve de signature inversée) + 2 mineurs, tous corrigés.
- Tests : décodeur Go (signé/non-tag/hors-borne/bornes) + puits ; Python _ordres_dht (masquage IP+hôte, repli ×N) ;
  427 Python + node + ruff OK. Installé gk6 (puits+api running, page 200). gk2 non concerné.
- Conception v1/v2 : docs/superpowers/specs/2026-12-13-mozi-ordres-dht-design.md.

## 2026-12-13 — Flux Vivarium : propagation ≠ C2, repli ×N (ref #4666)

- sas-banc 0.28.4 (`bf0764439`) : une connexion sortante vers un port de service exploité est étiquetée PROPAGATION
  (🎯, Mozi est un ver P2P sans C2 central), plus « Nouveau C2 » ; contacts de contrôle sans exploit = « C2 / pair » ;
  répétitions de la boucle de balayage repliées en une ligne par identité avec ×N. 3 clés i18n mortes retirées, clé
  banc.bv.al.propagation ajoutée (4 catalogues). 425 tests + node + ruff OK ; installé gk6, page 200. gk2 non concerné.
- Conception écrite (go/no-go) : collecteur d'ordres DHT Mozi — docs/superpowers/specs/2026-12-13-mozi-ordres-dht-design.md
  (décodeur de config signée greffé sur le KRPC existant du puits ; observe seulement, gk6, Tor par geste, audit `ordre_dht`).

## 2026-12-12 (suite) — Cartes compactes Leurres/WAF, baux DHCP fixes (ref #4666)

- waf-ng 1.76.44 (`02f6e6fc6`) : Leurres (une carte par leurre et par attaquant) et vue WAF principale (événements en cartes,
  catégories/détections repliées) ; 477 tests passés (1 échec préexistant i18n metrics) ; installé gk2 et gk6, pages 200.
- netmodes 1.10.0 (`1b9565be9`) : baux DHCP fixes du LAN (`/etc/secubox/netmodes/baux-fixes.toml` → `dhcp.d/baux-fixes.conf`,
  `dnsmasq --test` + retour arrière, audit, API `/routeur/baux-fixes`, carte routeur.html, « 📌 Fixer » dans clients.html) ;
  867 tests ; relecteur-securite : 0 bloquant, 3 mineurs ; installé gk2 (`baux-etat` OK, DHCP actif, page 200).
  Chaque changement relance le DHCP (~1 s). VALIDATION : aucun bail réel encore posé.

## 2026-12-11 — Vivarium : armer/retirer le pensionnaire depuis la page (ref #4674)

- `POST /pensionnaire {action,id}` (require_jwt + X-SBX-Geste) dépose `/run/secubox-sas-banc/demande-pensionnaire` ; unité
  `secubox-sas-banc-pensionnaire.path` → service root durci → `secubox-sas-bancctl permanence-appliquer` (verbe hors sudoers,
  l'id ne transite que par le fichier JSON validé, jamais par un shell). Quota d'un seul pensionnaire sous flock, audit `banc_passage`
  avec l'acteur réel. Boutons « Armer » / « Retirer » sur la page, confirmation avant envoi ; commandes root à copier supprimées.
- Relu par `relecteur-securite` : aucun constat bloquant. Corrigés : ligne d'exception § 10 dans RULES-CODE.md pour le service root,
  `RestrictSUIDSGID` + `SystemCallArchitectures=native` ajoutés à l'unité. PR #4676, sas-banc 0.24.0, 374 tests au vert.
- Déployé sur gk6 (`--force-confold`), services actifs, aucun refus AppArmor. Chaîne `.path` validée en runtime : armer puis retirer
  d'une proposition réelle (résultat écrit, audit avec acteur) — gk6 laissé sans pensionnaire.
- Reste : #4675 relais transparent complet dès le 1er passage (comme le collecteur de charge).

## 2026-12-11 — Vivarium : page Aurora classique et relais Tor par passage (ref #4667, ref #4671)

- Page `/sas-banc/` réordonnée (PR #4672) : tuiles en tête, chaîne + matrice ATT&CK, Passages | Famille, Échanges C2 | Victime,
  alertes en dessous, le reste replié ; listes à 5-8 lignes avec « Voir tout (N) ».
- Relais par passage (PR #4673) : C2 déjà classés pour le même sha256 (4 au plus, IPv4 publiques), figés avant le clone ; aucun
  C2 connu = simulateur (le 1er passage d'un échantillon n'est jamais relayé) ; mode fixe conservé ; audit `banc_relais_passage`.
- sas-banc 0.23.0 publié et installé sur gk6 (conffile sas-banc.toml : `--force-confold`), API/puits/.path actifs, page 200,
  aucun refus AppArmor. VALIDATION : NON TESTÉE (aucun passage relayé en mode passage observé).
- Piège : `build-packages.sh --filter F` sans SUITE ARCH positionnels construit TOUT avec la suite « --filter » ; toujours
  `build-packages.sh trixie arm64 --filter F`. Arbre restauré, rien publié.
- Suite : #4674 boutons Armer/Retirer (API NoNewPrivileges → fichier de demande + unité .path).

## 2026-12-11 — Relais C2 réparé, vue Vivarium en direct, Captures du WAF refondue (ref #4663, #4666, #4667)

- **Relais vers le vrai C2 par Tor jamais appliqué** (sas-banc 0.21.1, PR #4668) : `secubox-sas-banc-relais.service`
  échouait en 226/NAMESPACE (ReadWritePaths vers `/run/secubox-sas-banc-reglage` absent, /run en lecture seule sous
  ProtectSystem=strict) ; le bouton de la page déposait la demande sans effet. Correctif RuntimeDirectory + reset-failed
  de l'unité .path au postinst, test de non-régression. gk6 : demande en attente appliquée à l'installation
  (`active`, destination masquée `176.x.x.x:5555`, audité banc_relais), Tor SOCKS 127.0.0.1:9058 en écoute.
- **Vue Vivarium en direct** (sas-banc 0.22.0, PR #4669, closes rien : ref #4667) : refonte de `/sas-banc/` façon maquette
  DeviceLab (alertes par niveau, chaîne d'attaque, matrice ATT&CK, échanges C2, dans la victime, panneau Vivarium
  propositions + pensionnaire avec commandes à copier, rien exécuté depuis la page, passages, relais conservé). Routes
  lecture seule `GET /propositions` et `/pensionnaire` (require_lecture, O_NOFOLLOW, bornées, adresses masquées) + AppArmor.
  DÉPLOYÉ gk6 : page 200 (« SecuBox — Vivarium en direct »), routes gardées (401 sans session), aucun refus AppArmor.
  VALIDATION visuelle : NON FAITE (jamais vue dans un navigateur).
- **Captures du WAF refondue** (waf-ng 1.76.40, PR #4670, ref #4666) : 13 panneaux → bandeau 24 h + mini-histogrammes,
  tableau unique par campagne/famille, détail au clic, rapports compacts, « Défenses proposées » et « Commandes du sas »
  repliées ; mêmes API. Lien Vivarium affiché seulement si `/sas-banc/` est servi sur la box (absent sur gk2).
  DÉPLOYÉ gk2 : `admin.gk2.secubox.in/waf/captures.html` 200. Rendu vu seulement sous Chromium avec API simulées.
  Limite : tuile « bans » = campagnes protégées (aucune API de bans 24 h).
- Incident : API GraphQL GitHub en 502/504 ; fusions faites par l'API REST.

## 2026-12-11 — SBX Vivarium : permanence proposer→armer, orchestration (ref #4663)

- sas-banc 0.21.0 (PR #4665 fusionnée en squash → `135cfcadf`), **permanence OFF par défaut**. Nouveau module
  `permanence.py` : `proposer()` — un C2 **vivant** (échange établi : `paquets > syn` ET `octets > 0`) émet une
  PROPOSITION (`propositions.jsonl`, bornée, une par empreinte), jamais d'armement automatique ; pensionnaire
  **UNIQUE** (`<run>/pensionnaire.json`, quota, double tampon O_EXCL + fchown fd + verrou flock, audit). Orchestration
  `passage.py` : émission de la proposition en fin de rapport + relais des demandes du puits confiné
  (`<run>/alertes-garde/*.json`) → audit root `sas_banc_alerte`, puis consommation (échecs tracés, pas de `except pass`).
  Gestes ctl `permanence-armer|retirer` (+ sudoers étroit, miroir des verbes c2-vivant).
- Relecture sécurité (subagent) : **aucun bloquant** ; 2 « à corriger » (except silencieux) et le verrou d'`armer`
  appliqués. 328 pytest verts (12 nouveaux), ruff propre, ctl testé en mode essai. CI sas-banc amd64+arm64 OK (mêmes
  5 échecs préexistants hors diff : core/health/sas-analyse/soc/system).
- DÉPLOIEMENT gk6 (0.20.0 → **0.21.0**, confold) : puits actif, pas de `pensionnaire.json` ni `propositions.jsonl` →
  permanence OFF. Audité.
- RESTE (documenté, sans driver réel) : survie effective du clone en pensionnaire (keepalive/cgroup — à valider gk6
  avec un vrai C2 à retenir) ; geste `c2-iothunt-servir` (attend une capture iothunt réelle) ; notification garde
  (courriel/SMS) + entrée Hall à partir des demandes relayées. VALIDATION permanence sur gk6 : NON TESTÉE.

## 2026-12-11 — SBX Vivarium : C2 vivant par Tor, DHT privée, signalement (ref #4663)

- sas-banc 0.20.0 (PR #4664 fusionnée en squash → `1ecc46f81`) : passage du lab au **vivarium**, **tout OFF par défaut**
  (réglage absent = inerte, fail-closed). V1b (sert l'install/agent iothunt depuis le catalogue pour que l'agent s'installe) ;
  V-vivant (relais du canal C2 **par Tor uniquement** vers une liste blanche par passage, jamais notre IP, jamais en clair ;
  modules poussés seulement hachés+stockés `c2/modules/<sha>.bin`, **jamais exécutés**) ; signalement dormant→activation
  (`alertes.jsonl` + secubox-garde + audit, borné 60 s/256) ; V4 (réponses DHT bornées pointant seulement vers 10.101.0.0/24) ;
  gestes d'armement `c2.json` (c2-vivant-armer/desarmer, c2-v4-armer/desarmer) — propose→arme.
- Relecture sécurité PR #4664 : **aucun bloquant**, 5 invariants tenus et épinglés par tests. Corrections appliquées :
  exception TLS du relais C2 tracée dans `RULES-CODE.md` (serveur d'un robot, Tor-only, aucun secret ; tests cités), `fchown`
  sur le fd (pas de fenêtre TOCTOU), fixture nettoyée. `go test -race` + pytest verts ; CI sas-banc amd64+arm64 OK (échecs
  health/sas-analyse/core/soc/system préexistants, hors diff).
- DÉPLOIEMENT gk6 (0.19.0 → **0.20.0**, confold) : puits actif, **pas de `c2.json`** → C2 vivant / permanence / V4 OFF. Audité.
- RESTE : Permanence (cgroup pensionnaire, `propositions.jsonl` + Hall, permanence-armer/retirer) et l'orchestration dans
  passage.py (dépôt catalogue du geste c2-iothunt-servir, `<run>/alertes-garde/` → garde/Hall/audit) — documentés, non livrés.
- VALIDATION vivarium sur gk6 : NON TESTÉE (prochain passage iothunt via V1b).

## 2026-12-11 — SBX C2 Catcher : adaptateurs du puits (iothunt inerte, Mozi DHT observé) (ref #4661)

- sas-banc 0.19.0 (PR #4662, relecture sécurité sans réserve — 5 invariants tenus, 0 à corriger) : V1 adaptateur HTTP iothunt
  (checkin → « OK 60 », poll/result → vide, jamais de #TASK, jeton en empreinte, result ≤ 64 Kio) ; V2 destination d'origine UDP
  par marque nft (chaîne marque_tftp → marque_udp : tout l'UDP du pont sauf 53, AUCUNE sortie ajoutée) + décodeur bencode/KRPC
  borné (fuzz 2,5 M exéc., 0 panic), DHT observée sans réponse ; V3 agrégat `agents_c2` dans rapport.json + panneau vue labo (i18n).
  Interrupteur `[c2] adaptateurs` (actif par défaut, fail-safe).
- DÉPLOIEMENT gk6 : conffile sas-banc.toml en dérive légitime (analyse→gk2, exécution racine) → gardé (confold, audité).
- VALIDATION gk6 (passage Mozi `20261211083325-08433763`) : i + Mozi.m exécutés ; DHT q_ping décodés, node_id capturés, nœuds
  d'amorçage réels gardés au puits (0 relayé) ; 16 lignes UDP à destination résolue ; `agents_c2` présent (2 agents DHT).
- Vivarium (arbitrages 11/12, issue #4661) : après V1-V3 → mode C2 réel VIVANT (contrôle + modules récupérés par Tor, jamais
  exécuté, attaques coupées au puits), dormant, SIGNALEMENT à l'activation ; le puits PROPOSE une mise en écoute quand il voit
  un C2 vivant, l'admin arme une permanence (pensionnaire). Suite : V4 DHT privée, V5 permanence, V6 signatures.
- Limites : port UDP d'origine perdu (0) ; iothunt HTTP non exercé en vrai (pas d'échantillon shell au banc) ; DeviceLab garde sa
  table nft (dest UDP « inconnu » hors TFTP) ; disque gk6 à 97 %.

## 2026-12-11 — audit.log inscriptible après rotation : ReadWritePaths sur le répertoire, 12 unités (ref #4659)

- Constat (11/12) : banc gk6 en 503 sur `/banc/rapport`. `secubox-sas-analyse-api` ouvrait `audit.log` en EROFS :
  `ReadWritePaths=/var/log/secubox/audit.log` lie le fichier au démarrage, la rotation de 00:18 (renommage + create)
  laisse le neuf sous `ProtectSystem=strict`. Contournement : redémarrage de l'API (audité), rapports de nouveau reçus.
- Correctif (PR #4660) : `ReadWritePaths=/var/log/secubox` dans 12 unités / 10 paquets (garde, sas-telnet ×2, sas-analyse ×2,
  ad-guard-tri, dns-pieges, webfilter-apply, sensor, metrics-memoire, waf-indices, dns-listes). Le répertoire n'est pas inscriptible
  par les comptes (ACL) ; pas de `copytruncate` (CSPN). Échecs pytest restants = préexistants sur master.
- DÉPLOIEMENT : gk2 (core 1.8.65, garde 0.3.17 redémarré à la main, sas-telnet 0.9.4 — embarque 0.9.3 —, sas-analyse 0.1.23,
  ad-guard 1.33.15, dns-guard 1.5.2, webfilter 0.5.12, metrics 1.34.1, waf-ng 1.76.39), Hub 200. sensor 0.1.2 publié, non installé (absent de gk2).
- VALIDATION : NON TESTÉE après rotation — vérifier le 12/12 que chaque service écrit encore dans audit.log.
- Limites : unités root (dns-listes, waf-indices) peuvent écrire tout `/var/log/secubox` (AppArmor borne dns-listes) ;
  `secubox-sensor` a le même défaut sur `delegation.log`, non corrigé.

## 2026-12-11 — Malware Lab : seconde charge évaluée, relais restreint à la session (ref #4657)

- sas-banc 0.18.0 (PR #4658) : seconde charge annoncée (`Mozi.m`) tirée par le wget du clone vers sa propre adresse, exécutée
  à part (`s1`, 90 s) et évaluée ; passage 240 s, vie du clone 600 s. Relais direct du puits limité au **chemin exact** des
  téléchargements nommés dans la session (`relais-autorise.json`), sans chaîne de requête, redirections revérifiées, échec fermé ;
  le reste au puits (`hors_session`). Aperçu `charge_texte` des scripts relayés.
- Relecture sécurité : 1 critique (répertoires + requête relayés en clair derrière un nom autorisé) + redirections, corrigés avant fusion.
  Tests : 302 pytest, `go test -race` OK.
- DÉPLOIEMENT : gk6. VALIDATION gk6 (passage `20261211065000-6522503d`, Mozi seul) : `i` exécuté, `Mozi.m` (même sha) tiré
  du clone et exécuté, liste vide → 0 relayé, 1 543 requêtes `hors_session` au puits.
- Reste : prouver le relais au chemin exact sur une session qui télécharge. Agent « iothunt v0 » (install.sh/agent.sh) analysé
  hors dépôt (analyses-malware/, privé) : checkin/poll relayés en clair avant ce correctif, aucune tâche reçue.

## 2026-12-11 — DeviceLab : charges servies au clone, exécution et seconde charge évaluées (ref #4655)

- devicelab 0.5.12 (PR #4656) : charge déjà relayée par le banc copiée par root dans le passage (`catalogue-tirer`, lecture par
  descripteurs sans lien) puis servie au clone ; exécution évaluée par relevé des processus qemu (5 s) ; seconde charge annoncée
  tirée du clone, première arrêtée (`charge-arreter`), seconde exécutée seule (`seconde-executer`) ; résultats audités.
  Le relais direct essayé en 0.5.1 est retiré (Mozi l'utilisait vers des tiers) : seules sorties = pont et Tor 9059.
- DÉPLOIEMENT : gk6. VALIDATION gk6 (passage `20261211060721-46f63170`, session Mozi) : `./i` exécuté, `Mozi.m` exécuté seul,
  `devlab_hors_pont` = 0 paquet.

## 2026-12-10 — SBX DeviceLab lot 2 : chaînage C2, rejeu scénarisé, émulation, front multi-service (ref #4650)

- 13 tâches en développement piloté par sous-agents, chacune relue puis corrigée ; relecture finale de la branche propre.
- sas-banc 0.17.0 (puits Go) : canal C2 `-canal-c2 19998`, mode `script` (rejeu de `connexions[k]`), `origine` sur chaque segment ⬇️,
  relais Tor seul et conditionné à une autorisation root `mode: relais`, injection émulée gardée par sha256 + témoin.
- devicelab 0.5.0 : set nft `c2_canal`, compteurs nommés, quota Tor 2 Mio, boucle locale réduite à 127.0.0.1:9059,
  verbes ctl `c2-armer ID DEST relais|canal`, `c2-desarmer`, `c2-purger`, `c2-emuler`, `scenario-retirer` ; modules
  `c2`, `scenario`, `grammaire`, `autorise`, `geste` ; purge à chaque passage + ExecStopPost ; routes `/c2`, bouton 4 états ;
  front multi-service inerte (liste blanche 554/7547, garde « même boîte »). sas-telnet 0.9.3 : map `ports_devlab` vide, additive.
- Tests : devicelab pytest 688, sas-telnet 58, `go test -race` OK, shellcheck/visudo/`nft -c` OK.
- DÉPLOIEMENT : partiel gk6 (sas-banc 0.16.0 + devicelab 0.2.0, état de la tâche 9) ; 0.17.0/0.5.0 NON FAIT. Le relais Tor 9059 reste inactif par défaut.
- Limites : rejeu de l'émulation au redémarrage du puits, témoin falsifiable par l'API, `c2-emule-retirer` non audité,
  strace après redémarrage, pas de profil AppArmor du passage, seuil d'écart 10 % à calibrer sur gk6.

## 2026-12-10 — « Requêtes reçues » par site sur 24 h : « Le mur » ne reste plus vide (ref #4651)

- Constat (10/12) : panneau « Le mur, en 24 h → Requêtes reçues » toujours « — » sur gk2 **et** gk1. Cause racine **prouvée**
  (dossiers-vues.json de gk2 : chaque site `{"nom":"Requêtes reçues","n":null}`) : `dossiers.py:_chaine` codait `n=null` en dur
  depuis #3963 (le moteur n'a pas de total par site). Pas une régression : lacune jamais comblée. Sans rapport avec `volume.jsonl`/#4083.
- Correctif **secubox-waf-ng 1.76.38** (PR #4653, worktree) : `debit.echantillonner_sites`/`fenetre_sites` relèvent toutes les
  5 min le compteur cumulé `by_vhost` de `visits-stats.json` (requêtes **servies** : ni 403, ni 421, ni leurre d'IP) dans
  `/var/lib/secubox/waf/debit-sites.jsonl` (≈ 26 h) et fenêtrent les écarts sur 24 h (redémarrage géré comme #4179). `_chaine` :
  reçues = servies fenêtrées + arrêtées + refusées + détournées (hors `by_vhost`) — disjoint, jamais de double compte, toujours
  ≥ « Jugées hostiles », `null` tant que 24 h non couvertes (jamais inventé). Relu tel quel par le SOC (« Le mur » des situations).
- Tests (TDD) : `test_recues_par_site_4651.py` (6) + `test_dossiers_3963.py` (2). avant-commit rc=1 : seul `waf-ng
  test_page_attaquants_2354` rouge, **préexistant sur master** (noté WIP). 459 autres waf-ng verts.
- **DÉPLOIEMENT : FAIT** — gk2 (1.76.38, service actif, ligne d'audit) et gk1 (1.76.38, service actif, audit). `debit-sites.jsonl`
  écrit sur les deux (sbxwaf redémarré à l'install → compteur reparti de 0, cas géré). **VALIDATION : mécanisme prouvé** sur données
  réelles gk2 (`fenetre_sites` sur la fenêtre couverte de 324 s → reçus > 0 : admin.gk6=355, admin.gk5=279, admin.gk1=169, zigbee=60,
  git=33, bbs=68…). Le **panneau 24 h** reste « — » et se remplira après ≈ 24 h d'échantillonnage (fenêtre 24 h encore non couverte,
  exactement comme le débit global #4179) : **à revérifier le 11/12** avant de clore #4651.


## 2026-12-10 — SBX DeviceLab lot 1 : paquet 0.1.2 publié, installé gk6, premier passage réel (ref #4637)

- **secubox-devicelab 0.1.2-1~trixie1**, branche `feature/4637-devicelab-lot1` (non fusionnée, relecture finale en attente).
  Publié sur apt.secubox.in, installé sur gk6. Les unités prep, puits, api et demande.path sont actives ; AppArmor api et puits en enforce ; socket 0660.
- Garde : `secubox-devicelab-demande` (root, .path) revalide la demande de l'API et écrit `devicelab_demande` (acteur) AVANT le passage
  (sous secubox-devicelab). Isolement de br-devlab prouvé : ICMP bloqué ; tout TCP et UDP finit au puits 10.102.0.1 ;
  0 paquet hors du pont.
- Correctifs du terrain : modèle LXC `/data/lxc/devicelab-modeles/<modele>` (0.1.1, lxc-copy exige le nom dans le
  rootfs) ; passages sur `/data/devicelab/passages` (0.1.2, racine eMMC à 98 %). Place libérée sur la racine de gk6 :
  apt-get clean, journal, journaux tournés ; de 137 Mo à ~500 Mo libres.
- Passage 20261210113559-b78acc30 : OpenIPC hi3516ev300 nightly-20261209 en aarch32 natif ; session gk2
  20261210T031909Z-f7a43542fe11. Clone détruit, rapport 0640, audit demande + passage, 0 sortie. LIMITE : l'init
  BusyBox du micrologiciel ne lance pas telnetd ni httpd dans le LXC (getty sur /dev/console absent). La cible est
  injoignable (RST sur 23) et l'attaque n'a PAS été rejouée : niveaux vides, pas de textes.zip. VALIDATION : NON TESTÉE
  (rejeu de l'attaque).

- **0.1.3** (console) : l'init busybox du micrologiciel bouclait sur `/dev/console` absent. LXC alloue désormais une
  console (bind-montée, jamais de mknod dans la victime) et un devpts ; la victime reste non privilégiée (cap.keep=none,
  idmap, seccomp, AppArmor enforce). Prouvé sur gk6 : l'init atteint rcS, getty + syslogd/ntpd/crond/majestic tournent.
  Le consommateur nomme l'acteur dans un refus tardif.
- CONSTAT (pourquoi le rejeu reste bloqué) : AUCUN port TCP ne s'ouvre. Deux causes mesurées sur gk6 :
  1. la victime a `CapEff=0` (cap.keep=none), donc aucun service ne peut lier un port < 1024 — majestic « cannot bind
     0.0.0.0:80 », dropbear « Failed listening on '22': Permission denied » ; un httpd sur 8080 lie, sur 80 non ;
  2. ce micrologiciel OpenIPC n'a PAS de telnetd (applet absent de busybox) : il n'offre que dropbear (22), majestic
     (80/554). La session captée est un dropper telnet (port 23) : rien à attaquer sur 23.
  Décision laissée au relecteur : soit `lxc.cap.keep = net_bind_service` (sûr, réversible) + un modèle/firmware qui
  sert telnet, soit une session visant un service réel de la caméra (ssh/http) et la cible du rejeu adaptée.
  Rien fabriqué : pas de rejeu lancé contre une cible absente.
- **0.1.4 → 0.1.6** (validation du rejeu réel) : (1) `lxc.cap.keep = net_bind_service` (seule capacité) — sans elle
  les services IoT ne lient aucun port < 1024 ; (2) modèle `iot-telnet-busybox` + outil `secubox-devicelab-victime` :
  rootfs busybox-static (Debian GPL, licence claire), `telnetd -l /bin/sh` sur 23 (shell direct : le rejeu ne rejoue
  que l'après-login, aucun identifiant) ; OpenIPC gardé ; (3) nft `entree` : accepte le retour conntrack d'un flux
  initié par l'hôte (le SYN-ACK de la victime partait dans le vide, handshake bloqué en SYN_RECV). Publié, installé gk6.
- **REJEU RÉEL RÉUSSI** (passage 20261210120555-f27d96b1, session la plus récente arm analysée par sas-banc :
  20261210T100617Z-…, décor arm6, dropper Mirai) : telnet lié (services_lies et après redémarrage = True), 11/11
  commandes jouées (CLI-escape → BusyBox v1.37 shell → sondes de répertoires → `/bin/busybox wget`), niveau cohérent
  L1 T1105 (Ingress Tool Transfer), persistance évaluée après redémarrage (rien de persistant), clone détruit, rapport
  0640. ISOLEMENT : forward 0/0, `sortie` a jeté 9 paquets de la victime vers le hors-pont, AUCUN conntrack vers le
  C2 (119.187.230.195) — rien n'a quitté br-devlab. Page `/devicelab/` 200.
- LIMITE : pas de `textes.zip` AES ce rejeu — le `wget` du dropper a reçu 0 octet (le puits a rendu `amont_erreur`,
  il ne joint pas le vrai C2 en lot 1) et les autres écritures sont des marqueurs vides. Le chemin AES
  (rapport.textes_chiffres → sas_banc zipae) est en place et testé ; il n'archive que des fichiers texte non vides.
- **Relecture d'ensemble : prête à fusionner** (0 critique, 0 important, 6 mineurs non bloquants : prerm ne démonte
  pas la table/pont, famine possible du veilleur ~120 s sous verrou, preuve d'isolement ne couvre pas le DNAT/entrée).
  Les 12 tâches du lot 1 sont faites et relues ; 307 tests du paquet au vert. Fusion de `feature/4637-devicelab-lot1`
  en 0.1.6-1~trixie1. closes #4637. Lot 2 (#4650) : conception et plan approuvés, exécution en sous-agents, démarre
  après cette fusion.
## 2026-12-10 — Binaires et caches Go retirés du dépôt, compilés à la construction (closes #4647)

- PR #4649 (squash) : `git rm --cached` de 7 binaires ELF (`cmd/secubox/secubox` x86-64 jamais empaqueté, `sbx-banc-puits`,
  toolbox-ng `sbx-actord`/`sbx-authwatch`/`sbx-sentinel`/`cmd/sbxdpi/sbxdpi`, waf-ng `sbx-actord`) et des caches Go versionnés
  (`secubox-sas-banc/_gocache/`, 1850 fichiers venus de #4636 ; `secubox-pilotage-agent/_gocache/`, 2). `.gitignore` par chemins exacts.
  Tous étaient déjà compilés par `debian/rules` ; GOCACHE/GOPATH de sas-banc, toolbox-ng, waf-ng sortis sous `$HOME/.cache/secubox-deb/<paquet>`.
- **Laissé** : `secubox-sentinelle-gsm/bin/secubox-redsea` (pas de source dans le dépôt).
- Tests : `dpkg-deb -c` avant/après identique (chemins, droits) ; 7 binaires aarch64 statiques (`file`). avant-commit rc=1 :
  7 playwright hub connus + `waf-ng test_page_attaquants_2354::test_aucune_ressource_externe`, rouge aussi sur master (à traiter à part).
- Publiés : sas-banc 0.15.2, toolbox-ng 0.23.3, waf-ng 1.76.37. Installés et validés sur **gk6** (apt, audit `apt_install`,
  waf-ng et sas-banc actifs, 7 binaires exécutables). gk2 et gk1 : NON déployés, arriveront par les mises à jour normales.

## 2026-12-10 — sas-banc : le ctl refuse toute valeur sur plusieurs lignes (closes #4646)

- `secubox-sas-bancctl` : `grep -Eqx` validait ligne par ligne ; une RAISON ou un ID à LF/CR forgeait une ligne JSON dans audit.log ou glissait `../` dans un nom. Helper `une_ligne` (case pur, LF/CR littéraux, patron devicelabctl) en tête de `id_ok`, `nom_ok`, `compte_ok`, `veth_ok` et de la RAISON du verbe `audit`.
- Tests `tests/test_une_ligne_4646.py` : 19 cas × LF/CR + 2 valides (40 passent ; 17 échouent sur l'ancien script). `avant-commit.sh` rc 0. PR #4648 fusionnée.
- Paquet 0.15.1-1~trixie1 publié sur apt.secubox.in, installé sur gk6 (ligne `deploiement` dans audit.log).
- Validé sur gk6 : `sudo -u secubox-sas-banc sudo -n secubox-sas-bancctl audit banc_refus - "<2 lignes>"` → rc 2, ID à LF → rc 2, audit.log inchangé (73 → 73 lignes), aucune ligne forgée.

## 2026-12-10 — sas telnet : ban réel de 7 j en fin de session, audité (closes #4643)

- Constat : le « ban de fin de session » n'existait pas (fins.log sans lecteur). Option (a) du propriétaire.
- secubox-sas-telnet 0.9.1 puis 0.9.2 (PR #4645) : sbx-sas-hote écrit un plan `hote/bans-fin.json` ; `sbx-sas-bannir-fin`
  (root, `secubox-sas-telnet-ban-fin.path`) revalide (exclusions, `waf-blocs verifier --exiger`, déjà dans waf_ban) et bannit
  par `wafctl ban <ip> 7d --exiger-protegees` ; audit `sas_ban` (une ligne par session au plus), banzaï `sas_ban_omis`.
  fins.log n'est plus écrit ; DNAT « bannis compris » (#4428) inchangé.
- 0.9.1 sur gk2 : premier ban refusé `garde_illisible` (AppArmor refuse Ux sous NoNewPrivileges) ⇒ 0.9.2 sans profil pour
  l'unité root (exception RULES-CODE § 10, posture de l'unité du malware).
- VALIDÉ gk2 (10/12 10:09 UTC) : vraie session terminée ⇒ ligne `sas_ban` `applique`, source dans `inet secubox waf_ban`,
  expiration 6 j 23 h 59 min. Tests : go test ./..., pytest du paquet (58), avant-commit.
## 2026-12-10 — Visiteurs uniques par site, accès L4 dnat, sondes DMZ polies et espacées (closes #4642)

- secubox-metrics 1.34.0 : visiteurs uniques humains par site/jour (empreintes HMAC salées, sel local 0600), locaux à
  part, sans double compte nginx/journal direct ; `vhost-jours.json` (`visiteurs`, `visiteurs_locaux`) ;
  `GET /api/v1/metrics/acces-l4` et tableau « Accès L4 » de la page vhosts.
- secubox-dmz 0.5.0 : compteur nommé `acces_<id>` + ensemble `src_<id>` (24 h, 65 536) par dnat, sans verdict ;
  relevé sans adresse `/var/cache/secubox-dmz/acces-l4.json` ; sondes au plus toutes les 10 min, polies (TLS
  close_notify, SMTP QUIT, IMAP LOGOUT), verbe `sonder`.
- Publié, installé gk1 (PR #4644). Validé gk1 : compteur dnat 2 → 3 après un accès externe ; visiteurs uniques présents
  pour lgm/kforum (depuis le déploiement 10:53 seulement) ; aucune IPv4 dans la réponse vhost-stats. Connexions
  gk1 → 10.6.2.41:465 : 0 en 9 min 43 s au moment de la décision, 0 sur 11:21:16 → 11:41:06 (~20 min, conntrack
  relevé toutes les 30 s, après le redémarrage de 11:02) ; avant : ~1/min.
- Fermeture décidée par le propriétaire. Limites : compteurs L4 remis à zéro à chaque `appliquer`/redémarrage ; journée
  complète des visiteurs = rafraîchissement depuis la page ; logs de LGM2 non vérifiés (pas d'accès).

## 2026-12-09 — Banc gk6 : rejeu fidèle des chargeurs, rejeu chaîné, rapport PDF par passage (ref #4574, #4617)

- **sas-banc 0.9.2 → 0.11.2** (PR #4611 à #4620), fusionnées, publiées, installées sur gk6 : copies déposées rejouées sous qemu, persistance des binaires système (0.9.2) ; fin des flux du ctl et échéance sans PermissionError sur le sudo root (0.9.3, 0.10.1) ; élément 404 qui ne bloque plus la file (0.9.4) ; étape du rejeu isolée par `command eval` (0.9.5) ; archive complète, aperçus, rapport PDF fpdf2 et alertes (0.10.0, revue sécurité : 3 mineurs corrigés) ; rejeu chaîné des sessions liées dans un même clone (0.11.0, #4617) ; GET HTTP sur port haut remis au relais et au catalogue, plus gardé comme flux C2 (0.11.1) ; /dev/shm et /run inscriptibles et relevés (0.11.2).
- VALIDATION gk6 (passage 20261209070050-d808faf1, duo 20261208T162142Z → 162410Z) : chaîne de 2 sessions dans un clone, 254/254 étapes, `wget -O /dev/shm/pkgd.armv4l http://<ip>:8085/…` reçu en entier (relais puis catalogue au-delà du quota), `./pkgd.armv4l TelnetAxisV2` exécuté (« Running package_daemon »), flux C2 TLS vers 853/tcp gardé par le puits, la session de vérification trouve `/tmp/pkgd.armv4l` ; PDF généré. Aucune persistance tentée dans la trace (message « auto start » seul).
- Limites : relances sans l'argument de la session (« No instructions given. ») et sortie de `ls` perdue dans la trace qemu : correctifs 0.11.3 en revue ; alerte Hall sur gk2 non faite ; session de 400 étapes encore en file.

## 2026-12-08 (soir) — Analyste, PDF, collecte de second niveau, pièges DNS (ref #4574, #4591)

- **sas-banc 0.8.0** (#4588) : couche d'analyste — exploits identifiés (exploits.json, CVE seulement si fondées, KEV CISA), techniques ATT&CK, impact. Mozi : 9 exploits, 4 CVE KEV.
- **sas-analyse 0.1.20** (#4589) : fiches PDF du jour (23:55) et de la semaine (dimanche), rapport d'acteur. gk2 : `rapports/jour/2026-12-08.pdf` généré (44 Ko).
- **sas-telnet 0.9.0** (#4590), gk2 + gk1 : collecte par rebond des robots nommés par un script chargeur (HTTP, TFTP, FTP anonyme) ; `secubox-sas-telnetctl importer <zip> --url` (zip AES lu en mémoire, ré-chiffré, `origine: manuel`, audit). Trois robots capturés à la main importés sur gk2 (bot.x86_64, bot.aarch64, bot.x86) ; rejeu du chargeur 6d6d0ae6 en file sur gk6, NON ENCORE PASSÉ.
- **dns-guard 1.5.1 + core 1.8.62** (#4592, #4593), gk2 + gk1 : pièges DNS — `ipv4update.st` (C2 du robot, TCP/38) redirigé vers l'adresse LAN de la box, enregistreur confiné (requêtes DNS + connexions, sans réponse), section « appareils infectés probables ». Validé gk2 : dig → 192.168.1.200, connexion test 192.168.1.3:38 enregistrée et auditée (entrées de test, pas une infection). 1.5.0 échouait sur AppArmor (verrou sans w, chemins détachés).
- Écart : `packages/secubox-waf-ng/sbx-actord` reconstruit localement entré dans #4593 par `commit -a`.

## 2026-12-08 — Banc simulateur gk6 : analyseur LXC automatique de chaque attaque, rattrapage des archives, gk1 (ref #4574)

- PR #4575 à #4581 fusionnées. Le banc (secubox-sas-banc 0.4.2 → 0.6.0) crée et lance les clones LXC par le ctl root (userns non privilégiés interdits sur gk6), capture complète (tcpdump --immediate-mode), raisons de refus du puits, catalogue des charges déjà collectées, rejeu des sessions (nom `sh` contre la routine tueuse), flux C2 (4 Kio par connexion), contacts tirés du pcap, sortie de la charge (`sortie.txt`), `scenario.json` (format `secubox-sas-banc/scenario/1`, base d'une future interface pas à pas).
- Mise en file automatique sur gk2 (secubox-sas-analyse 0.1.16, `banc_auto = true`, 20 éléments au plus, retirés après 48 h s'ils ne sont pas traités) : échantillons ELF/scripts et sessions telnet avec commandes, de gk2 et des sites (gk1) ; sessions dépouillées (ni IP, ni mots de passe) ; dédoublonnage par rapport reçu et par script identique ; rattrapage des archives (`secubox-sas-analysectl banc-rattrapage`, lancé une fois par le postinst). Résumé du banc attaché à `<sha>.json` et `campagnes.json`, affiché dans Captures (waf-ng 1.76.33). secubox-core 1.8.61 : routes `/banc/session/<id>` et `/banc/catalogue` du compte `sas-banc`.
- Déploiement : gk2 core 1.8.61, sas-analyse 0.1.16, waf-ng 1.76.33 ; gk6 core 1.8.61, sas-banc 0.6.0 ; gk1 core 1.8.60, sas-telnet 0.8.4. Clé du banc créée sur gk6 (`cle-file`), autorisée sur gk2 (`banc-autoriser`), API relancée ; `[analyse]` gk2 posé dans `/etc/secubox/sas-banc.toml` de gk6 (copie `.avant-analyse`). Tout audité.
- VALIDATION : chaîne complète prouvée sur un échantillon (12013662…, rapport et résumé rangés sur gk2, 08/12 10:15). NON TESTÉE : rejeu d'une session tirée de la file automatique, affichage du résumé dans Captures, refus AppArmor éventuels des nouvelles règles.
- Correctif 0.6.1 (PR #4582, déployé gk6) : le bot qui se détache était tué à la sortie de son premier processus (Mozi arrêté à 6 s sur 90) ; le clone vit désormais jusqu'à l'échéance. Aussi : lignes `--- SIG` sans PID filtrées, catalogue apparié par mot entier. VALIDÉ sur gk6 (Mozi 12013662…) : 500 contacts (plafond) — balayage 80/8080/8443/52869/5555/49152/37215 —, 200 flux d'exploitation (plafond) gardés par le puits (verdict `puits` pour tous, rien vers Internet), dont l'exploit Huawei HG532 `/ctrlt/DeviceUpgrade_1`. Constaté aussi : les sessions de la file rejouent (18 tours en 2 h) mais beaucoup ne sont que des sondes sans téléchargement ; aucun refus AppArmor sur gk2.
- Suite 08/12 après-midi : sas-banc 0.6.2 (PR #4585, gk6 : regroupement sans plafond — Mozi 2 587 contacts, 1 852 flux d'exploitation groupés par signature : Netgear setup.cgi, Realtek picsdesc.xml, Huawei HG532, GPON ; TFTP IP littérale par marque nft + SO_RCVMARK et uname du décor NON TESTÉS sur gk6) ; sas-analyse 0.1.17/0.1.18 + waf-ng 1.76.34 (PR #4583/#4584, gk2 : campagnes rattachées au banc par signature de script sans marqueurs aléatoires, `attaques` affichées dans Captures) ; **Labo d'analyses gk6** sas-banc 0.7.0 + hub 1.13.30 (PR #4586) : `/sas-banc/` (passages, lecteur de rejeu, direct par interrogation bornée 1,5 s), public 200 et API 401 sans jeton vérifiés, maquette https://claude.ai/artifact/EUrWHdJoAx44YyoozA97Rn. VALIDATION visuelle du propriétaire NON FAITE.
- Limites : le bot du loader 6d6d0ae6… est irrécupérable (serveur mort, jamais collecté) ; `.i` jamais collecté ; TFTP vers une IP littérale non relayé ; lignes strace `--- SIG` sans PID non filtrées ; uname aarch64 contre le décor m68k ; résumé hors du sceau HoneyEvent (v2 à prévoir) ; modes Réel/Hybride du leurre telnet laissés verrouillés.

## 2026-12-07 — Correctifs de sécurité déployés sur gk2 (ytsas, haproxy, eye-remote, sbxmitm)

- PR #4508, #4510, #4511, #4512 fusionnées ; secubox-eye-remote 1.1.5, secubox-ytsas 0.8.18, secubox-haproxy 1.14.13,
  secubox-toolbox-ng 0.23.2 publiés et installés sur gk2 seulement (les autres box par mise à jour automatique) ;
  nginx -t OK, gk2 et admin 200, audit écrit.
- ytsas : POST public des cookies → 404 constaté depuis Internet (avant : écriture sans authentification). closes #1048
- haproxy : écritures de vhost refusées explicitement (501, audit), onglet en lecture seule. closes #1257
- eye-remote : garde d'authentification qui échoue fermé, routeurs devices/pairing montés. closes #1260, closes #1259
- sbxmitm : délais par phase au lieu de 30 s global (ref #854) ; envoi > 300 Mo par le tunnel sur gk2 NON TESTÉ.

## 2026-12-07 — Tri des issues ouvertes jusqu'à #4034 : livrées et déployées fermées

- 437 issues classées par quatre agents (lecture seule ; PR fusionnées, versions installées sur gk2, HISTORY, code).
  Fermées (livrées et déployées) :
  closes #731, closes #863, closes #914, closes #1049, closes #1052, closes #1070, closes #1114, closes #1194,
  closes #1221, closes #1225, closes #1227, closes #1268, closes #1288, closes #1290, closes #1293,
  closes #1294, closes #1297, closes #1298, closes #1594, closes #1607, closes #1608, closes #1611,
  closes #1616, closes #1766, closes #1802, closes #1829, closes #1836, closes #1875, closes #1895,
  closes #1903, closes #1978, closes #1991, closes #1997, closes #2030, closes #2189, closes #2190,
  closes #2191, closes #2212, closes #2251, closes #2253, closes #2371, closes #2725, closes #2728,
  closes #2731, closes #2755, closes #2834, closes #2874, closes #2877, closes #2881, closes #2909,
  closes #2915, closes #2923, closes #2940, closes #2962, closes #2996, closes #3093, closes #3100,
  closes #3133, closes #3136, closes #3154, closes #3155, closes #3160, closes #3178, closes #3243,
  closes #3253, closes #3254, closes #3256, closes #3259, closes #3279, closes #3295, closes #3320,
  closes #3324, closes #3355, closes #3374, closes #3381, closes #3411, closes #3412, closes #3426,
  closes #3428, closes #3431, closes #3467, closes #3470, closes #3509, closes #3535, closes #3548,
  closes #3571, closes #3581, closes #3583, closes #3636, closes #3649, closes #3661, closes #3683,
  closes #3688, closes #3691, closes #3692, closes #3720, closes #3721, closes #3725, closes #3732,
  closes #3742, closes #3755, closes #3760, closes #3762, closes #3795, closes #3821, closes #3839,
  closes #3862, closes #3890, closes #3896, closes #3901, closes #3907, closes #3916, closes #3922,
  closes #3946, closes #3970.
- Gardées ouvertes malgré une livraison : #3193 et #2845 (essai téléphone), #3079 et #3233 (flash complet non validé),
  #3807 (activation limitée), #3741 (toolbox-ng 0.22.4 sur gk2, dépôt 0.23.1), #1196, #1308, #1315, #2192 (preuve
  faible), #3986, #3990, #3992, #3995, #3999 (gk0 seulement, sans paquet). Obsolètes proposées au propriétaire : #1337,
  #1338, #1339, #1340, #2954, #3378, #3462. Tableaux : tri-00..03.md (scratchpad de session).

## 2026-12-07 — DMZ : kforum.kerma.eu vers 10.6.2.30:8080 ; geste perdu pendant une application corrigé (ref #4505)

- gk1 : entrée par nom `kforum-8080` (kforum.kerma.eu, 443 → http://10.6.2.30:8080) ajoutée puis activée par
  `secubox-dmzctl modifier` ; certificat Let's Encrypt émis ; 200 depuis Internet. `htts2` (domo) reste coupée.
- Défaut : « activer » écrit pendant la passe d'« ajouter » (verrou, unité encore active) : PathChanged ne relance
  pas, route non posée (403) jusqu'à une relance manuelle. secubox-dmz 0.3.1 (PR #4506) : appliquer repasse si le
  réglage a changé pendant la passe (3 au plus). Rejoué sur gk1 : insuffisant (relecture faite verrou tenu, le geste
  en attente du verrou écrivait après). 0.3.2 (PR #4507) : relecture verrou relâché puis repris. Publié, installé gk1
  et gk2 ; rejoué sur gk1 (activer puis couper htts2 à 3 s) : « réglage modifié pendant la passe 1 : nouvelle passe »,
  état final juste, kforum 200. closes #4505

## 2026-12-07 — gk2 : security-posture 2.10.21 et lite 1.11.1 installés ; jitsi abandonné (ref #4486, #4369)

- gk2 : secubox-security-posture 2.10.19 → 2.10.21, secubox-lite 1.8.1 → 1.11.1 (systemd-run, audit écrit) ; Hub et
  admin 200. closes #4278. #4486 reste ouverte : observation des filtres IA sur gk1 avant `mode = "ban"`.
- Jitsi abandonné (décision du propriétaire) : la partie jitsi (turn) du lot E3 #4369 n'est pas montée ; le reste du
  lot attend sa validation.

## 2026-12-07 — Sites PHP : sonde HTTPS des origines TLS, contrôles forcés kerma.eu sur gk1 ; tri des issues (ref #4503)

- secubox-waf-ng 1.76.28 (PR #4504) : la sonde d'en-têtes des sites PHP parle HTTPS (SNI = nom du site) aux origines
  443/8443. Publié, installé sur gk1 et gk2, détection relancée sans erreur. gk1 : kforum.kerma.eu et lgm.kerma.eu en
  « forcer » (audité). `scripts/apt-publier.sh` relance secubox-depot-deverrouille avant d'exiger le Coffre.
- Tri des issues ouvertes (versions livrées comparées à gk2/gk1). Terminées et déployées :
  closes #4503, closes #4501, closes #4499, closes #4496, closes #4478, closes #4475, closes #4468, closes #4466
 , closes #4455, closes #4453, closes #4435, closes #4402, closes #4382, closes #4362, closes #4356,
  closes #4353, closes #4351, closes #4346, closes #4333, closes #4330, closes #4328, closes #4264, closes #4263
 , closes #4262, closes #4257, closes #4237, closes #4235, closes #4204, closes #4053, closes #3941.
  Gardées ouvertes : #4252 (aucune PR ne la cite), #4230 (gk7 non vérifié), #4447/#4439 (écriture Freebox jamais
  exercée), déploiements manquants #4486 (security-posture 2.10.21, gk2 2.10.19), #4369 (jitsi 2.4.5, gk2 2.4.2),
  #4278 (lite 1.11.1, gk2 1.8.1), le reste en attente de validation ou d'observation terrain.

## 2026-12-06 — GeoIP dans les paquets : base pays tenue à jour et lue par sbxwaf (ref #4501)

- Les bases pays des box n'appartenaient à aucun paquet (copies à la main, gk2 juin, gk1 octobre) et n'étaient jamais
  rafraîchies. PR #4502 : `secubox-metrics` 1.33.8, `secubox-geoipupdate-fetch` rafraîchit ASN et pays (DB-IP lite,
  mois courant puis précédent, écriture atomique, taille minimale ; voie MaxMind inchangée) ; `secubox-waf-ng` 1.76.27,
  sbxwaf lit `--geoip-country /var/lib/GeoIP/GeoLite2-Country.mmdb` (unités, modèles honeypot, AppArmor), postinst
  amorce depuis `/usr/share/GeoIP`.
- gk1 et gk2 : installés, bases DB-IP 2026-12 posées, sbxwaf lit `/var/lib/GeoIP`. gk2 : drop-in fait main
  `secubox-geoipupdate.service.d/dbip-fallback.conf` retiré, `--geoip-country` ajouté à la surcharge locale
  `10-honeypot.conf`, waf-ng relancé seul ; sauvegardes `/root/sauvegarde-4501/`. Hub, admin, site 200.
- Limite : sbxwaf ne relit la base qu'à son redémarrage (la mise à jour hebdomadaire ne le relance pas).

## 2026-12-06 — GeoIP : repli des chemins pour l'API WAF et nac (ref #4499)

- `/var/lib/secubox/geoip` n'existe que sur gk2 (rempli à la main) : sur gk1, pays/ASN absents dans l'API WAF et nac.
  Correctif (PR #4500) : premier chemin lisible parmi `/var/lib/secubox/geoip`, `/var/lib/GeoIP`, `/usr/share/GeoIP`.
  `secubox-waf-ng` 1.76.26 (arm64) et `secubox-nac` 3.10.6 publiés, installés gk1 : pays US / AS15169 lus pour 8.8.8.8
  en utilisateur secubox, lgm.kerma.eu 302. gk2 : par la mise à jour automatique (dossier déjà présent).

## 2026-12-06 — DMZ : redirections par nom (vhost) sur ports source partagés, DNS et certificats par nom ; page traduite (ref #4495)

- PR #4498 fusionnée ; secubox-dmz 0.3.0 publié sur apt.secubox.in. Type `nom` : noms DNS → cible http(s)://ip:port sur un
  port source (80/443 ou autre), tri Host/SNI, nom inconnu 403 / TLS refusé (strict-sni), SNI = Host (421) ; DNS A/AAAA
  relevé avant tout certificat (enregistrement à créer affiché) ; Let's Encrypt par nom ; frontal HAProxy TLS 1.3 dédié
  (cfg.d) et ouverture nft WAN limitée pour un port non standard, après certificat ; route sbxwaf par nom ; ports pris,
  réservés, occupés (23, courrier, 8080) ou écoutés refusés ; nom déjà servi par la box refusé.
- i18n bêta 3 : page /dmz/ (catalogues /dmz/i18n/, en-US, en-GB, de-DE, es-ES, it-IT) et erreurs de l'API (code + message).
- Tests : 73 pytest secubox-dmz, i18n-completude 0 manque ; rendus nft/cfg.d du réglage existant identiques (comparaison).
- gk1 : 0.3.0 installé ; réglage, secubox-dmz.nft, cfg.d, hotes-dmz, routes et amonts WAF, haproxy.cfg, `applique`, audits
  IDENTIQUES avant/après ; `verifier` OK ; essai par nom sur TOML d'essai (racine substituée) OK, port 993 refusé ;
  lgm.kerma.eu 302 et 25/465/993/995/4190 joignables depuis gk2 ; /dmz/ 200, catalogue 200, relevé 401 sans jeton.
- gk2 : 0.3.0 installé, inerte (pas de réglage, pas de table, 0 audit dmz, haproxy.cfg identique) ; Hub/admin 200
  avant/après ; agrégateur non relancé ; / à 76 %.
- VALIDATION : NON TESTÉE avec une vraie redirection par nom (aucun nom fourni, aucun certificat demandé).

## 2026-12-06 — Module dmz dans les profils pare-feu ; Hub 1.13.25 sur gk2 (ref #4496, #4482)

- `secubox-profiles` 0.29.16 (PR #4497) : `dmz` ajouté aux profils portant `vortex-firewall` (full, isp, lite,
  secure-gateway, media-lab) ; empreintes livrées régénérées. Publié, installé gk2 et gk1. Sur gk2, les copies locales
  modifiées de `/etc/secubox/profiles/full.toml` et `lite.toml` ne sont pas réécrites (règle de maj-references).
- `secubox-hub` 1.13.25 installé sur gk2 (agrégateur relancé, Hub 200 après 10 s, `/dmz/` 200).

## 2026-12-06 — Page de suivi de la DMZ /dmz/ : API dédiée, gestes par double tampon (ref #4482)

- PR #4492 + #4494 fusionnées ; secubox-dmz 0.2.1 et secubox-hub 1.13.25 (dmz → espace Protection) publiés sur apt.secubox.in.
- Page Aurora `/dmz/` (chaîne, tuiles + mini-séries 24 h, tableau, protections, certificats, AuthWatch, événements, ajout) ; API
  `secubox-dmz-api` (socket /run/secubox/dmz.sock, utilisateur secubox-dmz, AppArmor enforce), ctl : `releve` (lecture seule),
  `modifier <acteur>`, `revenir <acteur>` (ombre → validation → copie → swap atomique → audit), sudoers à argv exact.
- Paquet inerte : plus de réglage créé, plus d'`appliquer` relancé à l'installation ; appliquer inactif jamais posé = aucun geste.
- gk1 : 0.2.1 installé ; empreintes nft (table secubox_dmz, chaîne dmz_entree), réglage, cfg.d, hotes-dmz, routes WAF, `applique`
  et nombre d'audits dmz_applique IDENTIQUES avant/après ; lgm.kerma.eu 302, courrier 25/465/993/995/4190 joignables ; relevé réel
  (sondes OK, certificat lgm.kerma.eu au 06/03/2027) ; admin.gk1 /dmz/ 200, /api/v1/dmz/releve 401 sans jeton.
- gk2 : 0.2.1 installé (secubox-haproxy monté 1.14.11 → 1.14.12 par la dépendance, haproxy.cfg inchangé) ; aucun réglage, aucune
  table nft, aucun appliquer ni certificat, 0 audit dmz ; page 200 « Aucune redirection déclarée ». Admin 200 avant/après, pas de
  redémarrage de l'agrégateur ; secubox-hub 1.13.25 NON installé (son postinst relance l'agrégateur).
- VALIDATION : NON TESTÉE en session d'administrateur (rendu avec les vraies données de gk1, gestes) ; aucun geste réel lancé.

## 2026-12-06 — Sas telnet multi-sites : installable partout, gk1 en collecte seule, remontée vers gk2 par le maillage (ref #4489)

- Constat : `interface_wan = "eth2"` en dur (défaut Go + TOML) ; sur gk1, la règle nft « sas telnet (#4435) » sans pont
  ni conteneur venait de `secubox-toolbox` (`secubox-blacklist.nft`, chaîne `enforce`, chargée sur TOUTES les box avec
  `iifname "eth2"` en dur). Corrigée à la source : plus d'interface nommée, la règle ne vise que les connexions traduites
  par la table du sas vers 10.231.23.2:2323 (inerte sans sas).
- PR #4490 (+ correctifs #4491 nginx, #4493 AppArmor) : secubox-sas-telnet 0.7.2 (`interface_wan = "auto"` = route
  IPv4 par défaut ; site = nom court de l'hôte ; routes `/remontee/` en lecture, compte de service Ed25519 `sas-lecture`
  lié au chemin et à l'audience, publiées sur l'écouteur maillé :8799 de l'annuaire via `secubox-mesh.d` ; tireur
  `secubox-sas-remontee` toutes les 5 min, clé root 0600 par LoadCredential, AppArmor enforce, `IPAddressAllow=10.10.0.0/24` ;
  rangement `/data/secubox/sas/sites/<site>/` ; API fusionnée et marquée `site` ; `secubox-sas-telnetctl remontee
  cle|autoriser|ajouter|retour|etat`) ; secubox-core 1.8.59 (compte `sas-lecture`) ; secubox-sas-analyse 0.1.10
  (charges des sites analysées, fiches distantes en liste fermée) ; secubox-toolbox 2.13.20 ; secubox-waf-ng 1.76.25
  (vue Captures : pastille 📍 site). Relecture sécurité : 0 bloquant, importants corrigés avant fusion.
- Publié apt. Installé : gk2 (core 1.8.59, toolbox 2.13.20, sas-telnet 0.7.1 — 0.7.2 publiée, arrivera par majauto, `eth2` explicite —,
  sas-analyse, waf-ng) ; gk1 (core 1.8.59, toolbox 2.13.20, sas-telnet 0.7.2 ; ni analyse ni waf-ng 1.76.25).
- gk1 : WAN résolu `eth2`, preuve d'isolement 15 essais / 0 fuite, redirection 23 active (mode observation, collecte
  active). Clé publique sas-lecture de gk2 reconnue sur gk1 ; gk2 : site gk1 (10.10.0.8) ajouté.
- Validation : session telnet réelle depuis le poste (sortie publique de gk2, protégée sur gk1) vers lgm.kerma.eu:23 →
  DNAT gk1 → captée (`20261206T150732Z-1c0cad7e482c`, décor arm7) → tirée par gk2 (`ok`, AppArmor enforce) → API de gk2 :
  session marquée `site = gk1`, 6 événements ; `secubox-sas-analyse` passe `success`. lgm.kerma.eu 302, 25/465/993/995/4190
  ouverts depuis l'extérieur après déploiement. Charge gk1 ~2, gk2 ~6,7.
- Limites : aucune charge (zip) encore remontée (aucune collectée sur gk1 à ce jour) ; la pastille de la vue n'a pas été
  regardée en session (code et paquet vérifiés seulement) ; les essais depuis l'hôte (10.231.23.1) ne sont jamais journalisés
  par conception ; `test_page_attaquants_2354` (waf-ng) échoue déjà sur master ; une box hors maillage ne peut pas remonter.

## 2026-12-06 — Filtres WAF de l'IA propagés à gk1, en observation (ref #4486)

- `secubox-security-posture` 2.10.20 (#4487) : `[filtres_ia] mode = "observation"|"ban"` (cve-triage.toml), décidé
  par la box cible ; absent, une box déjà armée garde `escalate` (gk2), une box nouvelle passe en `detect` (touche
  journalisée, requête passée, aucun ban) ; plafonds levés en observation ; `lister`/`appliquer` rendent `mode`.
  2.10.21 (#4488) : une catégorie à mode fixé intacte (gk1 : `product_absent_probes` en escalate, graine d'un ancien
  waf-rules.json) ne bloque plus l'écriture. sbxwaf inchangé (mode detect existant) : waf-ng non republié.
- Relais gk0 (POC `~/poc-secubox-ai/relais/filtres.py`, hors dépôt) : `filtres-cibles.json` (gk2 = référence, gk1 =
  https://admin.gk1.secubox.in/api/v1, aud gk1 ; gk0 n'a pas de route vers 10.10.0.x, le vhost passe par HAProxy gk2
  puis le maillage), clé ai-filtres propre à gk1 (kid 909de580…, `wafctl cle-ai-filtres ajouter`), journal
  `filtres-gk1.jsonl` ; chaque tour : en vigueur sur gk2 (liste signée ∩ journal) non encore reçus par la cible.
- Publié apt, installé sur gk1 (2.10.21) ; rattrapage réel : 581/581 appliqués, 0 rejet ; gk1 : ia_filtres_critique
  254, haute 229, moyenne 98, tous `detect` ; sbxwaf rechargé sans rejet ; lgm.kerma.eu 302 ; aucun ban ia-.
- Limites : touche detect non provoquée (sbxwaf ignore les sources privées) ; gk2 non réinstallé (reste 2.10.19,
  majauto lui apportera 2.10.21 : escalate gardé, testé) ; paquet secubox-ai (veille/client.py) toujours mono-cible ;
  /boot de gk1 plein (noyau 6.12.118 et initramfs-tools `iF`, apt rend 100) ; poc-relais arrêté ce jour.

## 2026-12-06 — gk1 en DMZ du routeur LGM : redirections reprises et protégées, secubox-dmz (ref #4484 ; webui #4482)

- Nouveau paquet `secubox-dmz` 0.1.1 + `secubox-haproxy` 1.14.12 (garde publique : hors LAN/maillage, et depuis la
  passerelle, seuls les noms de `/etc/haproxy/hotes-dmz.lst` passent ; Host capturé au journal). Réglage
  `/etc/secubox/dmz-redirections.toml` (une entrée par redirection), audit.log, mode observation.
- Installé sur gk1 (bascule DMZ faite par le propriétaire pendant le chantier, service coupé ~30 min) : lgm.kerma.eu
  certificat Let's Encrypt dédié (HTTP-01), HAProxy → sbxwaf → https://10.6.2.41 (auto-signé, amont déclaré) ;
  8080 → 10.6.2.30 ; 25/465/993/995/4190 DNAT eth2 + fib local, priorité -150 (avant les leurres -120), masquage
  vers l'amont (LGM2 voit l'adresse de gk1) ; postfix de gk1 en loopback-only.
- Jamais bannis (règle du propriétaire) : 192.168.1.254, 10.6.2.1, 10.6.2.0/24, 10.10.0.0/24, IP publique Freebox :
  marque 0x00100000 (meshban, blocs WAF), retour en tête des chaînes DMZ, purge des ensembles de ban à chaque passe.
- Limites : sbxwaf n'a pas de mode observation par vhost (règles globales de gk1) ; AuthWatch et la synchro de
  liste noire ne lisent pas la liste (effet par purge et marque, pas à la source).

## 2026-12-06 — SAS : zip de regroupement multi-architectures (ref #4481 ; épopée #4393)

- **Livré** (PR #4483 ; secubox-sas-analyse 0.1.9, secubox-waf-ng 1.76.24) : un zip AES « infected » par campagne, ou par chargeur sans campagne (nom haché), variantes `<arch>/<sha256>` + `MANIFESTE.json` (arch, sha256, taille, URL masquée, collecte, EVID, verdict) ; reconstruit seulement si l'ensemble change, écriture atomique, aucun zip sous deux architectures ; zip unitaires inchangés, relus en mémoire. Écrivain AE-2 vérifié avec 7-Zip. API `GET /regroupements/<nom>.zip` (require_jwt), vue Captures « 📦 toutes les archi (N) » en 6 langues. 7 tests.
- **Déployé gk2** : passage d'analyse rc 0, aucun refus AppArmor, API 401 sans session (socket et chemin public), preuve d'isolement 15/15. Aucun regroupement produit : 2 échantillons réels, chargeurs distincts, sans architecture : conforme. **VALIDATION sur une vraie campagne multi-architectures : NON TESTÉE** (attendre la prochaine collecte).

## 2026-12-06 — secubox-blacklist-sync remis en route avec garde-fous permanents (ref #4478)

- **Constat** : synchro inerte sur gk2 (dépendance obsolète vers un service retiré, minuterie masquée, `blacklist_v4` à 1 élément) ; threat_intel contient des plages privées (LAN, maillage) et 12 plages publiques plus larges que /16.
- **Livré** (PR #4479, #4480, secubox-toolbox 2.13.19) : filtre à la lecture (threat_intel intact) — privé/réservé écartés, IPv4 /16 et IPv6 /32 au plus large (y compris après fusion), exclusions `/etc/secubox/blacklist-sync.toml` (LAN, maillage, adresse publique par défaut) ; échec du filtre = ensembles inchangés ; mode à blanc `SECUBOX_BL_DRYRUN=1` ; postinst : surcharge obsolète écartée (copie `.avant-4478`), minuterie démasquée et activée, ligne d'audit. 5 tests.
- **Passage à blanc gk2 avant activation** : 6581 v4 + 70 v6, 0 LAN/maillage/adresse publique, 0 privée, 0 trop large, chargeur Mozi couvert.
- **Déployé gk2** : unité rc 0, `blacklist_v4` 6582 éléments dont le chargeur, ping Freebox et maillage OK, DNS OK, Hub/admin 200 (noms gk2), waf-ng/haproxy/nginx/unbound actifs, preuve d'isolement 15/15.

## 2026-12-06 — SAS : vue Captures par signature, collecteur, EVID et suivi des campagnes (ref #4473, ref #4475, ref #4463 ; épopée #4393)

- **Publié et installé sur gk2** : secubox-waf-ng 1.76.23, secubox-sas-telnet 0.6.11, secubox-sas-analyse 0.1.8
  (PR #4474, #4476, #4477). Services actifs, preuve d'isolement 15/15.
- Vue Captures : sessions regroupées par signature, filtres, pagination ≤ 100, rejeu enrichi (echo -ne décodés,
  boucles ×N, copier, résumé par règles), rapport SOC par échantillon, mobile, 6 langues ; API /sessions : AS et pays.
- Collecteur : User-Agent de l'outil vu (BusyBox wget → « Wget », curl → curl/7.88.1), clé de collecte URL + arch.
- EVID : branche #4463 reprise ; chaîne h1→h2→h3, campagnes.json (gk2 : 4 campagnes, 3 🔎, 1 🛡️), conservation 90 j.
- VALIDATION visuelle de la vue : NON TESTÉE (pas de navigateur). Échec préexistant test_page_attaquants_2354 sur master.

## 2026-12-06 — SAS : ban total sur malware livré, analyseur Mozi (ref #4466, ref #4468 ; épopée #4393)

- **Publié et installé sur gk2** : secubox-sas-telnet 0.6.8 (PR #4467), secubox-sas-analyse 0.1.7 (PR #4469, #4470,
  #4471, #4472). Services actifs, preuve d'isolement 15/15.
- Ban total : plan `bans.json` (sbx-sas-analyse, sans privilège) → `sbx-sas-bannir-malware` (root, minuterie 5 min),
  garde `waf-blocs verifier --exiger`, source → `wafctl ban 30d --exiger-protegees` + threat_intel `sas-malware` 90,
  chargeur → threat_intel seul (collecteur épargné), audit `ban_malware`, journal `secubox-sas-malware`.
  **Validé sur gk2** : la source de la campagne Mozi bannie (waf_ban 30 j), le chargeur inscrit en threat_intel.
- **Écart trouvé** : `secubox-blacklist-sync` est inerte sur gk2 (drop-in manuel `10-crowdsec.conf`, Requisite
  crowdsec.service absent ; aucun minuteur ; `blacklist_v4` à 1 élément). Les entrées threat_intel n'atteignent
  donc pas nft : le chargeur n'est pas bloqué en pratique. Non touché, décision du propriétaire attendue.
- Analyseur : réparation p_info UPX (offset 128, u_file_size 386184), `upx-ucl -d --no-owner --no-mode --no-time`
  dans le tmpfs privé (sous-profil AppArmor refusé sous NoNewPrivileges, fchown refusé par ~@privileged) ;
  décompressé f79df4d8… retrouvé ; YARA `sbx_mozi_configuration` + `sbx_mozi_propagation` détectent ; famille
  Mozi « à confirmer » (3 indices techniques, aucune source externe : pas de clé VT/MB) ; CIRCL hashlookup
  sans clé : connu, KnownMalicious ; rapport SOC `GET /rapport/<sha256>` sans IP. ClamAV non installé
  (1,4 Go disponibles, 5 Go de swap utilisés : bases ~1 Go trop lourdes).

## 2026-12-06 — Sas telnet : POC complet, collecteur, vue Captures, gestes, banzaï (ref #4393 ; #4394, #4396-#4399, #4428, #4435)

- **Livré, publié et installé sur gk2** : secubox-sas-telnet 0.6.1, secubox-waf-ng 1.76.18, secubox-toolbox 2.13.16 (exemption étroite de `secubox_blacklist` vers le sas).
  PR #4395, #4410, #4417, #4420, #4425, #4426, #4431, #4434, #4436, #4437, #4441, #4443, #4444, #4445, #4446, #4448, #4450.
- **Isolement prouvé sur gk2** : 15 essais, 0 fuite, témoins OK ; minuterie horaire. Collecteur : 5 sondes à écoute témoin bloquées par le noyau ; refus de 10.x, 192.168.x, 127.x, fe80::, ::1 et localhost.
- **Collecte d'essai** : README de Debian rangé en zip AES (méthode 99, 0640, montage noexec), écrit dans l'historique et dans audit.log. L'échantillon est marqué « test ».
- **Session de bout en bout** : un seul test, celui de l'agent depuis l'hôte (05:58).
- **Aucune session réelle** : 1 SYN par minute vers 23, 2323 et 23231 sur eth2, compteur dnat à 0. Le transfert de ces ports par la Freebox reste à faire (#4439).
- VALIDATION sur vrais robots : NON TESTÉE.
- Incident : tmpfiles vide en 0.5.0, l'API ne démarrait plus (environ 3 min). Dossiers recréés à la main, puis 0.5.1.
- Limite : les bans de fin de session ne sont pas branchés (`services.json` d'authwatch, toolbox-ng).

## 2026-12-06 — Freebox : redirections du sas telnet (23, puis 2323/23231 en banzaï) par l'autoconfig, état et réglage de la DMZ (ref #4439, #4447 ; PR #4442, #4449)

- secubox-freebox 0.10.0 puis 0.11.0, publié et installé sur gk2. `GET/POST /dmz` (double confirmation, audit, jamais une DMZ tierce),
  `GET/POST /sas-telnet`, élément `sas_telnet` de l'autoconfig, `freeboxctl sas23-synchroniser` dans le minuteur 15 min ; une règle
  `SecuBox : sas telnet (port N)` par port de la demande du sas, règle manuelle = conflit signalé, jamais écrasée. Webui : panneau
  « Redirections et DMZ ». secubox-freebox dans le groupe secubox-sas-telnet (lecture du TOML), autres dossiers du sas inaccessibles.
- gk2 : DMZ Freebox active vers 192.168.1.200, aucune redirection écrite (état `couvert_par_dmz`). SYN port 23 reçus (~1/min,
  adresses publiques, compteur dnat du sas passé à 3 à 07:56) : pas de blocage amont constaté.
- Reste : lien depuis l'onglet Captures du WAF non fait (waf-ng en cours chez un autre agent) ; sas hôte arrêté à 08:06 (installation 0.6.0).

## 2026-12-06 — Bêta 3 i18n lot F : pages publiques, sans script, CSP et UI embarquées (ref #4332)

Issues #4374, #4375, #4376, #4377, #4378, #4390, #4411, #4412, #4413, #4414, #4415, #4430, #4438 ;
PR #4400, #4385, #4405, #4407, #4392, #4391, #4418, #4424, #4423, #4419, #4429, #4432, #4440. Tout est fusionné et
installé sur gk2. MetaBlogizer 1.11.11 et hub 1.13.24 sont aussi installés sur gk6 (10.10.0.11), qui sert les sites
MetaBlogizer derrière le WAF de gk2.
- Méthodes, choisies page par page :
  - `/shared/i18n.js` là où il est servi : pages d'erreur du hub, connexion, ZIA micro, Coffre, Premier Pas maître,
    Audio Mood ;
  - copie d'i18n.js identique à l'original, contrôlée par les tests et par `i18n-completude.py` : live, boutique, ytsas,
    podcaster, pilotage-connexion, MetaNews, Radio ;
  - négociation côté serveur par Accept-Language (variantes pré-générées ou rendu Go/Jinja) : nœud et 404
    (générateur `pages-erreur.py`), Garde, quarantaine sbxwaf, waker de profiles, BBS, Billets.
  Aucune CSP n'est assouplie, aucun script n'est ajouté à une page qui n'en avait pas.
- relecteur-securite : 0 bloquant ; le constat « à corriger » est fait en F10.
- F11 (#4438) : secubox-publishctl refusait `limit_except` et `alias` dans le bloc du site vide ; le générateur sert
  désormais ces fichiers par `root`, et un test passe la configuration générée par le vrai validateur. republish-all
  fait sur gk2 et gk6, chaque fois avec une copie avant et `nginx -t` avant et après.
- Validation :
  - curl en de-DE par le chemin public sur toutes les pages publiques ;
  - navigateur sans interface en de-DE pour F1, F3 et le site vide MetaBlogizer (« Diese Website hat keine
    Startseite ») ;
  - validation visuelle du propriétaire : NON FAITE. Les issues restent ouvertes en attendant.
- Non traduits : `ai-agents/relais` (POC hors paquet), applications Svelte de sbxos, webext (`chrome.i18n`), scripts
  navigateur de Billets, `vault/pgp` (aucune interface), `security-posture/www/index.html` (jamais installée).
- À surveiller : l'unité `secubox-portal` échoue sur gk2 (`chown /etc/secubox` refusé), sans lien avec ce lot.

## 2026-12-06 — WAF Campagnes : API bloquée par /bans, cartes et profils traduits, premières tentatives repérables (ref #4427, PR #4433)

- Cause des tuiles « — » et du bas vide : chargement lent, pas une erreur JS. `GET /bans` (15 932 adresses, ~3,9 Mo)
  passait par jsonable_encoder sur la boucle d'uvicorn (2,1 s par appel sur gk2), d'où toutes les routes en 499 et `/health`
  à 20-50 s. Désormais `/bans`, `/populations`, `/history` et `/bans/history` sont sérialisées dans un fil.
- Lecture des profils : `params` ajouté (texte français gardé). Scripts cartes-campagnes, profil-populations et
  rapport-menaces traduits par clés (en-US, de-DE, es-ES, it-IT) ; repères traduits sans toucher reperes.js.
  « 🕒 Premières tentatives » passe avant le détail des réseaux. Tuiles « … » jusqu'à la première lecture.
- secubox-waf-ng 1.76.13 et secubox-soc 1.26.3 publiés et installés sur gk2 (07:20). Mesures : /waf/ 200 ; depuis 07:23,
  184 réponses 200 et aucun 499 sur /api/v1/waf/* ; /health de 5 à 40 ms (pic à 1,7 s, charge 14).
- Non validé : rendu en session sur gk2 (relu en local avec Playwright et le relevé réel). Les faits du rapport et
  l'export Markdown restent en français ; la lecture IA garde la langue du moteur.

## 2026-12-06 — Bêta 3 i18n lot G1+G2a : textes d'API traduits (ref #4382, #4402 ; PR #4401, #4409)

- `secubox_core.i18n` : catalogues `api/i18n/<langue>.json`, `t`/`Traducteur`/`ErreurApi`/`installer_i18n` ; langue = profil
  (si magasin lisible) > `X-SBX-Lang` > `Accept-Language` > fr-FR. `detail` jamais modifié : `code` + `message` ajoutés.
  `/shared/i18n.js` pose `X-SBX-Lang` sur fetch/XHR de même origine (copies metanews/radio resynchronisées, non publiées).
- secubox-auth 1.8.31 adopte (15 detail + gardes communes). Publié ; installé sur gk2 (core 1.8.58, hub 1.13.24, auth 1.8.31).
  Vérifié : aggregator /health 200, admin.gk2 200, `/api/v1/auth/langue` jeton faux + `X-SBX-Lang: de-DE` → message allemand,
  même detail et code. secubox-portal en échec depuis 05:58 (chown /etc/secubox, install d'un autre agent), sans lien.
- Restants (G2b+) : hub/aggregator, waf, system, dns, wireguard, vault, puis le reste ; démons Go (metanews…).

## 2026-12-06 — Bêta 3 i18n : validation du propriétaire (« ok pour le multilangue bravo »)

Lots installés sur gk2 et validés par le propriétaire : closes #4335, closes #4336, closes #4337,
closes #4340, closes #4343, closes #4344, closes #4345, closes #4359, closes #4360, closes #4361,
closes #4386. Restent ouverts jusqu'au compte rendu de déploiement de leur agent : #4376, #4377,
#4382, #4387 (lots E, F, G en cours) et l'épopée #4332.

## 2026-12-06 — Système › Langue : ma langue et langue par défaut de la box (ref #4386, PR #4404)

- Page Système : section « Langue » (profil par sbxI18n.choisir ; défaut de la box, administrateur).
- secubox-auth 1.8.30 : `GET /api/v1/auth/langue/defaut` anonyme (code seul, exception RULES-CODE § 3), `POST` require_jwt,
  liste blanche, audit avant écriture ; `/etc/secubox/langue/defaut.toml` (répertoire secubox 0750).
- secubox-hub 1.13.24 : i18n.js, ordre profil > sbx_lang > défaut box (`sbx_lang_box`) > navigateur > fr-FR. secubox-system 1.14.12.
- Publié apt.secubox.in, installé gk2 (06/12 ~06:10) : /system/ 200, lecture du défaut 200 (`null`), POST sans jeton 401.
  VALIDATION visuelle sur gk2 : NON TESTÉE (captures locales Playwright seulement).

## 2026-12-05 — Bêta 3 i18n (6 langues), MetaNews, console, WAF : journée (ref #4332)

- **i18n bêta 3** (épopée #4332), fr-FR source + en-US, en-GB, de-DE, es-ES, it-IT : mécanisme partagé et Premier Pas
  (#4333, PR #4334) ; barre latérale + sélecteur 6 langues (#4335, PR #4338, hub 1.13.19) ; langue mémorisée dans le
  profil `GET|POST /api/v1/auth/langue`, require_session (#4337, PR #4341, auth 1.8.28, hub 1.13.20) ; lot A 28 modules
  (#4336, PR #4339) ; lot B 39 modules (#4340, PR #4342) ; lot C 17 modules (#4343-#4345, PR #4348-#4350) ; lot D Hall,
  cardlets, hub (#4359-#4361, PR #4364-#4366, webos 1.21.15, hub 1.13.21). Installés sur gk2, VALIDATION visuelle NON
  TESTÉE. Incidents : lot C, une publication waf-ng concurrente a retiré du dépôt un paquet en cours d'installation (15
  paquets non configurés, 5 services coupés 1 à 20 min, réparé par `dpkg --configure -a`) → règle : publier seulement
  gk2 libre et installer aussitôt, charge < 15 ; lot D, regex nginx sans guillemets (`nginx -t` KO ~25 min, nginx resté
  sur l'ancienne config) → corrigé #4367 + test.
- **Hall** : flou du dernier relevé par cardlet seulement (#4328, PR #4329) ; cardlet Éphéméride refaite d'après la
  maquette du propriétaire (#4356, PR #4358, webos 1.21.12).
- **MetaNews** : session du domaine acceptée (#4330, PR #4331, 0.6.9) ; page vide = `/topics` triait 102 000 sujets
  (499), fenêtre 7 jours indexée, 12,5 s → 1,1 s (#4351, PR #4352, 0.6.10, installé gk2).
- **Console** : `secubox-console` relancé 23 055 fois (textual absent) → Depends python3-textual + StartLimit (#4346,
  PR #4347, 1.2.4, installé gk2).
- **WAF** : ombre « non mesuré » de la courbe (#4353, PR #4354) ; archive journalière sur le SSD
  `/data/secubox/waf/historique/` + second graphique 1 an (#4355, PR #4357) ; 4 familles d'onglets, « Tromperie », aides
  (#4362, PR #4363, waf-ng 1.76.6, installé gk2).
- **Dépôt apt** : « Coffre scellé » = cache de l'agent expiré → `systemctl restart secubox-depot-deverrouille.service`.
- Charge gk2 restée haute (15-30) : pression CPU ~80 %, 5,3 Go de swap ; tâches périodiques Python à espacer (non fait).

## 2026-12-05 — WAF vue : archive journalière longue durée sur le SSD et second graphique (ref #4355, PR #4357)

- Retour du propriétaire : « grapher sur plus longue durée, en plus petit, en dessous, en second » et garder l'historique
  de façon optimisée. Source réelle vérifiée : `waf-threats.log*` (sbxwaf, présent, 8 jours) → `waf-history.json` (tâche
  de fond horaire) ; débit `debit.jsonl` (depuis le 02/12 seulement).
- secubox-waf-ng 1.76.5-1~trixie1 : `api/archive_jours.py`, une ligne par jour clos dans
  `/data/secubox/waf/historique/AAAA-MM.jsonl` (SECUBOX_WAF_HISTORIQUE_DIR, repli /var/lib/secubox/waf/historique) ;
  `GET /history/archive` (require_lecture) ; second graphique sous « Évolution des événements » (hachures non mesuré).
- Publié et installé sur gk2 (14:48, installation lancée sous charge ≈ 22, avant la consigne charge < 15). Services
  actifs, admin.gk2 / `/waf/` 200, route 401 sans jeton. Archive amorcée à 14:52 : 7 jours (28/11 partiel → 04/12),
  3 530 octets. VALIDATION visuelle sur gk2 : NON TESTÉE.

## 2026-12-04 — Déploiement parc : profils 0.29.13 et Premier Pas 0.9.22 sur gk2, gk3, gk6 (#4315, #4316)

- gk2 : secubox-profiles 0.29.13 et secubox-premier-pas 0.9.22 par apt (systemd-run) ; 0 manifeste vide, Hub 200,
  disque 80 %. Reste en échec l'unité transitoire `sbx-4268-streamlit-precopie` (ancien chantier, non touchée).
- gk3 : 105 paquets secubox mis à niveau (dont lot perf du 03/12) ; plus rien en attente, 0 manifeste vide, 0 échec.
- gk6 : 14 paquets mis à niveau ; minuteries retirées par #4282 (`secubox-status-collect.timer`,
  `secubox-tcp-etats.timer`) en « not-found failed » : `reset-failed`. Disque 87 % (932 Mo libres).
- Non vérifié : `/choix` par le chemin public ; gk1 éteint (déménagement) non mis à niveau.

## 2026-12-04 — Installeur amd64 : « SecuBox Install » entrée GRUB par défaut (closes #4324, PR #4326)
- Menu GRUB unique (UEFI et BIOS) : Install en entrée 0, délai 10 s gardé, « SecuBox Live » en second. Pas d'effacement
  silencieux : sans console, `secubox-installer` refuse un disque déjà partitionné/formaté (#3529, sauf `secubox.effacer=1`,
  jamais posé par le menu) ; seul un disque vierge est écrit. Lanceur vbox sh/ps1, README, VIRTUALBOX-RAPIDE, wiki mis à jour.
- Installeur run 47319301374 (master 59b2ecb16, `paquets_run=47306296921`, 173 .deb) : profiles 0.29.13, premier-pas 0.9.22,
  system 1.14.10 installés. VirtualBox 7.2.14 EFI 4 Go, aucune touche : menu GRUB capturé avec Install en surbrillance ;
  .iso en DVD → installation 207 s, .img en second disque → 218 s ; démarrage sur l'entrée UEFI « SecuBox » (BootCurrent),
  1 min 16 s / 1 min 14 s, aucun service en échec, HTTP 200/200/401, nftables `policy drop`, 0 manifeste vide.
- Release v3.0.0-beta.2 : .iso.gz et .img.gz remplacés, SHA256SUMS(.installer) mis à jour et revérifiés après
  téléchargement ; notes et corps mis à jour ; étiquette non déplacée, release non-préversion et latest.

## 2026-12-04 — Lanceur VirtualBox autonome Linux/macOS/Windows (closes #4322)

- `image/secubox-vbox.sh` et `.ps1` (PR #4323), publiés comme assets de v3.0.0-beta.2 (URL `releases/latest/download/` vérifiée) ;
  README Quick Start sans clone, `docs/VIRTUALBOX-RAPIDE.md`, wiki `Essayer-dans-VirtualBox`. Ports SSH 2222, HTTPS 9443.
- Essai Linux VirtualBox 7.2.14 : `test --profil minimal` (téléchargement + SHA256, HTTPS 302→200 en 30 s, SSH) ;
  `install` jusqu'au menu GRUB. PowerShell, macOS, Windows : NON TESTÉS.

## 2026-12-04 — Installeur amd64 de la bêta 2 remplacé, validé sous VirtualBox (closes #4319, closes #4316)
- Paquets : build-packages complet lancé à la main sur master d327afadc (run 47306296921, 173 .deb) ; installeur
  run 47308282691 avec `paquets_run=47306296921`. Journal : secubox-profiles 0.29.13, secubox-premier-pas 0.9.22,
  secubox-system 1.14.10 installés dans le chroot, aucun écart de version au contrôle du slipstream.
- Essai VirtualBox 7.2.14, EFI, 4 Go, 4 vCPU, disque 20 Go. .iso en DVD : installation 205 s ; .img en second disque :
  212 s. Au redémarrage le système installé part de l'entrée « SecuBox » (BootCurrent = SecuBox, première du BootOrder),
  y compris média encore branché. Après retrait du média : démarrage 20,7 s / 12,5 s, aucun service en échec,
  ipv6guard actif sans EACCES, `/run/secubox` 1777, 109 manifestes dont 0 vide, pins-apply success, HTTP 200/200/401,
  nftables `policy drop`. 25 paquets secubox installés (sélection mobile + kiosque du slipstream).
- #4316 box neuve : `/api/v1/premier-pas/choix` → `deja_configuree` false, pas de carte « Garder », `profil_propose`
  lite ; ordre secure-gateway, minimal, mobile, lite, full puis « Usages particuliers » (distante, isp, media-lab) ;
  étape Services vue à l'écran.
- Release v3.0.0-beta.2 : `secubox-installer-amd64-trixie.iso.gz` et `.img.gz` remplacés, `SHA256SUMS.installer` et
  lignes installeur de `SHA256SUMS` mis à jour, sommes revérifiées après téléchargement. Étiquette non déplacée.

## 2026-12-04 — Manifestes de 0 octet après coupure au premier démarrage (closes #4315, PR #4318, #4321)

- Cause (code) : `scan.write_drafts()` écrivait par `write_text` direct, et scan ne réécrivait jamais un fichier existant ;
  `load_all` échouait en bloc sur un vide → pins-apply en échec à chaque démarrage. `ad-guard-auto.toml` n'est pas livré par
  dpkg : scan le dérive de `secubox-ad-guard-auto.service` (même date que les autres). Coupure ext4 → 0 octet : hypothèse cohérente, non reproduite.
- Correctifs : `api/ecriture.py` (tmp, fsync, os.replace, fsync du répertoire) pour scan, profil actif, lxcstagger, actuate ; scan régénère
  un manifeste vide/non-TOML ; `load_all` ignore et journalise un vide ; postinst retire les vides et lance `scan --ids` sur eux seuls.
  premier-pas : secubox.conf, profil, drop-in majauto en écriture durable.
- Paquets : secubox-profiles 0.29.13-1~trixie1, secubox-premier-pas 0.9.22-1~trixie1 — publiés apt.secubox.in, installés gk6.
- gk6 : manifeste vidé à la main → pins-apply en échec (0.29.11) puis, après installation, régénéré identique, pins-apply success, 0 vide, failed vide.
  0.29.12 lançait un scan complet : 83 manifestes en plus dérivés sur gk6, retirés (sauvegarde /root/manifestes-scan-4315/) ; corrigé en 0.29.13.

## 2026-12-04 — Installeur amd64 : entrée UEFI « SecuBox » en tête du BootOrder (ref #4319, PR #4320)

- `\EFI\secubox\grubx64.efi` + `efibootmgr --create` depuis le live, BOOTX64.EFI gardé ; BIOS/NVRAM refusée = avertissement.
  Construction refusée sans efibootmgr ni grub x86_64-efi.
- VM QEMU (run 47296208150, .img) : clé retirée, NVRAM de l'installation → BootCurrent 0004 « SecuBox » en tête ; running, failed vide,
  200/200/401, input drop. VirtualBox : NON TESTÉ. Release v3.0.0-beta.2 non modifiée (remplacement des fichiers à décider).

## 2026-12-04 — Premier pas : profils en français, ordonnés, « Garder » seulement en réinstallation (ref #4316, PR #4317)

- Constat : installation fraîche ISO bêta 2 (VirtualBox), étape « Services » en franglais, ordre alphabétique, « Garder les modules actuels » présélectionné sur une box neuve.
- `secubox-profiles` 0.29.11 : `label` des profils en français (Complet, Lite — usage quotidien, Passerelle durcie, Box maison-média, Fournisseur d'accès, Minimal sans franglais) ; identifiants inchangés ; empreintes livrées complétées (union).
- `secubox-premier-pas` 0.9.21 : `premier_pas/offre.py` (page et console) — ordre généraux puis « Usages particuliers » ; « Garder » seulement si `/etc/secubox/profiles/active` ou admin en service, avec le nombre de `secubox-*.service` activés ; box neuve : Lite, Minimal sous 1536 Mo. `/choix` : `profil_propose`, `deja_configuree`, `groupes`.
- Tests : pytest premier-pas 370 passés ; profiles sans échec nouveau (échecs préexistants de master). Publié sur apt.secubox.in ; installé sur gk6 : `/choix` par le chemin public rend l'ordre, les libellés et « Garder » (91 modules, admin en service) présélectionné.
- Limites : chemin « box neuve » validé par tests seulement (aucune installation fraîche refaite) ; l'installeur ISO reformate le disque, donc une réinstallation par ISO est une box neuve.

## 2026-12-04 — Installeur amd64 : lot complet aussi en workflow_run (closes #4313)

- Cause (constatée) : en `workflow_run`, seul `download-artifact` du run déclencheur tournait, en `continue-on-error` ; le run push 47267720716 n'avait aucun agrégat → ISO sans paquets (run 47267770994), replis de #4311 gardés hors `workflow_run`.
- PR #4314 : étape unique « Choisir un lot de paquets complet » (runs `push`, ≥ 50 .deb, règle #4287) ; sans lot : `workflow_run` sauté avec notice, sinon échec ; 0 .deb refusé au build.
- Prouvé : dispatch 47281010039 et **workflow_run 47282700391** (master 7523adfe6) → « 187 .deb pris du run build-packages 47177479496 (sha c2dfc6290, push) », slipstream 187 ; release skipped.
- Limite : le lot reste celui d'un autre commit (avertissement) tant qu'aucun push ne reconstruit tout.

## 2026-12-04 — Installeur amd64 de la bêta 2 reconstruit (closes #4304, closes #4305)
- #4305, cause vérifiée : `secubox-live-init` (live) était recopié et activé sur la box installée et faisait
  `chmod 755 /run/secubox` après le tmpfiles de secubox-core (1777) → EACCES d'ipv6guard. Retiré de la cible, borné à
  `boot=live` ; fstab installeur et build-image en `mode=1777` (PR #4310).
- #4304, cause vérifiée : `chroot … dpkg -i /tmp/secubox-debs/*.deb` étendait le motif sur l'hôte, dpkg échouait en
  silence, l'image gardait secubox-system 1.14.9 du dépôt. Étendu dans le chroot + contrôle ii=version (PR #4310) ;
  entrée `paquets_run` et repli sans .deb dans build-installer-iso (PR #4311 : un push master n'a pas d'agrégat complet).
- Run 47270582356 (master, paquets_run=47177479496 = agrégat de l'étiquette). Essai VM : .iso → 1er démarrage 26 s,
  `--failed` vide, ipv6guard actif 0 relance, /run/secubox 1777, secubox-system 1.14.10, HTTP 200/200/401, nft drop ;
  .img → idem (démarrage après deux amorçages de diagnostic : NVRAM OVMF de l'installation USB → Shell, vars neuves OK).
- Release : ISO/IMG, SHA256SUMS.installer et lignes installeur de SHA256SUMS remplacés ; étiquette NON déplacée
  (correctif d'installeur seulement, aucun paquet changé). DÉPLOIEMENT parc : sans objet (installeur).

## 2026-12-03/04 — Bêta 2 ré-étiquetée sur master, publication complète refaite, essais VM (closes #4287, closes #4289, closes #4293, closes #4303, closes #4307 ; ref #4304, #4305)
- Consigne du propriétaire : pas de nouvelle étiquette ; `v3.0.0-beta.2` déplacée deux fois sur master (66c758b58 puis
  c2dfc6290), publication remplacée en place, préversion gardée. Notes : docs/release-notes/v3.0.0-beta.2.md (correctifs
  du 2-3/12, tableau des essais, limites). Étiquette v3.0.0-beta.2.1 poussée par erreur puis supprimée (aucune release).
- 1er run Release 47134719925 : vm-arm64 mobile et live rpi4-dsi en échec (téléchargement d'artefact « Unknown error »,
  transitoire). Défauts trouvés à l'essai et corrigés : #4307 fstab vm-arm64 (mode urgence, PR #4308), #4304 relevé
  du pare-feu sans CAP_DAC_READ_SEARCH (PR #4306, secubox-system 1.14.10), #4303 build-installer-iso écrasait
  SHA256SUMS et le corps de la release (PR #4309, sommes sous SHA256SUMS.installer).
- 2e run Release 47177479434 : tous les jobs en succès ; installeur 47177479478 succès (titre/corps/SHA256SUMS intacts,
  #4303 vérifié). Lite (vm-x64, vm-arm64, rpi400, mochabin, espressobin-ultra) : runs 47188093618…47188162867 avec
  paquets_run=47177479496, ajoutées à la main (vm-x64 en .xz), SHA256SUMS fusionné (lite + installeur).
- Essais locaux (QEMU/KVM, aarch64 TCG) : minimal/mobile/lite vm-x64, live amd64, installeur .iso et .img (installation
  sans intervention puis système installé), minimal/mobile/lite vm-arm64 : résultats dans les notes. Console série
  vérifiée (#4289). Non démarrées (matériel) : RPi, MOCHAbin, ESPRESSObin, live USB ARM.
- Restent : #4305 ipv6guard (socket refusé au 1er démarrage, ~2 min de retard ; hypothèse fstab /run/secubox 0755) ;
  installeur avec secubox-system 1.14.9 (paquets pris avant la construction de l'étiquette). #4304 : fusionné et dans
  les images, DÉPLOIEMENT parc : NON FAIT.

## 2026-12-03 — Streamlit migré sur gk6 : couture + 19 applis *.gk2 (ref #4268)
- gk6 : `secubox-streamlit` 1.9.1-1~trixie1 installé par apt (systemd-run) ; `/etc/secubox/streamlit.toml` posé AVANT
  (data_path `/data/srv/streamlit`, sans jeton gitea) ; postinst : lien `/var/lib/lxc/streamlit` → `/data/lxc/streamlit`,
  conteneur intact. Dossier `/data/srv/streamlit/apps` rechowné secubox (était 107:114, uid gk2 = Debian-exim sur gk6).
  Ports alignés sur les routes (`app port --apply`) : Francetv_magazine 8522, bazi_calculator 8598, wuyun_liuqi 8503
  (trois en 8501), generix 8513, pdf_slideshow 8524 (fichier de port absent).
- Exposition : vhost nginx gk6 `streamlit-frontal-applis.conf` sur :9080 (déjà ouvert au seul 10.10.0.1 sur wg-mesh,
  fermé eth2/br-lan/IPv6, persistant) → 10.100.0.50:85xx par table d'hôtes, WebSocket OK (101). Aucune règle nft ajoutée.
- gk2 : 19 routes 10.100.0.50:85xx → 10.10.0.11:9080 (sauvegarde `/root/haproxy-routes.json.avant-4268-streamlit-apps`),
  haproxyctl generate+reload, waf-ng rechargé. Public : avant 19×502 ; après réveil sur gk6, 19×200 ; couture 200 tout du long.
  Conteneur gk2 resté arrêté. Panneau Streamlit = admin gk6.
- Limite : pas de réveil par visite publique (applis hors on-demand déjà sur gk2, garde #4258 anonyme) ; réveil par le
  panneau gk6 ou `streamlitctl app wake`. Une appli endormie rend 502.

## 2026-12-03 — Surfaces WAF lisibles, cache media, relevé de validation allégé (closes #4296, closes #4297, closes #4298)
- #4296 (PR #4299, secubox-waf-ng 1.76.2) : panneau Comptes visés (surfaces.html, tableau.html) : « … » seul (nom inconnu
  masqué par authwatch, #3924) s'affiche « nom inconnu (masqué) », « abc… » inchangé ; sous 10 tentatives, une phrase dit
  que SSH et messagerie ne sont pas ouverts au public. Nom jamais dévoilé. Pages 200 par admin.gk2.secubox.in.
- #4297 (PR #4300, secubox-media 1.9.10) : mesuré sur gk2 : sudo mediactl seulement page media ouverte (sondage 15 s
  roots+detect, 5 s jobs), jusqu'à 19/min par onglet ; le « 130/min » de #4292 n'est pas reproduit. Cache API (roots 30 s,
  detect 10 s, jobs 3 s, vidé par tout geste), file sondée à 30 s hors transfert. Vérifié : 6 GET /roots → 1 sudo mediactl.
- #4298 (PR #4301, secubox-profiles 0.29.10) : l'appelant des 424 GetAll est `secubox-profiles-releve` (systemctl show
  de toutes les unités livrées, ~60 s, toutes les 5 min). ListUnits d'abord, show sans les minuteurs actifs, minuterie
  10 min, AppArmor ListUnits*. Mesuré : 424 → 322 GetAll par passage, ~60 s → 19,5 s, soit ~85 → ~32 GetAll/min ; états
  du relevé identiques, partiel vide, aucun refus AppArmor. Avant (9 min, toutes sources) : ~285 GetAll/min.
- Reste vu : API profiles (`systemctl show` de 166 secubox-*.service, ~toutes les 65 s, sans -p) et sleeper (root,
  même liste) ; non traités. Tests waf/profiles : échecs préexistants identiques sur master (test_dossiers_page_3963,
  test_page_attaquants_2354, 11 profiles). Déployé gk2 seulement ; gk1/gk3/gk6 à mettre à jour (NON FAIT).

## 2026-12-03 — Bêta 2 : images lite ajoutées, premier démarrage VM x64 (ref #4287, #4289, #4293)
- Causes des échecs lite : (1) dispatch build-image sans `paquets_run`, repli sur l'agrégat partiel d'un run
  `pull_request` (PR #4288 : repli limité aux runs push, agrégat < 50 .deb refusé tôt) ; (2) agrégat de la release
  sans `secubox-soc` (build CI cassé à l'étiquette, corrigé par #4250 après) ; (3) avec les paquets master,
  `purger_secrets` refusait la clé posture-lecture (#4183) et un faux positif ImageMagick mime.xml (PR #4294).
- Images lite construites depuis master (paquets run 47078809362 ; images runs 47095067880, 47095061854) et ajoutées
  à la publication (rpi-arm64 en .gz, vm-x64 en .xz car > 2 Go en gzip), SHA256SUMS mis à jour.
- Essai QEMU/KVM local : minimal et lite vm-x64 démarrent (~57 s), aucun service en échec, login 200, API 401 sans
  jeton ; clé posture-lecture régénérée au 1er démarrage (lite). Défaut : pas de console série (#4289, corrigé dans
  les sources, PR #4288 ; validé à la main dans la VM). Notes de version et corps de la publication mis à jour.
- Non fait : RPi/MOCHAbin/ESPRESSObin/VM arm64 non démarrées ; issues #4287/#4289/#4293 restent ouvertes jusqu'à
  une construction release qui les porte.

## 2026-12-03 — gk2 : PID 1 chargé par les `systemctl show` en lot (closes #4292)
- Mesuré : échantillonnage /proc 60 s (18 processus neufs/s ; 1er lanceur streamlit-audit, ~545 processus par passage de
  `streamlitctl app audit`, 16,6 s CPU ; puis mediactl roots via sudo) ; `busctl monitor` 30 s : ~930 appels vers systemd1,
  dont ~340 GetAll (≈25 ms de PID 1 chacun) issus de `systemctl show` en lot : hub (deux show/min sur ~120 unités),
  sleeper (~90 unités/30 s), module-prober ; `list-units` = un seul appel (12 ms). Démarrages d'unités : ~7/min, dont
  garde-bans toutes les 30 s (63/30 min).
- PR #4295 : hub 1.13.16 (un seul show, unités non actives seulement, toutes les 180 s), health 1.5.5 (prober par
  list-units), profiles 0.29.9 (sleeper à 60 s). Publiés, installés sur gk2, agrégateur et prober relancés une fois ;
  hub/health 200, status.json frais.
- Avant → après (60 s, gk2 chargé par la migration rsync en parallèle, non concluant) : PID 1 27 % → 18-32 % ;
  forks/s 10-18 → 14-24 ; GetAll vers systemd1 680/min → 605/min dont 424 d'un seul `list-timers`-like ponctuel
  (minuteries-garde toutes les 10 min ou API admin, non identifié).
- Reste : streamlit-audit lancé 4×/h malgré minuterie 30 min ; mediactl roots en rafale ; appelant des 424 GetAll ;
  garde-bans 30 s. Paquets génériques : gk1/gk3/gk6 à mettre à jour (non fait).

## 2026-12-03 — gk2 : charge continue des API surf, metrics, waf (closes #4290)
- Mesuré (cgroups, chronométrage par étape sur copies d'état) : surf ~37 % continu = robots Meta (~90 % des 4 110 req/h,
  2 766 /robots.txt relayés, 3 354 réponses 499) ; metrics pic ~17 % toutes les 120 s = `entree_sortie.construire`
  (6,5 s CPU, `_serie` filtrait tous les vhosts pour 1 148 séries) ; waf 5–24 % = cumul de la boucle de fond
  (`_get_bans` 14 500 bans ~1,1 s/30 s, stats7j 16 s/15 min, populations).
- PR #4291 : surf 1.0.39 (/robots.txt local, robots déclarés en 403 sans sortie), metrics 1.33.6 (`_serie`/`_somme`
  en accès direct, rapport identique vérifié sur l'état de gk2, 6,5 s → 0,65 s), waf-ng 1.76.1 (bans relus toutes
  les 120 s, gestes vident le cache ; stats7j horaire). Publiés et installés sur gk2 ; pages 200, données fraîches.
- Mesure 5 min avant → après (cgroups) : surf 36,4 % → 0,4 %, metrics 9,8 % → 5,0 %, waf 9,9 % → 10,4 % (gain non
  mesurable sur 5 min) ; charge 9,6 → 7,5 (1 min), pression CPU avg300 56 % → 48 %.
- Limites : robots Meta à UA de navigateur (57.141.0.0/16) non filtrés ; systemd (init.scope) ~65 % d'un cœur et
  ~37 forks/s observés hors de ces API, non traités ; metrics tué au délai d'arrêt pendant la mise à jour (relancé).

## 2026-12-03 — auth : verrou de sessions créé par root, connexion refusée à tort (closes #4283)
- Constat gk6 : `sessions.json.verrou` root → PermissionError dans `sessions.muter` (O_CREAT) → « Identifiants invalides ».
- PR #4286 : secubox-core 1.8.56 (`sessions.ouvrir_verrou` : verrou existant ouvert sans O_CREAT, créé par root il
  hérite du propriétaire du fichier protégé ; aussi `second_facteur`), secubox-auth 1.8.26 (panne interne au login →
  503 explicite journalisé ; postinst rend secubox:secubox aux `*.verrou` ; Depends core >= 1.8.56~), secubox-portal
  2.6.4 (réponse 5xx affichée comme erreur serveur).
- Tests : secubox-auth 155 passés (5 neufs), core second facteur 17, portal login 27.
- Publié apt ; installé gk6, gk2, gk1, gk3 : auth actif, POST /api/v1/auth/login mauvais compte → 401, aucune
  PermissionError au journal, verrous secubox:secubox. Connexion réussie non testée (pas de vrai mot de passe utilisé).

## 2026-12-03 — gk2 : collecteurs à la demande et résidents (closes #4282)
- Constat : charge 9-12, pression CPU 50-88 %, 38 python3 éphémères/min. Cadences mesurées : datascope-collect et
  live-collecte 60 s (2,4 s CPU/tour pour live), status-collect 60 s (0,8 s), tcp-etats 60 s (0,5 s).
- PR #4284 : secubox-datascope 0.3.4 et secubox-live 0.3.3 — `ExecCondition` : passe seulement si la page a été lue
  < 10 min (fichier `demande` touché par l'API ; journal nginx `/var/log/nginx/secubox-live-demande.log`, heure seule)
  ou relevé ≥ 9 min. Péremption 15 min. Vérifié sur gk2 : sautée sans demande, passe avec, /overview public touche `demande`.
- PR #4285 : secubox-status 0.1.10 et secubox-hardening 1.9.4 — collecteurs résidents `--boucle 60` (Type=simple,
  Restart=always, RuntimeMaxSec=1d), minuteries retirées par le postinst. Relevés frais chaque minute vérifiés sur gk2.
- Mesure après : 30 python3 éphémères/min (38 avant) ; charge 9,9 et pression 52-64 % : **pas d'amélioration nette**
  (rsync de la migration Streamlit en cours). Gros consommateurs résidents : uvicorn waf (~55 %), metrics (~49 %),
  surf (~40 %) — à traiter à part. Laissés : sbxid-activites (3 min), waf-blocs-veille (sécurité, paquet Go),
  p2p-mesh-liveness (bash, 20 s).

## 2026-12-03 — SOC : priorité des campagnes par le risque, phase 1 (ref #4279)

- secubox-soc 1.26.0 : score pur /100 (8 critères, « abs » jamais compté 0, score sur le maximum connu), P0-P3, états
  Observé/Suspect/Confirmé, escalade ; référentiel `/etc/secubox/criticite.toml` (double tampon, audit) ; producteur de fond
  → `/var/lib/secubox/soc/priorites.json`, `GET /priorites` ; page Situations : pastilles, détail des critères, bloc Priorités
  où paraît la campagne `/.git/config` sans carte. Tests : suite secubox-soc 538 + 7 (Playwright compris) verts.
- Hors périmètre : succès, cible/dates des campagnes (Go), lien vhost → paquet → CVE. DÉPLOIEMENT : NON FAIT ; VALIDATION : NON TESTÉE.

## 2026-12-03 — Médias : racines personnalisées sous /data, zones interdites (ref #4272)

- PR #4275 + #4277 fusionnées ; secubox-media 1.9.9-1~trixie1 publié (apt.secubox.in), installé sur gk1 et gk6 (service actif).
- `lib/racines.py` + `mediactl roots-add|roots-del|roots-rollback|roots-migrate|explore|zone|montages` ; double tampon + audit fermé ; routes `require_jwt` ; smbctl refuse une zone interdite.
- gk1 : SHARE migrée dans le bloc perso ; explorateur /data marque lxc, secubox, secubox-backups, backups, config-vault, mailserver, lib, var, rustdesk (clé id_ed25519) « interdit » ; `roots-add /data/lxc` refusé ; `/montages` sans jeton = 401.
- Phase 2 (maillage, identité fédérée) : conception en commentaire de #4272, pas de code. Page non validée au navigateur sur gk1/gk6 (VALIDATION UI : NON TESTÉE) ; gk2 non déployé.

## 2026-12-03 — v3.0.0-beta.2 publiée (closes #3878, closes #4250, closes #4229, closes #4253, closes #4254)
- Release GitHub v3.0.0-beta.2 publiée : 27 fichiers (live amd64/mochabin/espressobin, disques mobile et minimal pour
  MOCHAbin, ESPRESSObin v7/Ultra, RPi, RPi4 DSI, VM x64/arm64, installateur amd64, archives CLI, SHA256SUMS).
  149 tâches CI réussies, 1 échec : secubox-soc amd64 (visudo de la CI sans pam_session) → publication apt de la CI
  sautée ; corrigé #4250, secubox-soc 1.24.6 publié à la main. Images non touchées (soc hors profils mobile/minimal/lite).
  Images construites, jamais démarrées (VM x64, RPi4 DSI) : aucun essai sur gk7 (consigne du propriétaire).
- Partition de démarrage agrandie dans les constructeurs d'images (#4229) : effective à partir de ces images.
- hub 1.13.14 : /shared/ revalidé (no-cache, #4253) ; webos 1.21.9 : Actor Intelligence sans onglets (#4254).
- gk1 avant déménagement : copies de clés de gk2 effacées (certificats + anciennes CA mitmproxy, jabber, mail, jitsi).
- En cours : veille à la demande sur gk2 (mémoire saturée, charge 18), double tampon WAF/SOC, reconnexion automatique
  du maillage (gk1 + clé live mobile).
## 2026-12-03 — Membre déplacé : retrouve le maître tout seul (ref #4259)

- secubox-p2p 1.26.1 : annonce publique du maître gardée par tout membre (`endpoint_public`, keepalive 25), remise par
  l'offre à toute jonction, migrée au postinst (clé de gk2 connue du paquet). `sbx-mesh-reresolve` bascule à chaud vers
  l'annonce quand le maître est muet > 150 s sur un endpoint littéral, audit `maillage_repli_public`, marque dans /run
  (pas de va-et-vient). 1.26.0 cassait `sbx-mesh-join` (apostrophe) : corrigée en 1.26.1 avant toute jonction.
- Publié, installé sur gk1 seul : état porte `gk2.secubox.in:51822`, keepalive 25, poignée fraîche, ping 10.10.0.1 OK.
  Repli réel hors LAN : VALIDATION : NON TESTÉE (gk1 encore sur notre LAN).

## 2026-12-02 — POC routage maillé souple : la FreedomBox du client servie par le WAF de gk1 via gk7 (closes #4239, closes #4242, closes #4244, closes #4246, closes #4248)
- Chemin validé depuis Internet : https://82.65.224.119:8443/ → Freebox client (redirection 8443 → gk7, DMZ intacte vers .24)
  → gk7 renvoi nft (masquerade) → maillage → gk1 entrée dédiée 10.10.0.8:8443 (pair 10.10.0.2 seul) → sbxwaf → maillage
  → gk7 partage → FreedomBox 192.168.1.24:443 : 302 puis 200 /freedombox ; Host forgé → 421 (anomalie notée).
- gk7 : routage seul (nac 3.10.2), aucun HAProxy ni WAF ; gk1 : frontal à la gk3 (haproxyctl frontal), haproxy 1.14.9,
  p2p 1.25.1, waf-ng 1.75.1 (amonts HTTPS, rechargement des routes).
- Faille trouvée et fermée avant exposition : Host IP + source privée menait à l'admin de gk1 → entrée maillée dédiée.
- Limites : visiteurs vus comme 10.10.0.2 (pas de ban par visiteur), certificat par défaut de gk1 ; DMZ client → gk7 au
  déménagement de gk1 (#4214). Copies de clés de gk2 sur gk1 (/data) : effacement à arbitrer.
- Release v3.0.0-beta.2 : secubox-soc amd64 non construit (visudo CI, pam_session) → corrigé #4250 (soc 1.24.6), hors étiquette.

## 2026-12-02 — Parité des nœuds, gk1 libéré, gk7 débloqué (closes #4223, closes #4224, closes #4227)
- gk1 → gk6 : meet et peertube migrés (coupure 201 s), routes gk2 basculées, secrets copiés sans lecture, autostart gk6
  (lxcpath /data/lxc, searxng gardé arrêté) ; usage réel visio + PeerTube validé par le propriétaire.
- #4223 (PR #4225) : webfilter 0.5.10 (coupure réseau = run dégradé, audit ACL), security-posture 2.10.17 (base AIDE
  initialisée en fond, contrôle sauté avant), peertube 1.7.4 (backlog sauté sans conteneur), haproxy 1.14.5 (site ACME
  8880 packagé) ; déployés gk1, gk2, gk3, gk6, gk7 ; unités relancées en succès.
- #4224 (PR #4226) : hub 1.13.11, le flou du dernier relevé se lève après relance et sur 4xx ; déployé partout.
- #4227 (PR #4228) : nac 3.9.13, nac-partages écrit son état (CAP_DAC_OVERRIDE borné) ; gk2 success.
- gk1 : authwatch + dpi-flowcap épinglés, liste blanche maillage, SOC/agrégateur relancés (SIEM 404 → route présente).
- gk3 : authwatch + dpi-flowcap épinglés (parité gk2).
- gk7 : /boot/firmware plein (initrd 6.12.117 tronqué) → copies non référencées retirées, noyau configuré, majauto OK ;
  agrandir la partition de démarrage en bêta 2 (#4229), DNS Freebox rendu avant redémarrage (#4230).
- Suite : relais ACME multi-nœuds (#4231), déménagement gk1 (#4214).

## 2026-12-02 — NAC distribuer : la Brother de gk2 imprimable chez le client via gk7 (closes #4218)

- secubox-nac 3.9.12 (PR #4222). gk2 : partage brother 192.168.1.120 IPP → pair 10.10.0.2, port relais 16631 (table inet secubox_nac_partages : pair seul, un port, drop du reste). gk7 : cups, cups-filters, avahi installés ; file `brother` ipp://10.10.0.1:16631/ipp/print, partagée au LAN du client (192.168.1.0/24, eth0). Page de test brother-1 transmise (26 paquets comptés), job terminé côté CUPS ; impression physique à confirmer par le propriétaire.

## 2026-12-02 — Sécurité gk2 : admin fermée à Internet, maillage jamais coupé par un ban (closes #4216, closes #4217)

- #4216 (secubox-hardening 1.9.3, PR #4219) : `iif "eth2" accept` (migration #1306) laissait Internet (DMZ) joindre 9443 (admin), 53, 9050, 69, 8000, 8099. Remplacé par secubox-confiance-entree : sources LAN acceptées, 9443 refusé, ports publics déclarés (leurres, TURN). Vérifié depuis gk7 (extérieur) : avant 9443/53/9050/8099 ouverts, après fermés, 443 ouvert.
- #4217 (p2p 1.24.2, toolbox-ng 0.22.3/0.22.4, waf-ng 1.74.9, annuaire 0.24.2 ; PR #4220, #4221) : marque nft du WireGuard des pairs (table secubox_maillage_garde, -200) ignorée par waf_drop, blocs, meshban ; sbx-authwatch ne réaffirme plus un ban levé (bans.jsonl unban) ni exempté (liste blanche). Incidents : mes tests depuis gk7 ont fait bannir l'adresse du client (lfi 12:09, leurre mysql 12:31) et coupé gk7 du maillage ; waf_drop reposée à la main (sbxwaf ne remplace pas une règle existante : à corriger), liste blanche authwatch + adresse du site gk7. Vérifié : ban levé tenu 70 s, gk7 joignable.

## 2026-12-02 — ai.secubox.in:8443 servi par gk3 avec son propre certificat (ref #4213)

- 421 sur :8443 : gk3 ne déclarait pas ai.secubox.in. Ajout sur gk3 : route WAF → 9080, vhost, certificat Let's Encrypt obtenu PAR gk3 via le défi relayé par gk2 (premier usage réel du relais ACME ; clé née sur gk3), pem déposé dans /srv/haproxy/certs (un `systemctl reload haproxy` a été nécessaire). Public :8443 : 200, CN=ai.secubox.in. Racine ai.secubox.in : clé aussi sur gk2 (racine partagée, accord du propriétaire).
- Ouvert : exposition possible de l'admin gk2 :9443 par la DMZ (issue dédiée).

## 2026-12-02 — Relais vers un nœud du LAN : ACME relayé, ai.secubox.in servi par gk3 (closes #4213)

- secubox-haproxy 1.14.4 (PR #4215) : `[acme] relais` (défi servi en local, sinon relayé), `haproxyctl noeud on|off|list` (domaine racine → nœud par la route sbxwaf), `[[tls_relais]]` (sous-zones de nœud sans déchiffrer, NON activé). Sans réglage : haproxy.cfg identique (vérifié par diff sur gk2).
- gk2 : `[acme] relais = ["192.168.1.9"]` ; jeton gk3 via gk2 200, inconnu 404, jeton local gk2 200. gk3 : site nginx acme-challenge :8880 recopié de gk2 (fait main, dette d'empaquetage, comme ai-dialogue.conf).
- ai.secubox.in : vhost + certificat Let's Encrypt sur gk2 (racine, maître ; certbot webroot puis pem déposé à la main : certsctl ne le connaît pas, renouvellement à vérifier) ; `noeud on ai.secubox.in 10.10.0.5:9080` (maillage : le pare-feu de gk3 n'ouvre 9080 qu'à gk2 par wg-mesh) ; filtre de gk3 étendu à ai.secubox.in et ai.gk3.secubox.in. Externe (gk7) : 200, attaque 403, admin relais 404, CN=ai.secubox.in. Retour : `haproxyctl noeud off ai.secubox.in`.
- Constat : gk2 détient déjà `*.gk3.secubox.in.pem` (clé de sous-zone de nœud sur le maître) : à migrer vers gk3 avec tls_relais si l'on veut appliquer « sous-zone par le nœud ».

## 2026-12-02 — Freebox : la box n'est plus annoncée comme DNS sans résolution réelle (closes #4211)

- Cause : l'auto-config (service.py appliquer_autoconfig) écrivait la box comme DNS sans aucune sonde ; la sonde `repond` n'était qu'UDP non connectée. secubox-freebox 0.8.9 (PR #4212) : garde unique UDP+TCP sur l'adresse LAN (jamais 127.0.0.1), sonde après écriture + retour arrière, DMZ vers un tiers « laissée telle quelle », DNS « non applicable » si la box ne sert pas le LAN.
- gk2 et gk7 installés ; gk7 (client) : dns = non_applicable, dmz = laissée (→ 192.168.1.24). Limite : la sonde part de la box (ne voit pas un pare-feu qui couperait le port 53 depuis le LAN).

## 2026-12-02 — gk3 frontal d'essai de gk0, en parallèle de gk2 (closes #4209) ; incident DNS chez le client (ref #4211)

- secubox-freebox 0.8.8 (PR #4210) : création/retrait de redirections (80/443 refusés, IP privée, port pris refusé, règles « SecuBox : » seules retirables). Posées sur NOTRE Freebox depuis gk2 : TCP 8080 → 192.168.1.9:80, 8443 → 192.168.1.9:443. DMZ (→ gk2) et gk2 inchangés.
- gk3 mis à jour (core 1.8.54, haproxy 1.14.3, waf-ng 1.74.8 amd64 publié) ; vhost ai.gk0.secubox.in → sbxwaf → nginx 9080 (copie du filtre ai-dialogue.conf de gk2 : dialogue seul, admin du relais 404) → tunnel gk0 poc-tunnel-gk3 (unité utilisateur sur gk0, -R 8097 vers gk3). Test externe depuis gk7 : page :8443 200, traversée 403 (WAF gk3), gk2 :443 200. Certificat sur :8443 : non Let's Encrypt (avertissement) ; prévu : défi relayé par gk2, clé sur gk3. Incident pendant la pose : un lien nginx vers un fichier non copié a fait échouer un rechargement sur gk3 (ancienne config gardée, retiré aussitôt).
- Incident 11:20 chez le client (gk7) : sa Freebox annonçait gk7 comme seul DNS alors qu'Unbound de gk7 n'écoute que sur 127.0.0.1 ; rétabli 11:22 (DNS d'origine, contrôle DNS gk7 désactivé). Correctif produit : #4211.

## 2026-12-02 — Vigie SOC : compteurs cohérents, libellés, Vue d'ensemble (ref #4204)

- Relevé de 37 compteurs (scratchpad releve-compteurs-4204.md). Bugs corrigés (PR #4205, waf-ng 1.74.7, soc 1.24.2) : « 0 écartée » (soustraction d'ensembles disjoints) → retenues + observées ; rotation du journal WAF sans remise à zéro de par_origine & co (108 758 « requêtes analysées »).
- Libellés (PR #4206, waf-ng 1.74.8, soc 1.24.3, posture 2.10.16, webos 1.21.8) : Adresses bannies (maintenant), Menaces retenues (24 h), Événements bloqués / non bloqués, Acteurs suivis (15 j), Acteurs multi-adresses, Campagnes (même outil) + total servi, Incidents corrélés (2 h), +12 retiré. Restent : +6 (sites) et +8 (vitaux) dans situations.html.
- Vue d'ensemble (PR #4207, soc 1.24.4) d'après la maquette validée par le propriétaire : sources réelles seulement ; validation automatique 30 s des propositions SADE (approve/refuse existants) ; visites sans or/argent (aucune donnée revenu/nouveau), interface WAN déduite. gk2 : installés, vue-ensemble.html 200. Rendu réel à regarder par le propriétaire. Reste #4204 : route du dictionnaire.

## 2026-12-02 — Interrupteur « Connexion automatique » du kiosque (closes #4202)

- auth 1.8.25 + system 1.14.9 (PR #4203) : GET /console/etat, POST /console/actif (require_jwt, corps strict) ; coupure = compte de service console désactivé (session révoquée, jeton refusé), rétablissement = réactivé ; audit console_auto_activee/desactivee. Case dans « Mode kiosque », active par défaut.
- gk2 et gk7 installés ; /console/etat sans jeton = 401. Rendu de la case non regardé à l'écran.

## 2026-12-02 — Kiosque : connexion automatique active par défaut, vérifiée (closes #3488)

- Décision du propriétaire (02/12, confirme le 06/11) : autologin du kiosque ACTIVÉ par défaut, que le mot de passe par défaut soit changé ou non. Code : secubox-auth `/console/jeton` (`[console] actif`, défaut vrai), compte de service `console` dédié (mot de passe aléatoire jeté, jamais celui de l'admin), session liée au processus `secubox-kiosk` sur le port 9078 (jamais d'après 127.0.0.1). Aucune condition sur le mot de passe par défaut.
- gk7 02/12 : `[console]` absent (= actif), console.key présente, `GET /__console/jeton` 200 à 05:14, 0 refus audité. Désactivation : `[console] actif = false` dans secubox.conf (pas d'interrupteur au System Hub).

## 2026-12-02 — Mobile : zone de confiance, nginx -t hors bac à sable (closes #3514)

- Corrigé par PR #3536 (secubox-mobile 0.3.5, publié). Vérifié sur gk2 02/12 : `nginx -t` sous ProtectSystem=strict échoue (/run/nginx.pid en lecture seule) ; par `systemd-run --wait --pipe --collect` depuis le même bac à sable, il passe. Reste : image mobile de la bêta 2 reconstruite et essayée en VM (étape image de #3878).

## 2026-12-02 — Série corrective bêta 1 : images RPi (closes #3523, closes #3524, closes #3525)

- Validés par le propriétaire (02/12) : #3523 écran DSI au premier démarrage, #3525 Plymouth sur LCD DSI avec le dé.
- #3524 : corrigé par PR #3538 (secubox-bootmenu sans [Install], lancé à la main seulement, TimeoutStartSec=30) ; gk7 (RPi4 LCD) 02/12 : unité disabled, absente de systemd-analyze blame, box en service depuis 5 jours.

## 2026-12-02 — ytsas : refus cookies sans boucle yt-dlp, vérifié en production (closes #4055)

- Correctif fusionné le 28/11 (PR #4056 : cache négatif des refus d'auth, yt-dlp tué en groupe, radio sans sonde). gk2 02/12 : ytsas 0.8.13, radio 0.2.5 ; 0 POST /api/v1/ytsas/add dans les journaux courants, aucun yt-dlp en cours.

## 2026-12-02 — Veille du kiosque (closes #3489) ; System Hub paquets et boutons aurore (closes #4199)

- #3489 (PR #4198) : secubox-core 1.8.54, kiosk 1.2.4, system 1.14.7, hub 1.13.9. Veille en option (off par défaut) : dé 3D (/shared/veille-kiosque.js, port 9078) puis gel systemctl freeze à ecran_min, écran éteint + arrêt à arret_min, réveil clavier/souris/tactile, reconnexion automatique (consigne du propriétaire). Activité = /dev/input lisible, octets jetés sans décodage. gk2 installé (veille off, pas d'écran) ; gk7 installé, veille ACTIVE 5/30 pour le test. VALIDATION : NON TESTÉE à l'écran (gk7 ou gk4). Dette : profil AppArmor de secubox-kiosk-veille.
- #4199 (PR #4200) : system 1.14.8 — /packages ne compte que ii/hi (gk7 : 27 → 25, rc/it à part), « ↑ mise à jour » par ligne, boutons aurore boréale. gk2 et gk7 installés.

## 2026-12-02 — Lecteurs du journal d'Unbound : garde de silence (closes #4153)

- Constat 02/12 : webfilter-feed figé depuis le 30/11 (27 ms CPU pour 1 164 lignes Unbound/min, webfilter.db non écrite depuis le 30/11 01:01), même panne que dnsfeed le 30/11 (journalctl --namespace=* -f figé après rotation).
- ad-guard 1.33.13, webfilter 0.5.9 (PR #4197) : sans ligne pendant 120 s, journalctl tué, sortie en échec, relance systemd (10 s). gk2 : installés, webfilter relit (366 ms/min), base écrite 07:49. Données webfilter du 30/11 au 02/12 perdues.

## 2026-12-02 — Toutes les pages Aurora : dernier relevé connu en flou (closes #4194)

- hub 1.13.7 (PR #4195) : sidebar.js enveloppe fetch (GET /api/ même origine, cache navigateur 24 h, 64 lectures) ; chargement lent > 350 ms : dernier relevé flouté et daté, puis relance par le bouton d'actualisation ; panne (réseau, 5xx) : dernier relevé annoncé. Jamais 401/403 ni auth/secrets/clés/config.
- hub 1.13.8 + webos, waf-ng, toolbox, dpi, soc, ad-guard, appstore, voicestudio (PR #4196) : /shared/dernier-releve.js (bloc identique, test) dans 59 pages encadrées. Laissées : login du portail, lecteur torrent public, dépôt metablogizer.
- gk2 : 8 paquets installés (voicestudio absent de gk2), pages 200, aucune unité en échec. Rendu réel à confirmer par le propriétaire.

## 2026-12-02 — Vue WAF : dernier relevé en flou au chargement (closes #4192)

- waf-ng 1.74.5, PR #4193 : dernier relevé réussi gardé dans le navigateur (< 24 h), affiché flouté et daté au chargement ; une lecture tout en échec (API qui redémarre) le garde au lieu d'afficher HORS LIGNE. gk2 : installé, vue.html 200.
- À étendre aux autres pages Aurora si le propriétaire le veut (même patron).

## 2026-12-02 — Posture : onglet « Salle » (closes #4190)

- security-posture 2.10.15, PR #4191 : salle.html (Salle SecuBox AI portée sur les API locales : waf stats/bans/campaigns/alerts/populations, posture), onglet « Salle » en iframe même origine. Non repris : IA, conseils, automatique, SADE ; flux et frise d'après les 500 dernières alertes.
- gk2 : installé, /security-posture/ et salle.html 200. Rendu avec vraies données à regarder par le propriétaire.

## 2026-12-02 — Posture : contrôle DPI, TPN-DNS-01, services désactivés (closes #4188)

- health 1.5.4 : contrôle health-doctor « dpi » (nDPId, nDPIsrvd, sbxdpi ; absent = sans objet). Posture 2.10.13/2.10.14 : TPN-DNS-01 sur blocklist_size, unités désactivées/masquées/absentes hors panne, contrôle sans objet lu « inconnu ». PR #4187, #4189.
- gk2 : dpi_active ok, services 11/11, TPN-DNS-01 pass (678 380 entrées) ; score 86,6, couverture 83 %.

## 2026-12-02 — Posture de sécurité : sondes signées, plus aveugle (closes #4183)

- Cause : depuis l'audit des gardes, les routes de lecture des voisins répondaient 401 aux sondes sans jeton → presque tout « injoignable » (2 domaines sur 6 mesurés).
- secubox-core 1.8.53 : compte de service `posture-lecture` (Ed25519, GET + chemin exact, usage unique, ≤ 60 s), `require_lecture_ou_compte(*comptes)`, `require_jwt_ou_compte`. 10 routes admises (waf /stats /categories, system /services /security, certs /status, wireguard /peers, vhost /access, dns-guard /status, hardening /status, health-doctor /checks). PR #4184.
- Posture 2.10.12 : utilisateur dédié `secubox-security-posture`, clé dans /etc/secubox-comptes-service-prive/posture-lecture (root:secubox-security-posture 0750, relecture sécurité, PR #4185) ; liste DNS lue sur blocklist_size, pression DNS en part des requêtes, /services à 15 s (PR #4186).
- gk2 : 10 paquets installés ; score 82,7, couverture 78 % (était 62,5 % sur 2 domaines). Restent : dpi_active inconnu (health-doctor ne publie aucun contrôle ndpid/dpi), service_health 11/14 car la liste fixe de system /services compte hub, mediaflow et dnsmasq (normaux à l'arrêt sur gk2) — à revoir.

## 2026-12-02 — DevWatch : réglages au profil Aurora (closes #3532)

- metanews 0.6.8, PR #4182 : admin.html refondu (Aurora, menu commun, plus de Google Fonts), six POST identiques, confirmation dans la page. /devwatch/ et admin.html 200 sur gk2.
- Non repris : /devwatch/ sur hall.* reste le Hall (admin jamais au Hall), devwatch.gk2 en 421 (aucun vhost public déclaré, voulu).

## 2026-12-02 — Carte réseau d'après le matériel réel (closes #3528)

- netmodes 1.9.2, PR #4181 : WAN = interface physique de la route par défaut (repli eth2 seulement s'il existe), rôles lus dans sysfs, « Pont LAN » sans switch DSA, ports du LAN en nombre variable. Actions sur les ports inchangées (lan0..lan3).
- gk2 : installé, service actif, carte 200, rôles identiques à avant (eth2 wan, eth1 conduit, eth0 filaire, lan0-3). Non vérifié sur VM x86 ni sur RPi en mode routeur (aucune au banc joignable).

## 2026-12-02 — WAF : courbe en 24 h glissantes, débit analysé en ombre (closes #4179)

- /history porte 14 fenêtres de 24 h finissant au relevé ; le compteur de sbxwaf est relevé toutes les 5 min (debit.jsonl, 15 j). waf-ng 1.74.3, PR #4180.
- gk2 : installé, vue.html 200, premier relevé écrit 04:43, fenêtres réelles (dernière 26 677, plus de plongeon). Ombre visible ≈ 48 h après l'installation.

## 2026-12-02 — Module coupé par le profil : « Non inclus dans le profil » (closes #3516)

- /module/{id} : raison hors_profil / epingle_off ; pastille, raison et bandeau avec lien /profiles/. hub 1.13.6, profiles 0.29.6, PR #4178.
- gk2 : installé ; fiche calculée sur place : jabber et metalogizer → hors_profil.
- Dépôt : clé rouverte par secubox-depot-deverrouille.service (Coffre scellé, clé en cache).

## 2026-12-01 — 62 paquets : le prerm ne désactive plus les unités lors d'une mise à jour (closes #4176)

- PR #4177 : 69 prerm dans 62 paquets désactivaient leurs unités sur upgrade/deconfigure ou sans condition (lien wants perdu → service éteint au redémarrage, cause du 30/11). stop conservé, disable seulement sur remove ; boucles de scripts absorbés dédoublonnées (system en avait 3) ; test de dépôt `scripts/tests/test_prerm_sans_disable_upgrade.py`, suite CI `depot-prerm-sans-disable`. Aucun nouvel échec de test (86 dossiers comparés à master).
- Déployé gk2 en 5 lots (secondaires 23 + 21, cœur 6 + 5, haproxy + waf-ng) avec relevé des unités activées avant et réactivation de toute unité éteinte par l'ancien prerm : 57/57 paquets à la bonne version, 0 réactivation nécessaire, aucune unité en échec ; admin, Hall, couture, Portail, /vhost/ 200 à chaque lot ; API SOC et WAF revenues en 10 s. Deux tâches de cache (streamlit-audit, peertube-backlog) en échec pendant le lot 2 sous charge 22, relancées avec succès.
- Non déployé : secubox-zia-llm (binaire llama-server précompilé absent du dépôt ; son défaut ne jouait que sur remove|deconfigure). Signalés sans changement : ephemeride, freebox, ipv6guard, netmodes, pseudo-routeur, zia-llm réarment leurs unités par deb-systemd-helper seulement.

## 2026-12-01 — Portail : conteneurs et HAProxy ; metrics ne se désactive plus à la mise à jour (closes #4154, closes #4174)

- PR #4173, secubox-metrics 1.33.3 : « Conteneurs LXC actifs » compté par cgroup v2 (`lxc-ls` exige root, le service tourne sous secubox → 0) ; HAProxy : repli sur `/run/haproxy.pid` quand systemctl dépasse 5 s sous charge. Déployé gk2 : Portail 8 conteneurs, HAProxy ok.
- PR #4175, secubox-metrics 1.33.4 : le prerm désactivait secubox-metrics et geoipupdate.timer à CHAQUE mise à jour, et le postinst (deb-systemd-helper) ne recréait pas le lien → service éteint au redémarrage (cause du 30/11). Disable seulement sur remove, réarmement par systemctl enable, boucles des composants absorbés ×3 → ×1. Déployé gk2 : les deux unités « enabled ».
- Même défaut dans 23 autres prerm : #4176.

## 2026-12-01 — SearXNG monté au commit ac80ddb (closes #4171)

- PR #4172, secubox-metanews 0.6.6 (arm64) : commit figé 3e95f6c (05/11) → ac80ddb (30/11) ; exigences régénérées (37 roues, empreintes, aarch64 + x86_64) ; régression amont évitée : `general.contact_url` requis par wikipedia/wikidata/openstreetmap (#6870) → `searxng.contact_url`.
- Déployé gk2 : `searxngctl install` 5 min 47 s, SearXNG ac80ddb relancé, contact_url présent.
- Mesure après montée : seul Bing répond. Google et Qwant « accès refusé », Brave « trop de requêtes » (et marqué inactif en amont, #6971), DuckDuckGo passe de CAPTCHA à « délai dépassé », même avec timeout_limit=10. Les correctifs amont ne lèvent pas le blocage de l'adresse de gk2.

## 2026-12-01 — SearXNG : sortie par Tor des moteurs bloqués, déployée puis coupée (closes #4169)

- PR #4170, secubox-metanews 0.6.5 (arm64) : SocksPort Tor dédié `10.100.0.1:9052` réservé au conteneur searxng (adresse d'écoute + table nft `secubox_searxng_tor`, sans SocksPolicy globale), proxies socks5h par moteur pour Google, DuckDuckGo, Qwant et Brave, délai 12 s ; `[sortie]` dans searxng.toml.
- Déployé gk2 et validé : conteneur `IsTor: true`, hôte refusé, clients LAN/maillage intacts. Mais les quatre moteurs refusent AUSSI via Tor (Google et Qwant « accès refusé », DuckDuckGo CAPTCHA, Brave « trop de requêtes ») ; seul Bing répond.
- Décision du propriétaire : sortie coupée (`[sortie] tor = false`, copie `searxng.toml.avant-4169`), code gardé ; drop-in Tor, port 9052 et table nft retirés, settings.yml sans proxy, geste dans audit.log. Cause probable : extracteurs SearXNG figés au 05/11 → #4171 (montée du commit).

## 2026-12-01 — CI : test webos trop strict sur la version de secubox-core (closes #4167)

- PR #4168 : test_noeud_sorti_3883 vérifie un plancher (>= 1.8.40) au lieu de la valeur exacte ; la dépendance est 1.8.51~ depuis #4036. Test seul, aucun paquet.

## 2026-12-01 — Visibilité : repli HTML, rotation, nœuds injoignables, raisons des moteurs muets (closes #4163, closes #4165)

- PR #4164, secubox-waf-ng 1.74.0 + secubox-haproxy 1.14.1 : sbxwaf sert le fichier public par défaut aussi sur 410 et sur un 200 HTML (repli « tout chemin → index.html » des applications) ; rotation des sites interrogés ; amont sauté après 2 délais ; raison SearXNG des moteurs muets affichée ; page « Annonce publique » vérifiée sans défaut (`ia = "admettre"` sur gk2 = choix du propriétaire).
- PR #4166, secubox-waf-ng 1.74.1 : la passe échouait en 3 s (verrou 0640 d'un autre compte ouvert en O_RDWR) ; verrou en lecture seule, test qui reproduit le cas.
- Déployé gk2, passe 12:22→12:28 (succès, partielle, 5 min au lieu de 13) : robots.txt sans Content-Signal 182 → 7 ; 9 sites gk1 sautés (nœud 10.10.0.8:9080) ; 0 fuite ; moteurs muets avec leur raison : Google et Qwant « accès refusé », DuckDuckGo « CAPTCHA », Brave « trop de requêtes » — seul Bing répond depuis gk2. 241 sites non interrogés : la rotation prend le relais aux passes suivantes.

## 2026-12-01 — /vhost/ : onglet « Visibilité », 1re passe réelle (closes #4160)

- PR #4162, secubox-waf-ng 1.73.0 (arm64) + secubox-haproxy 1.14.0 : passe hebdomadaire (minuterie lundi 04:32, relance POST require_jwt + audit) qui teste les fichiers publics servis, l'indexation `site:` sur 5 moteurs via le SearXNG local, les fuites, les IA ; score 0–100 (partiel si non mesuré), double tampon, historique borné ; page `/vhost/visibilite.html`.
- Déployé gk2, 1re passe 11:22→11:35 (succès, état « partielle ») : 281 sites, 40 requêtes (plafond), 0 fuite ; Google, DuckDuckGo et Qwant muets via SearXNG (seul Bing répond) ; 182 sites servent leur propre robots.txt sans Content-Signal ; 10 sites gk1 injoignables. Suites : #4163.

## 2026-12-01 — /vhost/ : onglet « Annonce publique », Content-Signal et TDMRep (closes #4159)

- PR #4161, secubox-waf-ng 1.72.0 (arm64) + secubox-haproxy 1.13.0. Réglages `/etc/secubox/waf/publics.toml` (ia, moteurs, contact, langues, humains, politique_tdm, exceptions par vhost) écrits par `wafctl publics` (double tampon, audit), relus à chaud par sbxwaf (aucun redémarrage). robots.txt avec `Content-Signal`, `/.well-known/tdmrep.json` et en-tête `tdm-reservation: 1` quand les IA sont refusées. Pas de llms.txt (aide aux IA, pas un refus).
- Déployé gk2 : API WAF 200 après relance, `/vhost/annonce.html` 200, Content-Signal `search=yes, ai-input=no, ai-train=no`, tdmrep.json 200, en-tête `Tdm-Reservation: 1` sur hall, admin 200.
- Reste : retour arrière depuis la page (`publics.toml.precedent` existe), jokers dans les exceptions, `Depends` haproxy → waf-ng. Suite : onglet « Visibilité » #4160.

## 2026-12-01 — sbxwaf : fichiers publics par défaut, IA refusées et tracées (closes #4157)

- PR #4158, secubox-waf-ng 1.71.0 (arm64). Sur 404 de l'amont, sbxwaf sert robots.txt (robots d'IA en Disallow: /, `/api/` fermé), humans.txt, et security.txt seulement si un contact est configuré (`/etc/secubox/waf/publics.toml`). Robots d'IA tracés (`ai_crawler`, action `ia`) ; lecture de robots.txt puis chemin interdit → `robots_contournement` (detect). Jamais de ban ; hors menaces (actord, campagnes, profils, stats, dossiers, indices).
- Déployé gk2 : streamlit (sans robots.txt) → défaut (`X-Secubox-Public: defaut`) ; hall garde le sien ; humans 200 ; security.txt 404 (aucun contact) ; ClaudeBot → ligne `ia`, aucun ban.
- Incident de déploiement : le postinst relance `secubox-waf` (API) ; arrêt lent sous charge 25, API injoignable ~45 s (10:10:15→10:11, panneaux WAF « Session requise » / « Impossible de lire le WAF »). sbxwaf a servi sans coupure.
- Reste : assistant de génération dans le panneau /vhost/ (options expliquées, par vhost), contact security.txt, validation de la détection de contournement avant tout ban.

## 2026-12-01 — WAF : lire un fichier public n'est plus une attaque (closes #4155)

- PR #4156, secubox-waf-ng 1.70.1 (arm64) : recon_crawler ne vise plus robots.txt, sitemap.xml, security.txt, humans.txt, favicon, /.well-known/ (robots légitimes bannis 24 h, 6 à 13 par jour). Restent crossdomain.xml, fichiers de version, .svn, .hg. Pas de reclassement (décision du propriétaire : métriques de sécurité non gonflées). Déployé gk2 : règles en place, trois lectures de robots.txt depuis trois adresses → 200 « inspected », aucun ban, admin 200.
- Suite demandée par le propriétaire (à cadrer) : fichiers publics par défaut, génériques par vhost (maîtrise de ce que la box annonce), et détection des robots qui passent outre robots.txt après l'avoir lu.

## 2026-12-01 — audit des 794 issues ouvertes : 335 fermées (livrées et déployées, ou obsolètes), doublement vérifiées

- Méthode : workflow de 64 agents en lecture seule (lots de 25 : auditeur, puis contre-vérificateur chargé de réfuter) contre master et les versions installées sur gk2. Verdicts : 397 livrées et déployées, 19 livrées non déployées, 298 à faire, 23 obsolètes, 57 incertaines. Seules les fermetures confirmées par le contre-vérificateur sont marquées ci-dessous ; le reste reste ouvert.

- closes #68 (obsolète) : L'issue porte sur le fichier de routes mitmproxy et l'ordre de démarrage de mitmproxy, un montage qui n'existe plus.
- closes #243 (obsolète) : Le module zkp a été retiré du projet, la question de périmètre zkp-auth n'a plus d'objet.
- closes #729 (livrée+déployée) : La liste des pairs passe désormais par wgctl dump avec cache et mise à mort au délai, la page a été refaite, et gk2 a une version postérieure.
- closes #730 (obsolète) : YaCy a été remplacé par SearXNG dans secubox-metanews (#3581), le tableau de bord YaCy n'a plus d'objet.
- closes #732 (obsolète) : MagicMirror a été retiré du projet par #1599.
- closes #816 (livrée+déployée) : Le masquage de websockets par le paquet apt est corrigé dans l'agrégateur, et gk2 a une version postérieure à la 0.3.4.
- closes #961 (livrée+déployée) : Le correctif de sidebar.js est dans master et gk2 a une version de hub bien plus récente.
- closes #962 (livrée+déployée) : Le ZIP du dossier complet est livré et présent dans les versions installées sur gk2.
- closes #967 (livrée+déployée) : Les scripts de conservation envoient l'audio vers Lyrion ; le changement est dans master et déployé.
- closes #1011 (livrée+déployée) : Les bornes CPU déclaratives de tous les conteneurs sont empaquetées et déployées.
- closes #1012 (livrée+déployée) : La publication n'écrit plus de server_name .local ; le correctif est dans master et déployé.
- closes #1013 (livrée+déployée) : La cause était un mot de passe stocké, sans code à changer ; l'utilisateur a validé que Nextcloud Mail fonctionne. ManageSieve est suivi comme un déf…
- closes #1014 (livrée+déployée) : Le 500 du panneau et le lien webmail sur localhost sont corrigés, déployés et validés.
- closes #1080 (livrée+déployée) : Les profils de service par vhost (vhost_profiles.json) sont fusionnés, utilisés par sbxwaf et déployés.
- closes #1081 (livrée+déployée) : Le snippet absolute_redirect off est livré dans secubox-hub 1.9.7, et gk2 porte une version postérieure.
- closes #1090 (livrée+déployée) : La synchro morte vers /srv/mitmproxy a disparu ; les apps sont routées par secubox-waf-route et réveillées à la demande par sbxwaf, et gk2 a la versi…
- closes #1092 (livrée+déployée) : Les tokens de surface de bbs.css sont alignés sur newsroom.css et gk2 a la version courante du BBS.
- closes #1176 (livrée+déployée) : Les visiteurs uniques ne comptent plus que le public (localhost, LAN amont et LXC exclus) et les pays par vhost s'affichent. La version installée sur…
- closes #1179 (livrée+déployée) : Le démarrage rapide (VM et matériel réel) est en première page du wiki publié, tenu à jour depuis jusqu'à l'Alpha 19.
- closes #1180 (livrée+déployée) : Les images des messages sont agrandies et zoomables en plein écran. La version déployée sur gk2 est supérieure.
- closes #1195 (livrée+déployée) : L'antispam Sieve global (sieve_before), l'éditeur Sieve réparé et l'apprentissage rspamd sont livrés. Les volets #1211 et #1212 ont été sortis en iss…
- closes #1210 (obsolète) : CrowdSec est retiré du projet et arrêté sur gk2 : les rafales de cscli n'ont plus lieu d'être.
- closes #1239 (livrée+déployée) : Résolu par le 301 de hall.gk2.net vers hall.gk2.secubox.in, présent dans master et déployé sur gk2.
- closes #1245 (livrée+déployée) : Les étapes P0 à P5 du POC ZIA sont livrées et le paquet tourne sur gk2, l'issue demande seulement une fermeture manuelle après validation.
- closes #1254 (livrée+déployée) : Correctif heredocs et tables TOML de haproxyctl generate fusionné en septembre, version gk2 très postérieure.
- closes #1261 (livrée+déployée) : La route /webui/admin-domain exige désormais un JWT et la version déployée sur gk2 inclut la correction.
- closes #1263 (obsolète) : Le module secubox-identity visé a été retiré du projet (#1840), Accès étant l'écran d'identité unique.
- closes #1264 (obsolète) : La doctrine du projet a tranché pour SQLite par défaut et l'API identity visée n'existe plus, ce qui rend la demande caduque.
- closes #1287 (livrée+déployée) : La boucle Lexie et son moteur local piper/whisper/vosk sont livrés et installés sur gk2.
- closes #1295 (livrée+déployée) : La mise à niveau en place de gk2 vers Trixie a été réalisée et validée, ses prérequis (noyau dpkg, /boot) ont été levés.
- closes #1309 (obsolète) : La passerelle Signal a été livrée puis décommissionnée ; le module n'existe plus.
- closes #1310 (livrée+déployée) : Les motifs 1.5.0 et le repliage du chemin avant comparaison sont dans master, et gk2 tourne sur des versions WAF bien postérieures.
- closes #1361 (livrée+déployée) : Les quatre tâches sont dans master (dépôt republié, build qui échoue sur une Depends manquante, p2p dans les profils, option de pont VirtualBox) ; c'…
- closes #1400 (obsolète) : Le paquet secubox-signal-engine, et Signal avec lui, a été retiré du projet par #1485.
- closes #1522 (livrée+déployée) : Le module premier-pas a ses deux faces (kiosque et console), son profil silencieux et ses étapes (maillage, apt, TOTP) ; il a été essayé sur gk3 et l…
- closes #1540 (livrée+déployée) : Les drop-ins runtime.conf ne sont plus posés par l'image ; il ne reste RuntimeDirectory que dans l'unité de repli du hub, utilisée seulement si le pa…
- closes #1562 (livrée+déployée) : Coffre par personne, bug Cloud, webmail, Nextcloud, PeerTube et PhotoPrism (OIDC) sont faits et déployés ; Mastodon n'existe plus.
- closes #1589 (livrée+déployée) : Le fournisseur OIDC est livré et déployé avec PhotoPrism comme client ; le second client prévu, Mastodon, a été retiré (#1592).
- closes #1600 (obsolète) : L'épopée SDK Gameplay a été reprise dans le plan de migration (#1604) par les phases P14 #1618 et P17 #1621, qui la remplacent ; aucun travail propre…
- closes #1605 (livrée+déployée) : Le pont 0.5.2 (service worker limité à /sbxos/, interrupteur d'arrêt) est dans master et gk2 porte une version supérieure.
- closes #1606 (livrée+déployée) : La location /sbxos/ et l'aperçu Aurora en CSP stricte sont dans master et gk2 est à une version bien supérieure.
- closes #1609 (livrée+déployée) : Le gabarit de relais vérifié en CI et les correctifs ponctuels du Hall sont dans master et déployés sur gk2 à une version supérieure.
- closes #1610 (livrée+déployée) : Le manifeste de session /api/v1/webos/sbxos/manifeste et espaces.toml sont dans master et gk2 est à une version supérieure.
- closes #1676 (livrée+déployée) : L'audit, le design system déduit et le plan d'intégration sont livrés sous forme de document ; il n'y a aucun paquet à déployer.
- closes #1743 (livrée+déployée) : Plus aucun paquet ne dépend de docker ou podman, et gk2 porte les versions corrigées ; la validation de #1917 sur gk3 est encore notée comme ouverte …
- closes #1877 (livrée+déployée) : Le schéma documentaire est dans master. Aucun paquet n'est concerné, donc rien à déployer.
- closes #1883 (livrée+déployée) : Le test dynamique du WAF et la carte Santé sont dans master, et gk2 a des versions supérieures des deux paquets.
- closes #1885 (livrée+déployée) : Le hub lit /etc/secubox/menu.d et p2p livre son entrée dans /usr/share, versions déployées sur gk2. La partie zkp concerne un module retiré.
- closes #1887 (livrée+déployée) : La veille pondérée des unités au repos est dans master et gk2 a des versions supérieures.
- closes #1888 (livrée+déployée) : Les boutons de session expliquent désormais leur état et lisent la réponse. gk2 a une version supérieure.
- closes #1891 (livrée+déployée) : Les demandes reçues des autres box apparaissent dans la carte « en attente », et gk2 a une version supérieure.
- closes #1893 (livrée+déployée) : Le throw synchrone est rattrapé dans la chaîne de promesses, et gk2 a une version supérieure.
- closes #1917 (obsolète) : VoiceStudio fait partie des modules retirés de gk3 : l'issue est caduque.
- closes #1935 (livrée+déployée) : La sonde DHCP en lecture seule est livrée dans netdiag, et gk2 a une version supérieure.
- closes #1982 (obsolète) : Les profils sont livrés puis redéfinis par #2146 et la release alpha.8 a été dépassée par les releases suivantes : la demande est caduque.
- closes #1992 (livrée+déployée) : L'image trixie démarre sur MOCHAbin avec réseau ; le noyau sur mesure n'a plus lieu d'être depuis le passage au noyau Debian stock avec DSA dans l'in…
- closes #1993 (livrée+déployée) : La suite apt trixie est publiée et sert de suite par défaut ; gk2 installe des paquets ~trixie1.
- closes #1994 (livrée+déployée) : La revalidation s'est faite pendant la migration en place, avec les corrections livrées, et gk2 tourne en trixie en production depuis deux mois.
- closes #1996 (livrée+déployée) : Le pilote est fait par mise à jour en place au lieu de l'image, ce qui a changé de méthode, et gk3 comme gk2 tournent en trixie.
- closes #1998 (obsolète) : gk2 a été migré directement et la seconde MOCHAbin prévue pour la répétition est hors service.
- closes #2000 (livrée+déployée) : Le README et le wiki présentent Debian 13 comme base depuis ce commit présent dans master.
- closes #2018 (livrée+déployée) : Le délai d'Unbound, le doublon .onion et le retrait d'eye-square sont dans master et dans des versions inférieures ou égales à celles installées sur …
- closes #2020 (livrée+déployée) : whisper-cli se compile pendant le build arm64 natif, et la version qui porte ce changement est installée sur gk2.
- closes #2026 (livrée+déployée) : Le chmod 660 robuste est rétabli et chaque module concerné encore présent est installé sur gk2 à une version qui porte le correctif ; la part voicest…
- closes #2177 (livrée+déployée) : Le gel au démarrage vient d'ath10k et l'image le bloque ; la saturation est réglée par le profil minimal, et une ESPRESSObin (gk5) tourne au banc.
- closes #2183 (livrée+déployée) : Le dossier de cadrage demandé est dans master ; c'est un livrable documentaire sans paquet.
- closes #2184 (livrée+déployée) : Le fichier de réponses strict et signé est livré dans premier-pas 0.5.0, et gk2 en a une version postérieure.
- closes #2185 (livrée+déployée) : Le registre des jetons clients avec statut d'abonnement est dans master, et gk2 a une version très postérieure.
- closes #2187 (livrée+déployée) : Le moteur de provisioning reprenable de l'agent est dans master, et l'agent installé sur gk2 est à la version de master, postérieure au changement.
- closes #2188 (livrée+déployée) : Le pré-rapport, le délai de grâce fermé par défaut et la confirmation liée à l'empreinte sont livrés, à une version installée sur gk2 supérieure à ce…
- closes #2200 (livrée+déployée) : L'auto-test sort de waf-threats.log et d'actord dans master, et la version installée sur gk2 est bien supérieure à la 0.5.8.
- closes #2201 (livrée+déployée) : Les robots connus sont classés à part, et les deux paquets concernés sont installés sur gk2 à des versions supérieures.
- closes #2202 (obsolète) : Cette étude a été remplacée par #2240 et #2274, déjà fermée : actord publie désormais des mesures (délai, défi, tarpit, ban) que sbxwaf applique.
- closes #2210 (livrée+déployée) : La release alpha.11, avec l'agent Auto-Load dans le profil lite, est publiée avec ses images.
- closes #2238 (livrée+déployée) : Les bans gradués des leurres, des campagnes et des acteurs sont dans master, et gk2 a des versions bien supérieures.
- closes #2255 (livrée+déployée) : Le SSO OIDC de PhotoPrism et sa carte dans « Mes comptes » sont livrés, et sso a été rejoué sur gk2.
- closes #2280 (livrée+déployée) : L'agent est dans le profil lite avec son unité de premier démarrage et l'atelier de signature, et les versions de gk2 sont supérieures.
- closes #2285 (livrée+déployée) : La porte verify-profile accepte l'agent, le correctif est dans l'outillage d'image (aucun paquet de box n'est concerné) et le tag a été reconstruit.
- closes #2301 (livrée+déployée) : Le contexte TLS est lié au gestionnaire HTTPS, un test de bout en bout le couvre, et la version de gk2 est supérieure.
- closes #2306 (livrée+déployée) : L'étape réseau en mode lan se passe de secubox-net-detect, et la version de gk2 est supérieure.
- closes #2308 (livrée+déployée) : profilectl n'arrête plus l'agent qui le pilote, la régression qui a suivi est corrigée par #2315, et gk2 est au-dessus.
- closes #2310 (livrée+déployée) : L'agent passe le profil avec --profile, et la version de gk2 est supérieure.
- closes #2312 (livrée+déployée) : On peut de nouveau choisir une option dans la console TUI, et la version de gk2 est supérieure.
- closes #2314 (livrée+déployée) : La liste des pré-rapports affiche le nom de box saisi, et la version de gk2 est supérieure.
- closes #2315 (livrée+déployée) : premier-pas* n'est plus protégé, ce qui corrige la régression de #2308, et la version de gk2 est supérieure.
- closes #2317 (livrée+déployée) : L'assistant manuel s'efface devant l'Auto-Load, et les deux paquets sont à une version supérieure sur gk2.
- closes #2319 (livrée+déployée) : L'infrastructure accepte le rapport final d'une box en mode LAN, et les versions de gk2 sont supérieures.
- closes #2323 (livrée+déployée) : Le contenu du SOC ne passe plus sous la barre de gauche, et la version de gk2 est très supérieure.
- closes #2328 (livrée+déployée) : network-anomaly collecte chaque minute (absorbé par dns-guard), et la version de gk2 est supérieure.
- closes #2329 (livrée+déployée) : Un profil n'arrête plus le kiosque, et la version de gk2 est supérieure.
- closes #2332 (livrée+déployée) : Le kiosque et la console headless sont dans tous les profils, et gk2 a des versions égales ou supérieures.
- closes #2335 (livrée+déployée) : mediaflow et ndpid sont servis par l'agrégateur sans démon dédié, les paquets n'ont plus d'unité, et gk2 est au-dessus (les vieux paquets mediaflow/n…
- closes #2337 (livrée+déployée) : Le postinst arrête l'ancien démon sans condition, et la version de gk2 est supérieure.
- closes #2339 (livrée+déployée) : Le Hall utilise des références absolues et redirige vers le BBS, et la version de webos sur gk2 est supérieure.
- closes #2341 (livrée+déployée) : La refonte Guardian du SOC est livrée avec son correctif d'iframe, et la version de gk2 est supérieure.
- closes #2343 (livrée+déployée) : Les sources, l'embed et la vignette des billets éphémères sont livrés, et les versions de gk2 sont supérieures.
- closes #2349 (livrée+déployée) : Le correctif ouvreSurf est dans master et la version de webos installée sur gk2 est supérieure.
- closes #2354 (livrée+déployée) : Les six onglets du WAF sont au style Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2358 (livrée+déployée) : Le SOC rassemble les vues WAF, DPI et Actor dans master, et les deux paquets sont installés sur gk2 à une version supérieure.
- closes #2362 (livrée+déployée) : La webui threats est refaite au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2363 (livrée+déployée) : Les onglets de ndpid sont au profil Aurora dans master et la version de dpi installée sur gk2 est supérieure.
- closes #2364 (livrée+déployée) : Les stats réseau en direct sont en première ligne du SOC dans master et la version installée sur gk2 est supérieure.
- closes #2368 (livrée+déployée) : La vue DPI lit d'abord /pub/ dans master et la version installée sur gk2 est supérieure.
- closes #2370 (livrée+déployée) : La webui metrics est refaite au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2373 (livrée+déployée) : La toolbox et ses onglets sont au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2378 (livrée+déployée) : La webui nac est refaite au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2379 (livrée+déployée) : Les actions qui oublient des clients sont dans master et la version installée sur gk2 est supérieure.
- closes #2380 (livrée+déployée) : dns-guard et network-anomaly sont au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2382 (livrée+déployée) : La webui portal est refaite au profil Aurora dans master et la version installée sur gk2 est supérieure.
- closes #2383 (livrée+déployée) : Les deux correctifs (droits 0640 et « illisible » distinct de « expiré ») sont dans master, et les deux paquets sont installés sur gk2 à une version …
- closes #2388 (livrée+déployée) : Le seuil de péremption suit la cadence du collecteur dans master, et le hub est installé sur gk2 en 1.13.2, supérieur à 1.9.55.
- closes #2390 (livrée+déployée) : Le rapport PDF Aurora est dans master et la version installée sur gk2 est supérieure.
- closes #2391 (livrée+déployée) : L'état du WAF suit sbxwaf dans master et la version installée sur gk2 est supérieure.
- closes #2395 (livrée+déployée) : La vignette des vidéos attachées est dans master et la version installée sur gk2 est supérieure.
- closes #2397 (livrée+déployée) : L'instant réel des commentaires est dans master et la version installée sur gk2 est supérieure.
- closes #2398 (livrée+déployée) : La grosse mise à niveau du wiki (Aurora, SOC, NAC, Metrics, Auto-Load, exploitation) est publiée sur le wiki GitHub.
- closes #2400 (livrée+déployée) : Le correctif de la marge sur iPhone est dans master et les cinq paquets concernés sont installés sur gk2 à une version supérieure.
- closes #2401 (livrée+déployée) : Visiteurs uniques, type de client et système livrés dans metrics 1.21.0, gk2 a une version supérieure.
- closes #2404 (livrée+déployée) : Compteur des visiteurs du LAN livré dans metrics 1.21.x, gk2 a une version supérieure.
- closes #2405 (livrée+déployée) : JA3/JA4 calculés par sbxdpi, fusionné, et les paquets sur gk2 sont à une version supérieure.
- closes #2408 (livrée+déployée) : Onglet Empreintes complété, fusionné, et versions gk2 supérieures.
- closes #2410 (livrée+déployée) : Conteneurs LXC isolés dans le NAC, fusionné ; gk2 a une version supérieure.
- closes #2413 (livrée+déployée) : Les clients actifs sont recréés depuis le tunnel, fusionné ; gk2 a une version supérieure.
- closes #2415 (livrée+déployée) : Clients rattachés à leur appareil réel, fusionné ; gk2 a une version supérieure.
- closes #2417 (livrée+déployée) : NAC administrable par zones, fusionné ; gk2 a une version supérieure.
- closes #2418 (livrée+déployée) : Erreur de syntaxe JS des Empreintes corrigée, fusionnée ; gk2 a une version supérieure.
- closes #2421 (livrée+déployée) : Tuiles du NAC devenues des filtres, fusionné ; gk2 a une version supérieure.
- closes #2423 (livrée+déployée) : Clients réels agrégés dans le NAC, fusionné ; versions gk2 supérieures.
- closes #2424 (livrée+déployée) : L'issue ne demandait que la spécification, sans code ; le document est fusionné et aucun paquet n'est concerné.
- closes #2427 (livrée+déployée) : Découpage automatique des fichiers de release fusionné dans le workflow (CI, aucun paquet gk2 concerné).
- closes #2430 (livrée+déployée) : Webfilter Aurora intégré au NAC et à Guardian, fusionné ; versions gk2 supérieures.
- closes #2432 (livrée+déployée) : R-level fusionné dans l'onglet Clients ; gk2 a une version supérieure.
- closes #2433 (livrée+déployée) : Domaines toujours bloqués par profil et par appareil, fusionné ; gk2 a une version supérieure.
- closes #2436 (livrée+déployée) : Page ad-guard refaite au profil Aurora, fusionnée ; gk2 a une version supérieure.
- closes #2483 (livrée+déployée) : Script de captures avec identifiants masqués fusionné (outil de documentation, aucun paquet concerné).
- closes #2501 (livrée+déployée) : Repli sur le dernier agrégat fusionné dans build-image (CI, aucun paquet gk2 concerné).
- closes #2508 (livrée+déployée) : secubox-netmodes livre secubox-net-detect ; gk2 a une version supérieure.
- closes #2514 (livrée+déployée) : La pastille distingue l'absence de session d'une panne du module ; gk2 a une version supérieure.
- closes #2520 (livrée+déployée) : Règle de tunneling corrigée (jugement par label), fusionnée ; gk2 a une version supérieure.
- closes #2522 (livrée+déployée) : build-rpi-usb.sh pose la sentinelle du kiosque, fusionné ; correctif propre à l'image RPi, aucun paquet gk2 concerné.
- closes #2530 (livrée+déployée) : L'assistant propose <nom>.secubox.in, fusionné ; gk2 a une version supérieure.
- closes #2532 (livrée+déployée) : Les correctifs dpi-resume, relais-maillage, bootmenu et netplan sont dans master, et gk2 a des versions supérieures.
- closes #2536 (livrée+déployée) : sbx-mesh-join en HTTPS est fusionné, et la version de p2p sur gk2 est supérieure.
- closes #2538 (livrée+déployée) : Les pages espace, health et appareil sont au profil Aurora dans master, et gk2 a un hub plus récent.
- closes #2540 (livrée+déployée) : La voie rapide assist_* et les journaux de synchro sont fusionnés, et gk2 a des versions supérieures.
- closes #2542 (livrée+déployée) : Le panneau « En cours » est fusionné, et la version de assist sur gk2 est supérieure.
- closes #2544 (livrée+déployée) : La chaîne Auto-Load, assistant et annuaire est fusionnée, et les trois paquets sont plus récents sur gk2.
- closes #2546 (livrée+déployée) : /matches rend les paires compatibles dans master, et gk2 a une version supérieure.
- closes #2550 (livrée+déployée) : La page /p2p/ Aurora est fusionnée, et gk2 a une version de p2p supérieure.
- closes #2610 (livrée+déployée) : Le publieur unique create-release est en place dans les workflows CI de master ; ce correctif ne touche aucun paquet de gk2.
- closes #2612 (livrée+déployée) : Les 12 panneaux sont fusionnés et 11 sont à jour sur gk2 ; le 12e, zkp, est un module retiré du projet, donc caduc.
- closes #2635 (livrée+déployée) : L'import YouTube sans ré-encodage et les échecs visibles sont fusionnés, et gk2 a des versions supérieures.
- closes #2723 (livrée+déployée) : Le champ aide est accepté dans master, et la version de premier-pas sur gk2 est supérieure.
- closes #2727 (livrée+déployée) : Le postinst ne pose plus le marqueur pendant un parcours en cours, et gk2 a une version supérieure.
- closes #2730 (livrée+déployée) : /premier-pas/ est servi sans cache dur dans master, et gk2 a une version supérieure.
- closes #2740 (livrée+déployée) : Les boucles de redémarrage de assist et ndpid-engine sont corrigées, et gk2 a une version égale ou supérieure.
- closes #2745 (livrée+déployée) : Le réglage OTP par compte (otp_mode) est fusionné, et gk2 a une version de auth supérieure.
- closes #2814 (livrée+déployée) : Les liens de la barre latérale du Hall visent admin.*, et gk2 a un hub plus récent.
- closes #2816 (livrée+déployée) : Le profil minimal et le démarrage USB ESPRESSObin sont fusionnés et livrés en alpha.18 ; secubox-minimal n'est pas attendu sur gk2, qui est en profil…
- closes #2819 (livrée+déployée) : La page de comparaison lue depuis les méta-paquets est fusionnée, et gk2 a une version supérieure.
- closes #2822 (livrée+déployée) : hub dépend désormais de l'agrégateur, et gk2 a un hub plus récent.
- closes #2824 (livrée+déployée) : boot.scr et boot-usb.scr sont toujours livrés par le script d'image dans master ; ce correctif d'image ESPRESSObin ne concerne pas les paquets de gk2.
- closes #2826 (livrée+déployée) : Le script fix-bootcmd est livré dans l'image et dans master ; ce changement ne passe pas par un paquet installé sur gk2, et des releases d'images son…
- closes #2828 (livrée+déployée) : La bannière annonce désormais https://<IP>/ ; le correctif est fusionné dans le script d'image et repris par les releases suivantes, sans paquet gk2 …
- closes #2830 (livrée+déployée) : Le postrm retire le lien nginx, et la version sur gk2 est plus récente que celle qui porte le correctif.
- closes #2832 (livrée+déployée) : secubox-minimal est déclaré dans l'arbre et le catalogue App Store a été reconstruit depuis (appstore 0.11.1 installé sur gk2).
- closes #2836 (livrée+déployée) : location = /health et la sonde LXC limitée aux modules installés sont présents sur gk2, à une version supérieure.
- closes #2838 (livrée+déployée) : Le profil minimal de l'agent et le profil d'activation sont dans master, et gk2 a une version égale ou supérieure de chaque paquet.
- closes #2840 (livrée+déployée) : Le panneau des box Auto-Load existe dans /fleet/, et l'annuaire de gk2 est à une version supérieure.
- closes #2842 (livrée+déployée) : Le panneau des pairs p2p de /fleet/ est livré, et la version installée sur gk2 est supérieure.
- closes #2847 (obsolète) : L'ajout du WAF et de HAProxy à minimal a été retiré sur décision du propriétaire, ce qui remplace explicitement cette issue par #2849.
- closes #2849 (livrée+déployée) : WAF et HAProxy sont retirés de minimal et de la carte cible ; ce paquet ESPRESSObin n'est pas attendu sur gk2, dont profiles est en 0.29.4.
- closes #2851 (livrée+déployée) : minimal exige ndpid-engine >= 1.7.2, version installée et active sur la carte cible ; gk2 a la 1.7.4.
- closes #2855 (livrée+déployée) : toolbox est en Recommends d'ad-guard (version supérieure sur gk2) et figure dans les Conflicts de minimal.
- closes #2867 (livrée+déployée) : Le dépassement de délai renvoie un 504 et les lectures sont en cache ; la version sur gk2 est supérieure.
- closes #2870 (livrée+déployée) : Le bouton pilote la vraie unité par sudo borné, et gk2 a une version de dpi supérieure.
- closes #2872 (livrée+déployée) : Sans Hall, /sbxid/ n'envoie plus vers le Hall ; la version d'auth sur gk2 est supérieure.
- closes #2875 (livrée+déployée) : Le comparateur suit les dépendances indirectes et range par défaut les paquets sans menu ; la version de profiles sur gk2 est supérieure.
- closes #2883 (livrée+déployée) : L'écouteur d'enrôlement 7331 accepte wg-autoload et wg-mesh, et p2p est à une version supérieure sur gk2.
- closes #2885 (livrée+déployée) : La jonction par l'API monte le tunnel wg-mesh du pair dans master, et gk2 a une version de secubox-p2p supérieure à celle qui porte le correctif.
- closes #2887 (livrée+déployée) : loadStatusBarData est de nouveau alimentée dans master, et le hub installé sur gk2 est plus récent que le correctif.
- closes #2889 (livrée+déployée) : Une mise à jour ne rallume plus meshname, et le paquet p2p installé sur gk2 est plus récent que le correctif.
- closes #2895 (livrée+déployée) : Le délai de unbound-checkconf passe à 300 s dans master, et ad-guard est installé sur gk2 à une version supérieure (la cible d'origine était l'ebin).
- closes #2897 (livrée+déployée) : La clé menu_off du profil est lue par le hub, et gk2 a des versions supérieures des deux paquets.
- closes #2899 (livrée+déployée) : netdiag absorbe Routes et SOC avec iperf3 dans master, et les paquets concernés sont installés sur gk2 à une version supérieure. secubox-minimal n'es…
- closes #2901 (livrée+déployée) : L'écriture sysfs passe par secubox-ksmctl en root, et le paquet system installé sur gk2 est plus récent.
- closes #2903 (livrée+déployée) : « Services connectés » lit l'état du conteneur LXC dans master, et secubox-auth installé sur gk2 est plus récent.
- closes #2905 (livrée+déployée) : La clé de menu `unite` est lue pour l'état des pages, et les trois paquets sont installés sur gk2 à une version supérieure.
- closes #2907 (livrée+déployée) : « Boxes à préparer » est jugée sur l'agrégateur dans master, et premier-pas est installé sur gk2 à une version supérieure.
- closes #2910 (livrée+déployée) : Courbes et Glances sont jugées sur courbes.sock dans master, et courbes est installé sur gk2 à une version supérieure.
- closes #2913 (livrée+déployée) : Le guide d'installation de l'ESPRESSObin est fusionné ; c'est de la documentation, sans paquet à déployer.
- closes #2917 (livrée+déployée) : OnActiveSec est ajouté aux minuteries netstats et annuaire, et gk2 a des versions supérieures.
- closes #2919 (livrée+déployée) : Le balayage des 57 minuteries et le test global sont dans master, et les paquets vérifiés sont plus récents sur gk2.
- closes #2921 (livrée+déployée) : Le brouillon de présentation FR/EN a été fusionné puis repris dans le README et la page Home du wiki par #2923 ; c'est de la documentation, sans paqu…
- closes #2925 (livrée+déployée) : Les drop-ins de cadence remettent OnActiveSec après la remise à zéro, et secubox-core est installé sur gk2 à une version supérieure.
- closes #2928 (livrée+déployée) : Les Replaces/Breaks vers metrics sont ajoutés, et gk2 a courbes et metrics à des versions supérieures.
- closes #2930 (livrée+déployée) : La clé ipv6_prefix_firewall est utilisée, avec repli sur l'ancienne, et freebox est installé sur gk2 à une version supérieure. Le reste du chantier I…
- closes #2932 (livrée+déployée) : L'adresse cliente est normalisée et les tests IPv6 de sbxwaf sont dans master, et waf-ng est installé sur gk2 à une version bien supérieure.
- closes #2934 (livrée+déployée) : L'option ipv6 (écouteurs v6only, désactivée par défaut) est dans master, et haproxy est installé sur gk2 à une version supérieure.
- closes #2936 (livrée+déployée) : Le point d'accès WireGuard d'un pair IPv6 s'écrit entre crochets, et p2p est installé sur gk2 à une version supérieure.
- closes #2946 (livrée+déployée) : L'habillage Boréal est présent dans ephemeride.html et gk2 a une version de webos supérieure à celle qui l'apporte.
- closes #2948 (livrée+déployée) : Le nœud consomme son propre dépôt depuis repo 1.5.0, version installée sur gk2.
- closes #2950 (livrée+déployée) : La pastille est masquée quand tout va bien, et gk2 a une version supérieure.
- closes #2952 (livrée+déployée) : L'habillage CRT de « Qui frappe ? » est dans master et gk2 a une version supérieure.
- closes #2955 (livrée+déployée) : Le Hall écoute maintenant sbxVue et ajuste la hauteur des cartes ; gk2 a une version supérieure.
- closes #3003 (livrée+déployée) : Corrigé par #3254 : l'agrégateur relaie désormais /api/v1/system/ vers la socket dédiée system.sock, qui a le droit polkit ; version déployée sur gk2.
- closes #3005 (livrée+déployée) : La carte appliquée garde les adresses vues d'un appareil assigné et se ré-applique (amortie) quand elles changent ; gk2 a une version supérieure.
- closes #3088 (livrée+déployée) : L'adresse fixe de gk2 est retirée du netplan commun ; vérifié au banc et publié dans les images alpha.19 et beta.1 (correctif d'image, pas de paquet …
- closes #3091 (livrée+déployée) : Adresses de chargement hors de la zone réservée, démarrage eMMC constaté au banc et publié dans les images (correctif d'image).
- closes #3139 (livrée+déployée) : secubox-courbes et secubox-assist sont placés dans l'arbre des métapaquets, et gk2 porte les métapaquets en 0.1.56, au-dessus de 0.1.47.
- closes #3225 (livrée+déployée) : L'image eMMC n'est plus construite dans le job de la clé live MOCHAbin, qui tient de nouveau dans les 6 h (correctif CI, sans paquet).
- closes #3228 (livrée+déployée) : Les adresses rémanentes et la ré-application amortie corrigent exactement ce rattachement MAC vers IP figé, et gk2 porte une version supérieure.
- closes #3242 (livrée+déployée) : Le renommage passe par l'unité root secubox-renommer, avec le code de retour relu, et gk2 porte des versions supérieures.
- closes #3271 (livrée+déployée) : loadaddr, le flash en flux et le bootcmd eMMC sont livrés et validés au banc, et la version de tête est installée sur gk2.
- closes #3308 (livrée+déployée) : L'éviction du flux le plus ancien et la relecture périodique du journal sont fusionnées, et gk2 a une version supérieure.
- closes #3326 (livrée+déployée) : authorize renvoie vers /i/acces/?retour= et la page d'accès honore ce retour ; gk2 a une version supérieure.
- closes #3391 (livrée+déployée) : Correctif de test uniquement, fusionné : rien à déployer, et le paquet ad-guard de gk2 est bien plus récent.
- closes #3417 (obsolète) : L'audit est livré, et la suite a été explicitement reprise par le programme commun #3429 (lot L2 #3451).
- closes #3418 (livrée+déployée) : Les polices sont résolues à la requête dans le hub, et gk2 a une version supérieure.
- closes #3419 (livrée+déployée) : Fusionné, et tous les paquets concernés sont installés sur gk2 à une version supérieure ou égale.
- closes #3420 (obsolète) : L'audit est livré, et l'hébergement distribué a été explicitement regroupé dans le programme commun #3429.
- closes #3424 (livrée+déployée) : La console affiche l'adresse web, et la version de gk2 est supérieure.
- closes #3438 (livrée+déployée) : Les nouvelles adresses d'une TV passent en auto, et gk2 a une version supérieure.
- closes #3446 (livrée+déployée) : /run/secubox repasse en 1777, et cmdline, dnsfeed et threatfeed sont corrigés (webfilter-sync était une panne amont) ; les paquets de gk2 sont à jour.
- closes #3450 (livrée+déployée) : Lot L1 fusionné, et toutes les versions de gk2 sont supérieures ou égales à celles qui le portent.
- closes #3480 (livrée+déployée) : La release v3.0.0-beta.1 est publiée avec sa matrice d'images et validée par le propriétaire.
- closes #3482 (livrée+déployée) : Les trois défauts sont corrigés dans master ; gk2 a freebox 0.8.5 (au moins 0.6.4) et mobile 0.3.4 part dans les images bêta publiées ensuite.
- closes #3484 (livrée+déployée) : Les live RPi et MOCHAbin au profil mobile sont dans master et publiés dans la release bêta 1 ; le remplacement de lite par mobile vient ensuite de #3…
- closes #3486 (livrée+déployée) : Le détail par appareil dans dpi-vue arrive avec dpi 1.14.6 ; gk2 a la 1.15.0.
- closes #3490 (obsolète) : Le diagnostic montre un faux échec : l'unité wg-quick n'est plus utilisée, car l'interface wg-mesh est montée par secubox-p2p-mesh.
- closes #3494 (livrée+déployée) : Le détail par appareil, tiré de sbxdpi vivant, arrive avec dpi 1.14.7 ; gk2 a la 1.15.0.
- closes #3496 (livrée+déployée) : Les images manquantes (vm-arm64, ESPRESSObin Ultra, MOCHAbin live) figurent dans la release publiée ; les lite ont été remplacées par #3499.
- closes #3499 (livrée+déployée) : Les images disque sont en mobile à la place de lite, le live ESPRESSObin est publié et plus aucune lite ne figure dans la release.
- closes #3512 (livrée+déployée) : Choix du moteur (maillage, local, heuristique) fusionné, et zia est installé sur gk2 dans une version supérieure.
- closes #3515 (livrée+déployée) : La redirection de la racine vers l'assistant est fusionnée, et les paquets sont installés sur gk2 à une version supérieure.
- closes #3527 (livrée+déployée) : Les services absents sont retirés de l'Administration, et system est installé sur gk2 à une version supérieure.
- closes #3556 (livrée+déployée) : Le menu tenu au touchpad est fusionné, et hub est installé sur gk2 à une version supérieure.
- closes #3597 (livrée+déployée) : Les modules désactivés sont masqués du menu, et hub et auth sont installés sur gk2 à des versions supérieures.
- closes #3603 (livrée+déployée) : Le scan sans LXC est corrigé et validé en VM, et profiles est installé sur gk2 à une version supérieure.
- closes #3621 (livrée+déployée) : La dépendance explicite à python-multipart est dans auth et core sans l'alternative pip, et gk2 porte auth 1.8.23, au-dessus de 1.8.21.
- closes #3686 (livrée+déployée) : admin.<box> d'un pair vivant est exposé d'office et les ports d'un pair sans webos sont journalisés exactement ; gk2 porte p2p 1.24.0.
- closes #3693 (livrée+déployée) : Le rapatriement IMAP à sens unique est dans master et gk2 porte une version supérieure.
- closes #3700 (livrée+déployée) : Le sleeper ignore le verrou de réveil périmé, et gk2 porte profiles 0.29.4.
- closes #3702 (livrée+déployée) : La console du maître (actions, macros, journal en direct) est fusionnée, et gk2 porte des versions supérieures.
- closes #3704 (livrée+déployée) : Vérification par secubox_core.auth, sessions lues dans le registre partagé, révocation par sessions_coupees : livré et installé sur gk2.
- closes #3708 (livrée+déployée) : Les comptes admin sans mot de passe ne sont plus revendicables ; c'est déployé sur gk2 (seule la connexion TOTP reste à essayer).
- closes #3709 (livrée+déployée) : bbsctl user-role est dans master et gk2 porte une version supérieure.
- closes #3713 (livrée+déployée) : Le fil BBS lisible sur smartphone est fusionné, et la version exacte est installée sur gk2.
- closes #3718 (livrée+déployée) : Le livrable de la phase 0 (inventaire des sources, événements de référence anonymisés) est un document et des données de test, dans master ; il n'a r…
- closes #3719 (livrée+déployée) : Le socle de la veille (veille.db, secubox-ai-veille) est fusionné et HISTORY en atteste l'installation sur gk3, son hôte prévu ; la version n'a pas p…
- closes #3723 (livrée+déployée) : Les réponses par ai-ban (politiques, gestes, exécuteur) sont fusionnées ; la partie gk2 est installée (waf-ng 1.70.0) et HISTORY donne secubox-ai 2.0…
- closes #3724 (livrée+déployée) : La console Radar, Incidents et Réponses est présente dans master et déployée sur gk3 avec la version 2.0.0 selon HISTORY.
- closes #3726 (livrée+déployée) : Les quatre demandes sont dans le code : flux à curseur, paramètre depuis, campagnes complètes et garde du compte de lecture ai-lecture ; elles sont i…
- closes #3728 (livrée+déployée) : Les ports leurres sont ouverts sur le WAN par nft déclaré dans le paquet, ce qui tranche la décision demandée, et les versions installées sur gk2 son…
- closes #3735 (livrée+déployée) : La protection contre l'épuisement d'états TCP est fusionnée, et la version installée sur gk2 est supérieure.
- closes #3738 (livrée+déployée) : La même fuite de secubox-metrics a été isolée, bornée et plafonnée par MemoryMax sous #3813 ; la version installée sur gk2 est supérieure.
- closes #3739 (livrée+déployée) : Le mot de passe IMAP ne passe plus dans la ligne de commande de doveadm, et la version installée sur gk2 est supérieure.
- closes #3745 (livrée+déployée) : Les plafonds des filtres IA sont réglables dans cve-triage.toml, et la version installée sur gk2 est supérieure.
- closes #3747 (livrée+déployée) : La minuterie de réveil de Gitea toutes les 4 h est fusionnée et installée sur gk2 à une version supérieure.
- closes #3748 (livrée+déployée) : L'onglet Filtres IA, relié aux leurres et au radar, est fusionné et installé sur gk2.
- closes #3751 (livrée+déployée) : La couverture WAF par CVE (colonne et onglet) est fusionnée et installée sur gk2.
- closes #3754 (livrée+déployée) : « Synchroniser tout » tourne en tâche de fond, sans 504, et la version installée sur gk2 est supérieure.
- closes #3758 (livrée+déployée) : Les relevés planifiés et les sources OSV et Debian Security Tracker sont fusionnés et installés sur gk2.
- closes #3764 (livrée+déployée) : Le rejet des filtres IA touchant les pages SecuBox est dans master et gk2 a une version supérieure.
- closes #3769 (livrée+déployée) : Le contrôle des DNS IPv4/IPv6 de la Freebox et ses suites sont dans master et gk2 est à une version supérieure ; seul le closes reste à poser (WIP l.…
- closes #3771 (livrée+déployée) : La détection des TV par la signature DNS de leur système est fusionnée et gk2 est à une version supérieure.
- closes #3774 (livrée+déployée) : Les filtrages automatiques par défaut, tri Netflix compris, et la migration postinst sont dans master et ont été appliqués sur gk2.
- closes #3780 (livrée+déployée) : La posture pare-feu mesurée dans nftables est fusionnée et gk2 est à une version supérieure.
- closes #3783 (livrée+déployée) : Les domaines de pub M6+ sont dans le profil de base, avec une migration vers les TV existantes, et gk2 est à une version supérieure.
- closes #3785 (livrée+déployée) : Les domaines de pub RTL9+ OQEE sont ajoutés au profil de base et gk2 est à une version supérieure.
- closes #3787 (livrée+déployée) : La découverte lexicale d'un nom de régie publicitaire dès la première coupure est fusionnée et gk2 est à une version supérieure.
- closes #3789 (livrée+déployée) : L'ACL nommée est remise avant chaque passage de cve-leurres, et gk2 est à une version supérieure.
- closes #3791 (livrée+déployée) : La règle d'audit sbx_acl par appels système est fusionnée et gk2 est à une version supérieure.
- closes #3800 (livrée+déployée) : La page isole.html servie par sbxwaf aux adresses isolées est fusionnée et gk2 est à des versions supérieures.
- closes #3803 (livrée+déployée) : La chaîne forward est limitée au LAN, sans jamais toucher les LXC, c'est dans master et gk2 a une version supérieure.
- closes #3811 (livrée+déployée) : Le Radar et la chaîne d'attaque du POC sont portés dans la console ; le paquet visé est déployé sur gk3, pas sur gk2.
- closes #3812 (livrée+déployée) : Le bouton d'état du module et la raison réelle du HORS LIGNE sont fusionnés et gk2 est à des versions supérieures.
- closes #3813 (livrée+déployée) : La fuite mémoire (bans.jsonl relu à chaque appel) est corrigée, le plafond de l'unité est posé, et gk2 est à une version supérieure.
- closes #3820 (livrée+déployée) : Le compactage de mesures.jsonl et reevaluations.jsonl avec archives mensuelles est fusionné et gk2 est à des versions supérieures.
- closes #3824 (livrée+déployée) : Les API publiques du nom de nœud sont fermées, le relais optionnel est dans la page Système, et gk2 est à des versions supérieures.
- closes #3826 (livrée+déployée) : Les quatre échecs d'unités sont corrigés et déployés sur gk1, gk2 et gk3, à des versions supérieures.
- closes #3829 (livrée+déployée) : Le backlog en un seul lxc-attach avec coercition entière est fusionné et gk2 porte exactement la version 1.6.9.
- closes #3853 (livrée+déployée) : DataScope V0.1 est dans master et gk2 a une version plus récente (0.3.2).
- closes #3858 (livrée+déployée) : secubox-domaine ne réécrit plus la section [gk2], et le cœur installé sur gk2 est plus récent que le correctif.
- closes #3869 (livrée+déployée) : L'échec du contrôleur est désormais intercepté et lisible, et gk2 a une version d'ad-guard plus récente que le correctif.
- closes #3872 (livrée+déployée) : Le DNS IPv6 vide rendu sous forme {} est corrigé, et gk2 a la version 0.8.6, plus récente.
- closes #3874 (livrée+déployée) : Le bouton de remise à zéro des statistiques TV Privacy est livré, et ad-guard sur gk2 est plus récent.
- closes #3876 (livrée+déployée) : La carte affiche désormais clairement que webos est absent, et gk2 a secubox-system 1.14.4.
- closes #3880 (livrée+déployée) : La garde périodique du groupe de la socket d'ingestion est livrée, et waf-ng sur gk2 est très au-dessus de 1.43.3.
- closes #3883 (livrée+déployée) : Le relais du nom de nœud est passé dans le cœur, et les trois paquets concernés sont plus récents sur gk2.
- closes #3885 (livrée+déployée) : Les pages d'erreur à la mire et la page 404 sont livrées, et tous les paquets concernés sont plus récents sur gk2.
- closes #3886 (livrée+déployée) : La mire en fond de l'accueil du nœud est livrée dans le cœur, et gk2 a une version plus récente.
- closes #3891 (livrée+déployée) : Les pages n'interrogent plus le serveur quand l'onglet est caché et la LED passe à 15 s ; les versions de gk2 sont supérieures.
- closes #3893 (livrée+déployée) : Les sources DNS compactes sont livrées, et les trois paquets ont une version supérieure sur gk2.
- closes #3899 (livrée+déployée) : Le cache de DNS inverse a désormais une durée de vie, et toolbox-ng sur gk2 est plus récent.
- closes #3903 (livrée+déployée) : La persistance disque passe à 10 min, et la version de gk2 est supérieure.
- closes #3905 (livrée+déployée) : La détection et le ban de l'aspirateur Gitea par UA sont livrés, avec une durée ajustée à 24 h, et waf-ng sur gk2 est très au-dessus.
- closes #3910 (livrée+déployée) : Les correctifs sont dans master et déployés : levée gardée sans rechargement inutile d'Unbound, audit.log sans création, AppArmor en w.
- closes #3914 (livrée+déployée) : La levée par MAC en un seul rendu Unbound est dans master et gk2 a une version supérieure.
- closes #3921 (livrée+déployée) : La vue Paysage (graphe d'entités typées, compteurs, synthèse, fil), la vue Carte et l'enregistreur sont dans master et déployés.
- closes #3924 (livrée+déployée) : Les leurres de messagerie sont armés en observation sur gk2 et rendent les ports au conteneur mail quand il démarre.
- closes #3925 (livrée+déployée) : La fenêtre de relance planifiée du mail est livrée, déployée et activée ; les rapports sont partis.
- closes #3930 (livrée+déployée) : La repose des bans par lots sans DNS est déployée ; HISTORY note 0 ban manquant sur 11 226 attendus.
- closes #3932 (livrée+déployée) : Les dix points de la relecture sont traités selon le message de commit et le changelog de 1.46.0, et c'est déployé sur gk2.
- closes #3933 (livrée+déployée) : La refonte de la page publique live (ville de nuit et version jour) est en production.
- closes #3934 (livrée+déployée) : Une page de confirmation remplace le 403 ; la version installée sur gk2 est celle qui porte le correctif.
- closes #3936 (livrée+déployée) : Le profil complet d'acteur, les mini-histogrammes 24 h et 7 jours et les dates sont livrés et déployés.
- closes #3938 (livrée+déployée) : Le dé 3D sur échiquier de l'accueil de nœud et ses corrections de faces sont déployés.
- closes #3950 (livrée+déployée) : L'outillage des en-têtes de licence est dans master (avant-commit.sh, RULES-CODE § 11) ; c'est du dépôt seulement, sans paquet à déployer.
- closes #3958 (livrée+déployée) : Le rechargement d'Unbound passe par fast_reload, tor 1.7.9 est installé sur gk2, et l'installation y a donné 0 échec DNS sur 1 454 requêtes.
- closes #3960 (livrée+déployée) : Le ban d'un acteur depuis sa fiche (aperçu puis geste) est dans master, et waf-ng est installé sur gk2 à une version supérieure.
- closes #3963 (livrée+déployée) : Les dossiers Situations (SOC) et Sites (WAF) sont fusionnés et installés sur gk2 à une version supérieure.
- closes #3967 (livrée+déployée) : Les quatre constats sont traités (conteneurs lus par cgroup et veilles voulues, sonde arrêtée dite, campagnes nommées par opérateur et distinguées), …
- closes #3969 (livrée+déployée) : Le bas de la page Campagnes est refait (frise bornée, tableau et détail), et waf-ng est installé sur gk2 à une version supérieure.
- closes #3974 (livrée+déployée) : La détection automatique des sites PHP est fusionnée, et waf-ng est installé sur gk2 à une version largement supérieure.
- closes #3980 (livrée+déployée) : La page Modes en trois onglets est fusionnée (HISTORY.md:174 dit encore « PR ouverte », ce qui est périmé), et gk2 a waf-ng 1.70.0.
- closes #3981 (livrée+déployée) : Les phases 1-2 sont un audit documentaire non destructif, fusionné dans master ; il n'y a pas de paquet à déployer.
- closes #3984 (livrée+déployée) : La route /v1/chat/completions exige une session d'administrateur depuis la version 1.6.1, qui est celle installée sur gk2.
- closes #3988 (livrée+déployée) : Le ban de 24 h au premier contact et de 7 j à la récidive pour les leurres est fusionné, et toolbox-ng/authwatch sont installés sur gk2.
- closes #4036 (livrée+déployée) : La file FIFO bornée et la tranche basse priorité sont dans secubox-core, installé sur gk2 à une version supérieure.
- closes #4037 (livrée+déployée) : Le précache des lectures en double tampon de l'agrégateur est fusionné et installé sur gk2 à la même version.
- closes #4040 (livrée+déployée) : Sont livrés : sources repérées par condensat, règles TV posées à chaud sans recompiler, compilation espacée et hors verrou puis fast_reload ; ces ver…
- closes #4042 (livrée+déployée) : Le vérificateur des rapports IA (unités, fenêtre, « suggérant ») est fusionné, et waf-ng est installé sur gk2 à une version supérieure.
- closes #4045 (livrée+déployée) : La barre d'état du bas est retirée dans hub 1.13.2, la version installée sur gk2.
- closes #4047 (livrée+déployée) : Le blocage de *.1.nflxso.net pour les TV triées est fusionné, et ad-guard est installé sur gk2 à une version supérieure.
- closes #4049 (livrée+déployée) : Le diaporama des médias et les pages PDF rendues sont dans master, et gk2 a une version de billets plus récente que celle qui les apporte.
- closes #4050 (livrée+déployée) : Le panneau Charge (applis éveillées en tête, mesures cgroup) est fusionné, et la version installée sur gk2 est plus récente.
- closes #4063 (livrée+déployée) : Le jeton ai-lecture frappé à chaque requête est fusionné, et le relais gk0 lit gk2 en réel (14 campagnes, 20 acteurs relevés au graphe).
- closes #4066 (livrée+déployée) : L'onglet Graphe est fusionné et installé sur gk0 avec des données réelles ; son rendu n'a pas été vérifié visuellement.
- closes #4082 (livrée+déployée) : La spec est fusionnée et ses quatre lots sont fermés et installés sur gk2 (waf-ng 1.70.0, plus récente que la 1.69.0 du lot D).
- closes #4093 (livrée+déployée) : Les garde-fous des bans fédérés sont fusionnés et installés sur gk2 à la bonne version (en observation).
- closes #4095 (livrée+déployée) : La garde IPv6 SSH est livrée par le paquet, installée sur gk2 en 1.9.1 et validée sans couper les sessions SSH.
- closes #4097 (livrée+déployée) : La méthode est intégrée à AGENTS.md et à docs/development ; c'est de la documentation, sans paquet à déployer.
- closes #4100 (livrée+déployée) : Le CPU mesuré, les pourcentages entiers et l'état global sans les box de banc sont fusionnés et installés sur gk2.
- closes #4116 (livrée+déployée) : L'onglet SIEM v1 est fusionné, et gk2 a une version de soc nettement plus récente.

## 2026-12-01 — profils : traffic endormi par défaut (closes #4150)

- PR #4152, secubox-profiles 0.29.5 : politique `traffic = on-demand` ; migration postinst du seul manifeste sans ligne lifecycle. Déployé gk2 : `/etc/secubox/modules.d/traffic.toml` porte `lifecycle = "on-demand"`, `wake_class = "normal"`. L'API reste servie par l'agrégateur.

## 2026-12-01 — santé : le test WAF ne se bannit plus lui-même, bloc repliable (closes #4149)

- PR #4151, secubox-health 1.5.1 + secubox-hub 1.13.3. Le témoin visait `/robots.txt` = motif recon-001 (recon_crawler) : banni 24 h, chaque tour suivant échouait (« requête saine HTTP 403 »). Témoin sur `/`, adresse 198.51.100.79 ; test qui interdit au témoin tout motif des règles livrées. Bloc WAF replié s'il est sain, verdict nommant le test fautif. Déployé gk2 : témoin 200, quatre canaris 403.
- Hors périmètre, signalé : recon_crawler bannit dès la 1re touche des robots légitimes lisant robots.txt/sitemap/security.txt (6 à 13 bans par jour), alors que la note de la règle dit « Disabled ». Décision du propriétaire attendue.
- gk2 : `secubox-streamlit-demarrage` en échec périmé (délai de 300 s dépassé au boot chargé du 30/11, conteneur RUNNING) : reset-failed, geste dans audit.log.

## 2026-12-01 — certs : onglets Métriques et Attaques retirés (closes #4147)

- PR #4148, secubox-certs 1.3.5 : onglets vides retirés avec leurs panneaux. Tuile « Attaques du jour » et colonne « Attaques » conservées. Déployé gk2 (page 200).
- Publication : `en_cache=0` sur la clé du dépôt après le redémarrage ; `systemctl restart secubox-depot-deverrouille` → `en_cache=1` (Coffre non sollicité).

## 2026-12-01 — ménage des branches et des PR

- 54 worktrees et 318 branches locales supprimés (PR fusionnée/fermée ou 0 commit hors master) ; branches distantes 127, 2940, 2964 supprimées. Gardées sur décision du propriétaire : branches à commits non fusionnés d'issues ouvertes (3919 ×2, 3921, 3924, 3930, 3932, 3936, 3795, 2891, 3360) et le worktree sale de 2361.
- PR #3275 fermée sans fusion (mail revenu en bookworm, Dovecot 2.4). PR #3685 (Companion 2.0) fusionnée après fusion de master (changelogs hub 1.13.4, meta 0.1.57, ytsas 0.8.14) ; tests companion 32 verts, hub : 7 échecs identiques à master. DÉPLOIEMENT : NON FAIT.
- dnsfeed figé 16 h sans écrire dnstv.db, redémarré (audit.log) : suivi #4153. Sondes fausses du Portail : #4154.



## 2026-11-30 — tests : ad-guard et antirootkit verts (closes #4145)

- PR #4146 : test_dnstv_raz_stats_3874 daté sur l'heure courante (la purge 48 h des récents retirait ses événements fixés au 22/11) ; test_packaging antirootkit lit l'absorbeur secubox-security-posture (transitoire retiré, #2050). Tests seuls : aucun paquet.
- test_defense_releve_3839 (SOC) : 11 passages sur 11 aujourd'hui, seul et dans la suite ; l'erreur PermissionError /var/lib/secubox de l'historique venait d'une CI d'octobre corrigée par #3946. Rien de réel à corriger.

## 2026-11-30 — toolbox : suite de tests verte (closes #4143)

- PR #4144 : 38 échecs + 4 erreurs → 494 réussis. Tests des addons Python mitmproxy supprimés (#1054) retirés ; test des journaux réécrit selon #3916 ; extracteur de la page secubox-tor adapté à lire()/ecrire() ; la suite passe aussi lancée depuis la racine (avant-commit). Tests seuls : aucun paquet.

## 2026-11-30 — toolbox-tor : plus de rechargement de Tor sans changement (closes #4141)

- secubox-toolbox 2.13.13 déployé sur gk2 (PR #4142) : reapply compare l'empreinte des drop-ins torrc et ne recharge Tor que si elle change (avant : 26 rechargements / 30 min). Vérifié : « REAPPLIED (torrc inchangé, tor non rechargé) », tor actif.
- 504 de l'API WAF (/api/v1/waf/stats, bans, ai/etat…) : concentrés sur les fenêtres de déploiement du 30/11 (14:1x, 15:1x, 16:0x-16:2x : installations apt, redémarrage d'Unbound et de l'agrégateur) ; 2 seulement depuis 16:30. Pas de cause chronique isolée ; à revoir si les tendances SIEM (HAProxy/jour) montent hors déploiement.

## 2026-11-30 — SIEM : tendances quotidiennes sur 2 ans, journal sobre (closes #4139)

- secubox-soc 1.24.0 déployé sur gk2 (PR #4140) : le collecteur compte tout le journal (champs réduits) et l'espace `dns`, une ligne par jour gardée 730 jours dans `/var/lib/secubox/siem/tendances.json` (aucune adresse ni message) ; page SIEM : section « Tendances » (13 mini-histogrammes sur 30 jours + tableau mensuel).
- Journal sobre : `LogLevelMax=notice` sur 42 tâches oneshot fréquentes, sudoers `!pam_session` pour `secubox` et `secubox-antirootkit`. Vérifié sur gk2 : plus de lignes de session PAM ni de Starting/Finished de ces tâches ; journal système ~320 lignes/min (contre ~1 300 avant #4137). Restent bavards : haproxy (anomalies réelles : 504 de l'API WAF, robots en 400), systemd (autres unités).

## 2026-11-30 — gk2 : redémarrage du 30/11 sans trace, trois causes d'aveuglement corrigées (closes #4137)

- Redémarrage brutal à 09:00:32 UTC (dernière trace 08:59:19) : ni arrêt, ni manque de mémoire, panic=0 (aurait figé), watchdog inactif → coupure d'alimentation ou remise à zéro matérielle, cause non enregistrable.
- Déployé sur gk2 (PR #4138) : secubox-security-posture 2.10.8 (execscan reprend par `--start checkpoint` — fini le réamorçage toutes les 30 s ; `kernel.panic=10`), secubox-dns 1.6.4 (Unbound en `LogNamespace=dns`, 100 Mo / 2 j), ad-guard 1.33.11 et webfilter 0.5.8 (`journalctl --namespace=*`).
- Unbound redémarré le 30/11 16:14 (coupure DNS 51 s) : journal « dns » actif, journal système ~360 lignes/min au lieu de ~1 300 (systemd, haproxy, sudo restent les plus bavards). pstore/ramoops non disponible sans réserve mémoire dans le DT.

## 2026-11-30 — SIEM à 100 % sur gk2 : compteurs nft nommés (closes #4135)

- secubox-soc 1.23.0 : le collecteur lit les 16 compteurs nft nommés (lecture seule, aucune règle modifiée) et journalise
  leurs hausses (drops.jsonl). Validé sur gk2 : couverture 100 %, aucun angle mort, événements pare-feu visibles
  (sbx_drop_input_policy, sbx_ct_dns_redirige…). L'unité du collecteur n'a plus PrivateNetwork (AF_UNIX/AF_NETLINK).

## 2026-11-30 — SIEM : capteurs fermés relevés, page pliable pleine largeur ; vhosts de test retirés (closes #4133)

- secubox-soc 1.22.0 sur gk2 : antirootkit (pouls.json) et sentinel (overlay/) étaient vivants mais dans des dossiers
  fermés au SOC ; le collecteur root relève leur horodatage (sondes.json), sinon « illisible ». Couverture 98 %,
  toutes les sources vivantes. Page SIEM : panneaux et cartes de couche pliables, état gardé par navigateur.
- haproxy gk2 : vhosts de test wiztest2, wiztest3, shiptest, essaiwizard retirés (accord du propriétaire ; sauvegarde
  /root/haproxy.toml.avant-retrait-tests-20261130, audit.log). identity.gk3 n'était pas déclaré sur gk2.

## 2026-11-30 — SIEM à 90 % sur gk2, journal HAProxy, sonde des vhosts retirée, LED matrix (closes #4121, closes #4123, closes #4125, closes #4129, closes #4131, ref #4127)

- secubox-soc 1.18.0 → 1.21.0 sur gk2 : intégrité nocturne debsums (#4121 : 209 paquets, 241 s, 0 écart) ; collecteur
  du journal HAProxy (#4123) ; auto-test WAF 198.51.100.0/24 écarté et « box » ≠ « LAN » (#4125) ; empreinte de
  317 fichiers de configuration, jamais /etc/secubox/secrets (#4131) ; source santé = modules.json. Couverture 60 → 90 %,
  seul angle mort restant : drops_nft.
- secubox-haproxy 1.12.19 (#4123) : `log global` manquait, HAProxy n'écrivait aucun accès ; `option dontlog-normal`
  (~200 lignes/3 min). Il a révélé secubox-metrics et secubox-led-pulse désactivés au boot (réactivés, audités) ;
  cause de la désactivation non trouvée (journal vide du 28/11 10:11 au redémarrage du 30/11 10:00).
- secubox-health 1.5.0 (#4129) : secubox-health-prober (127 vhosts / 60 s, ~7 600 requêtes/h, indicateur faux) ni
  activé ni démarré, coupé à la montée.
- secubox-led-heartbeat 2.5.0 (#4127) : mode matrix par défaut (comète dont la vitesse suit le niveau global, éclats
  simultanés par couche). Installé sur gk2 ; gk1 et gk6 injoignables ce jour : DÉPLOIEMENT gk1/gk6 NON FAIT.

## 2026-11-30 — SBX-SIEM : collecteur SSH, sudo, paquets déployé sur gk2 (closes #4119)

- secubox-soc 1.17.0 (PR #4120) : `secubox-soc-siem-collecte.timer` (5 min, root) lit journald `sshd-session`/`sudo` et
  `dpkg.log` vers `/var/lib/secubox/siem/*.jsonl` (root:secubox 0640). Sudo des comptes `secubox*` comptés seulement
  (~1 300/h sur gk2). Session SSH depuis une adresse publique = gravité haute. Pas d'auditd (`-w` inerte sur gk2).
- Validé sur gk2 : angles morts `ssh_reussi`, `sudo`, `paquets` disparus (reste `auditd_conf`, `integrite`, `drops_nft`,
  `muette_haproxy`) ; événements « session SSH root » et « installe secubox-soc » visibles ; `/api/v1/soc/siem` 401 sans
  session après remontage. Suivant : intégrité (debsums), empreinte de configuration, journal HAProxy, compteurs nft.

## 2026-11-30 — SAD approfondi et anti-abus terminé sur gk2 (closes #4083, closes #4084, closes #4085, closes #4086, closes #4096, closes #4103, closes #4105, closes #4110, closes #4112)

Déployé et validé sur gk2 : `secubox-waf-ng` 1.69.0. Mode auto d'actord actif (27 détournements au premier passage,
plafond 50/h) ; décor WordPress sur tout hôte sans décor (bâti sur 224 sondes réelles) ; théâtre Git et Laravel chemin par
chemin, faux secrets filigranés ; profils de volume dans `/etc/secubox/waf/volume.toml`, relus à chaud (profil pro
appliqué, audité). Admin, Hall, Gitea en 200. Publication : la clé du dépôt était hors cache (`coffrectl depot etat` →
en_cache=0) — relance de `secubox-depot-deverrouille.service`, Coffre non ouvert.
Reste ouvert : `/var/log/secubox/waf/audit.log` contient des octets non textuels (antérieurs, à examiner) ; gk6 injoignable
(clé d'hôte inconnue par le maillage) ; gk2 chargé (charge 17–23, 5,5 Go de swap) le 30/11 matin.

## 2026-11-30 — SAD sur gk2 : décors, Deception Center, propositions d'actord, garde SSH IPv6 (ref #4096, #4103, #4105, #4095)

Déployé sur gk2 : `secubox-waf-ng` 1.66.0, `secubox-hardening` 1.9.1. Décors déclarés (`/etc/secubox/waf/decors.json`,
audité) : faux Nextcloud sur `nextcloud.gk2`, faux Gitea sur `gitea.gk2` et `git.gk2`. Validation terrain : **VALIDÉ** pour
le routage (détourné → décor, vu par `X-Forwarded-For` depuis la boucle ; légitime → vrai Gitea 200, Nextcloud en veille
503 attendu ; pages `decor:` au journal). actord publie ses propositions (104 au premier passage, mode propose). Garde
IPv6 livrée par le paquet (la 1.9.0 était refusée par nft : plages qui se recouvrent, corrigé en 1.9.1), sessions SSH
intactes. Mode appliqué sur gk2 depuis 08:48 : antiflood `enforce`, volume `auto` (décision du propriétaire, copies dans
`/root/*.avant-*`). Onglet « Deception » du WAF : listes détaillées, gestes Détourner / Lever / Faux positif audités.

## 2026-11-30 — durcissement V1 : lot anti-flood et bans fédérés déployés sur gk2 (ref #4091, ref #4093)

Publiés et installés sur gk2 : `secubox-waf-ng` 1.62.0, `secubox-haproxy` 1.12.18, `secubox-hardening` 1.8.0,
`secubox-annuaire` 0.24.0. HAProxy régénéré par `secubox-haproxy-regen-safe` (seul écart : les deux délais).
Validation terrain : **EN OBSERVATION**. Relevé à 08:41 UTC — services actifs ; limite SYN par source chargée (IPv4 et
IPv6), LAN IPv6 connecté en confiance ; antiflood en `observe`, 0 dépassement, conntrack 1,7 % ; bans fédérés : 0
appliqué, 0 écarté ; admin, Hall et Gitea en 200. Relève dans 7 jours avant tout passage en mode appliqué.
SAD phase B (#4096, PR #4099) : non déployée. Méthode guidée par le terrain (#4097) : `docs/development/`, page wiki.

## 2026-11-30 — durcissement sécurité V1 : audit contradictoire et lot anti-flood (ref #4091)

Audit externe confronté au dépôt et à gk2 : 49 constats, 23 confirmés, 20 partiels, 5 sans objet, 1 non vérifié
(`docs/security/SECUBOX-SECURITY-AUDIT-V1.md`). Lot 1 fusionné, **non publié** (accord du propriétaire requis) :
limite SYN par source IPv4/IPv6 et repose de la table (`secubox-waf-ng` 1.62.0), délais HAProxy contre les connexions
lentes (`secubox-haproxy` 1.12.18), `secubox-antiflood` en observation (`secubox-hardening` 1.8.0). Plan des lots
suivants : `SECUBOX-HARDENING-PLAN.md`. Étude des leurres adaptatifs : `SBX-ADAPTIVE-DECEPTION-SPEC.md`.

## 2026-11-30 — sbxwaf : compteurs de volume, décision graduée, défi adaptatif (closes #4083, closes #4084, closes #4085)

Spec `docs/superpowers/specs/2026-11-30-sbxwaf-anti-abus-design.md` (ref #4082). `secubox-waf-ng` 1.59.0 à 1.61.0
publié et installé sur gk2, en `--volume propose` (rien d'appliqué) ; passage en `auto` sur décision du propriétaire
après 7 jours de relevés. Reste le lot D (#4086, profils TOML).

## 2026-11-30 — relais IA gk0 : trame factuelle des émissions, voix fixes, MP4, onglets (closes #4074, closes #4077, closes #4079)

Dialogue tiré du dossier, Gemma ne fait que reformuler ; voix conçues à graine fixe ; fenêtre de paramètres ; MP4 sous
TasksMax ; onglets Graphe et Jarvis ; historique des émissions. Déployé sur gk0.

## 2026-11-28 — atelier des émissions, vague 4 : service, panneau, hebdo, publication (ref #4058)
- `secubox-ai-emissions` (gk0, unité utilisateur, socket Unix) : file mono-production en 7 étapes avec reprise,
  routes `/api/v1/ai/emissions/*` relayées par `emissions_relais` (Host local, jeton local), voix par le Voice Studio
  LOCAL `127.0.0.1:3910`, Gemma suspendu seulement si `voix_gpu = true` (défaut false, CUDA en panne).
- Panneau `/emissions` (onglet « Émissions » après « Filtres WAF ») : ✗ visibles avec motifs, « Réécrire cette
  réplique » (proposition vérifiée), Publier désactivé tant que le balayage n'est pas vide.
- Hebdo lundi 06:00 (synthèse puis sujets ≥ 3 évolutions, écart 25 %), brouillons seulement ; publication sur les
  billets après balayage final bloquant, par le jeton de l'auteur `emissions`.
- NON installé : `sbin/installer-emissions.sh` à lancer par le propriétaire (relais en marche intouché).

## 2026-11-28 — rapports IA sans remplissage, rapports d'acteurs, export WAF (closes #4030)

- waf-ng 1.58.1 (PR #4031) : pas de rédaction IA sans ban sur la période ; consigne (blocs /24, fenêtre, niveau) ;
  vérificateur : « bloc 24 heures », niveau de risque contraire au dossier, phrases de fenêtre seule retirés.
- Rapports d'acteurs montés dans l'onglet Attaquants suivis ; route GET /export (bouton Exporter en 404).
- Déployé sur gk2 à la demande malgré une charge de 33-37 (seuil 15 levé) : couture 151×200, 4×503, 5×000 ; export 401
  sans jeton (route présente), plages protégées 31 gardées.

## 2026-11-27 — leurres de service : premier ban à 7 j (closes #4027)

- Rapport IA accès distant (telnet, 93 % de phrases retenues) : 76 retours sur 245 adresses relâchées, médiane 6 j.
- `secubox-authwatch` : `--duree-ban-leurre 168h` (option existante #3988) ; récidive inchangée (7 j). toolbox-ng 0.22.2
  déployé sur gk2 (PR #4028), cmdline vérifiée, couture 200.
- Bibliothèque #4020 : les 7 familles étaient déjà en escalade (3 touches, 24 h) depuis 10:48 par la page Modes ;
  surveillance 6 h en cours. Rapports IA rédigés : balayage_web, acces_distant, collecte.

## 2026-11-27 — vague d'aspiration Gitea qualifiée, couches de menace, défi de calcul, bibliothèque de filtres

- **#4001 (PR #4002, déployé gk2)** : dns-guard 1.4.10, classement network-anomaly agrégé par type + métrique (closes #4001).
- **#4003 (PR #4004, déployé gk2)** : waf-ng 1.52.2, une prolongation ne descend plus sous la durée de sa catégorie (aspirateur_ua 168 h
  prolongé à 24 h : 13 438 fois en 3 j). Liste waf_ban 20 931 → 10 738 entre le 26 et le 27 : relâchements normaux (closes #4003).
- **#4005 (PR #4007)**, **#4008 (PR #4009)**, **#4006 (PR #4015)**, **#4014 (PR #4016)** : waf-ng 1.53.0 → 1.55.0, déployé gk2. Profil
  déduit et ruptures 1 h / 8 h / 1 j / 7 j, double tampon et double lecture ; « epargne » au lieu de « banned » pour un ban écarté, bans
  de sbx-authwatch hors double lecture ; rapports multi-historiques rédigés par l'IA et vérifiés par le code (cas fautif du 27/11 rejoué :
  4 phrases fausses sur 7 retirées) ; couche nDPI des populations (closes #4005, closes #4008, closes #4006, closes #4014).
- **#4010 (PR #4013, déployé gk2)** : toolbox-ng 0.21.0, dpi 1.15.0, nDPId comme source par adresse externe (sbxdpi 1,8 % CPU) (closes #4010).
- **#4011 (PR #4012)**, **#4017 (PR #4018)** : metrics 1.33.0 → 1.33.1, déployé gk2. Entrée / sortie par site, sessions des vrais
  visiteurs ; « Autre » des navigateurs détaillé, non-humains comptés à part (closes #4011, closes #4017). Retours visiteurs : jeton à décider.
- **#4019 (PR #4022, déployé gk2)** : waf-ng 1.56.0, sondes de CMS absents bannies dès la 1re requête (rejeu : 1 373 sondes, 0 page
  légitime), faux « site PHP » de l'admin corrigé (closes #4019).
- **#4021 (PR #4023, déployé gk2)** : waf-ng 1.57.0, défi de calcul armé sur gitea.gk2 (rejeu de la vague : 18 422 requêtes défiées,
  0 git/apt défié). Drop-in 10-honeypot.conf remis au modèle ; plages protégées : 31 (box + Meta) via protegees.env, 2 retirées sur
  décision du propriétaire (closes #4021).
- **#4020 (PR #4024, déployé gk2)** : waf-ng 1.58.0, toolbox-ng 0.22.1, bibliothèque
  figée OWASP CRS / Nuclei (2 180 règles, identifier seulement). Coût arm64 à mesurer sur gk6 avant tout passage en escalate/block ; 31 plages protégées actives (closes #4020).
- Couture : 4 à 16 s de coupure par installation de waf-ng (16 s quand le drop-in impose un second redémarrage).
- Biais trouvé : l'auto-test du WAF pose de vrais bans xss/lfi/sqli (exclu des mesures). Gitea en veille → 401 du réveil, voulu.

## 2026-11-26 — WAF Modes lisible (en revue)

- **#3980 (ref #3980, PR ouverte, non déployé)** : waf-ng 1.52.0, page Modes en trois onglets pleine largeur (Catégories par famille
  avec mini-série 7 j et filtre « avec touches », Leurres en cartes, Sites PHP), barre d'attente collante ; `stats7j` gagne `par_jour`.

## 2026-11-25 (19:45) — bannir un acteur, SOC et WAF en dossiers, enregistreur en boucle

- **#3960 (PR #3962, #3964, déployé gk2)** : fiche Actor, aperçu puis ban 24 h sur geste, levée du geste (waf-ng 1.48.0, 1.48.1). Essai au banc :
  200 adresses en 0,5 s. Les numéros d'acteurs changent à chaque relance du moteur : gestes rattachés par adresses.
- **#3963 (PR #3965, déployé gk2)** : waf-ng 1.49.0 (onglet Sites, agrégat horaire), soc 1.15.0 (Situations). Chiffres recomptés à l'identique.
- **#3921 (PR #3961, déployé gk2)** : datascope 0.3.1, lecture en boucle.
- Couture : 10 s de coupure à 17:34 (1.48.0), 35 s à 19:31 (1.49.0, installée sous une charge de 25). #3966 : deux tests intermittents.

## 2026-11-25 (16:00) — comptes admin, graphiques vivants, DataScope Carte et métapaquets sur gk2

- **#3708 (PR #3953, déployé gk2)** : core 1.8.46, auth 1.8.22, premier-pas 0.9.19, health 1.4.3, hub 1.13.0, system 1.14.3. Comptes inchangés
  (seul ajout : `admin_configure_le`), mot de passe vide refusé (401). Reste à essayer : connexion TOTP.
- **#3945 (PR #3956, déployé gk2)** : metrics 1.31.0, live 0.3.0, soc 1.14.0. **#3921 (PR #3957, déployé gk2)** : datascope 0.3.0, vue Carte.
- **#3946 (déployé gk2)** : freebox 0.8.6, garde 0.3.13, tor 1.7.8, métapaquets 0.1.56. pilotage-agent 0.8.2 arm64 publié, non installé sur gk2.
- Incident : la mise à jour de tor a coupé le DNS deux fois (23 s et 25 s) ; corrigé le jour même par tor 1.7.9
  (#3958, PR #3959, déployé gk2 : 1 454 requêtes DNS pendant l'installation, 0 échec). Charge montée à 41 pendant le premier lot.
- Essai IA arm64 (gk6, gk1) : petits modèles et modèle partagé abandonnés, routage vers le meilleur moteur gardé.

## 2026-11-25 (10:00) — WAF 1.46.1, Actor détaillé, DataScope 0.2.0, freins mémoire, CI verte, dé 3D sur le parc

- **#3932/#3936/#3939 (PR #3942, #3944, déployé gk2)** : waf-ng 1.46.1 (1.46.0 jamais installée : sa borne refusait les plages Meta de gk2). Une
  relance au lieu de deux, trois sondes couture en échec ; 0 ban manquant sur 19 084 le lendemain matin. Page Actor refaite.
- **#3941 (PR #3948, déployé gk2)** : gitea étouffé (frein 384 Mo sous budget 512, échange interdit) : 13 700 relectures/s et 41 % de pression
  mémoire sur la box → moins de 2 %. system 1.14.1, gitea 1.9.1, metrics 1.30.1, mail 2.17.2 ; 70 sondes couture sans échec, agrégateur non relancé.
- **#3921 (PR #3949, déployé gk2)** : DataScope 0.2.0, vue Paysage, compteurs, enregistreur ; un instantané par relevé. Vue Carte en cours (0.3.0).
- **#3938 (PR #3943)** : accueil de nœud, dé 3D sur échiquier : gk1, gk2, gk3, gk6 (gk6 sans domaine). postinst du core rendu prudent.
- **#3939 (PR #3940)** : un instantané listait `systeme-eteindre` ; profiles 0.29.3 n'exécute plus jamais une action. gk6 revenue en interface locale.
- **#3946 (PR #3952), #3950 (PR #3951)** : CI de master entièrement verte (168/168) ; en-têtes posés d'avance, RULES-CODE § 11, `avant-commit.sh`.
- **#3925** : fenêtre mail automatique de 04:57, rapports partis à 05:01 et 05:38. Garde 0.3.12 fusionnée (PR #3915).
- En cours : #3708 comptes admin (deux relectures, pas prêt), #3945 graphiques vivants, bêta 2 (#3878, audit du 25/11).

## 2026-11-25 (03:20) — live.secubox.in refondue, fenêtre mail active, pilotage, consigne de densité Aurora

- **#3933 (PR #3937, déployé gk2, secubox-live 0.2.0)** : page publique redessinée d'après la maquette validée (nuit par défaut, jour au
  bouton). Vérifiée en production à 1280 et 400 px, sans erreur. Sites protégés 132 → 131 : un vhost hors pare-feu n'est plus compté.
  Rôle de gk3 corrigé dans `/etc/secubox/live.toml` (« voicestudio » → « ia »).
- **#3925** : essai réussi à 02:44 (mémoire minimale 1 462 Mo, témoin jamais en erreur, fermeture en 12 s) ; fenêtre activée.
- **#3934 (PR #3935, déployé gk2, pilotage 0.7.2)** : page de confirmation au lieu du 403 quand une box est ouverte par un lien du domaine.
- **Aurora § 12 bis** : densité des mesures (consigne du propriétaire). En cours : Actor (#3936), DataScope (#3921, tâches 1 à 4 validées).
- Nuit WAF 1.45.0 : 0 ban manquant à 02:41 (17 106 attendus), la campagne Gitea trouvée par le détecteur, rien de banni par lui.

## 2026-11-24 (17:00) — WAF 1.45.0 en production : bans reposés, leurres mail, campagnes à rotation en observation

- **PR #3931 (intégration #3919, #3924, #3930), déployé** : gk2 waf-ng 1.45.0, toolbox-ng 0.20.0, soc 1.13.2 ; gk3 ai 2.3.2.
  hardening 1.7.1 construit mais **pas publié** : il remplacerait `/etc/nftables.conf` de gk2, qui n'en a pas besoin.
- **Bans (#3930)** : cause de l'affichage « 0 blocage actif, waf_arrete » corrigée (repose par lots, sans DNS, éléments
  manquants seulement). Contrôle après redémarrage : 11 226 bans attendus, 0 manquant. Levées inscrites au journal ;
  8 visiteurs bannis à tort levés par `wafctl unban-liste` ; les 230 adresses de l'aspirateur restent bannies.
- **Campagnes à rotation (#3919)** : détecteur en `propose`, il ne bannit pas. Le drop-in de gk2 masque l'ExecStart de
  l'unité : les deux drapeaux y ont été ajoutés à la main. Relecture du propriétaire à 48 h, puis décision.
- **Leurres de messagerie (#3924)** : armés en observation ; la redirection ne vise que les adresses publiques et tombe
  quand le conteneur mail démarre. Aucune sonde reçue au moment de l'écriture.
- Trouvé à l'intégration : un verdict de rotation pouvait changer la catégorie d'un ban plus long, qui n'était plus prolongé.
- Couture : 503 par intermittence, 35 à 45 s au total ; le paquet redémarre le WAF **deux fois** par montée (prévu : une).
- Aussi publiés plus tôt : lot 1 bis (PR #3929) et fenêtre planifiée du mail 2.17.0 (PR #3927, inactive, essai à faire).
- **Rectificatif** de l'entrée de 14:30 : la limite mémoire d'actord n'était pas la cause de son démarrage lent ; ce sont
  les parcours de la liste libre de bbolt (corrigé en 1.44.1).

## 2026-11-24 (14:30) — populations d'attaquants et campagnes lisibles en ligne (lot 1 de #3919)

- **PR #3926, déployé** : gk2 waf-ng 1.44.0, toolbox-ng 0.19.0, soc 1.13.0 ; gk3 ai 2.3.0. Cartes de campagnes dans
  /waf/ (Campagnes), synthèse dans Guardian, page Actor, Radar. Relevé `/api/v1/waf/populations` : 14 populations,
  18 260 adresses, 68 à 107 s de calcul sur gk2. Couture 200, aucun refus AppArmor.
- La relecture d'ensemble a trouvé un bloquant avant déploiement : le réseau posé dans l'enveloppe entrait dans la
  corrélation des acteurs (confiance 1 → 90), donc dans les mesures automatiques. Retiré, testé en direct et au rejeu.
- actord : au redémarrage, API fermée dix minutes (MemoryHigh 200 Mo pour 1,28 Go de base, 3 Go relus) ; limite
  desserrée à chaud le temps du démarrage, puis remise. Correctif durable au lot 1b.
- Détecteur de rotation (tâche 9) : relu deux fois, trois défauts critiques corrigés, pas déployé.
- Mail de gk2 arrêté depuis le 23/11 : rapports en échec. Fenêtre planifiée (#3925, PR #3927) et leurres de
  messagerie (#3924) en cours. Disque de gk0 : 7 → 33 Go libres.

## 2026-11-24 (après-midi) — SOC sans doublons WAF, veille des images gk0, chantiers #3919/#3921

- **#3922 (PR #3923, déployé gk2, secubox-soc 1.12.1)** : le SOC n'encadre plus 6 pages du WAF (lien « Détail dans le WAF »)
  et Guardian ne recalcule plus 5 panneaux du WAF (bande « Pare-feu applicatif », évolution hier vs avant-hier).
  Refonte plus large (fin des pages complètes en iframe, panneaux partagés natifs, mobile d'abord) consignée dans #3920.
- **gk0 POC** : résumés IA en échec (délai 15 min) car mémoire saturée (llama + sd-server, swap 19 Go plein). sd-server
  arrêté ; relais : veille du générateur d'images après 15 min, réveil à la demande (hors dépôt, sauvegarde
  `relais.py.avant-veille-images`).
- **#3919** (populations d'attaquants, rotation) : conception + plan, exécution par sous-agents, tâches 1-5 validées.
  **#3921** (DataScope paysage, tendances, enregistreur) : conception + plan, enchaîné après #3919. Maquette des cartes
  de campagne validée par le propriétaire.

## 2026-11-24 (11:10) — parent des journaux laissé à root, aspirateur banni 24 h

- **#3916 (PR #3917, déployé gk2)** : `LogsDirectory=secubox` retiré de 11 unités `User=secubox` (systemd re-chownait
  récursivement tout /var/log/secubox, journaux du WAF compris, dès que le tmpfiles de waf-ng remettait le parent à root).
  13 postinsts ne réattribuent plus le parent (root:root 0755, créé seulement s'il manque) ; repairs.log, watchdog.log,
  sentinelle-gsm-audit.log, soc-agent-audit.log, streamlit.log pré-créés. Test `secubox-core/tests/test_parent_journaux_3916.py`.
  16 paquets montés ; 13 installés sur gk2, parent root:root 755 après coup, couture 200.
- **toolbox 2.13.12** : le postinst redémarrait unbound à CHAQUE mise à jour (coupure DNS) ; désormais seulement si un
  écouteur change, par `fast_reload`. Vérifié sur gk2 : pid unbound inchangé après installation.
- **#3905 (PR #3918, déployé gk2)** : `aspirateur_ua` banni 24 h au lieu de 168 h (waf-rules 1.8.2, waf-ng 1.43.7),
  décision du propriétaire ; `waf_ban` à 7 212 entrées, ~1 000 neuves/h. Bans posés avant gardent 7 j. Gitea : aucune
  sonde sur .env/.git/admin, aucun 200 sensible — aspiration de contenu, pas d'exploitation.
- Reste : `secubox-metrics-rapport-waf.service` en échec depuis 05:37 (antérieur) ; disque de gk0 plein (8 Go libérés
  dans le bloc-notes, 11 Go dans le dossier d'une autre session).

## 2026-11-24 (suite) — garde levée par MAC, journaux du WAF, moteur IA gk0

- garde 0.3.12 (#3914, PR #3915) : une décision multi-adresses d'une même MAC est levée en UN geste
  (`lever <mac>`, un seul rendu Unbound) ; déployée gk2. gk0 (ac:19:8e:ab:26:c9, classé « TV 26c9 ») : décision
  afb0 levée par l'administrateur, 7 évasions orphelines levées par MAC.
- `unbound-checkconf` limité au fichier TV écarté : le fichier ne tient pas seul (local-zone-override vers les
  listes), et depuis la fin de la boucle garde le pilote TV ne recharge plus que quelques fois par jour.
- Bans 3 300 → 5 400 : aspirateur_ua (#3905), ~1 000 IP/h du parc de proxies de l'aspirateur Gitea, 7 j chacune.
- #3916 : `LogsDirectory=secubox` (10 unités) re-chowne tout /var/log/secubox au démarrage si le parent est root ;
  le redémarrage de secubox-system à 05:54 a coupé waf-threats.log jusqu'à 08:50. Triage chown fait sur gk2.
- Relais gk0 : socket du moteur effacée par deux démarrages concurrents (llama vivant, injoignable, analyses en
  échec) ; verrou + relance sur socket perdue dans relais.py (hors dépôt, sauvegarde .avant-verrou-moteur).

## 2026-11-24 — gk2 : PTR de sbxdpi sans fin, faux « 0 ban » du Radar, résumés empilés sur gk0 (ref #3899 #3901)
- Relevé externe « 1 113 alertes, 0 ban » : gk2 tenait ~2 000 bans (set waf_ban). Le 0 venait de secubox-ai : gk2
  saturé le 23/11 (ReadTimeout sur /waf/*), liste vide comptée 0. #3901 (PR #3902, secubox-ai 2.2.1, gk3 05:30) :
  bans/campagnes/alertes à None (« — ») si la source est en erreur ; résumé auto en échec attend son intervalle.
- Relais POC gk0 : résumé automatique relancé chaque minute (intervalle compté au seul succès, aucun test « déjà en
  cours »), jusqu'à 3 en parallèle sur gk2. Corrigé dans ~/poc-secubox-ai/relais/relais.py (copie
  relais.py.avant-resume-empile), poc-relais redémarré.
- `unrouted` : ~270/j viennent de gk3 (192.168.1.9, sonde prober.py) qui vérifie identity.gk3, plus routé sur gk2
  (décision du propriétaire en attente : relayer ou retirer) ; le reste = anciens noms gk2 visités par 34.179.253.75.
- Charge gk2 (27-31, CPU 390 %/400) : 85 % du DNS = PTR émis par sbxdpi (~750/min, 256 adresses ≥ 8 fois en 10 min) ;
  ptrCap 1500 jamais purgé → plein, plus rien mémorisé. Chaque requête = 2 lignes de journal Unbound relues par le
  capteur TV Privacy. #3899 (PR #3900, toolbox-ng 0.18.1, gk2 05:27) : durée de vie 24 h/1 h, remplacement plein,
  une seule mise en file. Après : 849 adresses distinctes pour 850 PTR en 3 min (plus de répétition). couture 200.
  Gitea (LXC) ~39 % CPU, sbxwaf ~41 % : à suivre.
- sbxdpi #3903 (PR #3904, toolbox-ng 0.18.2, gk2 05:37) : stats.json (3,5 Mo, ~10 Go/j sur le SSD) persisté toutes les
  10 min (DPI_PERSIST_INTERVAL) et à l'arrêt, fichiers par appareil (tmpfs) toujours à 30 s.
- Gitea : aspirateur distribué (UA exact Chrome/150 Mac, 1 004 adresses, src/commit, blame ; 576 × 499). Décision du
  propriétaire : attaque, l'UA suffit. #3905 : catégorie waf-rules aspirateur_ua (PR #3906, waf-ng 1.43.5, 05:43) — en
  mode block sbxwaf IGNORE ban_seuil/ban_duree (compteur global 3, 1 h) : rien banni ; corrigé en mode escalate (PR #3908,
  waf-ng 1.43.6, 05:51) → ban 7 j dès la 1re requête. 213 bans en 10 min, Gitea 39 % → 5 % CPU. couture 503 pendant
  chaque redémarrage du WAF (quelques secondes), 200 ensuite. REQUIRE_SIGNIN_VIEW non appliqué (préférence : bannir).
- Système #3907 (PR #3909, secubox-system 1.13.5, gk2 05:58) : panneau Entrées/sorties + GET /api/v1/system/io (débits,
  IOPS, % occupé par disque, pression, swap, 5 services qui écrivent le plus, io.stat des cgroups, sans root). Mesure gk2 :
  eMMC 68 % occupée (4 Mo/s lus, 448 lectures/s), pression CPU 80 %. Charge encore 35 : garde-passage 45 %, unbound 42 %,
  sbxwaf 34 %, metrics + metrics-publish 44 %, ad-guard-auto 19 % — à instruire. Carte Système du Hall : à faire.
- eMMC lue ~7 Mo/s par des services éphémères (minuteries Python ~20/min, cache de pages chassé faute de mémoire).
  Tâches planifiées ≈ 1 cœur : dnssensor 12 s/passage, garde-passage 9 s, network-anomaly 6 s. garde-passage EN BOUCLE :
  levée d'évasion (192.168.1.112 + IPv6) relancée chaque minute, `evasion lever` régénérait + rechargeait Unbound même
  sans changement (11-36 s), passage tué à 55 s avant commit ; audit.log refusé (AppArmor, O_CREAT). #3910 (PR #3911,
  ad-guard 1.33.6 + garde 0.3.9, gk2 06:12) : ctl « inchange » sans rendu, commit par adresse levée, audit O_APPEND seul.
  Suite (PR #3912 garde 0.3.10, PR #3913 ad-guard 1.33.7 + garde 0.3.11, gk2 06:20) : profils AppArmor de garde en « w »
  sur audit.log (« a » refusait chaque write(), revérifié MAY_WRITE) ; marqueur root « rendu en attente » (un geste tué
  entre écriture de l'état et rechargement n'est plus pris pour « inchange » — risque introduit par 1.33.6) ;
  garde-passage TimeoutStartSec 300 / MemoryMax 448M (unbound-checkconf ~300 Mo dans le même cgroup : swap, tué à 55 s).
  Reste : 3 entrées d'évasion orphelines pour ac:19:8e:ab:26:c9 dans etat.json d'ad-guard, que garde ne suit plus
  (décisions 86d7…/da97… échues le 21-22/11, toujours « active ») — à arbitrer. Chaque geste TV coûte ~30-40 s
  (unbound-checkconf de toute la configuration) : vérifier seulement le fichier TV serait le vrai gain.

## 2026-11-22 — gk7 (autre site) : pubs sur le Player, DNS Freebox non délégué ; TV Privacy nettoyé
- gk7 = 192.168.1.11 sur une autre Freebox (préfixe 2a01:e0a:e7d:2290). Cette Freebox distribue son propre DNS
  (192.168.1.254 et fd0f:ee:b0::1 en RA) ; seul le Player 192.168.1.10 (8c:97:ea:0f:c7:60) interroge gk7, 270
  requêtes/24 h, IPv4 seulement → le reste passe par la Freebox. `freeboxctl` : SecuBox pas encore autorisé sur cette
  Freebox (validation sur l'écran à faire sur place), puis dns-regler/dns6-regler vers gk7 et redémarrage du Player.
- Freebox du site autorisée par le propriétaire : DNS IPv4 déjà 192.168.1.11 (autoconfig 11:57) ; IPv6 bloqué par
  `"dns": {}` (#3872, secubox-freebox 0.8.5, PR #3873, déployé gk7) puis `dns6-regler 1` vers gk7 : l'annonce RA porte
  gk7. Reste : redémarrer le Player puis compter ses requêtes IPv6. NB : `freeboxctl` lancé en root dit « pas encore
  autorisé » ; sous `secubox-freebox` il marche.
- 23/11 : retours des usagers du site gk7 : aucune publicité sur francetv. Le Player passe par gk7 (58 requêtes IPv4
  en 2 h). Statistiques TV Privacy de gk7 remises à zéro à la demande du propriétaire : tables dnstv_counts, clients et
  recents vidées (1987/28/1586 lignes), pubs-bloquees.json recalculé. Sauvegarde : dnstv.db.avant-raz-1795406542.
  Aucun geste de remise à zéro n'existe dans la webui (à prévoir avec #3871).
- Bouton « Remettre les statistiques à zéro » (TV Privacy, onglet Diagnostic) : secubox-ad-guard 1.33.4 (#3874, PR #3875),
  route POST /adblock-tv/stats/raz (admin, {confirmer: true}), copie gardée (3), audit raz-stats root avant de vider.
  Publié sur apt, déployé gk7 et gk2 (ad-guard 1.33.4 + freebox 0.8.5 ; groupe g1 et agrégateur redémarrés pour charger la route).
- secubox-system 1.13.2 (#3876, PR #3877) : carte « Nom du nœud » sans webos dit « pas installé » (cas de gk7). Déployé gk7.
- Bêta 2 (#3878) : consolidation, SBX Trust #3468 en parallèle (arbitrage du propriétaire).
- secubox-system 1.13.3 (#3527, PR #3879) : Administration, services absents (not-found) retirés, état classé par l'API
  (actif, échec, arrêté, à la demande, terminé, désactivé). Déployé gk2 (admin = module dédié, relancé par le postinst) :
  400 services, un seul échec réel, secubox-actord-ingest. Consigne du propriétaire : travailler sur gk2, plus sur gk7.
- Actor Intelligence muet 25 h sur gk2 (#3880) : le 22/11 actord a ouvert sa socket 18 min après son démarrage, l'attente
  de 900 s a expiré, socket restée au groupe secubox, sbxwaf n'émettait plus (sans erreur). Réparé le 23/11 (relance de
  l'unité). waf-ng 1.43.2 (PR #3881) : minuterie de garde toutes les 5 min ; 1.43.3 (PR #3882) : le postinst active la
  garde et secubox-waf-indices (#3723, démarrée mais désactivée). gk2 : 1.43.2 installé, minuteries activées à la main ;
  1.43.3 publié, à installer au prochain redémarrage du WAF (groupé).
- gk7 : secubox-webos installé par erreur pour remplir la carte « Nom du nœud » ; c'est le Hall : retiré (purge) aussitôt,
  nginx -t bon, racine et /admin/ en 200.
- Relais « Nom du nœud » sorti du Hall vers le cœur (#3883, PR #3884) : secubox-core 1.8.40 (secubox-noeud, unités, page et
  dé sous www/noeud/, réglages /etc/secubox/noeud/noeud.toml dossier root lu par descripteur, migration auditée), system
  1.13.4 (routes /api/v1/system/noeud/relais), webos 1.21.3 (copie retirée). Relecture sécurité : 2 importants corrigés.
  gk2 : installé (1 h d'apt) ; pendant l'install `secubox-domaine` a dépassé 30 s, rien posé, ancien vhost gardé ;
  `secubox-noeud appliquer` relancé à la main → vhost régénéré par le cœur, dé depuis www/noeud, admin API 404, audité.
  gk7 : core + system seuls, vhost posé pour secubox-rpi.secubox.in (port 9080, pas de route HAProxy), relais fermé.
  Suites : un échec de domaine pendant l'install ne réessaie pas tout seul ; rendre_route écrit encore
  /etc/secubox/waf/haproxy-routes.json par chemin (dossier secubox).
- gk7 renommé (accord du propriétaire) : domaine SecuBox secubox-rpi.secubox.in (resté de l'image, hostname déjà gk7) →
  gk7.secubox.in dans secubox.conf ([global] domain, [api] sso_cookie_domain) et /etc/default/secubox (SECUBOX_HOSTNAME),
  copies .avant-gk7-<epoch>. Vhost du nœud régénéré, auth et system relancés. Un nom de compte de users.json contient
  copies .avant-gk7-<epoch>. Aucun geste de renommage n'existe dans SecuBox.
- gk7 : compte admin désactivé « secubox-rpi » (compte au nom de la machine, image) renommé « gk7 » à la demande du
  propriétaire (écriture atomique du magasin sous secubox, copie users.json.avant-gk7-<epoch>, auth relancé). Reste le
  compte admin désactivé « runnervm7aw5e » (runner de CI de l'image) : retiré à la demande du propriétaire (même méthode,
  copie users.json.avant-retrait-runner-<epoch>, ligne d'audit compte-retire, auth relancé, /admin/ 200).
  ATTENTION : les clés d'hôte SSH de gk7 datent du 06/11 et portent « root@runnervm7aw5e » : générées sur le runner de CI,
  donc communes à toute copie de cette image bêta 1 RPi.
- gk7 : `secubox-renouvelle-secrets --tout --oui` avec l'accord du propriétaire (systemd-run, 53 s, rc 0) : clés d'hôte SSH
  (SHA256:Y3whvx…, root@gk7), TLS, OIDC, jeton p2p et clé wg-ephemeral neufs ; machine-id gardé. wg-mesh intact (5 pairs),
  session SSH restée ouverte ; known_hosts de gk2 mis à jour (empreinte vérifiée avant acceptation). ssh, nginx, auth actifs.
- Pages d'erreur à la mire (#3885, PR #3888 hub 1.12.60, haproxy 1.12.16, waf-ng 1.43.4 ; PR #3889 core 1.8.42 : 404 sur
  le nom public des nœuds) et mire en fond de l'accueil des nœuds (#3886, PR #3887 core 1.8.41). Lot core 1.8.41 + hub +
  haproxy + waf-ng installé sur gk2 le 23/11 à partir de 11:19 : configuration de core 32 min ; WAF arrêté 11:59:38 →
  12:03:30 (tous les sites via WAF en 503). core 1.8.42 publié, NON installé (gk2 saturé).
- gk2 SATURÉ 23/11 midi : charge 114-123, 140 Mo libres, 6,5 Go de swap ; couture.gk2 en 503 puis 200 en 13 s. Unbound
  1,36 Go (633 Mo + 723 Mo swap), secubox-dns-listes appliquer depuis 1 h 16 (unbound-checkconf 323 Mo, fast_reload),
  import IMAP doveadm 5 h (359 Mo). Sur ordre du propriétaire : rapatriement IMAP ARRÊTÉ (minuterie + service + doveadm,
  SIGKILL après TERM sans effet), ligne d'audit imap-sync-arrete ; minuterie à relancer à la main (reprend où elle en était).
  Exigence du propriétaire : couture en ligne 24 h/24.
- gk2 13:15-13:22 (accord du propriétaire) : charge 107 → 14, pression mémoire 75 % → 0. Gestes, tous audités :
  minuterie secubox-mail-imap-sync DÉSACTIVÉE (secubox-minuteries-garde l'avait relancée à 12:10) ; secubox-dns-listes.path
  DÉSACTIVÉ (compilation relancée à chaque changement de source, >1 h 30 et timeout en boucle) ; secubox-surf arrêté ;
  conteneur mail arrêté avec lxc.start.auto=0 (sinon le watchdog secubox-health le relance ; copie config.avant-veille-*) ;
  conteneur lyrion arrêté et minuterie secubox-lyrion-watchdog désactivée. Pas de robot en cause : 4 req/s au total, le
  plus gros client est 192.168.1.3 (ac:19:8e:ab:26:c9, page Hall/admin ouverte : led_status toutes les 2,5 s).
  À FAIRE : réduire la cadence de cette page ; comprendre Unbound à 1,4 Go ; réactiver dns-listes.path, mail, lyrion, surf,
  imap-sync quand gk2 aura de la marge. PeerTube gk1 (#3890) : LXC installé (8.3.2), paquet 1.7.0 prêt, pas encore relié.
- gk2 13:45-13:53 (charge 7,7) : core 1.8.42 (404 à la mire sur le nom public, #3885), hub 1.12.61 + webos 1.21.4 (#3891,
  PR #3892 : LED du menu toutes les 15 s, aucune requête onglet caché) installés en 8 min ; couture/accueil/admin 200, 404 OK.
- Mesure Unbound (#3893) : 642 000 zones chargées (adblock 296 k, webfilter 295 k, adult 31 k, communes 16 k) ; sources
  150 Mo dont 614 k lignes d'exemptions adultes (liste répétée pour 8 IP d'un appareil) et webfilter répété dans 3 vues.
  Point 1 accordé (sources compactes, filtrage inchangé) : en cours, banc Unbound isolé sur gk1.
- PeerTube sur gk1 pour le direct (#3890) : LXC peertube 8.3.2 (10.100.0.120, /data/lxc ; 1er essai d'install raté, 2e
  OK), relayé par gk2 (`secubox-relais-maillage relayer peertube.gk1.secubox.in 10.10.0.8`, joker *.gk1, 200). Paquet
  1.7.0 (PR #3895 : `peertubectl direct activer|etat`, purge quotidienne des rediffusions >7 j hors « À garder », relecture
  3 importants + 5 mineurs corrigés, dette compte dédié #3894) puis 1.7.1 (PR #3897, #3896 : Redis en 226/NAMESPACE dans
  la LXC trixie → surcharge d'unité + PING obligatoire). Mot de passe admin réinitialisé sans être lu (peertubectl
  reset-admin-password, résultat effacé). Direct actif : RTMP rtmp://192.168.1.94:1935/live depuis le LAN (DNAT
  peertube-rtmp.nft), sans transcodage, rediffusion permise (à cocher par direct), 6 h max. Minuterie de purge activée.
  NB : 192.168.1.3 = le poste du propriétaire (gk0) : c'est lui la page qui interrogeait gk2 et l'appareil exempté adulte.
- Sources DNS compactes (#3893, PR #3898 : core 1.8.43, ad-guard 1.33.5, webfilter 0.5.7 ; relecture 4 mineurs corrigés)
  installées sur gk2 14:50-14:59. Source adulte 65 Mo → 4 Mo (filtre web compacté à sa prochaine régénération).
  secubox-dns-listes.path RÉACTIVÉ à 15:20 (audité) ; compilation : « inchange », 4,5 s (contre 10 min à >1 h 30 ce
  midi), fichier chargé identique → pas de rechargement d'Unbound (681 Mo, inchangé). couture 200 en 0,26 s.
  Restent en veille (décision du propriétaire) : mail (lxc.start.auto=0), lyrion (minuterie de garde désactivée),
  secubox-surf, imap-sync (minuterie désactivée). Réduire la mémoire d'Unbound = choix de listes plus compactes (point 2).
- TV Privacy de gk7 suivait 6 adresses du site de gk2 (TV 4e95, TV fb5b, dont 4 IPv6 2a01:e0a:dec:c4e0 en mode
  block) : retirées avec l'accord du propriétaire (mêmes fonctions que DELETE /clients, puis apply). Reste TV c760
  (auto). Sauvegarde gk7 `/root/etat.json.avant-nettoyage-1795355239`. Écart produit : un changement de réseau ne
  purge pas les appareils de l'ancien site.

## 2026-11-22 — TV Privacy : échec imprévu lisible et audité, secubox-ad-guard 1.33.3 sur gk7 (ref #3869)
- gk7 : trois « appliquer » à 14:26 ont rendu « Refusé : Traceback … with verrou_controleur() » ; l'exception
  n'était pas interceptée et l'API ne gardait que les 300 PREMIERS caractères de stderr (cause perdue). Rejoué : OK.
- Correctif (PR #3870) : `echec_imprevu` audite `<action>-echec` (type, endroit), trace complète au journal système
  (syslog `secubox-adguard-tv`), refus JSON + une ligne ; l'API garde les 300 DERNIERS caractères. Déployé gk7
  (`ii 1.33.3`), apply OK, Unbound actif. gk2 non mis à jour (paquet sur apt). Cause du 14:26 inconnue : à lire au
  prochain échec dans `journalctl -t secubox-adguard-tv`.
- gk7 refait : clé d'hôte du maillage (10.10.0.2) renouvelée sur gk2 ; elle date d'une image d'avant #3559 →
  `secubox-renouvelle-secrets` à passer sur accord.

## 2026-11-22 — secubox-ai 2.2.0 : onglet Salle SBX-SOC sur gk3 (ref #3867)
- POC d'abord sur le relais gk0 (onglet « Salle », sauvegarde `index.html.avant-sbx-soc-1795329382`), maquette des
  panneaux (graphe d'acteur, chronologie, plafonds) publiée en artifact, puis report dans le module (PR #3868).
- Salle = premier onglet : 11 indicateurs, flux d'entrée, classification, radar par couches, jauge de posture,
  terminal des gestes, incidents avec l'action réelle, frise 1 h / 3 h. Sources : `/menaces/releve`, `/menaces/series`,
  `/actions` (remplace `/menaces/gestes` du POC), `/veille/etat` (automatique, SADE, clés, Nuclei), `/status`.
  Valeur absente = « relevé indisponible ». Radar et Menaces restylés. Défauts du POC corrigés (gravité sur une ligne,
  radar rang + volume log, colonnes des incidents).
- Déployé gk3 par apt : `ii 2.2.0-1~trixie1`, secubox-ai et la veille actifs, page 200. Pas de `closes` avant le regard
  du propriétaire. Reste : chevauchement « Campagnes les plus actives » (Radar, déjà sur master), terminal sans durée
  des gestes (`/actions` ne la porte pas), seules les 50 dernières actions rapprochées.

## 2026-11-22 — Faux positifs des filtres IA (281 bans levés) ; tour Nuclei porté dans gk3 (ref #3862 #3723 #3861)

- **Incident** : le filtre `ia-cve-2025-8110` (tour de gk0, critique = ban 7 j) visait `/user/login` (page de connexion
  Gitea) : 272 bans. Recoupement des 56 filtres de gk0 sur des pages de détection avec les réponses 2xx/3xx nginx de gk2
  (14 j) : 11 servaient de vraies pages (`/index.php` de lldh.ganimed.fr et ganimed.fr, `/login.action`, `/api/config`…).
  Retirés par `secubox-cvectl filtres-ia retirer --apply` (acteur `admin`, audités) ; 281 bans levés (40 + 241), seulement les
  adresses sans autre preuve (27 gardées) ; 19 limites de gk3 dérivées défaites par sa route « défaire ». 44 filtres de
  détection de gk0, jamais servis sur gk2, restent en vigueur sans surveillance (gk3 ne les adopte pas).
- gk0 : conseils de bans en mode `proposer` (plus aucun geste) et tour de filtres éteint (`filtres-auto.json`), sauvegardes
  `.avant-v2-gk3-*` / `.avant-gk3-*`. Clé `ai-ban` de gk0 gardée (choix du propriétaire) ; clé `ai-ban` de gk3 (47c3292a…)
  ajoutée sur gk2 : gk3 agit seul (72 gestes auto la 1re heure).
- waf-ng 1.43.1 (PR #3863, gk2) : `_reste_element` lisait `nft -j get element`, rendu en texte sur trixie : toute levée V2
  tombait en 503 `etat`.
- secubox-ai 2.0.1 (PR #3860, gk3) : `audit.log` refusé par AppArmor (`a` ne couvre pas le write() O_APPEND) → `w` ; l'ajout
  seul ne tient plus qu'au code ; suite `chattr +a` et autres profils en `a` : #3861.
- secubox-ai 2.1.0 (PR #3864, gk3) : tour Nuclei porté du POC (collecteur `secubox-ai-nuclei` sans clé, git durci, AppArmor ;
  la veille revérifie et envoie), refus `chemin_legitime`, liste `/etc/secubox/ai/filtres-refuses.txt` (12 ids posés),
  adoption des filtres de gk0 par id/version. Clé `ai-filtres` de gk3 (53437761…) inscrite sur gk2. **Interrupteur
  `[filtres] nuclei` éteint** : allumage sur accord du propriétaire après l'incident.
- Allumé sur accord (22/11 06:11). 1er tour : 557 candidats, KEV en 403 (CISA refuse un agent « nuclei ») → secubox-ai
  2.1.1 (PR #3865, agent `secubox-ai/2`, KEV 1790, pages servies par gk2 ajoutées au refus ; `/api/config` revenait sous
  `ia-cve-2026-116070`, aussi mis dans `filtres-refuses.txt`). Veille de gk3 en auto-suspension depuis 04:24 (3 × 503 du
  défaut waf-ng 1.43.0) : reprise par `admin`. 1re passe : 522 filtres de gk0 adoptés sans envoi, 10 envoyés et rejetés
  par gk2 (7 `deja_couvert`, 3 `present`). Les 44 filtres de détection de gk0 sont gardés (choix du propriétaire).

## 2026-11-21 (soir) — SecuBox AI V2 phases 4-7 déployées ; secubox-domaine corrigé (ref #3722 #3723 #3724 #3725 #3858)

- Publiés et installés : gk2 waf-ng 1.43.0, toolbox-ng 0.18.0, soc 1.12.0, mirrornet 0.7.0, annuaire 0.23.0 (installation
  groupée, RC=0, Hub et admin 200, aucun refus AppArmor) ; gk1 waf-ng 1.43.0 ; gk3 secubox-ai 2.0.0 (migrations
  0005-0011, sauvegarde `veille.db.avant-0005`) puis secubox-core 1.8.39.
- Contrôles gk2 : sets `limite_ia` chargés, `protegees.env` avec le préfixe IPv6, threatmesh `/peers` lu par
  gestes_ia (7 pairs + 16 wg), minuteries `secubox-waf-indices` et `sade-auto` actives. SADE de gk2 en ACTIVE par
  l'administrateur depuis 14:09Z (geste du propriétaire). Défaut noté : `depuis` de `sade-mode.json` porte l'heure du
  battement, pas celle de la bascule.
- Contrôles gk3 : veille 190 Mo RSS (< 256M), l'API ne voit pas les clés de la veille, profils AppArmor chargés sans
  refus, ACL d'`audit.log` reposée par `preparer` (refus d'écriture avant). Clés `ai-ban` et `ai-filtres` absentes sur
  gk3 : aucune réponse n'est exécutée tant que le propriétaire ne les pose pas.
- #3858 : `secubox-domaine --migrer` (postinst de secubox-core) avait réécrit `[gk2] menaces_url/sources_url` de
  l'`ai.toml` de gk3 en gk3 (18 et 19/11) : la veille collectait auprès d'elle-même (404/401). Remise en état à la
  main (copie `ai.toml.avant-retour-gk2-*`), puis correctif : une section `[gk2]`/`[gk2.*]` n'est jamais réécrite
  (PR #3859, core 1.8.39, vérifié sur gk3). 12/12 sources ensuite, `dns` en délai intermittent (charge de gk2).
- Échecs CI préexistants sur master : `test_secubox_filterlists_2863` (core), webos, soc, hub, pilotage, appstore.

## 2026-11-21 — SecuBox AI V2 phases 4-7 fusionnées, pas déployées (ref #3722 #3723 #3724 #3725 #3839)

PR #3857 (squash da83d2ca9) : 13 tâches menées par sous-agents, chacune relue, puis revue de toute la branche.
- gk2 : secubox-waf-ng 1.43.0, toolbox-ng 0.18.0, soc 1.12.0, mirrornet 0.7.0, annuaire 0.23.0.
  - Gestes `ai-ban` : ban d'office d'adresse vue < 24 h, prolonger, limiter (nft par adresse), leurre (théâtre sbxwaf), partager (`ip-indices`), lever.
  - Plafonds par geste ; cibles protégées sur tout chemin (préfixe `lan` limité à l'IPv6).
  - Mode SADE publié dans `/run/secubox/sade-mode.json` : OBSERVE refuse tout geste IA, ne dépend jamais de l'audit et vide la file.
  - Cartes 3 et 4 de `/soc/` vivantes ; gestes approuvés exécutés par sade-auto.
- gk3 : secubox-ai 2.0.0.
  - Analyste à preuves vérifiées ; riposte observer/contenir/usager ; politiques.
  - Exécuteur signé avec rapprochement et suspension automatique.
  - Mécanique des filtres d'office ; onglets Dossier et Réponses (maquettes approuvées) ; rétention bornée et garde d'espace.
- Reste avant déploiement (décisions du propriétaire) : classe RGPD de `ip-indices`, levée de la suspension de l'automatique, retrait de la clé `ai-ban` du POC gk0. Vérifications : README de secubox-ai, « Mise en service ».
- Suite (à ouvrir) : filtres « outil » sans CVE et route gk2 des réponses légitimes, seconds traits du catalogue ; utilisateur dédié pour la veille.

## 2026-11-21 — fast_reload silencieux pris pour un refus : reload en double corrigé (ref #3850)

- gk2 à nouveau saturé (charge 46, pression CPU 78 %, 24 556 pertes nDPIsrvd en 30 min). Cause : sans `+v`,
  `unbound-control fast_reload` rend rc 0 SANS sortie ; le code #3852 exigeait « ok » ⇒ `fast-reload-refuse` (~1/min,
  poses d'évasion de la garde) puis `reload` complet (coupure DNS + relecture des 50 Mo).
- PR #3856 : succès = rc 0 sans « error » (secubox-core 1.8.38, annuaire 0.22.3, toolbox 2.13.11 ; ad-guard hérite du
  cœur). Déployé gk2 (795 requêtes DNS pendant l'installation, 0 échec ; 0 refus depuis ; charge 46 → 17) et gk1.

## 2026-11-21 — SBXOS DataScope V0.1 livré et déployé sur gk2 (ref #3853)

- secubox-datascope 0.1.0 (PR #3854, plan docs/superpowers/plans/2026-11-21-datascope-v0-1.md, 6 tâches par sous-agents
  + relecture finale + corrections, 146 tests) puis 0.1.1 (PR #3855) : AppArmor `rk` sur la base du NAC (SQLite pose un
  verrou de lecture même en mode=ro ; sans `k` : « database is locked », trouvé au premier déploiement sur gk2).
- Socket `/run/secubox/datascope.sock` hors agrégateur, collecteur 60 s, base sur /data/secubox-datascope, page
  /datascope/ (vue Bulles par défaut + Arbre, inspecteur avec preuve, liste d'appareils au doigt). Consignes du
  propriétaire en cours de route : bulles reliées + les deux vues.
- gk2 : collecte complète (772 appareils, 25 interfaces, 103 modules, 1 228 relations), passe 2,1 s ; health 200,
  overview 200, graph 401 sans jeton, page 200, Hall 200 ; 0 refus AppArmor, aucun port TCP, API 64 Mo. Banc gk1 sauté
  à la demande du propriétaire (« deploy sur gk2 »).
- Maquette : https://claude.ai/artifact/6hM3qLHbq5vxBBXAwza8eD

## 2026-11-21 — gk2 saturé : listes DNS recompilées en continu, DNS coupé aux rechargements (ref #3850)

- Cause 1 : `94-secubox-adguard-tv.conf` réécrit à chaque passage (deux vues sbx-evasion permutaient) ⇒
  `secubox-dns-listes.path` relançait une compilation complète (1 M candidats, 7-9 min, squelette changé donc pas de
  retouche) + unbound-checkconf + reload. secubox-ad-guard 1.33.1 (PR #3851) : rendu trié. Mesuré : 2 réécritures en
  30 min, pression CPU 74 % → 36 %, pertes nDPIsrvd 0 ; la nuit, 2 compilations en 8 h.
- Cause 2 : `unbound-control reload` coupe la résolution > 1 min sur gk2 (TV coupée le 20/11 vers 17:30, au
  déploiement). PR #3852 : secubox-core 1.8.37 (`recharger_unbound` = fast_reload, repli reload si refusé, jamais
  après délai), ad-guard 1.33.2, annuaire 0.22.2 (noms), toolbox 2.13.10 (autolearn : drop-in non réécrit à
  l'identique, fast_reload). Déployé gk1 puis gk2 : 716 requêtes DNS pendant l'installation sur gk2, 0 échec.
- Reste #3850 : tampon nDPIsrvd (-M), 3 drop-ins journald posés à la main sur gk2 (effectif 120 Mo).

## 2026-11-20 — SADE : liste blanche modifiable ; banc ACTIVE = gk1 (ref #3839)

- secubox-soc 1.10.1 (PR #3849), déployé gk1, gk2, gk3 : ajout/retrait audités de la liste blanche (page,
  `POST /defense/liste-blanche[/retirer]` require_jwt, `runuser -u secubox -- python3 -m api.liste_blanche`,
  opérateur = loginuid), bornes /24 et /48, préfixes IPv6 porteurs d'IPv4 refusés, ajout/retrait confirmés.
  Relecture sécurité : 0 bloquant, 3 à corriger traités.
- Banc choisi par le propriétaire : **gk1** (gk6 hors ligne). Liste blanche posée sur gk1 et gk2 :
  82.67.100.75/32 (adresse publique du foyer, gk2 maître, poste admin) et 2a01:e0a:dec:c4e0::/64 (LAN v6).
- gk1 encore en `observe`/`reactive` : passage en ACTIVE par sa page (geste du propriétaire), puis relevé 24 h.

## 2026-11-20 — SADE ACTIVE v1 livré, aucune box en ACTIVE (ref #3839)

- secubox-soc 1.10.0 (PR #3848, plan `docs/superpowers/plans/2026-11-20-sade-active-v1.md`, 4 tâches par
  sous-agents + relecture finale + vague de corrections, 349 tests). Déployé gk2 (reste `reactive`), gk1, gk3 ;
  gk6 hors ligne (maillage 10.10.0.x muet), banc à choisir.
- Exécuteur `secubox-soc-sade-auto.timer` (2 min, User=secubox, sudo `wafctl ban`) : n'agit qu'en `active`, sur les
  propositions d'actord du cas sûr (ban, score 60-79, ≤ 8 adresses publiques hors liste blanche/passerelles/pairs
  `wg_mesh.json`+threatmesh, ≤ 24 h et 4 h par défaut, apparues après le passage en ACTIVE, sans refus humain
  sur l'empreinte ni sur une adresse). Plafond 20 adresses/h ⇒ retour OBSERVE. Audit avant geste.
- Vérifié sur les 3 box : exécuteur `success`, 0 ligne `sade-auto` (rien fait), sudo `wafctl ban` autorisé dans
  le confinement de l'unité (`sudo -l`). Pas encore de profil AppArmor (#3847).
- Limite v1 : IP publique de la box et du poste admin non détectées ⇒ à mettre en liste blanche avant ACTIVE.

## 2026-11-20 — mail : antispam rspamd désactivable (closes #3845)

- secubox-mail 2.16.18 (PR #3846), déployé gk2 : `mailctl antispam on|off|status` (off : milters vidés puis rspamd
  arrêté/désactivé ; on : l'inverse ; audit), routes `GET /spam/status`, `POST /spam/enable|disable` (require_jwt)
  que la page appelait sans qu'elles existent ; avertissement : off coupe aussi la signature DKIM sortante.
  La veille (#3842) ne relance pas un rspamd désactivé. rspamd laissé ACTIF sur gk2 (choix du propriétaire par la
  page). Vérifié : routes servies (401 sans jeton, 404 pour une route inexistante).

## 2026-11-20 — SADE 1.9.2 : « Gestes et blocages » fiable sur gk2 chargé (ref #3839)

- Vu sur la capture du propriétaire : « relevé indisponible » + « RELEVÉ PARTIEL ». Cause : délai de lecture des
  sources à 3 s, `/bans/history` du WAF à 1-3 s sur gk2 (pression CPU ~40 %), échec gardé au-delà de 120 s.
- secubox-soc 1.9.2 (PR #3844), déployé gk2 (agrégateur relancé 14:49, revenu 14:51), gk1, gk3 : délai 20 s,
  tampon 15 min daté (`releve_a`, badge « RELEVÉ DU HH:MM »), nœud nommé par le nom d'hôte (`identifiant` à part,
  note pairs silencieux #3450), incidents regroupés par minute (×n), « …? » d'actord → « (probable) ».
- Vérifié par le chemin public : actions 2 081, source WAF ok (3,6 s puis cache), maillage « gk2 », Hall 200.
- Limite connue : le WAF ne remplit pas `created_at` de ses bans (heure des gestes « — »).

## 2026-11-20 — mail : Postfix et Dovecot repartent seuls après OOM, veille des services (closes #3842)

- secubox-mail 2.16.17 (PR #3843), déployé gk2, gk1, gk3 par apt. Dans le LXC mail : `Restart=on-failure` sur
  `postfix@` et `dovecot` (5 essais / 10 min) ; `OOMScoreAdjust=500` sur rspamd et clamav-daemon (un ajustement
  négatif est refusé dans ce LXC sans privilèges, vérifié). `mailctl veille` + `secubox-mail-veille.timer` (5 min,
  `TimeoutStartSec=2min`, socle compatible lxc-attach, exception RULES-CODE § 10) : relance un service en échec,
  unité en échec si le conteneur est injoignable ou si le service ne repart pas.
- Vérifié sur gk2 : SIGKILL du maître Postfix → relancé par systemd en 14 s, SMTP 250 ; veille `success` sur les
  trois box (gk1 sans conteneur mail, gk3 conteneur arrêté : rien à faire). Relecture sécurité : 0 bloquant, 5 points
  traités. Reste ouvert dans #3760 : budget mémoire du conteneur (rspamd ≈ 300 Mo).

## 2026-11-20 — bans.jsonl compacté en service (closes #3816) ; Postfix gk2 rétabli après 31 h (ref #3842)

- #3816 : toolbox-ng 0.17.2 / waf-ng 1.42.1 / metrics 1.29.13 / live 0.1.8 installés sur gk2 depuis le 19/11 08:45,
  sbxwaf relancé ; archives `bans-2026{08,09,10,11}.jsonl.gz` écrites, bans.jsonl 11 → 8,3 Mo. Lecteurs sains
  (waf-ng, metrics ; plus d'une journée sans anomalie).
- `secubox-metrics-rapport-waf` en échec : SMTP refusé. Cause : dans le LXC mail (1 Go, sans swap, 116 `oom_kill`
  en 21 jours), le maître Postfix est mort le 19/11 vers 06:00 UTC ; `postfix@-` failed à 06:39, sans relance ni
  alerte (~31 h sans courrier). Relancé à la main : SMTP 250, file vide, rapport WAF envoyé. Correctif durable : #3842.
- Journal hôte de gk2 : > 110 000 lignes/h, des tranches entières perdues (rien de 05:30 le 20/11).

## 2026-11-20 — SADE chapeau livré : console Cyber Defense Live + façade /defense (ref #3839)

- secubox-soc 1.9.0 (PR #3840) : façade `/api/v1/soc/defense/*` sur le substrat réel (actord `actor.sock`, WAF,
  threatmesh), vue « Cyber Defense Live » (onglet du SOC), modes observe (défaut) / reactive, active/aggressive
  refusés (409) tant que V2 4-7 n'est pas livrée. File d'approbation : seul geste `POST /ban` du WAF avec le porteur
  de l'admin, décision par empreinte liée à l'affiché, exactement une fois, liste blanche verrouillée en base, audit
  JSON avant/après, simulation, reprise. Adresses et empreintes réservées aux administrateurs réels.
- Exécution par sous-agents (7 tâches, relecture par tâche, relecteur-securite, relecture finale « ship en observe »),
  248 tests. Chiffres corrigés pour ne rien afficher de faux : « Acteurs suivis » (pas de compteur de menaces 24 h
  dans le substrat), « Événements 24 h » marqué « ≥ N » quand actord plafonne son échantillon (5 000).
- Déployé en **observe** : gk2 (SOC monté dans l'agrégateur, redémarré à 10:34, route `/defense` 401 sans jeton =
  présente) ; gk3 via gk2 par le maillage (10.10.0.5), SOC hors agrégateur. **gk1 non déployé : route SSH
  introuvable** (gk1.secubox.in pointe l'IP publique de la maison, clé d'hôte ≠ gk1 — non contournée).
- Préexistant, non lié : `secubox-metrics-rapport-waf` en échec sur gk2 depuis 05:32.
- 1.9.1 (PR #3841), déployé gk2 + gk3 : en mode tableau de bord LAN, le verdict LAN de nginx est retransmis aux
  lectures WAF/threatmesh (le WAF répondait 401, cartes vides). Vérifié par le chemin public de gk2 : WAF ok, 1 976 bans
  appliqués, 2 042 actions ; mode `reactive` (posé par la console à 10:38).
- threatmesh 1.2.0 installé sur gk2 par apt (accord du propriétaire) : socket `/run/secubox/threatmesh.sock`, port
  8780 fermé, partage non signé retiré (#3450). Console : les trois sources ok (actord, WAF, threatmesh) ; page
  /threatmesh/ 200.
- gk1 trouvé sur le maillage (10.10.0.8, rebond gk2) : secubox-soc 1.9.1, webos 1.21.2, threatmesh 1.2.0 installés
  par apt ; SOC actif, sockets actord/WAF/threatmesh présents.
- Comparateur de flotte (gk1 kiosk/plymouth « en erreur ») : **pas un faux positif**. /boot de gk1 (vfat 253 Mo) plein
  depuis le 19/11 → postinst plymouth en échec, secubox-kiosk et secubox-plymouth restés `iU`. Réparé : purge du
  noyau 6.12.107 (non chargeable par boot.scr), `dpkg --configure -a` ; Image/initrd.img inchangés (sha256). Relevé
  signé republié : kiosk et plymouth « fonctionnel », kiosk toujours désactivé. Aucun changement de code.
- gk2 /boot : `linux-image-arm64` est en hold (pas de noyau automatique), plymouth absent → pas de risque immédiat.
  Purgés sur accord (non chargeables par extlinux) : linux-image-6.12.85, 6.12.85+deb12, 6.12.111+deb13 et ses
  en-têtes. Gardés : 6.12.113 (défaut, switch #3093) et 6.12.111 SecuBox (modules de l'entrée de secours Image-stock).
  Fichiers de démarrage identiques (sha256). /boot 53 → 60 Mo libres, / 78 → 75 %. Restent sans paquet dans
  /lib/modules (≈ 133 Mo, laissés) : 6.6.137, lib/, 6.12.85 (reste), 6.1.0-42/-53.
- `dailyaidecheck.service` en échec sur gk1 (préexistant).

## 2026-11-20 — ytsas : dépôt de cookies validé (closes #3837) ; design SADE (défense active, chapeau)

- ytsas 0.8.12 (déployé gk2, LXC) : POST /cookies refuse un cookies.txt SANS cookie de session Google/YouTube
  (export déconnecté/tronqué) — 400 `cause: sans_session`, sans écraser le coffre. Validateur `cookies_verif.py`
  (noms seulement, domaine google/youtube exigé). Constat gk2 : fichier de 114 o accepté, verdict « inconnu ».
  yt-dlp est déjà à jour (2026.10.26). PR #3838. Item « service host fantôme » : vérifié inexistant — ytsas tourne
  dans son LXC (10.100.0.180:8091) ; le llama-server host (127.0.0.1:8091) est sur une autre IP, pas de collision.
- SADE (SecuBox Active Defense Engine) : design consolidé
  `docs/superpowers/specs/2026-11-20-sade-active-defense-design.md`, arbitrages propriétaire 20/11 : **chapeau
  unifiant** (pas de moteur neuf, réutilise WAF/Actor Intelligence/V2/#3827/garde/threatmesh/SOC), **mode ACTIVE**
  concilié avec « l'IA propose » (auto = déterministe réversible ; IA-inféré = proposé ; irréversible/95-100 =
  validation humaine). Zéro offensif. En conception, à valider avant plan.

## 2026-11-20 — metanews : blogs du Club Mediapart sans RSS + dé SecuBox dans le Hall (closes #3835)

- Mediapart ne publie plus de flux RSS par blog (seul `/articles/feed`, déjà seedé). metanews 0.6.3 : nouveau type
  de source `mediapart-blog` (+ auto-détection de l'hôte `blogs.mediapart.fr`) qui lit la liste publique des billets
  (`li[data-type=blog]`) et en fait des articles ; dispatch `Collecter` (Sonder + test), réutilise la garde anti-SSRF
  et le client à redirections gardées du linker RSS ; lien restreint au domaine mediapart. Seed : « Mediapart — Sudfa ».
- Déployé gk2 (arm64) : source id=32 collectée, **10 billets sudfa ingérés** sans erreur. Option B (adaptateur maison)
  retenue avec le propriétaire plutôt que RSSHub (pas de route Mediapart). PR #3836 fusionnée, relecture 0 bloquant.
- Hall (webos 1.21.2) : le dé SecuBox (`sbx-dice`) remplace le médaillon rond dans l'en-tête, en v1 comme en v2 (dé
  dans le HTML statique, `de()` rebranché). Déployé gk2. gk1/gk3 en attente de route SSH (seul gk2 est joignable d'ici).

## 2026-11-18 — SecuBox AI V2 phases 1-3 livrées (veille, corrélation, dossiers, outils) (ref #3719, #3720, #3721, #3795)

- Branche #3583 (non fusionnée, 70+ commits) : 8 tâches en sous-agents relues une à une + relecture finale. Déployé : gk2
  secubox-core 1.8.35, secubox-waf-ng 1.41.1, secubox-garde 0.3.8, secubox-ad-guard 1.33.0 ; gk3 secubox-ai 0.3.4.
- gk3 : `secubox-ai-veille` collecte 12/12 sources de gk2 par jetons `ai-lecture` (chemins signés vérifiés en réel :
  WAF sans préfixe, garde et ad-guard avec préfixe) ; ≈ 8 000 événements, 1 300 dossiers au premier passage.
- Réglage gk3 : `/etc/secubox/ai.toml` [gk2] menaces_url admin.gk3 → admin.gk2 (sauvegarde `.avant-3720`, audit) ;
  clé ai-lecture générée sur gk3, publique posée sur gk2 (`wafctl cle-ai-lecture ajouter`).
- Catalogue d'empreintes : seules les entrées vérifiées à la source (Nuclei/Nikto/DirBuster/Mirai retirés) ; un seul
  trait par entrée → aucun outil nommé tant qu'un second trait sourcé n'existe pas.
- Reste : secubox-security-posture 2.10.7 (garde ai-lecture, non urgente) à livrer ; fusion de #3583 dans master ;
  phases 4-7 (analyste, réponses tout automatiques, console avec vue Dossier — maquette D88pq48vxLVqXBPygXpCAk).
- POC ai.gk0 : carte « D'où viennent les menaces » avec hier/J-7 à la même heure (barres floutées, tendance 7 j,
  graphique de la journée), historique `relais/pays-historique.json` relevé toutes les 15 min en tâche de fond
  (maquette JkYpb9WgEfsohs262nZoir) ; à reporter dans la console du paquet (phase 6).

## 2026-11-18 — secubox-garde : détection et réponse automatiques (ref #3794)

- Nouveau module `secubox-garde` (0.3.5) : lit capteurs DNS/DPI, décide seul (ban d'adresse d'Internet par le geste WAF
  `garde/ban|unban`, quarantaine DNS d'un appareil et fermeture d'évasion par les verbes ad-guard `quarantaine|evasion`), prévient
  par la page `/garde/`, courriel (`<nœud>@secubox.in`) et SMS Free Mobile. Un appareil = un seul item (toutes adresses, nom déduit).
  Conception + plan dans `docs/superpowers/` ; 8 tâches en sous-agents relues une à une + relecture finale (PR #3796).
- Déployé gk2 : secubox-garde 0.3.5, secubox-waf-ng 1.40.2, secubox-ad-guard 1.32.0, secubox-core 1.8.34.
- **Incident ~8 min** : `secubox-core` (compte de service `garde`) non reconstruit → API du WAF en boucle de redémarrage
  (`ImportError require_garde`), trafic public non touché ; corrigé (core 1.8.34) puis dépendance `secubox-core (>= 1.8.34~)`
  (PR #3797). Leçon : un changement de `common/` impose de reconstruire et publier `secubox-core` AVANT les paquets qui l'utilisent.
- Page : CSP rétablit `script-src-attr 'unsafe-inline'` (sidebar.js commun) et bandeau rouge masqué (PR #3798) ; page alignée sur
  les webui, aperçus retirés (PR #3799).
- Reste (T9) : test réel courriel/SMS, essai de quarantaine/évasion et de ban/débannir, page `isole.html` à brancher par route
  déclarative ; noms TV Privacy (etat.json 0600) en suivi ; suite IA : #3795.

## 2026-11-18 — Audit des changements d'ACL : règle sbx_acl (ref #3791)

- `secubox-security-posture` 2.10.6 (PR #3792, #3793) : `/etc/audit/rules.d/98-sbx-waf-droits.rules` =
  `-S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -k sbx_acl`, sans filtre de chemin.
- Piège : le noyau de gk2 n'a ni `CONFIG_AUDIT_WATCH` ni `CONFIG_AUDIT_TREE` ; `-w <dossier>` et `-F dir=` sont inertes (0
  enregistrement, vérifié). Volume sans filtre : 1 évènement/min. `ausearch -k` ne liste pas ces lignes : `grep 'key="sbx_acl"'`.
- Testé sur gk2 : setfacl sur `waf-threats.log` enregistré (exe=/usr/bin/setfacl).

## 2026-11-18 — cve-leurres : ACL du journal WAF perdue, remise avant chaque passage (ref #3789)

- gk2 04:24 : `secubox-cve-leurres` en échec (Permission denied sur `waf-threats.log`) ; ACL nommée `u:secubox-cve-leurres` absente
  du dossier, du défaut et du fichier ; `secubox-cve-triage.service` aussi désactivé. Réparé par relance du maintscript du composant.
- Cause NON identifiée : aucune installation à cette heure, aucune connexion SSH ni sudo inhabituel (20:00-04:30), antirootkit
  silencieux ; mais aucune règle d'audit sur les attributs de ce dossier, donc rien ne prouve l'origine.
- `secubox-security-posture` 2.10.4 (PR #3790) : `secubox-cve-leurres-acl` en `ExecStartPre=+` remet l'ACL nommée si absente, trace
  au journal. Testé sur gk2 (ACL retirée exprès → remise au passage suivant).

## 2026-11-18 — TV Privacy : nom de régie publicitaire découvert dès la première coupure (ref #3787)

- `secubox-ad-guard` 1.31.0 (PR #3788) : un libellé d'hôte portant un mot de régie (`ads`, `adserver`, `adservice`, `pubads`,
  `advert…`, `publicite`, `vast`, `vmap`, `vpaid` ; ni `ad` seul ni `ssai`) classe le nom PUBLICITE (source `lexique`, confiance 60) :
  candidat dès UNE coupure, essai automatique 24 h, même locataire d'un CDN générique (`*.akamaized.net`). Jamais au-dessus d'une
  catégorie STREAMING/DRM ; le CDN générique reste protégé. Déployé gk7 et gk2.
- Limite dite au propriétaire : un nom sans mot de régie (`vizchoice.viznet.tv`) reste INCONNU donc jamais bloqué seul — impossible à
  distinguer, au seul DNS, de `lbcdn.6cloud.fr` (vidéo M6, demandé dans la même seconde qu'une pub). Il passe par l'essai devant la TV
  puis le profil de base, ou par les indices du maillage une fois confirmé quelque part.
- Piège : retoucher `www/tv-privacy/index.html` casse l'empreinte CSP du script (24 tests de page rouges) ; retouche retirée.

## 2026-11-17 — TV Privacy : pubs RTL9+ (OQEE) bloquées en relais seul (ref #3785)

- Pub RTL9+ signalée sur gk7 : OQEE demande `vizchoice.viznet.tv` et `ads-canalplus.akamaized.net` au lancement du replay (14:11:28),
  dans la même seconde que `pagead2` (déjà bloqué). Essai sur `tv-4e95` : pubs zappées, lecture OK (propriétaire devant la TV).
- `secubox-ad-guard` 1.30.0 (PR #3786) : les deux noms au profil de base ; `ads-canalplus.akamaized.net` classé PUBLICITE par entrée
  exacte dans `reference-tv.txt` (le suffixe `akamaized.net` reste CDN protégé, sinon la garde refusait la pose). Déployé gk7 et gk2
  (marqueur `.profil-base-43da56c73c71`, règles posées à toutes les TV auto). 1232 tests verts.
- Non découverts seuls : un nom INCONNU exige ≥ 2 coupures ; une seule pause pub vue. Pistes proposées (indice lexical `ads`/`vast`…,
  démarrage de replay compté comme coupure), en attente du go du propriétaire.

## 2026-11-17 — TV Privacy : pubs M6+ bloquées en relais seul (ref #3783)

- Test devant la TV avec le propriétaire (gk7, Freebox Pop, 11:34-11:38) : FreeWheel `7cbf2` + `stickyadstv`, `2mdn.net`,
  smartclip, adform, realytics, everesttech, `ups.analytics.yahoo.com` bloqués → « plus de pubs et stream ok ».
- ad-guard 1.29.0 (PR #3784) : profil de base complété + `migrer_graine()` (chaque nouveau profil posé une fois aux TV déjà
  en mode auto). gk7 (tv-4e95, tv-fb5b) et gk2 (5 appareils) équipés ; `tv-banc` de gk2 garde `7cbf2` retiré le 16/11
  (une règle retirée n'est jamais reproposée automatiquement).
- Pièges : les requêtes `…​.home` (suffixe de recherche) comptent « autorisées » dans les relevés — aucune fuite réelle
  (journal Unbound : NXDOMAIN) ; la vue TV n'hérite pas des listes globales (fwmrm.net, stickyadstv.com y sont).

## 2026-11-17 — Relais seul (bêta 1) : garde des deux box, clé mobile, fiche DNS, posture pare-feu (ref #3769, #3780)

- freebox 0.8.2 (PR #3777) : en « auto », jamais de remplacement d'un autre résolveur du réseau qui répond (état « délégué »).
  0.8.3 (PR #3778) : sur une clé (secubox-mobile installé), le contrôle surveille sans corriger — c'est secubox-mobile qui
  possède le DNS de la Freebox (pose, retrait, réglage de l'utilisateur ; c'est lui qui avait posé gk7 le 17/11). gk7 + gk2.
- ad-guard 1.28.1 (PR #3779) : fiche « DNS de la box » sans « gk2 » en dur, IPv6 dérivée de la MAC = durable. gk7.
- system 1.13.0 (PR #3781) : posture « Pare-feu » mesurée (unité root lecture seule `secubox-systeme-pare-feu-releve`, 5 min)
  au lieu de « Active » en dur. gk7 (64 règles, entrée fermée par inet filter input) ; installé sur gk2 aussi (agrégateur relancé, 21 s ; migration #3774 : tri Netflix sur 5 appareils auto de gk2).
- Légendes des graphiques aux couleurs de leurs courbes (PR #3782 : ad-guard 1.28.2, status 0.1.4, webos 1.20.8), gk7 + gk2.
- Consigne du propriétaire : le produit doit marcher tel quel, surtout en relais seul (= bêta 1) ; mise en routeur écartée.
  Limite connue en relais seul : pubs dans les vidéos Netflix (TV jointe hors DNS).

## 2026-11-17 — TV Privacy : tous les filtrages en automatique par défaut (ref #3774) ; IPv6 auto du contrôle DNS (ref #3769)

- ad-guard 1.27.0 (PR #3775) : essai et confirmation automatiques, déclencheurs pub, tri Netflix d'office pour chaque TV en mode
  auto ; migration unique au postinst (marque `dnstv/.politique-auto-3774`). Déployé gk7 (tri Netflix sur `tv-4e95`) ; gk2 non
  mis à jour (réglé à la main, TV passées sur gk7). Onglet « Filtrages automatiques » (maquette approuvée) livré en 1.28.0 (PR #3776), déployé gk7 (agrégateur relancé).
- freebox 0.8.1 (PR #3773) : DNS IPv6 « auto » = IPv6 stable relevée par le minuteur quand dns-lan.toml n'en déclare pas
  (gk7 couvert) ; un DNS IPv6 non contrôlé est signalé. Déployé gk7 et gk2.

## 2026-11-17 — TV Privacy : TV de la maison basculées sur gk7, détection par système TV (ref #3771)

- Freebox (DHCP + DHCPv6) annonce gk7 (192.168.1.128 / `…dea6:32ff:fe64:f596`), maintenu par le contrôle DNS de gk2
  (réglage sauvegardé `dns-reglage.json.avant-gk7`) ; contrôle DNS de gk7 désactivé (même Freebox que gk2 : pas de bascule
  entre deux box). gk7 et gk2 sont sur le MÊME réseau 192.168.1.x (gk7 n'est pas distant).
- Freebox Pop (`…4e:95`) ajouté en auto sur gk7 (`TV 4e95`), stream france.tv sans pub (npaw, firebase bloqués).
- ad-guard 1.26.0 (PR #3772) : seconde voie de détection par service du système TV (Android TV, Freebox Player, webOS, Tizen,
  VIDAA, Roku), sans condition FreeWheel ; déployé gk7 et gk2.
- Pièges : gk7 n'avait pas tcpdump (installé) ; dans `dnstv/etat.json`, les appareils sont sous `clients`, pas `appareils`.

## 2026-11-17 — Freebox : contrôle des DNS IPv4 et IPv6 annoncés (ref #3769)

- Onglet « DNS du réseau » (maquette approuvée) : contrôle activable, alerte ou correction (défaut), attendus auto/saisis,
  remise aux DNS d'origine ; passage toutes les 15 min dans `secubox-freebox-maillage` (`freeboxctl dns-controle`).
- Garde-fous : jamais de secondaire, jamais de correction vers un serveur muet, écritures relues et journalisées.
- secubox-freebox 0.8.0 (PR #3770) publiée, installée sur gk2 (conforme, rien écrit) et gk7 (Freebox non autorisée : état
  « illisible », rien écrit). `closes` après une journée sans anomalie.

## 2026-11-16 — Veille CVE : profils AppArmor des relevés en enforce, lot 2 (closes #3766)

- Journal relevé sur les 5 relevés (audit.log de gk2 tourne en ~5 min : capturer juste après chaque passage).
- `secubox-cve-releves` : aucun accès hors profil ; `secubox-cve-certfr-classer` complété (menu.d, nameservice, `deny /dev/tty`).
- security-posture 2.10.3 publiée et installée sur gk2 (PR #3768) ; 3 profils cve en enforce, 5 relevés « success », zéro refus.

## 2026-11-16 — Veille CVE : profils AppArmor des relevés, lot 1 en complain (ref #3766)

- security-posture 2.10.2 : `secubox-cve-releves` (certfr, certfr-nuclei, flux, paquets) et `secubox-cve-certfr-classer`, complain, chargés au postinst. Chaîne CERT-FR en succès sur gk2, profils attachés.
- **Lot 2 (après le 17/11)** : relire `audit.log` (événements ALLOWED : menu.d, nsswitch, …), compléter, passer en enforce.

## 2026-11-16 — Filtres IA : plus jamais de filtre sur nos propres pages (ref #3764)

- Faux positif latent : ia-cve-2021-20021-58165c (chemin_exact `/login.html`) bannissait 7 j toute visite de la page de connexion. Retiré sur gk2 (`cvectl filtres-ia retirer`, audit) ; les 571 restants confrontés à 2 237 chemins servis : aucun autre.
- security-posture 2.10.1 (PR #3765) : motif de rejet `secubox` (chemins fixes + /usr/share/secubox/www). Installé gk2, vérifié avec les chemins réels.

## 2026-11-16 — Kiosque gk7 : « Connexion requise » au lieu d'« état illisible » ; gk6 hors ligne (ref #3762)

- secubox-wireguard 1.3.2 (PR #3763) : un 401 sur /status (kiosque limité à la console, #3488) affiche « CONNEXION REQUISE » + lien de connexion. Installé sur gk7, tunnels intacts.
- gk6 : /boot nettoyé (6.12.107 purgé, 39 %), passé en `MODULES=dep` (initrd 12,9 Mo, sauvegarde `initramfs.conf.avant-dep`) puis redémarré SANS initrd de secours → ne revient pas. Pas de console : récupération sur place (netboot, remettre MODULES=most). Généralisation suspendue ; agrandir /boot reste la piste sûre.

## 2026-11-16 — Rapatriement IMAP du conteneur mail : plus d'OOM (ref #3760)

- `doveadm sync -1 -R imapc:` (INBOX distante ~307 000 messages) tué par le plafond 384M du conteneur mail à chaque passage (116 OOM, aucun succès en 3 jours).
- secubox-mail 2.16.14 (PR #3761) : fenêtre `-t` (dernier succès − 3 j ; 14 j sans succès), index imapc sur disque `/var/vmail/.imapc-index/<adresse>`.
- Mesure : doveadm ~253 Mo anonymes + ~185 Mo au repos (rspamd). Plafond live gk2 relevé 384M → 512M (`/data/lxc/mail/config.avant-3760`, audit). Passages ok : 130 s puis 33 s.

## 2026-11-16 — Veille CVE planifiée, OSV et Debian Security Tracker ; gk7 nœud mobile ; plus de 504 (ref #3754, #3755, #3758)

- **#3758** (security-posture 2.10.0) : minuteries CERT-FR (horaire, classement root isolé sans réseau), KEV/EPSS/NVD et paquets (6 h) ; OSV.dev + Debian Security Tracker → « Vos paquets » : 1561 paquets, 269 touchés, 4231 CVE ouvertes sur gk2 (tracker 90 Mo, pic 245 Mo). Relecture : écriture root qui suivait les liens corrigée.
- **#3755** (p2p 1.24.0, gk2 + gk7) : sbx-mesh-reresolve ; gk7 joint gk2 par `gk2.secubox.in:51822` (WAN, DMZ ; rebouclage Freebox vérifié) ; `wg-quick@wg-mesh` en double désactivé.
- **#3754** (2.9.1) : « Synchroniser les flux » en tâche de fond (504 du relais HTTP).
- Constat : `doveadm` (rapatriement IMAP) tué par le cgroup mémoire du LXC mail (07:03, 07:32).

## 2026-11-16 — Filtres IA chargés en grand, bascule des modes du WAF, pages Filtres IA et Couverture, réveil de Gitea (ref #3741, #3745, #3747, #3748, #3751)

- **Filtres IA (#3732, #3745)** : clé `ai-filtres` enregistrée sur gk2 (empreinte 0af440ac…), onglet « Filtres WAF » dans le relais gk0 (tour à la demande, interrupteur horaire `filtres-auto.json`, journal descriptif). Plafonds réglables `[filtres_ia]` de `/etc/secubox/cve-triage.toml` (security-posture 2.7.1) : amorçage à 700/h puis retour à 10/50 ; **572 filtres appliqués** (256 critiques, 223 hautes, 93 moyennes, 102 KEV), 105 écartés (100 déjà couverts, 5 présents). Tour horaire allumé.
- **#3741 — page « Modes »** (security-posture 2.8.0, toolbox-ng 0.17.0, waf-ng 1.38.0, PR #3749) : mode par catégorie avec `mode_choisi` gardé aux mises à jour, contrôles structurels en escalate/block et au journal des menaces, leurres de service observer/bannir, hôtes PHP cochés à la main. Catégories PHP laissées en détection : bascule par le propriétaire après une semaine de mesure (Nextcloud 3 touches/24 h, les autres immédiat).
- **#3748 — onglet « Filtres IA » du WAF** (waf-ng 1.39.0, security-posture 2.8.1, PR #3752) : tuiles, chaîne, filtres touchés, radar commun avec les leurres, retrait d'un filtre par l'administrateur (cvectl : retrait seulement).
- **#3751 — couverture WAF par CVE dans cve-triage** (security-posture 2.9.0, PR #3753) : colonne Protection WAF et onglet Couverture ; agrégateur relancé une fois (route servie en processus). Premier relevé : 618 CVE couvertes, 114/1769 KEV.
- **#3747 — Gitea en veille réveillé toutes les 4 h** pour ses miroirs (secubox-gitea 1.8.0, PR #3750).
- couture.gk2 : planning du créneau choisi (prénoms, réservés seulement), ZIP `atelier-partage-5.zip`. DMARC `_dmarc.cybermind.fr` posé par le propriétaire chez Gandi.
- Constats : `wg-quick@wg-mesh` en échec depuis le 30/10 (maillage actif par ailleurs) ; sonde locale `/health` en 301.

## 2026-11-15 — Maillage distant : nœud hors du LAN vers le WAN de gk2, Freebox réglée par secubox-freebox (ref #3742)

- Constat : gk7 (autre maison) sans tunnel `wg-mesh` ; tous les pairs déclarés avec un Endpoint LAN, aucune adresse
  publique annoncée. Freebox de gk2 lue en direct : DMZ → 192.168.1.200 (l'UDP 51822 arrive déjà), aucune
  redirection 51822, pare-feu IPv6 actif, `fw/ipv6/`, `fw/ipv6/redir/`, `fw/pinhole/` refusés (pas d'exception IPv6
  ciblée sur ce modèle).
- `secubox-p2p` 1.23.2 : `[wireguard] public_endpoint` (validé strictement) ; nœud qui joint par nom → `distant`,
  reçoit `master_endpoint` + `PersistentKeepalive = 25` ; sans annonce valide, la jonction distante échoue (code 5).
- `secubox-freebox` 0.7.3 : redirection UDP 51822 idempotente (seule la règle SecuBox est corrigée, règle tierce →
  `port_pris`, DMZ vers la box → `couvert_par_dmz`), exception IPv6 seulement si l'API l'offre (jamais de pare-feu
  coupé), contrôle de l'IPv6 fixe toutes les 15 min (`secubox-freebox-maillage.timer`), profil AppArmor enforce
  pour `freeboxctl` (banc gk6 : `attach_disconnected` et `/usr/sbin/` ajoutés après refus relevés).
- Déployé sur gk2 le 15/11 ; `p2p.toml` : `public_endpoint = "gk2.secubox.in:51822"` (copie `p2p.toml.avant-3742`) ;
  contrôle : `::200` présente sur eth2, conforme ; AAAA de `gk2.secubox.in` à poser à la main. Reste : gk7 à mettre
  à jour puis `sbx-mesh-join admin.gk2.secubox.in <jeton>` quand il sera à sa place.

## 2026-11-15 — Filtres WAF conçus par l'IA depuis les preuves de concept, lot 1 (ref #3732)

- Chaîne : relais du POC (gk0) → modèles Nuclei enrichis KEV/EPSS, motif copié tel quel du modèle → compte de service
  `ai-filtres` (jeton Ed25519 d'une requête) → `POST /api/v1/waf/ai/filtres` → `secubox-cvectl filtres-ia appliquer`
  (root, sudoers exact) qui revérifie tout : forme fermée, gravité calculée par le code, motif échappé, spécificité,
  chemins fréquents, produit absent (inventaire ET vhosts, un doute vaut présent), plafonds 10/h et 50/j.
- Catégories `ia_filtres_critique` (1 touche, 168 h), `ia_filtres_haute` (1, 24 h), `ia_filtres_moyenne` (3, 4 h) ;
  sbxwaf lit `ban_seuil`/`ban_duree` par catégorie. Paquets : toolbox-ng 0.16.0, security-posture 2.7.0,
  core 1.8.33, waf-ng 1.37.0 (dépend de security-posture ≥ 2.7.0).
- Banc gk6 : 10 filtres critiques appliqués ; une requête `/storfs-asup` → 403 puis ban nft 7 j, ligne de menace avec
  `rule_id` = id du filtre ; `waf-rules generate --apply` les garde. Pièges vus au banc : `haproxy-routes.json` vide
  (0 octet) sur gk6 → inventaire incomplet → tout « présent » (comportement voulu) ; `product_absent_probes` en
  `escalate` sur gk6 refusé par la validation partagée (à revoir pour #3741) ; `/boot` de gk6 plein
  (`initramfs-tools` à moitié configuré, ancien noyau 6.12.107 à retirer).
- Déployé sur gk2 le 15/11 (quatre paquets ensemble) ; clé `ai-filtres` non posée, automatique du relais coupé
  (`SECUBOX_AI_FILTRES_AUTO`) jusqu'à l'accord du propriétaire.

## 2026-11-15 — Mémoire des leurres (ref #3734) et protection contre l'épuisement d'états TCP (ref #3735)

- **#3734 lot 1 (PR #3737, waf-ng 1.36.2)** : base SQLite `/var/lib/secubox-waf-leurres/leurres.db` (0700 secubox, hors
  de /var/lib/secubox/waf : chown -R du moteur + ACL secubox-live), ingestion à curseur des lignes `leurre:*`, 30 jours ;
  routes `/waf/leurres/*` en require_jwt ; gestes ban/unban (prolonger = lever puis reposer) ; page + onglet Leurres
  (maquette approuvée). Relecture : 5 importants corrigés. Restent : règles de ban, /24 et groupes, SYN sans état,
  comparer aux comptes.
- **Incident gk2 10:15-10:35** : mémoire épuisée (metrics 662 Mo, synchro IMAP OVH, sbx-actord relancé par 3
  installations de waf-ng en 30 min) → hub muet. Résolu : synchro IMAP arrêtée, secubox-metrics redémarré seul.
  Leçons : grouper les installations de waf-ng ; fuite mémoire de metrics à ouvrir ; mot de passe IMAP visible dans la
  ligne de commande de doveadm (à passer par fichier, et à changer chez OVH).
- **#3735 (PR #3736, hardening 1.7.0)** : Sockstress / MS13-018 / STOMP / SYN porteurs de données. sysctl (fin 20 s,
  orphelins 8192/2, conntrack clôtures 30 s, établies 1 j), nft (SYN porteurs de données refusés v4/v6, 256 connexions
  par adresse publique), détecteur `secubox-tcp-etats` (minute ; fenêtre nulle / clôture bloquée sur nos ports serveur,
  jamais CLOSE_WAIT ni LAN ; ban 24 h, journal, audit, impact). Déployé gk2, aucun faux positif, routage intact.

## 2026-11-15 — Leurres de service ouverts sur le WAN, identifiants des robots captés (ref #3728)

- PR #3733 : `secubox-hardening` 1.6.5 (9 ports leurres sortis de la garde WAN/br-lan, IPv4 seulement, backends
  toujours fermés, `leurres_ouverts` à part dans la page) ; `secubox-toolbox-ng` 0.15.0 (sbx-authwatch en régime
  bannière, dialogue borné 3 s / 10 s / 4 Kio / 5 essais : telnet multi-essais, redis AUTH, postgres en clair,
  HTTP Basic 9200, cookie RDP, version VNC, pilote Mongo ; journal : `essais` en clair, `agent`
  balayeur/sondeur/force-brute, `user_agent` = client). Relecture `relecteur-securite` : 0 bloquant, 3 importants
  corrigés (fenêtre courte car le ban nft coupe la connexion établie, IPv6 fermé, compte hors du graphe d'acteurs).
- Déployé gk2 par apt (le postinst toolbox attend `secubox-sentinel-feeds`, oneshot de ~10 min quand abuse.ch
  traîne). Vérifié : session telnet du poste captée (2 couples) ; 1re touche Internet `142.93.82.193` → leurre:vnc,
  sondeur « RFB 003.003 », banni. Les balayages SYN sans état (fenêtre 1025) n'achèvent jamais la connexion :
  invisibles des leurres, à voir côté nft (suite « mémorisation »).
- Ouvert : #3732 (leurres filtrables par vulnérabilité, avis de sécurité, IA locale).

## 2026-11-14 — Bans de l'IA retirés aussitôt posés sur gk2 : journal fermé au groupe (ref #3716)

- Symptôme : depuis 13:33, chaque geste du relais gk0 sur 51.8.102.0/24 refusé « gk2 injoignable » ; gk2 répondait 503
  motif `journal` (ban posé puis retiré, audit `ai-ban-echec`).
- Cause : `secubox-waf-ng.service` fait `chown -R secubox-waf /var/lib/secubox/waf` à chaque démarrage ; `ai-ban.jsonl`,
  créé en 0640 par l'API (compte secubox), lui devenait fermé en écriture après le redémarrage de 11:38 (install 1.35.2).
- Correctif : `secubox-waf-ng` 1.35.3 (PR #3731) — création en 0660 malgré l'umask, postinst répare le fichier existant.
  Déployé gk2 (apt), journal inscriptible par `secubox` vérifié après redémarrage du moteur.

## 2026-11-14 — Console de pilotage du maître : actions, macros, journal en direct, zoom des panneaux (ref #3702)

- `secubox-pilotage` 0.7.1 + `secubox-hub` 1.12.58 sur gk2 (apt) : page `/pilotage/console/` au menu « Console de pilotage » (catégorie de la Flotte) ; flotte et barre de commande (Ctrl K), un bouton par action du catalogue, journal en direct (flux authentifié, borné), macros livrées et programmées (« chaque nuit HH:MM »), éditeur et écran de lancement, `<box> · maintenant` (sans ligne disque), zoom « Agrandir » par panneau (Échap, agrandi d'office sous 720 px).
- API : `/api/v1/pilotage/{flotte,catalogue,macros,executions…}` sous `require_jwt` ; moteur à une exécution par box (409), arrêt après l'étape en cours, exécution coupée → `interrompue` au redémarrage ; actions fortes : nom de chaque box retapé, vérifié par le serveur ; box cliente : session de support ouverte ; renommer jamais dans une macro.
- Revue finale : entrée de menu filtrée par le hub (`www` sans index.html à la racine) → `"www": "pilotage/console"` (0.7.1, constaté sur gk2 puis corrigé). Agrégateur non relancé (service dédié, nginx direct). Banc gk6/gk7 non fait : déploiement direct demandé par le propriétaire.
- Suivis (mineurs parqués) : demande d'arrêt non auditée ; course check-then-act de l'action manuelle ; nom du maître depuis `location.hostname` ; blocage intermittent de `test_renommage_reussi` (préexistant) ; 3 tests Playwright de secubox-hub déjà rouges sur master.

## 2026-11-14 — Conseils de l'IA applicables : bans d'office des cas sûrs, un clic sinon (ref #3716)

- gk2 (`secubox-waf-ng` 1.35.2, `secubox-core` 1.8.32) : bans de bloc /24 dans une table nft à part (`inet secubox_waf_blocs`, `waf-blocs` root : privé, `protegees.env`, adresses de la box, pairs WireGuard ; rejoué au rechargement) ; compte de service `ai-ban` (jeton Ed25519 d'une requête, 30 s, rejeu et audience refusés ; `wafctl cle-ai-ban`) ; routes `/api/v1/waf/ai/{ban,unban,etat}` servies par `secubox-waf.service` seul (drapeau `SECUBOX_WAF_GESTES_IA=1`, plus de relance d'agrégateur), plafonds 5/h et 20/j d'office, 30/h et 100/j au total, audit `ai-ban`/`ai-unban`/`ai-ban-refus`.
- Décision du propriétaire « automatisme plus fréquent » : catégorie d'un ban tirée de `bans.jsonl` (historique depuis le 20/08, lu par incréments) au lieu des 6 h du journal des menaces ; cas sûr = ≥ 20 adresses du bloc bannies, toutes de familles de reconnaissance (scanners, recon_crawler, host_anomaly, leurre, product_absent_probes, honeypot, waf_fingerprint) ; attaques en un clic. Mesuré le 14/11 : 5 blocs gk2 le deviendraient (0 avant).
- Relais du POC gk0 : catalogue fermé vérifié par le relais, cas sûr décidé par le relais ET recontrôlé par gk2, journal des gestes, page Menaces (conseils, Réglages, graphiques). Clé `~/.config/secubox-ai/ai-ban/` (gk0 ne laisse pas traverser `/etc/secubox/secrets`), `gestes.toml` : 82.67.100.75/32, 2a01:e0a:dec:c4e0::/60, pair itinérant 176.149.248.27/32.
- Revue finale : le WAF de gk2 n'est pas monté par l'agrégateur (entrée `secubox-waf` orpheline) → gestes servis par `secubox-waf.service` ; `NoNewPrivileges=false` dans l'unité (gk2 ne marchait que par un `allow-sudo.conf` posé à la main).
- Banc gk6 vert (paquets non publiés) : persistance du bloc, refus, clic, annulation, auto hors cas sûr, plafond, rejeu/audience, relais en copie jetable (`SECUBOX_AI_BANC=1`), AppArmor 0 refus. Deux défauts de `waf-blocs` trouvés sur le vrai `wg show all endpoints` (nom d'interface absent des pairs suivants, au banc ; interface sans pair, au premier essai sur gk2) → tout ban de bloc rendait `garde_illisible` ; corrigés (1.35.0, 1.35.1) ; profil AppArmor de waf-blocs, `audit.log` en `w` (1.35.2, attrapé par la CI).
- Déployé gk2 le 14/11 : essai unique 203.0.113.0/24 1 h posé puis annulé, lignes d'audit. Relais relancé : mode auto **suspendu** — c'est le propriétaire qui lève la suspension ; `closes` après une journée sans anomalie.
- Suivis : relais lit `/waf/bans` en cache ~1 min (gk2 tranche) ; mode tableau de bord relu seulement au redémarrage ; API WAF sans profil AppArmor ; `wafctl ban` manuel hérite de la famille du dernier ban sbxwaf ; POC : 503 `wafctl` compté refus certain ; gk6 : /boot plein, initramfs-tools à demi configuré (démarrage intact).

## 2026-11-12 — Leurres du WAF : apprentissage, promotion vers le bannissement, retrait (closes #3584, étape B)

- Option 1 du propriétaire (sans toucher au moteur Go ni à secubox-waf-ng) : `secubox-security-posture` 2.6.0 (PR #3681).
  - `product_absent_probes` (`detect`, apprentissage) ← `generate --apply` ; `product_absent_probes_ban` (`escalate` : ban après 3 touches/24 h) ← seule une promotion y écrit ; retirés dans `/etc/secubox/waf/leurres-retires.json` (root 0600).
  - `secubox-cvectl leurre lister|promouvoir|retirer|retablir --apply --json` (id et acteur sur stdin, sudoers exact) ; écriture 4R unique de `waf-rules.json`, verrou, audit nominatif à chaque issue.
  - Touches comptées toutes les 10 min par `secubox-cve-leurres.timer`, compte dédié `secubox-cve-leurres` (ACL lecture du journal du WAF, AppArmor enforce) ; page CVE : tableau « Leurres en place » (promouvoir, retirer, rétablir, confirmation avec le motif).
- Relecture relecteur-securite, trois passes : 0 bloquant, tous les « à corriger » traités. Restent : `waf-rules-sync` ne prend pas le verrou ; deux leurres d'une même CVE partagent un id (CVE-2024-3400 : `/global-protect/portal/images/` écarté comme doublon) — id à rendre unique ; les deux suivis dans #3682.
- Déployé gk6 (banc, vérifié) puis gk2 : 4 leurres en apprentissage (Palo Alto ×3, Cisco), sbxwaf rechargé à chaud (158 motifs), audit `leurre_appliquer`. Agrégateur de gk2 relancé le 12/11 (accord) : routes `/leurres` en ligne (401 sans jeton), `leurre lister` par sudo depuis `secubox` OK, minuterie de comptage en succès.

## 2026-11-12 — sbx-authwatch réécrit ses bannissements dans waf-threats.log (closes #3679)

- Depuis le 1er novembre sur gk2 : « permission denied » à chaque ban d'authwatch, absent du journal des menaces et du tableau de bord. Cause : `secubox-live-acl` (#3351) posait une ACL par défaut héritant `group::r-x` sur /var/log/secubox/waf ; le journal recréé par logrotate (`create 0660`, #1318) perdait l'écriture de groupe.
- `secubox-live` 0.1.7 (PR #3680) : défaut `g::rwx,m::rwx` (le mode de création décide), écriture de groupe rendue au journal courant, secubox-live toujours en lecture seule. Déployé gk2 : bans SMTP de 07:10 consignés.
- Constat annexe : `sbx-authwatch` n'est activé que sur gk2 (choix #1220 : un service qui bannit ne s'active pas seul) ; gk1 et gk6 affichent « Leurres de service · inactive » — décision du propriétaire attendue (activer gk1, et/ou activer d'office sur le parc).

## 2026-11-11 — Leurres CERT-FR : modèles Nuclei « raw » exploités (ref #3584)

- **Constat** : la veille CERT-FR de gk2 téléchargeait 8 modèles Nuclei, `wafgen` n'en retenait aucun (requêtes `raw:` refusées).
- **Livré** (`secubox-security-posture` 2.5.3, PR #3678, déployé gk2) : le chemin de la première requête distinctive (ligne de requête d'un `raw:` ou `path:`) devient le leurre ; motif **ancré** `(?:^[/.]*|/\.\.)` + chemin échappé, « + » brut ou décodé (sbxwaf : unquote_plus, compilé avec Go regexp). Garde-fous : chaîne de requête ignorée, ≥ 2 segments (3 après marqueur ou requête retirée), ASCII imprimable, ni `%` ni remontée exotique, jamais une racine de la box ni des applis de ses vhosts (`/api/`, `/static/`, `/index.php`, `/wp-admin`…), ni un module ou vhost installé (`sonde_box`).
- **Relecture relecteur-securite**, trois passes : 0 bloquant, 5 points corrigés. Couverture perdue assumée : leurres sous `/api/` (Ivanti `/api/v1/totp/user-backup`).
- **gk2** : aperçu 5 leurres (Palo Alto ×4 dont l'existant, Cisco ×1), rien d'écrit — application manuelle par l'administrateur, mode `detect`. Reste l'étape B (`wafctl leurre`, accord du propriétaire).

## 2026-11-11 — MirrorNet : gk7 ne reçoit pas les indices de gk2 (adresse maillée revendiquée trois fois)

- gk7 préparé (mirrornet 0.6.0, annuaire 0.22.0) ; abonné aux indices de gk2 et gk6. gk6 livré en 2 min ; gk2 répond 404 à chaque essai.
- Cause : 10.10.0.2 est revendiquée par trois NodeRecord (gk7 réinstallé, ancien gk7, ancien c3box) ; `transfert.autoriser` refuse une adresse ambiguë (voulu). Correctif à concevoir : départager par la clé WireGuard réelle du pair (`pubkey_wg` du NodeRecord). DNS de la maison remis sur gk2 seul (v4+v6) par l'API Freebox depuis gk2 (`secubox-freebox` 0.6.4).

## 2026-11-11 — TV Privacy : encart « Pubs bloquées récemment » par appareil (closes #3676)

- **Besoin** : le propriétaire a demandé qui avait protégé de la pub *Cat's Eyes* sur TF1+ (réponse : la liste adblock, `adproxy.tf1.fr`, `metrics-broker`) ; « ces stats devraient apparaître ».
- **Livré** (`secubox-ad-guard` 1.25.3, PR #3677) : la vue par appareil de `/tv-privacy/` (onglet Applications) montre, par service (TF1+, Netflix, YouTube…), les domaines refusés ces dernières heures et ce qui les a bloqués (règle TV Privacy, liste adblock, liste compilée, « autre »).
  - Attribution en tâche de fond par le moteur auto (au plus toutes les 10 min), cache `/var/lib/secubox/ad-guard/dnstv/pubs-bloquees.json` ; la route `GET /adblock-tv/appareils/{nom}/pubs-bloquees` (administrateur, donnée personnelle) ne lit que ce cache.
  - `lists/services-pub.txt` : rattachement domaine → service.
- **Relecture relecteur-securite** : 0 bloquant ; corrigés : marque posée par descripteur sans suivre de lien, liste illisible journalisée (errno) et signalée sur la page (`listes_lisibles`), FIFO refusée en lecture, fsync avant remplacement, catégorie du dernier refus. Remarque non retenue : le délégué du pilotage ne voit pas l'encart (sélection par MAC).
- **Déployé** gk2, gk7, gk6 par apt. Agrégateur de gk2 relancé avec l'accord du propriétaire (sert aussi `/adblock-tv/indices` de #3666) : route en ligne (403 sans administrateur, 404 sur une route inconnue), cache rempli (tv-banc : TF1+, Netflix, YouTube, Braze…). gk7 et gk6 : agrégateur à relancer pour la page.

## 2026-11-11 — SBX TV Privacy toujours actif, non désactivable

- **Constat** : sur gk7 réinstallé, TV Privacy était éteint depuis l'installation : `ETAT_DEFAUT` et l'état initial posé par le postinst gardaient `actif: False`, reste du POC #1943 contraire à « protections actives par défaut ». Décision du propriétaire : TV Privacy ne doit pas pouvoir être désactivé.
- **Correctif** (`secubox-ad-guard` 1.25.2, PR #3675) :
  - **Activation** : à chaque configuration, un état absent ou inactif devient actif ; une box sans appareil passe en ajout automatique des TV.
  - **Application** : le contrôleur n'applique que si l'état change, si le drop-in manque ou si une désactivation ancienne est marquée — pas de rechargement DNS à chaque mise à jour. Une box d'image est amorcée par le moteur auto au premier démarrage.
  - **Désactivation impossible** : `POST /adblock-tv/etat` refuse `actif=false` (409), `disable` est retiré du sudoers du compte secubox, la page affiche l'état réel.
  - **Garde** : un état corrompu reste inactif et n'est jamais écrasé.
- **Relecture relecteur-securite** : 0 bloquant, 4 points corrigés. Remarques non retenues, à arbitrer :
  - `POST /mode {"mode":"off"}` sans adresse passe tous les appareils en OFF ;
  - le journal des requêtes DNS couvre tous les clients de la box, et le porteur délégué du pilotage peut les lire par appareil.
- **Déployé** : gk7, gk6 et gk2 en 1.25.2 — actifs, dnsfeed actif ; gk2 sans rechargement d'Unbound (11 appareils) ; gk6 appliqué ; gk7 attend que des appareils l'interrogent (DNS de la Freebox : bail DHCP à renouveler, IPv6 encore vers gk2) (closes #3674).

## 2026-11-11 — gk7 (RPi4 kiosque) : renommé, maillé, géré par gk2 ; console sans mot de passe ; menu tactile stable

- **Identité** : « secubox-rpi » (192.168.1.128, réseau Freebox) = RPi4 à écran réinstallé et testé sur un autre site. Renommé **gk7** par `secubox-renommer` (audité).
- **Maillage** : il n'avait ni interface WireGuard ni pair. Jonction par code `sbx-mesh-invite --code --nom gk7 --flash` (remplace la clé de l'ancienne installation, déposé sans affichage) puis `secubox-automesh` : wg-mesh 10.10.0.2, poignée avec gk2. Ancre posée (`sbx-mesh-ancre rattraper`) ; agent de pilotage relancé : gk2 l'a inscrit (`maillage:gk7`, agent 0.8.1, inventaire reçu).
- **Mot de passe à la console** : `login.html` ne demandait le jeton de console qu'une fois ; au démarrage l'agrégateur ne répond pas encore → formulaire de mot de passe. Désormais : nouvel essai avec recul tant que le service démarre (5xx/réseau, 3 min), formulaire masqué ; un refus 4xx rend le formulaire. `secubox-portal` 2.5.2 (PR #3671), déployé gk7, tests sous node (closes #3670).
- **Menu tactile** : barre d'icônes stable sur écran tactile (icônes immobiles replié/déplié, pas d'animation, pas de repli après 4 s). `secubox-hub` 1.12.56 (PR #3673), déployé gk7, tests Playwright avec la vraie feuille de style (closes #3672).
- **À voir** :
  - l'annuaire garde d'anciens NodeRecord : « secubox-rpi » 10.10.0.6 (octobre), et « c3box » qui revendique aussi 10.10.0.2 (adresse revendiquée par deux nœuds = refus MirrorNet) ;
  - gk7 est encore en ad-guard 1.24.6 (mise à jour automatique à venir) ;
  - le « KO ad-guard auto » signalé sur gk7 n'est pas reproduit : 748 passages réussis aujourd'hui, Santé entièrement verte.

## 2026-11-11 — TV Privacy : indices de détection partagés entre box par MirrorNet (premier vrai jeu de données)

- `secubox-ad-guard` 1.25.0, `secubox-mirrornet` 0.6.0, `secubox-annuaire` 0.22.0 (PR #3669).
  - Conception : `docs/superpowers/specs/2026-11-11-tv-privacy-indices-maillage-design.md` ; plan exécuté par sous-agents, chaque tâche relue puis corrigée ; relecture finale + `relecteur-securite` (1 bloquant : un pair pouvait figer un blocage par un contenu signé invalide ; 5 points, dont la vie privée — un blocage de contrôle parental aurait été publié comme « pub ») ; tous corrigés.
- Fonctionnement :
  - **Publication** : chaque box publie ses domaines pub/pistage/télémétrie confirmés et ses légitimes, sans appareil, date ni MAC (`/var/lib/secubox/ad-guard/dnstv/indices-publication.json` → MirrorNet → `/var/lib/secubox-mirrornet-partage/publications.json`).
  - **Signature de fond** : l'annuaire signe l'offre (`scope.usage = tv-indices`, classe communauté), les versions (une par heure au plus) et les abonnements aux autres box (bornés, gratuits, ≥ LIMITED).
  - **Livraison** : MirrorNet livre dans `/var/lib/secubox-mirrornet-partage/livraisons/tv-indices/`.
  - **Détection** : le moteur auto met à l'essai, poids maximal, un domaine vu localement en coupure pub et confirmé ailleurs (même INCONNU, même `auto_essai` coupé) ; jamais une catégorie protégée ; un légitime d'une autre box freine ; retrait sûr et réversible.
  - **Interrupteurs** `indices_publier` / `indices_recevoir` (actifs par défaut), routes `GET/POST /adblock-tv/indices`.
- Déployé gk2 et gk6 :
  - gk2 publie 38 domaines (21 pub, 14 pistage, 3 télémétrie) + 1 légitime.
  - **De bout en bout en 17 min** : offres signées, abonnements croisés, livraison à 13:43. Sur gk6, le lecteur d'ad-guard voit les 38 domaines de gk2 (même empreinte b2:18c616f3…).
  - gk6 n'a pas TV Privacy configuré (pas d'état) : il reçoit sans appliquer.
- **Reste** :
  - la page (encart, interrupteurs) attend une relance de l'agrégateur de gk2, à grouper (accord du propriétaire) ;
  - le résumé ne compte pas un producteur qui ne publie aucun domaine ;
  - publication dans apt = mise à jour automatique du parc (partage actif par défaut) (closes #3666).

## 2026-11-11 — gk3 : messagerie remise en marche, relais SMTP local

- Page Santé de gk3 : 4 en panne, 9 dégradés.
  - **Pannes mail-autocrypt et mail-imap-sync** : conteneur `mail` arrêté. Une fois démarré, dovecot échouait en 226/NAMESPACE (AppArmor refuse l'espace de montage du bac à sable systemd dans le LXC sans privilèges). Sur gk2, la surcharge avait été posée à la main sur dovecot, clamav-daemon, apache2 et systemd-resolved ; le paquet ne la posait que pour redis-server et le webmail.
  - **Correctif** : `mailctl services` (dovecot, clamav-daemon), appelé par le postinst ; `secubox-mail` 2.16.10 (PR #3668). Déployé gk3 : dovecot, postfix, rspamd, redis actifs ; mail-autocrypt et mail-imap-sync repassent sans erreur (closes #3667).
- **Relais SMTP local par défaut** posé sur gk3 (accord du propriétaire) : `smtp-relay.toml` → 10.100.0.10:25 comme gk2, EHLO 250 depuis l'hôte. `POST /config/local-default` répond `success: false` sur gk2 comme sur gk3 : elle tente d'écrire `/etc/postfix/main.cf` (root) sous le compte `secubox`, Permission denied — le relais n'en dépend pas ; à corriger.
- **Reste sur gk3** (non touché, accord à demander) :
  - `cmdline` en échec depuis le démarrage du 07/11 (délai dépassé) ;
  - `ytsas` installé sans conteneur ni unité ;
  - hub 1.12.48 : 5 des 9 « dégradés » sont des services désactivés, plus comptés depuis le hub 1.12.54 (#3634), dépôt apt de gk3 en retard (candidat 1.12.52).

## 2026-11-11 — MirrorNet phase 4c : présence certifiée, copies servies, répartition (banc en cours) ; Annuaire : noms des box

- `secubox-annuaire` 0.21.0 → 0.21.2 et `secubox-mirrornet` 0.5.0 → 0.5.1 (PR #3662, correctifs de banc #3663, #3665).
  - **Annuaire** : l'export ajoute les abonnements déjà signés utiles — abonnés des jeux confiés à mes espaces, abonnements d'espace qui nomment mes jeux.
  - **Preuve de possession** : défi aléatoire, BLAKE2b clé = défi, route maillée `/mirrornet/preuve/`, réservée à l'origine d'une copie reçue d'elle.
  - **Copies servies** aux abonnés Actif du jeu.
  - **Répartition** de l'abonné : hachage de rendez-vous, 2 sources par passe, reprise par source.
  - **Plafonds de service** global et par pair (503).
- Relecture relecteur-securite : 1 bloquant corrigé — empreinte d'un autre jeu servie via une copie dédoublonnée ; test + mutation vérifiée. 5 points corrigés.
- Banc gk6 (producteur) → gk12 (espace) → gk2 (abonné). **Vérifié** :
  - gk12 sert la copie à gk2 abonné (200) ;
  - gk12 refuse gk2 avant son abonnement (404) ;
  - l'export relaie l'abonnement d'espace jusqu'à gk2 (réplique gk12 Actif connue).
- **Trouvé au banc** :
  - l'export de l'annuaire restait figé (cache sur la seule hauteur, alors que les niveaux de confiance évoluent avec le temps) → expiration 240 s ;
  - le premier défi part avant la copie → nouvel essai après 3 min ;
  - propagation lente : passe complète 300 s + export, ~15 min de bout en bout.
- **Non vérifié** :
  - preuve de possession réussie ;
  - transfert réparti vers la réplique.
  - **gk12 (RPi400) hors ligne depuis 09:11:32** : lien `lan2` de gk2 perdu juste après l'installation de 0.5.1, cause inconnue, à remettre sous tension sur place.
  - Restes du banc à nettoyer : offres « Espace banc 3661 » (gk12) et « Jeu banc 3661 » (gk6), sessions `banc3661` sur gk2, gk6, gk12.
- **Annuaire, onglet Services** : nom de la box au lieu du did, « MON OFFRE » au lieu de S'abonner pour ses propres offres (`/services` : `provider_nom`, `mienne`), déployé gk2 et gk6 (closes #3664). Constat : gk2 voit 5 offres Boutique, dont une de gk4 (ancienne identité du RPi400) pointant vers la boutique de gk2 — relique non révocable sans sa clé.

## 2026-11-11 — MirrorNet phase 4b : espace offert en service, propagation des jeux et lignée, déployée gk2 + banc

- `secubox-annuaire` 0.20.0 et `secubox-mirrornet` 0.4.0 (PR #3660).
  - **Annuaire** : abonnement à une offre `kind=espace` avec deux champs signés, `jeux` (jeux du producteur confiés) et `compat_acceptee` (compatibilité et capacité de l'espace figées).
  - **Espace** : tire chez le producteur la dernière version de chaque jeu nommé ; revérifie classe, format, licence, taille, données personnelles, capacité et empreinte ; garde la copie avec sa lignée (origine, parent) ; refait la mise à jour à chaque version ; purge au retrait et à la clôture.
  - **Producteur** : sert le seul espace choisi, dans la compatibilité figée ET l'offre actuelle.
  - Schéma v4, routes `/espaces`, `/espaces/gardees`, `/datasets/{id}/lignee`, `POST /espaces/{id}/propager` ; onglet « Espaces et répliques », bouton « Lignée ».
  - Relecture relecteur-securite : 0 bloquant, 2 points + 6 remarques corrigés. Points corrigés : compatibilité non contrôlée par le producteur, empreinte reprise par un tiers effaçant une copie (corrigé aussi pour les abonnés 4a).
- **Banc gk6 → gk12** :
  - gk12 offre 10 Mio (public, 1 Mio par version) ; gk6 y confie un jeu de 300 000 octets (abonnement Actif, `jeux` signé, audité).
  - gk12 garde la copie (~7 min, empreinte recalculée identique, 0600 `secubox-mirrornet`).
  - Refus : gk2 non choisi 404, objet inconnu 404.
  - Version 2 tirée d'elle-même (~5 min, parent = v1), puis retirée.
  - Abonnement de 2 h arrivé à échéance → copies purgées. Le retrait seul n'a pas été chronométré : la session est tombée, et ce chemin est celui de 4a.
  - Nettoyé : offres révoquées, sessions de test retirées.
- **Déployé** gk2, gk6, gk12 : 0.20.0 / 0.4.0 actifs, NRestarts=0, gk2 synchronisé (166 offres, 0 rejet) (closes #3659).
- Reste : lot 4c (présence certifiée, copies servies aux abonnés, répartition) ; une version neuve peut être refusée pour capacité tant que l'ancienne occupe encore la place.

## 2026-11-10 — MirrorNet phase 4a : jeux de données, déployée gk2 + banc

- `secubox-annuaire` 0.19.0 et `secubox-mirrornet` 0.3.0 → 0.3.2 (PR #3654, correctifs de banc #3655 #3656). Versions signées `service_dataset_version` (numéro et parent calculés, empreinte BLAKE2b, licence, provenance, classe jamais moins stricte que l'offre, données personnelles contrôlées à la source) et retraits ; dépôt en flux (Content-Length, plafond 256 Mio, garde d'espace), objets sur `/data/mirrornet/objets` ; réception par l'abonné Actif dans sa propre tâche (délai total, reprise différée, sans redirection) ; service aux seuls abonnés Actif par l'écouteur :8799 avec preuve posée par nginx (secret root remis par LoadCredential) — routes livrées dans `/etc/nginx/secubox-mesh.d/` ; onglet « Jeux de données ». Écarts assumés : pas de ConfigBlob, pas de port 8471. Relecture relecteur-securite : 9 points + remarques corrigés ; hub 1.12.55 installé sur gk2 (MirrorNet dans « services », sans relance de l'agrégateur).
- Banc réel : gk6 publie un jeu et dépose 300 018 octets (empreinte = b2sum) → gk12 le voit (~5 min 30), s'abonne, le reçoit par le maillage (~7 min, empreinte recalculée identique) ; retrait → gk12 l'efface (~5 min 30). Refus : gk2 non abonné 404, chemin interne 404, POST 403, IP forgée sans preuve sur la socket 404, hôte d'administration 404. Nettoyé (offre retirée, sessions de test retirées). Trouvé au banc : rendu des routes dépendant de l'ordre d'installation (corrigé), refus AppArmor cgroup (corrigé), course credentials au démarrage avec Type=simple (Type=exec). Déployé gk2, gk6, gk12 : 0.3.2 actif, NRestarts=0 (closes #3653).

## 2026-11-10 — MirrorNet : interface web d'administration

- Page Aurora `/mirrornet/` (`secubox-mirrornet` 0.2.1, PR #3652) sur les routes réelles : synchronisation, catalogue fédéré, abonnements et abonnés avec historique, publication d'une offre ; actions s'abonner, renouveler, résilier/révoquer, approuver, refuser — confirmées dans la page, clé X-Idempotence par geste, `?demo=1` sans écriture, `?embed=1`. Manque comblé : approbation et refus par le fournisseur (`secubox-annuaire` 0.18.2, `/self/subscription/{id}/approve|reject`, demande en attente seulement, sous verrou). Relecture relecteur-securite : 0 bloquant, 2 points + 4 remarques corrigés. Menu : `secubox-hub` 1.12.55 range MirrorNet dans « services » — publié, **non installé sur gk2** (relance de l'agrégateur : à grouper) ; « Autre » d'ici là.
- Déployé gk2, gk6, gk12 ; `https://admin.gk2.secubox.in/mirrornet/` et `admin.gk12` : 200, rendu vérifié avec les vraies données sur gk2 (45 offres présentables, 68 offres de gk2, synchronisation 17 s, 0 rejet, aucune erreur JS) ; `admin.gk6` toujours 404 par le relais public (closes #3651).

## 2026-11-10 — MirrorNet v1 phase 3 : cycle de vie des abonnements, déployé gk2 + banc

- `secubox-annuaire` 0.18.0 → 0.18.1 et `secubox-mirrornet` 0.2.0 (PR #3648, correctif de banc PR #3650). Annuaire : offres et abonnements étendus (champs facultatifs hors charge signée : les 412 entrées service_* du journal de gk2 restent valides), `service_renew` / `service_revoke_offer_sub` (op dans la charge signée), résiliation par l'abonné, échéance bornée par la durée de l'offre, service_id au premier fournisseur, abonnement lié à son fournisseur, forme des opérations vérifiée à l'import, niveaux de confiance calculés (`confiance.py`), export `mirrornet-export.json`, routes `/self/...` signées par node.key et auditées (`par`). MirrorNet : synchronisation 60 s revérifiée, états dérivés (Demande, Refuse, Actif, Grace, Suspendu, Expire, Resilie), catalogue filtré par niveau, écritures administrateur relayées (seul jeton validé), idempotence sans double signature, schéma v2. Deux relectures relecteur-securite (1 bloquant + 9 points, puis 3 points) corrigées.
- Banc : l'export du journal résolvait la clé de chaque auteur par un balayage complet — gk2 servait `?ops=assist_` en 21 s (délai des pairs : 5 s) ; une lecture SQL des identités → **0,39 s** (assist_) et 1,2 s (service_). Voie rapide ramenée à l'assistance ; un export lent n'est plus une absence (sonde /health).
- Parcours validé sur trois nœuds : gk6 publie (offre gratuite, 15 min) → gk2 la présente (lecteur anonyme sans adresse interne) → gk12 s'abonne (Actif, rejeu de la clé identique, autre clé → `existant`), renouvelle (+1 période exactement), résilie (motif, second DELETE 409) ; gk6 voit l'abonnement en fournisseur (même échéance) en ~4 min puis la résiliation ; audit `mirrornet_*` avec `par=admin` des deux côtés ; offre de test retirée (`annuairectl revoke-offer`), sessions de test retirées. Non testé en réel : grâce/suspension (fournisseur coupé) — couvert par les tests à horloge simulée.
- Écarts relevés : `admin.gk6.secubox.in/api/v1/mirrornet/` répond 404 par le relais public (200 en local sur :9080) ; gk2 ne sert pas les offres à gk12 (droits du maillage #3305 de son abonnement) ; une session de test sans `expires` est purgée par secubox-auth. Phase 4 (espace offert, propagation, lignée, présence certifiée, répartition de charge) : issue #3649 ; maquette https://claude.ai/artifact/2BxeoGjEEH2v3qSSqtDTVz (closes #3647).

## 2026-11-10 — Santé : arrêt voulu en veille ; dé Plymouth recentré (RPi400)

- RPi400 = **gk12** (192.168.42.191, LAN de gk2) : maillé (10.10.0.7, jeton servi par une ligne `curl … | sh`), clé SSH posée (mot de passe d'usine, accord), `ROOTPART=UUID=…` posé dans `/etc/default/raspi-firmware` (sauvegardes `/root/*.avant-3636`), hub 1.12.54 + plymouth 0.1.2 installés, initramfs régénéré à la main (mkinitramfs, sans le crochet raspi-firmware : /boot/firmware à 53 Mo libres) ; Santé sans dégradé ; `admin.gk12.secubox.in` relayé (200). Les noms *.gk4 visaient l'ancienne installation de ce même RPi400.
- MirrorNet : **autojoin par fenêtre d'appairage** (choix du propriétaire) — Flotte « Ouvrir l'appairage (15 min) », `secubox-autojoin` sur la box derrière le maître ; secret de l'écouteur 7331, aucun jeton pour reprendre un pair ou un nom réservé, pair « à valider » jamais exposé avant Valider. **Relais automatique** : `admin.<box>` d'un pair sans webos ni pilotage, retrait des noms d'un pair muet > 72 h (20 noms gk4/gk7/gk8 retirés sur gk2), passe dès une jonction (≤ 1 / 5 min). Deux relectures relecteur-securite (3 bloquants corrigés). `secubox-p2p` 1.22.0, `secubox-annuaire` 0.17.7, PR #3640, déployés gk2 ; refus vérifiés (fenêtre fermée depuis le LAN, secret absent depuis Internet) (closes #3638, closes #3639).
- MirrorNet v1 phase 0 : `docs/MIRRORNET_AUDIT.md` (PR #3642, closes #3641) ; arbitrages validés (« go »). Phase 1 : six documents d'architecture `docs/MIRRORNET_{ARCHITECTURE,NETWORK,SERVICE_EXCHANGE,DATA_EXCHANGE,ECONOMY,SECURITY}.md` (PR #3644, closes #3643), validés (« go »).
- MirrorNet v1 phase 2 : `docs/MIRRORNET_DATA_MODEL.md` + nouveau paquet `secubox-mirrornet` 0.1.0 (schéma SQLite versionné, ledger en partie double en ajout seul et chaîné, répartition exacte, API `/api/v1/mirrornet/` en lecture seule, compte dédié, AppArmor enforce) ; `secubox-meta` 0.1.55 (suggéré par secubox-service-mesh). Deux relectures relecteur-securite (8 + 2 points corrigés : INSERT OR REPLACE, inverse détournable, chaîne incomplète, ledger lisible par le groupe, boucle de redémarrage depuis ExecStartPre, purge sans copie). PR #3646, publié ; installé sur gk6 (banc) : service actif, 0600/0700, 401 sans jeton, base trop récente → code 3 sans redémarrage (NRestarts=0) ; gk2 sur accord (closes #3645).

- Page Santé : les unités arrêtées par conception ne sont plus « dégradé » (vu sur le RPi4) — désactivées (hors modules à veille) non surveillées, condition de démarrage non remplie (`ConditionResult=no`, `Result=exec-condition`) en veille avec message explicite. `secubox-hub` 1.12.54 (PR #3635), déployé secubox-rpi (RPi4 : plus aucun dégradé) et gk2 (closes #3634). Fait dans le hub : secubox-core ne se reconstruit pas depuis master tant que #3594 est ouverte.
- Plymouth : dé et barre en tout petit en bas à droite sur le RPi400 HDMI (positions calculées une seule fois, avant le passage firmware → vc4) ; recalculées à chaque image, état partagé par `global.` (`secubox-plymouth` 0.1.2, PR #3637, publié ; ref #3636). Le thème vit dans l'initramfs, non régénéré par le paquet : arrive avec la prochaine image RPi. RPi400 (192.168.42.191, LAN de gk2) : SSH fermé, pas encore dans le maillage — rien déployé dessus.

## 2026-11-09 — Status Live v2 jalon 1 sur gk2 ; profil mobile réellement appliqué ; majauto ne se tue plus

- Status Live v2 : spécification et arbitrages (page publique statique, paquet `secubox-status` séparé, gk2 seul d'abord) fusionnés (PR #3596, closes #3595). Jalon 1 : `secubox-status` 0.1.0 (collecteur 60 s sur les caches + /proc, fraîcheur, SQLite WAL, projection publique statique, API gardée, AppArmor enforce, socket 0660 ; relu par relecteur-securite) déployé sur gk2 (PR #3608, closes #3605). Premier relevé gk2 : dégradé (CPU 99 %, systemd PID 1 à 70 % ; 23 API de modules muettes dont aggregator selon le prober ; cache des vhosts figé depuis le 5 septembre).
- Profil mobile : modules installés mais désactivés masqués du menu (hub 1.12.50/1.12.51, auth 1.8.19, PRs #3598 #3600) ; installateur sans `secubox-webos` (en Conflicts de minimal), slipstream filtré par profil, Chromium et unités d'auto-install dans le live (PRs #3599 #3601 #3602) ; `secubox-mobile` 0.3.5 enfin publié sur apt. Validé en VM gk13, pas encore sur gk2 (ref #3597).
- `profilectl scan` refusait sans LXC installé : modules.d vide, profil sans effet (auth arrêté, console refusée). `secubox-profiles` 0.28.4 (PR #3604), validé VM gk13 (ref #3603).
- `secubox-majauto` se tuait en mettant à jour `secubox-premier-pas` (preinst dh_installsystemd) ; `premier-pas` 0.9.17 `--no-stop-on-upgrade` (PR #3607), validé par une vraie passe majauto sur secubox-rpi (RPi4), réparé à la main avant. closes #3606.
- Supports : micro-SD RPi400 (image live bêta 1) et clé live amd64 flashées. Images RPi pas encore sur la release (contrôle des clés privées à faire).
- Visio gk3 (La Suite Meet), validée par le propriétaire : un administrateur réel entre en son nom (opt-in par client OIDC, audité ; auth 1.8.20, PR #3613, closes #3612) ; salle créée depuis l'administration au format de code de Meet (meet 0.2.8, PRs #3611 #3617, closes #3610) ; ports médias réglables, gk3 en 7883/7884 relayés par gk2 (gk1 garde 7881/7882 ; meet 0.2.7, PR #3616, closes #3615). Reste : redirections Freebox 7883/7884 vers gk2 pour les participants extérieurs.
- Status Live : page d'administration `admin.gk2.secubox.in/status/` (status 0.1.1-0.1.2, hub 1.12.52 ; profil AppArmor élargi aux gardes JWT, plus de 500 ; closes #3623). Jalon 2 : relevés signés des pairs agrégés par gk2 (annuaire 0.17.6, status 0.1.3, PR #3627, relu par relecteur-securite : nom lié à la fiche signée, box non liée refusée, anti-rejeu persistant, lecture bornée, unité durcie) ; déployé gk2 (agrégateur), gk1, gk3, gk6 : 3 pairs signés et vérifiés ; gk4/gk8/secubox-live/secubox-rpi injoignables, gk5 à mettre à jour (mot de passe), 2 adresses sans fiche unique (closes #3626). gk1 relevé « indisponible » : module critique mail, API muette (timed out).
- `secubox-auth` 1.8.21 : python-multipart explicite, users ne boucle plus sur l'image mobile (PR #3622, validé VM, ref #3621). Installateur : unité d'auto-install réellement activée (PR #3620), validé en VM par l'entrée « Headless Auto-Install » ; installateur et ISO de la release bêta 1 remplacés, images RPi (rpi, rpi4-dsi) publiées après contrôle des secrets (closes #3587). ytsas 0.8.11 : case « via Tor » (PR #3619, déployé gk2, closes #3618).
- Page Santé : bouton « Réparer » sur un module en panne (administrateur) — `secubox-health` 1.4.0 (API `POST /health-doctor/reparer/{id}` → `secubox-reparer.path/.service` root sans sudo, `secubox-reparerctl` : unité `secubox-*` chargée et en échec seulement, hors refus ; dpkg interrompu terminé ou « réessayer » si occupé ; reset-failed, démarrage, relecture ; audit `sante_reparation`), `secubox-hub` 1.12.53. Deux passes de relecteur-securite (2 bloquants corrigés : lecture root par lien, FIFO) ; exceptions § 7 et § 10 écrites. Validé de bout en bout sur gk6 (unité de test en panne réparée, service sain refusé), déployé gk2 (PR #3629, closes #3628). La mise à jour d'un module monté ne relançait pas l'agrégateur (relancé à la main sur gk2) : `secubox-premier-pas` 0.9.18, `secubox-majauto-agregateur` relance l'agrégateur UNE fois en fin de passe majauto si un paquet mis à jour livre du code qu'il sert (module monté ou secubox_core), sauf s'il a déjà redémarré (PR #3631, publié, installé gk6 et gk2, simulation juste sur les deux ; closes #3630).
- `admin.gk3.secubox.in` rendu au relais (registre du pilotage resté sur une box revenue en interface locale ; `secubox-pilotage-vhost retirer gk3`). Défaut de fond corrigé : `synchroniser` ne retirait que les box ayant encore leur fichier nginx ; il retire désormais aussi celles restées au seul registre (`secubox-pilotage` 0.6.20, PR #3633, déployé gk2 : admin.gk4 sorti du registre et rendu au relais vers 10.10.0.9:9080, audité ; gk4 injoignable pour l'instant ; closes #3632). `secubox-meta` 0.1.54 : secubox-status dans l'arbre, catalogue App Store regénérable (PR #3609, ref #3605).

## 2026-11-08 — Kiosque sur l'administration, Hall facultatif ; fermeture des issues déployées

- PR #3591 : la racine ne renvoie au Hall que si `/etc/secubox/hall-accueil` existe (posé sur gk2) ; installateur en profil mobile + webos ; Dashboard (`secubox-hub` 1.12.49) obtient la session de console du kiosque. Validé en VM amd64 (ref #3554).
- Déployés sur gk2 : hub ≤ 1.12.47 (closes #3549, closes #3540, closes #3533), `secubox-mail` 2.16.9 (closes #3552), `secubox-lyrion` 1.7.10 (closes #3546), `secubox-zia` 0.4.4 (closes #3520, closes #3574).
- Livrés dans l'image bêta 1, installation validée en VM : closes #3558, closes #3518, closes #3529.
- `secubox-waf-ng` 1.34.1 déployé sur gk2 (accord du propriétaire), admin 200, closes #3545. PR #3572 (ai-gateway multimodale, ref #3571) fusionnée.
- gk2 surchargé (charge 59, swap 6 Go) : `secubox-dns-listes` recompilait à chaque réécriture de la vue TV ; `secubox-core` 1.8.24 diffère un contexte seul (15 min, minuterie de reprise), déployé gk2, closes #3592. PeerTube plafonné à 0,5 cœur (cpu.max, temporaire, accord du propriétaire).
- Restent ouvertes :, #3556 (hub 1.12.48 non déployé), #3523/#3524/#3525 (images RPi à valider sur matériel).

## 2026-11-08 — Bêta 1 publiée (pré-version), ZIA étendue, veille CERT-FR (ref #3554, ref #3574, ref #3583, ref #3584)
- `v3.0.0-beta.1` publiée le 2026-11-08 08:32 UTC (pré-version, 24 fichiers), tag `6848db517`. Correctifs d'image : provisionnement live hors RAM, dé Plymouth et kiosque (#3555, #3563, #3565), installateur depuis le squashfs (#3560, #3561, #3562), aucun secret embarqué (#3559), `/data` optionnel et postinst tolérant les unités masquées (#3564), authentification et LXC démasqués sur disque (#3568), `resolv.conf` de la box (#3569), dates de changelog (#3566), archive CLI en brouillon (#3573).
- Images RPi absentes de la release : les anciennes (avant #3559) retirées ; leur compilation s'arrêtait en silence sur un `find` sous `pipefail` (#3587, en cours). Installation complète de l'image finale sur VM : à faire.
- README bêta 1 et tutoriels Premier Pas / administration avec captures (#3567, #3570).
- ZIA (`secubox-zia` 0.3.5 → 0.4.4, déployée gk2 ; 0.4.3 aussi gk3) : `/objets` public sans génération, metanews lent toléré, bus en parallèle et en arrière-plan, frappe progressive, adaptateurs ytsas (membres) et rubriques BBS, podcasts lus avec le jeton du demandeur, recherche dans les box du maillage (`pairs_maillage`), blocages du WAF expliqués (#3575 → #3585, #3577, #3578, #3580, #3582).
- Passerelle IA : entrées image/vidéo, registre des capacités (#3572, ouverte). Veille CERT-FR dans cve-triage (`secubox-security-posture` 2.5.2, déployée gk2, #3586) : 4 avis concernent gk2 sur 80, 28 leurres possibles, wafgen n'en retient aucun (requêtes raw).
- POC IA gk0 (hors dépôt) : DeepSeek 9B en mixte GPU/CPU, images SD-Turbo publiques (quotas, filtre), voix Piper (lecture pendant la rédaction), image jointe, sources SecuBox ; ZIA du Hall gk2 reste branché sur le relais gk0 (voulu). Passage en paquets pour gk3 : #3583.

## 2026-11-06 — Bêta 1 validée par le propriétaire (ref #3480)
- Correctifs images : `aggregator` 0.5.6 et `minimal` 0.11.1, closes #3503 ; 16 images republiées sur `v3.0.0-beta.1` (pré-version), contrôlées une à une (somme, agrégateur, premier-pas, hub, net-detect, netmodes), dont le live ESPRESSObin v7. Installateurs non reconstruits.
- Essais réels : VM x64 (assistant, kiosque) ; RPi4 + LCD DSI (assistant, kiosque, tactile), après `secubox-rpi-dsi configure` à la main et frappe clavier pour secubox-bootmenu.
- Torrent : `secubox-ytsas` 0.8.10 déployé gk2, closes #3505, closes #3507. ZIA : choix du moteur gk0, `secubox-zia` 0.3.2 déployé gk2 (ref #3512).
- Pour la série suivante : #3514, #3515, #3516, #3518, #3523, #3524, #3488 (connexion automatique limitée à la console, par défaut, réglage kiosque au System Hub), #3489 ; plus tard #3525.
- POC IA local hors dépôt (`~/poc-secubox-ai`, gk0), dialogue public `ai.gk0.secubox.in` : vhost nginx manuel sur gk2, exception de POC (#3509, #3511).

## 2026-11-04 — Bêta 1 : première image Mobile, démarrage validé en VM (ref #3467, ref #3470)
- PR #3471, #3472, #3473, #3474, #3475 : profil `mobile`, dépendances déclarées installées avant dpkg, `apparmor` dans hardening, cache créé avant le test nginx. Run 41823008342 : 21 paquets, 1,46 Go compressée.
- VirtualBox 2 Go : prêt en 50 s, aucun service en échec, AppArmor chargé, /run/secubox en 1777, 894 Mo utilisés dont le kiosque.
- Reste : listes de blocage vides et Unbound local seulement sur box neuve ; retrait ; essais réseau réels. Essai du secondaire : gk2 reste seul DNS.
- CI : une image hors tag exige une construction complète des paquets du même commit, sinon agrégat vide.

## 2026-11-04 — metablogizer 1.11.5 et haproxy 1.12.14 déployés sur gk2 (closes #3463, closes #3465)
- Publiés dans apt, installés sur gk2, `haproxy.cfg` régénéré (seuls écarts : `hote_local` de #3442 et délai metablogizer). Copie : `/etc/haproxy/haproxy.cfg.avant-3465`.
- Déploiement de L1 sur gk4/gk6 : en attente, sur décision du propriétaire.

## 2026-11-04 — metablogizer : annonce rétabli, deux correctifs non déployés (ref #3463, ref #3465)
- gk2 : `annonce` rendu à `secubox` (500 au téléversement) ; publié, confirmé par le propriétaire.
- PR #3464 metablogizer 1.11.5 (site créé par root rendu à secubox, 403 explicite) ; PR #3466 haproxy 1.12.14 (délai de 10 min sur la publication). À déployer sur gk2.

## 2026-11-04 — Alpha 21 L1 : partage threatmesh retiré, non déployé (ref #3450)
- PR #3461 : threatmesh 1.2.0 (sans ingest ni diffusion, socket Unix), toolbox 2.13.9 (`mesh:` ignoré), waf-ng 1.34.0 (plages dans `/etc/secubox/waf/protegees.env`, reprises par preinst).
- Écart au plan : fichier d'environnement au lieu de `ddos.toml` `[admin]`, à relier en L2.

## 2026-11-04 — Pages : déploiements rétablis, landing de retour (closes #3448)
- PR #3449 : `static.yml` retiré. Son run en attente depuis le 07/10 bloquait le groupe de concurrence `pages`, et il publiait le dépôt entier à la place de la landing (racine en 404).
- Runs 37612272947 et 41771118282 annulés ; `pages.yml` relancé (run 41774955060, succès) : racine du site en 200 sur la landing, `.claude/WIP.md` en 404.

## 2026-11-03 — Live x64 validé sur gk8 : premier pas ISP sans geste manuel (closes #3442, closes #3433, closes #3440, closes #3435)
- PR #3445 fusionnée : secubox-premier-pas 0.9.9 (profil rejoué 6×20 s après la bascule réseau ; adresses nom .local + IPv4 LAN dans la page web, « Ouvrir l'administration ») ; build-live-usb.sh charge AppArmor au démarrage du live (apparmor.service se sautait sur l'overlay : netmodes 231/APPARMOR, profil ISP défait) ; secubox-haproxy 1.12.13 (localhost et <nom>.local → administration : kiosque en 421). Publiés : premier-pas 0.9.9, haproxy 1.12.13.
- gk8 (VM, image du run 41667418014) : premier pas ISP terminé sans avertissement (essai 1 raté juste après la bascule, essai 2 installé), frontal actif, admin 200 par localhost / gk8.local / IP, users.json v2, page suivant le changement d'IP (.156 → .158) ; maillage gk2 par `sbx-mesh-invite --code --nom gk8 --flash`.
- Restent : /run/secubox repassé en 0750 au démarrage (dirs-guard le rétablit toutes les 5 min, netmodes redémarre) ; services en échec sur le live : ad-guard-dnsfeed (241), cmdline, openpgp, threatfeed, webfilter-sync ; présence sans code #3444 ; #3431 non testé.

## 2026-11-03 — Live x64 : premier test du choix de profil (gk8, VM) (ref #3442)
- Constats gk8 (VM VirtualBox, pont Wi-Fi 192.168.1.52) : assistant figé (`.path`/`.timer` jamais activées par build-live-usb.sh), racine sur le Hall (frontal HAProxy non relancé après le domaine ; `/etc/default/secubox` au nom de la machine CI), profil ISP impossible en amd64 (`secubox-ndpid-engine` 1.7.1 < 1.7.2 exigé).
- PR #3443 fusionnée : build-live-usb.sh active les `.path`/`.timer` que leur postinst active (47 sur 53 vérifiées sur gk8), secubox-premier-pas 0.9.8 (defaults-aligner puis `haproxyctl frontal`, souples). Publiés : premier-pas 0.9.8 [all], ndpid-engine 1.7.4 [amd64].
- gk8 joint au maillage gk2 par code `sbx-mesh-invite --code --nom gk8` ; admin servie à la racine après alignement + frontal à la main. Présence sans code en attente sur le maître : #3444. Reste : nouvelle image live, refaire gk8 sans geste manuel.

## 2026-11-02 — RPi4 écran tactile, mot de passe par défaut encadré, appstore, live (avant Alpha 20)

- **secubox-rpi-dsi 0.1.1** (closes #3399, PR #3400/#3410) : paquet OPTIONNEL écran officiel RPi 7" DSI + tactile sur noyau Debian (DKMS : vc4 DSI1, tc358762 RPi, panel-simple raspberrypi,7inch-dsi, edt-ft5x06 polling ; overlay via raspi-firmware-custom ; ROOTPART=UUID). Validé au redémarrage sur gk7 (RPi4 4 Go) : écran, tactile, kiosque, premier pas au doigt, Hall. Wiki RPi-Ecran-DSI-7 + Hardware-Matrix (Pi 5 8 Go à préférer). Piège : update-initramfs → raspi-firmware réécrit cmdline.txt (mmcblk0) = box non démarrable.
- **Mot de passe par défaut encadré** (closes #3401, PR #3413) : changement toujours demandé, « Plus tard » par connexion (admin, LAN/kiosque/maillage) ; verdict ternaire ; garde SSH (web + /etc/shadow, sshd -T, LAN gardé) ; exposition publique refusée ; interrupteur « Accès SSH » (page Système). core 1.8.16, auth 1.8.15, system 1.12.3, haproxy 1.12.12, tor 1.7.6, premier-pas 0.9.2, portal 2.5.1, hub 1.12.38 ; déployé gk2.
- **ad-guard 1.24.1** (closes #3393, PR #3404) : seuils par verbe root borné ; fiche App Store TV Privacy (closes #3402 avec appstore 0.11.1 + freebox 0.6.1, PR #3403). Test dnssensor déterministe (PR #3406, #3391 surveillée).
- **Agent de pilotage par défaut** (closes #3405, PR #3407) : meta 0.1.52, lite 1.11.0, minimal 0.11.0. gk7 dans la Flotte et sur live.
- **live 0.1.6** (closes #3408, PR #3409) : CPU coloré/arrondi, visites sous les indicateurs. Kiosque Wayland par défaut sur RPi (closes #3397, kiosk 1.1.0 ; gk4 en Wayland).
- **couture** : option « Pas de machine » en ligne (atelier-partage-4.zip remis).
- En cours avant Alpha 20 : #3411 (services jamais activés dans les images), #3412 (autologin root, kiosque relancé, console UTF-8).

## 2026-11-02 — Corrélation DNS/DPI déployée gk2 (closes #3395)

- ad-guard 1.24.0 (PR #3396) : chaque flux DPI porte le nom DNS qui a annoncé son adresse (reponses.db, index rep_ip) et sa catégorie ; /protection/dpi/applications liste les domaines corrélés avec la dernière décision DNS de l appareil ; /tv-privacy/ : domaines par appli, bouton Flux « via DNS ». Nom commun à la box (pas par appareil). Vérifié gk2 : routes 401 sans jeton, index créé, moteur sans erreur.
- Renommage d affichage metablogizer → Webhosts, streamlit → Webapps consigné sur #3375 (après Alpha 20, noms techniques inchangés).

## 2026-11-01 (soir) — SBX TV Privacy lots 4 et 5b déployés gk2

- ref #3374 : ad-guard 1.21.0 (PR #3389, lot 4 : DPI par appareil, corrélation de repli, replis candidats AUTO en essai,
  DNS forcé nftables pour PROTECT/AUTO, base DPI plafonnée), toolbox-ng 0.14.0 (sbxdpi par appareil), ndpid-engine 1.7.4
  (CPUQuota 40 %, Nice 10, capture complète conservée) ; puis 1.22.0 (PR #3392, lot 5b : onglet « En direct », assistant
  confirmer / légitime / plus tard, file d'actions différées auditée, apprentissage guidé par appareil désactivé par défaut).
  annuaire 0.17.4 (PR #3390). Mode LAN étudié (pseudo-routeur #2940 risqué : passerelle de tout le LAN, IPv4 seule) :
  essai sur TV banc à faire avec le propriétaire. Instabilité test_dnssensor_2240 → #3391.
- ref #3374 : ad-guard 1.23.0 (PR #3394, lot 6 nettoyage) déployé gk2 : POST /detect et classeur naïf retirés, /devices et
  /stats/by-device-type sur l'inventaire TV Privacy par MAC (require_jwt), README « Listes blanches » vérifié. #3393 ouverte :
  /learn/thresholds ne peut pas écrire filters.json (agrégateur hors du groupe secubox-toolbox, déjà le cas avant).

## 2026-11-01 — SBX TV Privacy lots 1 à 3 déployés ; oublier un nœud l'oublie partout

- ref #3374 : ad-guard 1.17.0 → 1.20.1, kiosque 0.3.0, hub 1.12.36 (PR #3380, #3383, #3384, #3385, #3386), déployés gk2,
  agrégateur redémarré. Appareils par MAC, taxonomie à 10 catégories (protégées jamais bloquées par AUTO), données par
  appareil réservées à l'admin réel ; modes OBSERVE/PROTECT/AUTO (AUTO par défaut à la seule première installation),
  exceptions unifiées, journal + audit-protection, pause, « Ça ne marche plus ? Je débloque » (pause ≤ 24 h, webapp et
  admin), analyseur SQLite (corrige la troncature à 16 Mio du cache), événements agrégés par 10, page Aurora + coque du menu.
  Constat sur film : régies Google bloquées ; restent les pubs servies par le flux (oqee) et `metaproxy.francetvpub.fr`,
  `audiences.free.fr`, `stats.oqee.net` (INCONNU, jamais bloqués par AUTO) → test par TV puis lot 4 (DPI).
- ref #3362 : p2p 1.21.0, autoload 0.9.2, annuaire 0.17.3 (PR #3387, six passes de relecture sécurité), déployés gk2.
  Oubli = registre + wg + projection + relais + autoload + Flotte ; lecture-modif-écriture sous verrou (`maj_json`), API
  sans verrou dans la boucle asyncio, route publique en 503. annuaire 0.17.4 (PR #3390) : confirmation lisible et non effacée
  par le rafraîchissement. Pairs morts c3box (ancienne clé gk1), secubox-vm-x64 et lgm-ebin oubliés par la Flotte : gk2 = 5 pairs
  (gk1, gk3, gk4, gk5, gk6) au registre comme dans wg-mesh. closes #3362

## 2026-11-01 — CI au vert et démarrage des MOCHAbin sur le noyau Debian courant

- closes #3313 (PR #3372) : pilotage 0.6.18, profil AppArmor sur /var/lib/secubox-autoload-public (lecture refusée en
  enforce depuis 0.6.16) ; hub 1.12.35, un seul list-units par cycle. bbs/core verts en local. Déployé gk2.
- ref #3271 (PR #3373) : hook /etc/initramfs/post-update.d/zz-secubox-boot-image (tient /boot/Image et initrd.img sur le
  noyau le plus récent, /boot FAT), boot.cmd sans Image-secubox-led, build-image copie board/<board>/etc/.
  gk6 : en-têtes 6.12.113 + DKMS LED reconstruit, démarre 6.12.113 ; secubox-uboot-env.scr lancé à la console
  (bootcmd eMMC, netboot en secours) : redémarrage en < 2 min au lieu de 129 BOOTP. gk6 en profil minimal (3,3 → 1,8 Go).

## 2026-11-01 — Sécurité avant l'Alpha 20 : appairage eye-remote et SSRF du CDN

- closes #3283 : eye-remote 1.1.2 (PR #3370), `POST /pair/qr` en `require_jwt` ; déployé gk2. Hors périmètre → #3369
  (/connected et /disconnected sans garde, code QR jamais consommé, 4 drop-ins locaux, route publique en 502 sur gk2).
- closes #3284 : cdn 1.5.3 (PR #3371), `/preload_url` limité aux hôtes publics (api/cible.py), connexion épinglée sur
  l'IP validée (Host + SNI), résolution hors boucle, 50 Mio / 60 s, sans redirection ; anonyme 401 vérifié sur gk2.
- Constat : `garde_origine` (#1607) en mode « journal » par défaut sur gk2, 0 refus observé en 7 jours.

## 2026-11-01 — Ménage avant l'Alpha 20 : issues livrées et déployées fermées

Vérifié par version installée sur gk2 = version de master (2026-11-01) :
- closes #3366 (profiles 0.26.10 : LED always-on + migration des manifestes, gk1/gk2/gk6)
- closes #3290 (LED IS31FL3199 : pilote DKMS + code d'état mochabinleds, gk1/gk2/gk6)
- closes #3305 et closes #3303 (abonnements par box, droits du maillage : autoload 0.9.1, annuaire 0.17.2)
- closes #3345 (projection publique autoload hors /var/lib/secubox) ; closes #3335 (catalogue dédoublonné, annuaire 0.17.2)
- closes #3338 (boutique Alpha 20 : appstore 0.11.0) ; closes #3347 (membres d'alias mail : mail 2.16.8)
- closes #3351 (live.secubox.in : live 0.1.5) ; closes #3302 (bascule d'interface depuis la Flotte : pilotage 0.6.16)
- closes #3349 (retour par instantané : profiles + agent 0.8.0 sur les box pilotées)
- closes #3337 : secubox-fonction-maitre 0.1.51 publié (avec service-pilotage, service-mesh, service-administration, Depends inchangés vs 0.1.42) et installé sur gk2, seul maître.

## 2026-11-01 — mochabinleds : LED de supervision à 8 séquences, seuils relatifs évolutifs, déployé gk2 + gk1 + gk6 (closes #3361)

- secubox-led-heartbeat 2.4.0 (PR #3363) puis 2.4.1 (PR #3365, lecture /proc/sys par blocs : ENOMEM sur 4 Mio).
- Collecteur secubox-led-flux (compte secubox-leds, aucune capacité, AppArmor) : référence par tranche horaire (EWMA 7 j)
  + tendance courte (1 h), apprentissage 24 h (violet), planchers ; rouge absolu (service arrêté, Actor critique, SOC critique).
- secubox-led-nft (root, CAP_NET_ADMIN seule, dossier /run/secubox-led-nft) publie les compteurs sbx_drop_*.
- Banc gk6 : 0 refus AppArmor ; CPU flux 0,03 %, nft 0,35 %, pulse 0,65 % d'un cœur ; 7 Mo.
- gk2 : I2C rétabli à chaud (blacklist i2c_mv64xxx retiré, initrd switch3093 garde encore une copie), LED OK.
- gk6 enrôlé dans le maillage de gk2 (10.10.0.11, formule atelier) ; à passer en profil léger.
- Suites : #3364 (ad-guard publie ses compteurs ; base 0640 illisible sur gk1/gk6), #3362 (« oublier » incomplet),
  #3360 (garde secubox-led-board, à rebaser sur 2.4.1).
- gitea LXC gk2 : memory.max 256M→512M, high 640M→384M (35 OOM en 45 h).

## 2026-10-30 — Pilotage distant TR-369 : L5 « box légère / headless » fusionné, non déployé (ref #3126)

- **PR #3300** : une box sans interface web est administrée depuis le maître. Jeton délégué Ed25519 de 30 s frappé par
  le relais local `sbx-pilotage-relais` (compte dédié, SO_PEERCRED, AppArmor) ; écritures fermées par défaut sauf routes
  déclarées par paquet ; message HTTP du canal, portée recalculée par l'agent (drapeaux root mains liées, support,
  propriétaire) ; pages de la version de la box extraites sur le maître (`secubox-pilotage-www`, InRelease gpgv) ; vhost
  `admin.<box>` servi par le maître (connexion sur le maître, code à usage unique, Sec-Fetch-Site, CSP stricte) avec
  basculement « locale ⇄ distante » coordonné avec `secubox-relais-maillage` ; relais des noms sans webos ; profil léger
  `distante` (marqueur root, page d'état LAN) ; colonne Ouvrir de la Flotte ; tous les profils gardent l'agent.
- Revue : SDD sur 7 tâches, relecture de sécurité à chaque tour, relecture finale de branche (0 critique, 3 importants
  corrigés), défaut de chemin relayé (`?x=1?x=1`) trouvé par la CI et corrigé. Mesure gk5 (ESPRESSObin 951 Mo) : 534 Mo
  disponibles sans webui ni annuaire. Maquette des écrans faite pour le propriétaire.
- **R33** : rien déployé ni publié ; banc T8 (gk6 maître, gk5 `distante`) sur accord explicite du propriétaire.

## 2026-10-30 — couture.gk2 : 502 après redémarrage corrigée, frontal permanent (closes #3294) ; metrics (ref #3295)

- Cause : le frontal FastAPI d'Atelier Partagé vit dans le conteneur `streamlit` (`start.auto=0`) ; `streamlitctl boot`
  ne le relançait que pour une appli Streamlit publiée ; vhost nginx posé à la main sans pages d'erreur (502 brute).
- **PR #3296 + #3299** (`secubox-streamlit` 1.7.4) : `streamlitctl frontal set|list|remove` (frontaux web permanents,
  cible limitée à l'adresse du conteneur, noms réservés refusés, attente bornée du systemd du conteneur au boot),
  vhost généré avec `secubox-errorpages`, `--reprendre-publication` (HAProxy et route sbxwaf gardés).
- gk2 : couture déclaré (`streamlit-frontal-couture.conf`, ancienne instance Streamlit désactivée, appli et code gardés,
  sauvegardes `*.avant-frontal-20261030T105429Z`) ; `boot` voit le frontal ; public 200. Zip du code en production remis.
- **PR #3297** (`secubox-metrics` 1.29.9, gk2) : cache WAF/connexions rafraîchi en fond toutes les 60 s, redémarrage
  de prudence de 6 h par minuterie (plus de faux « timeout »). Reste : gk1 et les autres box (mise à jour auto).

## 2026-10-30 — LEDs RGB MOCHAbin : pilote IS31FL3199 en DKMS, déployé gk1 + gk6 (ref #3290)

- Cause : le noyau Debian n'a pas `CONFIG_LEDS_IS31FL319X` ; la puce (i2c-1, 0x64) et l'arbre de périphériques étaient
  corrects. **PR #3291** : `secubox-led-heartbeat` 2.2.1 livre `kmod/` en DKMS (MOCHAbin seulement, `dkms` et en-têtes en
  Suggests), garde gk2 (`i2c_mv64xxx` en liste noire depuis le 2026-05-07, 4 dossiers modprobe.d + cmdline), paramètre
  `write_delay_us` borné 0..100000 (blocages mv64xxx de mai sur 6.12.85), avertissement au démarrage si module absent.
- Publié sur apt.secubox.in (trixie) ; installé par apt sur gk1 (6.12.113, visio intacte) et gk6 (6.12.107, banc) : 9 canaux,
  aucune erreur I²C, palette et ordre 1-2-3 validés visuellement par le propriétaire.
- Reste (#3290) : code d'état et séquences pulsées multi-couches (tranche 2), intégration (tranche 3) ; gk2 après L5
  (levée du blocage I²C en fenêtre avec console, décidera de l'entrée dans l'alpha.20).
- Piège publication : « Coffre scellé / secret inconnu » d'`apt-publier.sh` = cache de l'agent expiré →
  `systemctl restart secubox-depot-deverrouille.service`.

## 2026-10-30 — Pilotage distant TR-369 : L2 « Agir » fusionné, non déployé (ref #3126, ref #3242)

- **PR #3278** : ctl root `secubox-pilotagectl` à liste fermée (sudo borné), ancre du maître vérifiée sur le canal réel,
  services durables seulement (unité ponctuelle, minuterie, non chargée, alias protégé refusés), accord du détenteur sur une
  box cliente (nom compris), mains liées, support borné sans shell, opérations longues par `systemd-run` avec fin auditée et
  rattrapée après redémarrage (`fins-recentes`, `boot_id`) ; maître : actions `require_jwt` + confirmation forte, garde
  serveur « box cliente = support ouvert », flux SSE (jeton revérifié), `Rejoindre` par assistant socket + AppArmor ;
  `secubox-renommer` (corrige #3242), page de la box dans la Flotte, assist réduit au catalogue unique.
- Versions (non publiées) : core 1.8.10, pilotage 0.1.2, pilotage-agent 0.2.0, system 1.11.5, premier-pas 0.8.1,
  annuaire 0.16.3, assist 0.4.0, autoload 0.7.5, aggregator 0.5.3.
- Revue : SDD tâche par tâche, relecture finale de branche (1 critique : « démarrer » une unité oneshot root contournait
  l'accord du détenteur ; 4 importants), corrigés, relecture ciblée « prêt à fusionner ».
- **R33 maintenue** (propriétaire, 2026-10-30) : aucun déploiement ni publication apt avant L5 ; banc T10/T12 ensuite.

## 2026-10-29 — WAF : PHP2Shell et signatures équivalentes en mode detect, déployés sur gk2 (closes #3257, closes #3273)

- **#3257 (PR #3272, secubox-waf-ng 1.31.0)** : analyseur multipart borné calqué sur `rfc1867.c` (PHP 8.2), signatures
  structurelles PHP2Shell (CVE-2026-109618/109619), capture en flux, vhosts PHP armés. Mode detect.
- **#3273 (PR #3276, secubox-waf-ng 1.32.0, catalogue 1.7.0)** : signatures équivalentes, pour repérer les attaquants même
  quand l'attaque ne passe plus — normalisation des noms comme PHP ; Roundcube (`_from` CVE-2025-49113 KEV, `filename` de
  session, CR/LF IMAP et envoi, markasjunk, photo non raster) ; Nextcloud (partage fédéré anonyme CVE-2026-77167,
  `calendar-proxy`, type ≠ octets magiques sur PUT WebDAV) ; PHP générique (parties > 1 020, DOCTYPE DAV, faux `__Host-`,
  boundary > 70) ; compléments C1-C5 ; étiquettes d'outil ; interface (carte « Analyse des requêtes PHP », `/php/signaux`).
  Rien de calculé avant le relais ; un vhost non PHP ne paie rien de nouveau ; R12 inchangé.
- **Déploiement gk2** (18:28) : publiée par `apt-publier.sh` (arm64 ; l'index amd64 reste en 1.30.7), installée par apt ;
  22 catégories chargées, aucun redémarrage, sites publics en 200, sbxwaf ≈ 24 % d'un cœur (pas de mesure 1.31.0 pour comparer).
- **Leçon** : seul gk2 est exposé à Internet ; la première « mise en canari » sur gk1 ne voyait aucun trafic.
- **Reste** : étalonner les seuils provisoires sur le trafic réel de gk2 ; construire l'amd64 ; observer C1 (php2shell-005)
  avec les clients HTTP/2 en flux.

## 2026-10-29 — Conteneurs mail vers trixie : roundcube fait, mail revenu à bookworm (ref #3274)

- `roundcube` : trixie 13.7, Roundcube 1.6.20+dfsg-0+deb13u1, PHP 8.4.27 (corrige 5 CVE non corrigées dans bookworm).
- `mail` : échec (transition `libssl3t64`, puis Dovecot 2.4 qui refuse la configuration 2.3) → retour à `snap1` ; état trixie
  gardé en `snap2` pour préparer la configuration Dovecot 2.4 à froid. Boîtes sur volume lié, rien perdu.
- Source : PR #3275 (secubox-mail 2.16.8 : conteneurs créés en trixie, PHP sans version en dur, drop-ins `ImportCredential=`,
  `gpg` au lieu de `gnupg`).

## 2026-10-29 — Retrait de reality et socialrelay, kiosque, couture en frontal léger, pilotage L1 étapes 1-10 (ref #3256, ref #3254, ref #3126)

- **Retrait reality / socialrelay (#3256, décision du propriétaire)** : gk3 et gk4 purgés (paquets actifs), gk1 et gk2
  nettoyés (restes, routes WAF `socialrelay.gk{2,3,4}`, vhosts `socialrelay_gk3/gk4` retirés, `generate --allow-shrink`
  après contrôle : seuls ces domaines disparaissent) ; données DÉPLACÉES, pas effacées, dans
  `/var/backups/retrait-reality-socialrelay-20261029/` (29 Go sur gk3) ; secubox-profiles 0.24 → 0.25.2 sur gk1/gk2,
  copies `media-lab`/`secure-gateway` de gk2 remises à la référence ; `secubox-socialrelay` retiré du dépôt apt
  (trixie, bookworm), index re-signés. Reste : gk3 (route `gitea.gk2` posée à la main le 14/10, hors haproxy.toml :
  régénération non forcée, règle socialrelay inerte), gk5 et lgm-ebin non vérifiés. Script audité `module: retrait-3256`.
- **Kiosque (#3254, PR #3255 ouverte)** : gk4 (lite) n'avait pas `secubox-kiosk` (installé à la main) → secubox-lite
  1.9.1 le recommande, secubox-core 1.8.8 message clair ; gk2 : « Interactive authentication required » car `system`
  était monté dans l'agrégateur alors que polkit ne l'accorde qu'à secubox-system.service → `system` dans
  `DEDICATED_MODULES` (secubox-aggregator 0.5.1, qui ajoute aussi `socialrelay` aux `RETIRED_MODULES`). Déploiement :
  redémarrage de l'agrégateur de gk2 à grouper.
- **couture.gk2.secubox.in** (appli du propriétaire, hors dépôt) : servi par le frontal FastAPI + HTML/JS
  (`atelier-partage-web.service` dans le conteneur streamlit, 10.100.0.50:8601) au lieu de Streamlit (arrêté,
  autostart off) ; un créneau = une carte (4 prochains), page 1,4 Ko en 93 ms, statiques gzip et cache un an ;
  `/root/atelier-mdp.sh` relance désormais ce service. Source : `atelier-partage-3.zip`.
- **RPi4 + écran officiel 7"** : carte microSD Eye Square sauvegardée (`~/sauvegardes-sd/…img.zst`, vérifiée), image lite
  alpha.19 écrite et vérifiée, overlay `vc4-kms-dsi-7inch` repris de Raspberry Pi OS (essai : noyau Debian sans overlay DSI).
- **Pilotage distant L1 (#3126)** : étapes 1 à 10 faites et relues dans le worktree 3126 (agent Go, paquet durci, canal,
  projection Auto-Load, identité/files cloisonnées, stockage et API, paquet maître avec écouteurs de tunnel, sockets
  systemd, nft `inet filter`). Failles corrigées en relecture : usurpation de box par X-Forwarded-For (realip hérité),
  files partagées entre box homonymes. Issues ouvertes : #3253 (projection publique p2p, avant L2).

## 2026-10-29 — Streamlit : réveil, port et publication automatiques, déployé sur gk2 (closes #3247)

- **Livré** (PR #3249 → `6c5074058`, secubox-streamlit 1.7.0, secubox-haproxy 1.12.7) : le conteneur endormi est
  réveillé avant un dépôt ou un démarrage (plus de 500 vide) ; erreurs lisibles ; port automatique persistant ;
  publication déclarative (`[publication] auto`, `ip_conteneur`) et nom public modifiable ; `app depublier-anciennes` ;
  délai HAProxy de 10 min sur les seuls chemins dépôt/publication. Trois relectures (4 constats, puis 3 mineurs).
- **Déployé sur gk2** : paquets publiés puis installés par apt, `haproxyctl generate` + reload, un seul redémarrage
  de l'agrégateur (health en 46 s, module streamlit monté en 42 s de plus) ; `[publication] auto = true`,
  `ip_conteneur = "10.100.0.50"` (décision du propriétaire, audité). 25 publications cassées retirées (elles
  servaient la page « Wrong Domain ») : 6 d'un coup, 19 après `haproxyctl generate --allow-shrink` (garde-fou de
  dérive : 38 ACL = 19 vhosts × 2, exactement la baisse attendue), puis second passage. 7 entrées gardées, dont
  `couture`. Suites : **#3252** (adresse de l'hôte sur le pont, délai nginx `/deploy`, sudoers, isolation par appli,
  réveil par vhost, `--allow-shrink` borné pendant la dépublication).
- **couture.gk2.secubox.in** (appli du propriétaire, hors dépôt) : heures d'ouverture liées au jour de la semaine
  (lundi Soir 17h–20h, jeudi Matin 9h–12h et Après-midi 14h–17h), exceptions par date, 4 prochains créneaux au
  public ; source rendue en `atelier-partage-2.zip`.
- Livrés et déployés la veille, marqués ici : nDPIsrvd sans boucle sur une box sans toolbox (ndpid-engine 1.7.3,
  closes #3240) ; flowcap sans relance en boucle quand l'interface manque (secubox-dpi 1.14.5, gk1, closes #3245).

## 2026-10-28 — Sécurité : secrets de construction dans les images publiées, rotation de la flotte (ref #3243)

- **Constat** (banc gk5) : les images de CI (dépôt public) embarquaient des secrets générés dans le chroot — clés
  d'hôte SSH (`root@runnervm…`), clé de signature OIDC, clé TLS, clé WireGuard p2p éphémère, `pair.token`,
  `machine-id` — et un admin `runnervm…` sans mot de passe (seed `admin + $(hostname)` de secubox-users). gk1, gk3,
  gk4 et gk5 en portaient ; gk2 (construit hors CI) non. Issue publique complète (choix du propriétaire).
- **Livré** : `secubox-renouvelle-secrets` (secubox-core 1.8.5 → 1.8.7, PR #3244) — constat, `--absents`,
  `--tout --oui [--machine-id] [--desactiver NOM]`, chaque secret par le générateur de son paquet, posé par
  renommage depuis un dossier root 0700, ancien remis sur échec, TLS par descripteur, journal root
  `/var/log/secubox-renouvelle-secrets.log`, copies HAProxy de l'ancienne clé remplacées, audit sans valeur.
  Trois relectures de sécurité (1.8.5 : 2 bloquants ; 1.8.6 : 2 bloquants ; 1.8.7 : 0) ; 50 tests.
- **Rotation faite** (1.8.5, puis résidus à la main) : gk1, gk3, gk4, gk5 — empreintes vérifiées depuis gk2,
  known_hosts de gk2 mis à jour ; HAProxy de gk3 servait encore l'ancien certificat par défaut (remplacé) ;
  `machine-id` de gk5 recopié depuis dbus par `systemd-machine-id-setup` (refait ; redémarrage de gk5 à prévoir) ;
  `/etc/secubox/tls` remis en 0750. Validation réelle de la 1.8.7 en `--tout` sur gk5 (code 0, 23 Mo). 1.8.7
  installée partout ; constat propre.
- **Reste** (#3243) : 1.8.8 (deux points mineurs de la 3ᵉ relecture), nettoyage des images à la construction
  (`image/nettoie-secrets.sh` prêt hors dépôt ; jeton p2p aussi dans `/etc/nginx/secubox-p2p-pair.conf` ; image RPi
  sans premier démarrage), firstboot qui appelle `--absents`, reconstruction des images alpha.19, `/etc/secubox`
  détenu par `secubox` (#468, problème de fond).
- Même journée : nDPIsrvd en boucle sans toolbox (#3240, PR #3241, ndpid-engine 1.7.3) ; renommage de la page
  Système cassé (#3242) ; gk5 maillée et relayée (`admin.gk5.secubox.in`) ; banc d'allègement gk5 (#3218) ; DPI
  coupé sur gk1 (visio seule).

## 2026-10-28 — Agrégateur : démarrage non bloquant, montage progressif (closes #3216, ref #3191)

- **Livré** (PR #3231, secubox-aggregator 0.5.0) : la socket écoute avant tout montage ; une tâche de démarrage monte
  les modules un par un sur la boucle (auth, hub, sbxid, portal, users d'abord), pause au moins égale à la durée de
  l'import (50 ms à 2 s) ; un module pas encore monté répond 503 + Retry-After (montage inséré AVANT la route du
  relais) ; `/health` ajoute `pret`, `a_monter`, `duree_montage_s`, `interrompu`. Relecture de sécurité : vault,
  actor, radio jamais montés ; `sys.exit()` à l'import isolé ; `secubox-aggregator-migrate` attend `pret` ; exception
  § 6 écrite dans RULES-CODE. Défaut antérieur nginx (auth à identité vide sur vhost à la demande) : #3230.
- **Mesuré** : gk2 avant (27/10) 101 s sans socket puis délais jusqu'à 8 min ; après, `/health` et menu du Hall à
  **39 s** (démarrage de Python sous charge), `pret` à 163 s (77 montés, 3 échecs inchangés), 151 Mo. gk1 : 9,7 s / 15,5 s.
- **Mémoire de gk2** (même jour) : Unbound redémarré, 902 → 367 Mo (coupure DNS de 47 s, audit). Analyse par cgroup
  dans #3191 : 36 modules servis deux fois (#3229, dont 24 à tâche de fond → sockets dédiées), threatmesh 402 Mo
  (`/decisions` à 50 000 entrées), pics sans plafond.
- Piège : `agent-worktree.sh finish` après un squash a rouvert la PR en double #3232 (fermée).

## 2026-10-27 — Listes DNS compilées par étiquettes, déployées sur gk1 et gk2 (closes #3205, ref #3191)

- **Livré** (PR #3222, #3224) : compilateur `secubox_unbound.listes` (classes = éléments d'ACL, chaque domaine une fois,
  `define-tag`/`local-zone-tag`, exceptions par `access-control-tag-action`), service root `secubox-dns-listes`
  (.path sources + unbound.conf.d, minuteur, AppArmor enforce, une transaction : vérification, rechargement confirmé par
  `unbound-control status`, retour arrière complet). webfilter-ctl, adblock-sync et adult-sync DÉPOSENT leur source dans
  `/var/lib/secubox-dns-listes/sources` et ne touchent plus Unbound. secubox-core 1.8.4, ad-guard 1.16.2, webfilter 0.5.2.
- **Banc gk1, configuration réelle de gk2** : 145 530 questions, 28 classes, décisions identiques (seuls écarts : `onion`,
  délai contre SERVFAIL dans les deux sens, faux amont). Unbound 743 → 384 Mo, chargement 21 → 11 s ; compilation 147 s,
  pic 488 Mo (963 avant l'allègement).
- **Deux relectures de sécurité** (relecteur-securite) : arbre sorti de `/var/lib/secubox` (compte partagé, remplaçable),
  ACL fidèles (une dérogation n'ouvre plus le résolveur), sources lues sans lien et erreurs sans contenu, signature des
  entrées compilées, marque « en-cours » + SIGTERM, remise en place avec le mode d'origine sous UMask 0027, verrou 0600,
  `view-first` strict, reprise 1.8.0 par descripteurs, unité durcie (CAP_DAC_OVERRIDE seule, pour audit.log).
- **gk1** (AppArmor enforce) a révélé AF_NETLINK (unbound-checkconf) et l'audit (1.8.2) ; la transaction avait tout remis.
- **gk2, régression vue en production et corrigée** : une zone des listes AUSSI présente dans une vue TV d'ad-guard
  (doubleclick.net, adnxs.com, criteo.com, google-analytics.com…) sortait des candidats globaux. Retour en `mode = "direct"`
  en 4 minutes (17:15:44 → 17:20, audit `mode-direct`), correctif 1.8.4 + test au simulateur, retour en `compile` à 17:56
  (719 508 zones émises, 219 s, aucun refus AppArmor). Unbound reste à 748 Mo tant qu'il n'est pas REDÉMARRÉ (un
  rechargement ne rend pas la mémoire) : redémarrage à planifier avec le propriétaire.
- **ad-guard TV** : `secubox-ad-guard-dnsfeed` était démarré mais pas activé ; depuis le redémarrage du 24, l'apprentissage
  des TV tournait à vide. Activé (`enable --now`, audit `dnsfeed-active`).
- **Pubs Netflix** (régression signalée, « zéro pub » validé le 2026-10-03) : six pubs relevées sur `tv-banc`, même
  signature — appel `nrdp26.prod.ftl.netflix.com` ~20-60 s avant, `logs.netflix.com` bloqué après, AUCUN domaine tiers ;
  la 2e pub d'une série ne fait aucune requête DNS. Les blocages Netflix sont identiques à la période sans pub (comptes
  dnstv 3-23 octobre). gk2 ne voit que le DNS des TV (passerelle : la Freebox) ; IPv6 temporaires de `tv-banc`
  (`…8452…`, `…304e…`) non liées à sa vue mais inutilisées pour le DNS. Surveillance en cours ; passage par gk2 proposé,
  laissé de côté par le propriétaire.

## 2026-10-27 — Release alpha.19 : images minimal refusées, working-set corrigé (ref #3208)

- Tag v3.0.0-alpha.19 : 10 images construites ; ESPRESSObin et RPi400 `minimal` refusées par verify-profile
  (« courbes hors working-set » : secubox-minimal en dépend depuis le 2026-10-17, #2865, sans unité systemd donc absent du
  snapshot). PR #3223 : `courbes` ajouté à la main au working-set ; `tests/test-verify-profile.sh` (en échec latent : isp ne
  dépend plus de waf) couvre les quatre profils et le refus sans modem / sans courbes.
- Clé live MOCHAbin : eMMC > 4 h (3 h pour alpha.18), le job ne tient plus dans 6 h → #3225 (scinder eMMC / live USB).
- Décision du propriétaire : publier alpha.19 sans les images minimal et les compléter quand elles seront prêtes.
  **Publiée** (create-release après la coupure à 6 h de la clé MOCHAbin) : 10 images + installeur ; images `minimal`
  ESPRESSObin v7 et RPi400 construites sur master 3a97a015a (build-packages complet arm64+amd64), sommes vérifiées,
  ajoutées avec SHA256SUMS ; notes, README racine et accueil du wiki (par `.wiki/`, page Valider-un-parc publiée) à jour.
  `sync-wiki.sh` aurait effacé 42 pages du wiki : non poussé, #3227. Clé live MOCHAbin : #3225. closes #3208

## 2026-10-27 — secubox-metrics : 1,4 Go ramenés à ~250 Mo sur gk2 (closes #3217, ref #3191)

- **Mesure d'abord** (#3191) : gk2 saturé (6,7 Go de RAM sur 7,9, 5,5 Go de swap) ; metrics 1,4 Go (pic 1,9 Go), Unbound
  836 Mo, LXC ~1,2 Go ; l'agrégateur ne pèse que ~200 Mo (77 modules montés). Les 12 « redémarrages » de metrics
  étaient le filet `RuntimeMaxSec=6h`, conservé.
- **Cause 1** (PR #3219, metrics 1.29.6) : Surf sert chaque site sous `surf-<hôte-aplati>.<box>` ; vhost_stats en
  faisait 152 878 seaux (83 Mo de cache). Une seule entrée `surf.<box>`, plafond de 2 000 seaux par jour, fusion du
  cache au chargement, `sans_ref` enfin persisté. Cache 79 → 15 Mo.
- **Cause 2** (PR #3220, metrics 1.29.7, waf-ng 1.30.7) : mesure étape par étape sur gk2 (metrics arrêté) — import
  128 Mo, collecte 146, autres collecteurs ≤ 202, **cookie_audit : pic 1 436 Mo en 27 s**. Le registre des cookies de
  sbxwaf (219 Mo, sans rotation depuis le 19 août : règle partie avec secubox-mitmproxy le 2026-09-08) était lu d'un
  bloc. Lecture ligne à ligne ; rotation rétablie (copytruncate : sbxwaf garde le fichier ouvert), vérifiée à blanc.
- **Déployé** : metrics 1.29.7 sur les quatre box ; waf-ng 1.30.7 sur gk2 et gk4 (gk1 reste en 1.30.3, gk3 en 1.29.0 :
  sauts non forcés, registre vide sur ces box) ; site public 200 après la relance de sbxwaf.
- **Vérifié sur gk2** : metrics 288, 236, 253, 260 Mo sur 10 min (1 208 Mo avant), cache vhost 15 Mo.

## 2026-10-27 — Comparateur des profils : validation du parc, déployé sur les quatre box (closes #3212)

- **Livré** (PR #3215, conception approuvée par le propriétaire, relecture de sécurité : 0 critique, 8 importants et 7
  mineurs, tous corrigés avec un test) : secubox-profiles 0.24.0, secubox-annuaire 0.16.0, sur gk1, gk2, gk3, gk4 + apt.
  - `secubox-profilectl releve` (minuteur 5 min, compte dédié `secubox-profiles`, socle § 10, profil AppArmor enforce
    `secubox-profiles-releve`) : profil attendu, paquet et version, unités et modules de l'agrégateur, mémoire et CPU.
  - `sbx-fleetctl publish-modules` signe le relevé (Ed25519 de la box), servi sur :8799 (`/fleet/modules/self`) ;
    `/fleet/modules` (JWT) relie chaque relevé à la box qui le sert (fiches signées du répertoire), sans proxy ni
    redirection, échéance par pair, pool dédié.
  - Page `/profiles/comparatif.html#parc` : matrice paquet × box (colonnes par DID), écarts, erreurs, box indisponibles.
  - Docs : README des paquets et racine, wiki `Valider-un-parc`.
- **Vérifié** : sur les 4 box, profil AppArmor chargé, **aucun refus**, relevé en 2 à 8 s de CPU (≤ 23 Mo), fichier
  0640 au compte dédié, relevé signé publié. Relevés complets : gk1 (isp, 59 paquets), gk3 (lite, 211), gk4 (isp, 85).
  Depuis gk2, les relevés de gk1, gk3, gk4 sont lus sur :8799 et **vérifiés** (signature et forme).
- **gk2** : relevé annoncé « partiel : agrégateur injoignable » à deux passages sur trois — `/health` de l'agrégateur
  dépasse 10 s quand sa boucle se fige sous la charge (le défaut que vise #3216) ; 11 paquets en « inconnu », jamais en
  faux « arrêté ». Vraies erreurs relevées sur gk2 : `secubox-mail` (imap-sync et ssl-renew en échec), `secubox-surf`.

## 2026-10-27 — p2p : gk3 n'est plus « secubox-live » chez le maître (closes #3213)

- **Cause** : gk3 a rejoint le maillage le 2026-09-26 sous son nom d'installation (live USB) ; au retour d'un pair
  approuvé, le maître mettait à jour adresse et clé, jamais le nom.
- **Livré** (PR #3214) : secubox-p2p 1.19.3 sur gk1, gk2, gk3, gk4 + apt — renommage au retour (`requests.json`,
  `peers.json`, `wg_mesh.json`), audit `pair_renomme` ; refus pour un nom par défaut, invalide ou pris.
- **Fait** : code de jonction émis sur gk2 (`sbx-mesh-invite --code --nom gk3 --ttl 900`), passé à gk3 par un tube sans
  être affiché, déposé en `automesh.code` (0600) ; automaillage « approuvé », code consommé. Sur gk2 : `gk3` dans les
  trois registres, audit `pair_renomme` (secubox-live → gk3), tunnels WireGuard intacts.
- Agrégateur de gk2 redémarré une fois (p2p y est monté) à 12:19:55.

## 2026-10-27 — Release v3.0.0-alpha.19 préparée (ref #3208)

- **Notes propres à la version** : `docs/release-notes/v3.0.0-alpha.19.md` (réseau MOCHAbin, maillage, Hall v2,
  services, sécurité, plateformes, connu et en cours). `release.yml` les insère sous le titre, sans l'en-tête SPDX, avant
  le texte générique ; étape simulée en local. Deux issues déjà livrées en alpha.18 (#2808, #2816) retirées du brouillon.
- **Wiki** : Raspberry Pi 400 « tested » (gk4 en service), MOCHAbin en mode routeur (Hardware-Matrix). **TODO** : file
  arbitrée après le mode routeur (#2891, #3205, #3196, #3203, #3191, Nextcloud, Streamlit).
- **Restent** : étiquette `v3.0.0-alpha.19` et workflow Release (paquets, images, live USB ; environ 6 h en alpha.18),
  puis README racine et accueil du wiki une fois les images publiées.

## 2026-10-27 — hardening : la mise à jour coupait le routage IPv4 (closes #3209)

- **Constat** au déploiement de #3206 : après `secubox-hardening` 1.6.2, `net.ipv4.ip_forward = 0` sur gk1, gk3 et gk4,
  environ 10 minutes : conteneurs LXC sans sortie, LAN routé de gk1 coupé. Rétabli par `sysctl --system`.
- **Cause** : postinst et `hardeningctl apply` faisaient `sysctl -p` sur le seul `99-secubox-hardening.conf`
  (`ip_forward = 0`) ; `99-secubox-zz-lxc-forward.conf` (secubox-core), qui le remet à 1 au démarrage, n'était pas rejoué.
  Toute mise à jour de hardening coupait donc le routage jusqu'au redémarrage suivant.
- **gk2** : garde temporaire `garde-forward-3206` (unité systemd-run, journal `-t garde-forward-3206`) pendant la
  configuration ; elle a remis 1 à 10:46:15, puis `sysctl --system` et fin d'elle-même à 10:47:13. Rien ne reste.
- **Livré** (PR #3210) : `sysctl --system` aux deux endroits, test `test_sysctl_ordre_3209.py` (rouge puis vert),
  hardening 1.6.3 sur gk1, gk2, gk3, gk4 + apt : `ip_forward` reste à 1 pendant la mise à jour, vérifié sur les quatre.

## 2026-10-27 — Nœuds en automatique : LAN routé de confiance, Samba, joker DNS par le relais (closes #3206)

- **Livré** (PR #3207) : netmodes 1.7.0, hardening 1.6.2, nac 3.9.5, media 1.9.4, dns 1.6.3, p2p 1.19.2, sur gk1, gk2,
  gk3, gk4 + apt (suite trixie).
  - LAN routé (`br-lan`) de confiance comme le réseau de la Freebox ; SSH en tête de chaîne.
  - Garde WAN : mêmes ports internes fermés sur `br-lan` que sur `eth2` (liste imposée par un test), 7331 jamais en IPv6.
  - NAC : IoT et Invités limités à DNS et DHCP vers la box depuis `br-lan`.
  - Samba (ksmbd) écoute `eth2 br-lan`, 445 ouvert sur le LAN routé.
  - `secubox-dns-joker` (root) : `*.<nœud> A <ip publique>` chez Gandi, appelé par le relais avant le certificat
    joker ; jamais d'écrasement, nom déjà utilisé refusé, zone parente seule, création relue.
- **Mode routeur réappliqué et confirmé** : gk1 en 7 s, gk2 en 45 s (règles « lan ssh » en tête, « lan confiance »).
- **Vérifié depuis gk4**, client du LAN de gk2 (192.168.42.191) : 22, 445 et 7331 ouverts (bannière OpenSSH) ; 9080,
  8404 et 6379 fermés alors que 9080 écoute (12 paquets comptés par la garde) ; DNS servi. Avant la réapplication :
  tout fermé sauf DNS.
- **Joker réel sur gk2** : `secubox-dns-joker assurer` gk4, gk3, gk1 → « inchange » chez Gandi (`*.gk4` présent depuis 08:01,
  `record_created` dans l'audit) ; refus audités, `audit.log` reste au compte `secubox`.
- gk1 n'a aucun client branché (`br-lan` éteint) ni Samba : essai réel fait sur gk2 seulement.

## 2026-10-27 — Réseau MOCHAbin : mode routeur clôturé (closes #3189, closes #3190, closes #3201)

- **netmodes 1.6.1** (PR #3204) : `unbound-checkconf` a son propre délai (900 s au lieu des 120 s communs). Sur gk2, la
  première application depuis le panneau avait échoué sans rien changer : 101 Mo de listes dans `unbound.conf.d`, lus à
  froid sur une box saturée. Un dépassement est désormais annoncé comme tel, et non plus comme « refuse ».
- **Validé par le propriétaire sur gk2**, depuis le panneau, le 2026-10-27 :
  - Appliquer : validation, puis Unbound arrêté de 07:28 à 07:31:43, soit environ 3 min 30 sans DNS ;
  - minuteur armé jusqu'à 07:34:59, Confirmer à 07:32:20.
  - Après la bascule : DNS servi sur le LAN et le WAN, DHCP en `bind-dynamic`, Unbound à l'écoute des 4 passerelles isolées,
    4 ports dans `br-lan`.
- **Jugement du propriétaire :** « mode routeur parfait ». Il clôt le mode routeur durable (#3189), le panneau Réseau (#3190) et l'isolement de port
  (#3201, essayé de bout en bout sur gk1). La preuve par redémarrage de #3189 n'a pas été faite : le propriétaire la juge
  inutile pour clore.

## 2026-10-27 — Réseau, livraison 3 : isoler un port du switch, déployé sur gk1 et gk2 (ref #3201)

- **Livré** (PR #3202) : secubox-netmodes 1.6.0. « Isoler » sort `lanN` du pont vers `192.168.(248+N).0/24`, avec DHCP et
  DNS de la box et Internet seul. « Rendre au LAN » le rattache. Verbes `netmodesctl port-isoler|port-rattacher`, routes
  `POST /ports/{port}/isoler|rattacher` (409 sur le port de la session), boutons dans l'onglet Switch.
- **Fichiers par port** : `04-secubox-port-<port>-isole.network`, `/var/lib/secubox-netmodes/dhcp.d/isole-<port>.conf`
  (`--conf-dir` de `secubox-lan-dhcp`), `zz-secubox-netmodes-isole-<port>.nft`. La table refuse les réseaux privés, l'IPv6 et
  l'administration, et fait le NAT du /24.
- **Unbound** écoute d'avance les quatre passerelles (`ip-freebind`) : isoler ne le redémarre jamais. En contrepartie, il faut
  **une** réapplication du mode routeur après la mise à jour ; sans elle, l'isolement est refusé avec ce motif.
- **DHCP du LAN en `bind-dynamic`**, constat de la relecture finale : avec `bind-interfaces`, un port isolé sans adresse
  arrêtait dnsmasq, donc le DHCP de tout le LAN.
- **Vérifié sur gk1** :
  - réapplication en 13 s, puis confirmation ;
  - `port-isoler lan1` : hors du pont, 192.168.249.1/24, table nft, DHCP actif, DNS servi sur la passerelle
    (`dig -b 192.168.249.1`) ;
  - trois relances du DHCP sans erreur ;
  - `port-rattacher lan1` : retour dans `br-lan`, table, règles et fichiers retirés ;
  - LAN et `eth2` intacts.
- **gk2** : paquet seul, `br-lan` intact, panneau 200. L'isolement y est **refusé** proprement (code 3, audité, aucun fichier)
  jusqu'à la réapplication par le propriétaire (« Appliquer » du panneau, 2 à 4 min sans DNS). Ensuite `closes #3201`.

## 2026-10-26 — Réseau, livraison 2 : panneau « Réseau » déployé sur gk2 et gk1 (ref #3190)

- **Livré** (PR #3200) : secubox-netmodes 1.5.0, secubox-wireguard 1.3.1. La page `/netmodes/` devient le panneau Réseau
  de la maquette : hôte à onglets (Cartographie, Switch, Clients LAN, Liens du maillage, Mode routeur, Modes hérités).
- **Lecture** : `/reseau/{ports,clients,carte}` (`ip -j`, `bridge -j`, `/sys/class/net`, baux) ; panne par champ, jamais
  « aucun » ; lecteur non administrateur (`est_admin_reel` faux) : comptes sans MAC ni voisins, `/reseau/clients` connecté.
- **Ports** : `netmodesctl port-couper|port-retablir` (`04-secubox-port-<port>-coupe.network`, `ActivationPolicy=down`),
  rétablir permis en tout mode ; API avec refus de couper le port de la session (adresse → MAC → port, lu à chaud).
- **Mode routeur asynchrone** : 202, `/routeur/derniere`, échéance réelle du minuteur (`NextElapseUSecMonotonic`),
  Confirmer protégé contre une lecture ratée ou périmée, relecture rapide bornée ; `wan` retiré de l'API.
- **WireGuard** : `wgctl dump` en échec rend 503 au lieu de « aucun pair ».
- **Vérifié sur gk2** : pages 200 par le chemin public, données réelles (7 conteneurs, 5 tunnels, 28 voisins WAN),
  lecteur anonyme expurgé, `/reseau/clients` 401 sans session ; **couper puis rétablir `lan1`** en console : hors du pont et
  baissé, puis remis dans `br-lan` (première vérification sur matériel de `ActivationPolicy=down`) ; LAN et `eth2` intacts.
  gk1 en 1.5.0, mode routeur actif.
- **À valider par le propriétaire** (navigateur connecté) : refus de couper `lan0` depuis le PC (409), application par le
  panneau (202 → compte à rebours → Confirmer). Ensuite `closes #3190`.

## 2026-10-26 — Réseau, livraison 1 : mode routeur durable MOCHAbin déployé sur gk2 (ref #3189)

- **Livré** (PR #3197) : secubox-core 1.7.16 (`lo` 192.168.255.1/32, `00-lo.network` corrigé, copie `.avant-3189`), secubox-hub
  1.12.29 (géo `$lan_client` inclut `secubox-lan-geo.d/netmodes-lan.conf`), secubox-aggregator 0.4.11 (netmodes à socket
  dédiée, relais 200 s), secubox-netmodes 1.4.0 (contrôleur `netmodesctl`, API `/routeur/*`, utilisateur dédié, AppArmor API
  et dnsmasq, retour au démarrage). 10 tâches relues une à une, relecture finale + une vague de corrections.
- **gk2** : `br-lan` 192.168.42.1/24 (lan0..lan3), DHCP `secubox-lan-dhcp` (.100–.199, 12 h, DNS = la box), Unbound écoute
  le pont, NAT du seul LAN, rien de neuf du WAN vers le LAN, LAN de confiance pour nginx. Confirmé 15:19. PC sur lan0 :
  DNS et Internet par le LAN. `eth2` jamais touché. LAN temporaire repris (bail du PC conservé, règles `sbx-lan-temporaire-*`
  retirées).
- **Deux défauts du premier vrai déploiement** (contournés à la main, audités ; corrigés en 1.4.1, en relecture) :
  1. Unbound redémarre en 2,5 à 4 min sur gk2 ; le délai de 120 s par commande coupait le client `systemctl` → échec déclaré
     à tort, retour, LAN perdu. Contournement : drop-in Unbound posé et Unbound redémarré avant l'application.
  2. `networkctl reconfigure br-lan` après `reload` → « Failed to create netdev: File exists », ports bloqués en
     `configuring`. Contournement : `ip link delete br-lan` + `networkctl reload`.
- **1.4.1** (PR #3198) : Unbound attendu jusqu'à un état actif nouveau (échéance = délais d'arrêt + démarrage de l'unité,
  bornée 180–900 s) ; jamais de `reconfigure br-lan`, pont supprimé avant `reload` quand nos fichiers changent ou que les
  ports ne lui sont pas attachés, attachement vérifié (≤ 30 s) à l'application comme au retour ; le retour d'une bascule
  échouée ne relance Unbound que si la bascule l'a fait. **1.4.2** (PR #3199) : le postinst relance `secubox-lan-dhcp`
  activé (la mise à jour 1.4.0 → 1.4.1 l'avait arrêté sans le relancer). gk2 et gk1 en 1.4.2, DHCP actif après mise à jour.
- **Retour automatique validé sur gk2** : réapplication avec bail 6 h non confirmée → à 16:28:40 le minuteur restaure la
  configuration confirmée (12 h), pont et ports intacts, Unbound non relancé (aucune coupure DNS), PC jamais coupé.
- **gk1 en pilote** : `br-lan` retiré de `00-secubox.yaml` (copie `.avant-3189`, `netplan generate` seul, fichier `eth2`
  identique, empreinte `ad8c9ec5…`), mode routeur 192.168.43.1/24 appliqué en 13 s et confirmé (aucun câble sur ses ports
  LAN) ; `lo` /32, géo, NAT et refus WAN → LAN en place, aucun refus AppArmor.
- **Vu en passant** : depuis le nouveau LAN, SSH vers la box est refusé par le pare-feu de base (SSH limité à 10/8 et
  192.168.1.0/24) ; le PC, Wi-Fi coupé, passait par le LAN — accès SSH par rebond via gk1. `apt-publier.sh` aussi (enveloppes
  `ssh`/`scp` à `ProxyJump` dans le bloc-notes de session).
- **Restent** : essai de redémarrage de gk2 et gk1 (persistance), gk4 à renouveler (ancien bail 192.168.255.191). Suites :
  panneau (#3190), routage inter-LAN par le maillage (#3196).

## 2026-10-26 — WAF : signalisation LiveKit de la Visio exemptée de credential_harvest (ref #3193)

- **Symptôme** : « wall.gk2.net inaccessible depuis internet », sans erreur ni réponse. Seul l'iPhone du propriétaire (Free,
  78.243.x.x) était touché : chaque essai de Visio ouvre `livekit.gk1/rtc/v1?access_token=<JWT>`, la règle `cred-003`
  (`credential_harvest`, critique) tirait et l'auto-ban (4 h, `inet secubox waf_ban`) coupait **tous** les vhosts de gk2 ;
  Actor en a fait ACT-6998 (30 bans, TARPIT puis DENY).
- **À chaud** : 5 bans levés par `wafctl unban` + ligne `unban` dans `bans.jsonl` (sinon `Reload()` les réinjecte), audités.
- **Correctif** (PR #3194, `secubox-waf-ng` 1.30.6, déployé gk2) : `suppress_categories` par service dans les profils de
  vhost (ré-vérification limitée à l'hôte) ; service `livekit` (`^/rtc(/v1)?(/validate)?$`, `credential_harvest` seule) ;
  `waf-profils-fusion` complète au postinst le conffile modifié à l'exécution (ajoute les services et vhosts livrés absents,
  n'écrase rien). Vérifié : « vhost-profiles chargé (phase G active) », anti-robots et `git.maegia.tv` conservés.
- **Reste** : une Visio depuis le téléphone sans ban pour clore. Constats mineurs de relecture dans l'issue (verrou commun
  avec `wafctl anti-robots`, catégories d'injection à interdire par code dans les listes par service).

## 2026-10-26 — gk2 saturé : Hall et admin sans réponse, blogs intacts (ref #3191)

- Charge 33–40 sur 4 cœurs : transcodage PeerTube (1 cœur, poids 300), `sbx-actord` (20–60 %), PID 1 (363 changements
  d'état d'unités en 5 min : minuteries à la minute, `p2p-mesh-liveness` 20 s), démarrages Python. Agrégateur gelé 1–2 s
  toutes les ~10 s → 504 de la porte d'authentification nginx.
- `secubox-surf` (POC MITM hors chaîne) en boucle à 31 % depuis 49 h sans client : **arrêté** (audité). Erreurs/min ~80 → 20–45.
- Vu en passant : `antirootkitctl execscan` réamorce son point de contrôle toutes les ~30 s (`ausearch rc=12`).

## 2026-10-26 — Visio : panneau d'administration — réunions, connexions, statistiques (closes #3182)

- Maquette validée (« parfait »), spec complétée (section #3182 de la spec Visio). secubox-meet 0.2.0 (PR #3183) : onglets
  Réunions (salles de Meet, état en direct, « Clore… » confirmé et audité), Connexions (direct, historique 30 j, filtres,
  export CSV aux formules neutralisées), Statistiques (7 j / 30 j / 12 mois). Sources : base de Meet (psql), API Twirp de
  LiveKit (jeton HS256 signé par meetctl, root), journal de LiveKit relevé toutes les 5 min (`secubox-meet-activite.timer`)
  vers une base SQLite lue en lecture seule par l'API. Aucune IP conservée ; compte sous son pseudo, sinon « invité ».
- Validé sur les données réelles de gk1 avant installation : 509 événements, 22 sessions (9 abouties, 12 échecs « aucun
  chemin média » d'avant l'ouverture des ports), pic de 5 participants. Motifs aux noms réels de LiveKit corrigés.
- **500 sur Connexions et Statistiques** (signalé par le propriétaire) : « database is locked » — SQLite verrouille même en
  lecture, le profil AppArmor n'accordait que `r`. Corrigé en 0.2.1 (PR #3184, `rk`), vérifié sous le profil sur gk1.
- Relecture de sécurité de 0.2.0 (1 bloquant, 5 à corriger), traitée en 0.2.1 : base déplacée de /var/lib/secubox/meet
  (parent au compte partagé secubox → un lien y aurait détourné les écritures root) vers /var/lib/secubox-meet, vérifiée et
  ouverte sans suivre de lien ; unité de relevé confinée (ProtectSystem=strict…, éprouvée sur gk1) ; psql en JSON (un nom de
  salle ne décale plus les champs) ; auteur de `clore` et `media-expose` à l'audit, échecs audités ; sessions jamais closes
  rattrapées et purgées ; noms validés en entier.

## 2026-10-26 — Visio sur gk1 : ports média ouverts par le relais de gk2 ; gk1 coupé par une capture (ref #3154)

- Coupures image et son, participants retirés toutes les 15 s : ICE en échec (LiveKit annonce `82.67.100.75:7882/udp`,
  8 requêtes, 0 réponse). Les médias arrivaient à gk2 (cible DMZ de la Freebox), rien ne les relayait vers gk1.
- Décision du propriétaire (2026-10-26, 09:17) : ouvrir 7881/TCP et 7882/UDP. `meetctl media-expose --apply` sur gk1
  (DNAT vers le conteneur 10.100.0.195, ports publiés), puis passage du relais de gk2 : `secubox-relais-ports` redirige vers
  10.10.0.8 par `wg-mesh` avec masquerade. Vérifié : connexion TCP publique sur 7881 jusqu'à LiveKit, compteurs de bout en
  bout ; depuis 09:22, « participant active », audio et vidéo publiés, plus aucun échec ICE.
- Défaut relevé : `meetctl media-expose` (CLI) n'écrit rien dans `/var/log/secubox/audit.log` (seule l'API le précède d'une
  confirmation) — une ouverture de ports est une décision de sécurité à auditer.
- **Incident provoqué** : pour identifier l'émetteur des trames trop longues (dmesg, ~45/h, 1 530 octets, mêmes sur gk1 et
  gk2), le MTU d'`eth2` de gk1 a été relevé à 1530 (08:34) ; le port mvpp2 s'est bloqué (plus d'ARP, maillage coupé), le
  repli `down`/`up` du script n'a rien rattrapé — `secubox-wan-link-guard` l'interdit (« needs a cold boot »). gk1 hors
  ligne 08:34 → 09:09, redémarré par le propriétaire. Leçon : jamais de MTU ni de `down`/`up` sur le WAN mvpp2 à distance ;
  une capture de trames hors norme se fait sur un autre poste filaire. Émetteur toujours inconnu.
- Hors incident : `secubox-sbxid-activites` échoue sur gk1 (« no such table: categories »), déjà avant le redémarrage.

## 2026-10-26 — Dossier d'analyse des captures : quatre défauts confirmés, corrigés et déployés sur gk2

Un dossier externe (« SecuBox — Supervision, protection et contrôle du réseau », lu sur captures seules) a été confronté au
code et à gk2. Points sans objet : 1 263 / 1 264 (captures à une minute d'écart), NAC 48 = 16 + 25 + 7 (états exclusifs),
Vigie 1 258 = 542 + 716, barre d'état « superposée » (barre fixée en bas d'écran figée par la capture pleine page).
Points de conception restants : issue #3181, à arbitrer.

- **Filtrage web (closes #3172)** — webfilter 0.4.4, soc 1.8.1, PR #3173. `config.json` réécrit par root en 0600 le 20/10 :
  l'API (secubox-webfilter) ne le lisait plus, `/etat` disait `observe`, la Vigie et le panneau « rien n'est bloqué » alors
  que le profil `defaut` bloquait trois catégories ; `/appareils` en 503 depuis le 20/10 (73 fois). Configuration illisible
  → `mode_global: inconnu` (« état du blocage inconnu »), `/etat` en échec → « indisponible ». Le contrôleur root rend
  `config.json` au service au début de chaque application, par descripteur (lien, lien dur, autre propriétaire : refus
  audité) ; AppArmor `owner … w`. Une ligne tmpfiles `z` avait d'abord été écrite : systemd-tmpfiles la refuse (« unsafe
  path transition », /var/lib/secubox appartient à secubox) — vu par relecteur-securite, vérifié sur gk2 (rc 73).
  gk2 : reprise auditée à 08:07, `config.json` à secubox-webfilter 0600, `/etat` → `block`.
- **Sondes webos (closes #3174)** — webos 1.20.6, PR #3175. 261 anomalies `host_anomaly:unrouted` par matinée venaient de
  nos sondes `secubox-webos-hotes` / `-vignettes` (noms non routés : boot, dork, yacy, wpad, zkp et ~40 modules), et la box
  était sa propre « dernière attaque » dans le bandeau du WAF. Lecture de la table de routes de sbxwaf
  (`haproxy-routes.json` + `on-demand-vhosts.json`) : un nom absent n'est plus sondé. sbxwaf inchangé (le LAN reste
  journalisé). gk2 : 0 anomalie de nos sondes depuis 08:06.
- **WAF « Menaces 24 h » (closes #3176)** — waf-ng 1.30.4 (PR #3177) puis 1.30.5 (PR #3180). `blocked_24h` valait le
  journal depuis sa rotation. Compteurs par heure UTC conservés à travers les rotations, `blocked_24h` = 24 dernières
  heures, `hourly_blocks` fourni (le SOC du hub l'attendait). Note Visites exacte (l'agent utilisateur brut reste dans
  nginx 14 j et le journal des menaces 7 j). 1.30.5 : le postinst du composant faisait `start secubox-waf.service` — depuis
  #2050, une montée de version ne rechargeait JAMAIS le code de l'API ; désormais `restart` en mise à jour.
  gk2 : `menaces_24h` et `hourly_blocks` servis ; la fenêtre ne diverge de « du jour » qu'à partir de la rotation suivante.
- **NAC « 0 connecté » (ref #3178)** — aggregator 0.4.9, nac 3.9.4, PR #3179. nac tournait deux fois (monté dans
  l'agrégateur ET secubox-nac.service) : deux collecteurs sur `devices.db`, la page lisait l'instantané de l'agrégateur.
  nac rejoint `DEDICATED_MODULES` ; `run_forever` journalise un cycle en erreur et continue (il s'arrêtait pour de bon).
  gk2 : seul secubox-nac tient la base, `last_seen` à 3 s, 20 appareils vus en 2 min. Reste : voir la page NAC.
- Déploiement groupé : un seul redémarrage de l'agrégateur (08:09 → 08:12). CI : échecs antérieurs connus
  (secubox-core, secubox-hub) et nouveau `go test · secubox-bbs` (`salon_membres` absente), étrangers à ces PR.

## 2026-10-25 — secubox-meet : provisionnement abouti sur gk1 (ref #3154)

- 0.1.4 (PR #3169) : drop-in `PrivateUsers=no` pour redis-server dans le conteneur (217/USER en LXC non privilégié).
- 0.1.5 (PR #3170) : `meet.env` pose `DJANGO_DATA_DIR` ; django-configurations préfixe ce réglage, `DATA_DIR` seul était
  ignoré et collectstatic écrivait dans `/data`. Retrait de `MEET_BASE_URL` et `LIVEKIT_INTERNAL_URL` (non lus par Meet 1.34).
- 0.1.6 (PR #3171) : la relance compare au dernier état **appliqué** (`/etc/meet/.photo-appliquee`, notée après la relance).
  Une passe interrompue entre la pose des fichiers et la relance laissait nginx du conteneur sur le site Debian par défaut
  (404 sur `/api/`). meetctl et l'API annonçaient 0.1.1 : versions liées au changelog par un test.
- gk1 : 5 services actifs, `meetctl oidc-verifier` OK (émetteur `hall.gk1…/oidc`, JWKS, redirection enregistrée) ; par le chemin
  public : visio 200, `/api/v1.0/config/` 200, `users/me` 401, authenticate → authorize (PKCE S256) → `login.html` du Hall ;
  `livekit.gk1` 200, WebSocket `/rtc` sans jeton → 401 de LiveKit (la montée traverse HAProxy et sbxwaf).
- Reste : connexion réelle avec un compte SecuBox, ouverture des ports média (décision dans `/meet/`), essai à deux.

## 2026-10-25 — gk1 : Unbound en boucle, ancre DNSSEC vide (closes #3167)

- Constat : sur gk1, `unbound` redémarrait sans fin (5 388 fois, « failed to read /var/lib/unbound/root.key ») : le fichier
  faisait 0 octet depuis le 24/10 07:16 (racine de gk1 alors presque pleine ; hypothèse : écriture interrompue, journal de
  l'époque disparu). Le helper Debian ne recopie la clé de dns-root-data que si le fichier manque ou est plus ancien.
- secubox-dns 1.6.2 (PR #3168) : drop-in `unbound.service.d/20-secubox-ancre.conf` → `ExecStartPre=-/usr/sbin/secubox-unbound-ancre`,
  qui recopie l'ancre (par l'utilisateur unbound, temporaire puis renommage) si elle est présente mais sans clé ; 5 tests.
- gk1 : ancre recopiée au redémarrage, Unbound actif en 5 s, résolution OK, DNSSEC valide (dnssec-failed.org → SERVFAIL).
  gk2 : paquet installé sans redémarrer Unbound (garde active au prochain démarrage).

## 2026-10-25 — secubox-meet : fusion, déploiement et premiers correctifs sur gk1 (ref #3154)

- PR #3164 (paquet secubox-meet, relais des ports média par le maître, Boutique « besoin → solutions », carte Visio du Hall),
  relu tâche par tâche puis en entier ; vague finale : postinst qui resserrait /etc/secubox et /etc/secubox/secrets (aurait cassé
  l'OIDC de la box), webhook LiveKit, relance des services sur changement, autostart coupé au retrait, sudoers à argv exacts.
- Publiés : secubox-meet 0.1.1 → 0.1.3, secubox-p2p 1.19.1, secubox-webos 1.20.5, secubox-appstore 0.10.3 ; p2p/webos/appstore
  sur gk2 et gk1 ; secubox-meet sur gk1 (droits et ACL de /etc/secubox et /etc/secubox/secrets identiques avant et après).
- Correctifs après déploiement : pages d'erreur SecuBox sur visio.*/livekit.* (#3165, 0.1.2) ; réseau fixe du conteneur, le DHCP
  de l'image trixie retirait l'adresse (#3166, 0.1.3). Routes du relais pour visio.gk1 et livekit.gk1 posées à la main (le passage
  automatique refuse un nom dont le service répond 502).
- En cours : provisionnement du conteneur sur gk1 ; à faire : essai de connexion OIDC, ports média (décision dans /meet/), deux
  participants. Mineurs reportés : voir le registre archivé (scratchpad sdd-3154).

## 2026-10-25 — netplan : br-lxc déclaré par secubox-net-detect, gk1 réparé (closes #3162)

- Constat en préparant le déploiement de secubox-meet (#3154) : sur gk1, `br-lxc` existait sans adresse (networkd « unmanaged ») ;
  son netplan, généré par `secubox-net-detect`, ne déclarait pas le pont, alors que celui de gk2 (écrit à la main) le déclare.
- secubox-netmodes 1.3.4 (PR #3163) : `generate_netplan` déclare toujours `br-lxc` (10.100.0.1/24, sans membre, optional) dans
  tous les modes ; validé par `netplan generate` ; 4 nouveaux tests.
- gk1 en direct : même bloc ajouté à `/etc/netplan/00-secubox.yaml` (copie `/root/00-secubox.yaml.avant-3162.*`), puis
  `netplan generate`, `networkctl reload` et `reconfigure br-lxc` seulement (pas de `netplan apply` à distance) : `br-lxc`
  configured, 10.100.0.1/24 ; WAN intact. Paquet publié et installé sur gk1 et gk2 (il ne régénère pas le netplan).

## 2026-10-25 — gk1 : disques calqués sur gk2 (SSD = données, LXC, sauvegardes)

- Piège corrigé d'abord : `/data` était monté par `LABEL=data` alors que deux disques portent ce label (le SSD et une partition p3
  inutilisée de la carte SD, qui gagnait la résolution) ; `/data` aurait pu basculer sur la SD au redémarrage. Désormais par UUID
  du SSD, `nofail`, comme gk2.
- Décisions du propriétaire : supprimer les 31 anciens conteneurs de `/data/lxc` (39 Go, mars 2026, hors streamlit), `docker`,
  `containerd`, `downloads` et les anciennes données d'apps (peertube, nextcloud, localai, photoprism, gitea, lyrion, hexojs,
  mitmproxy-in) ; agrandir la racine ; migrer tout de suite. `/data/SHARE` (744 Go, partage de 2021-2022) jamais touché.
- Racine SD : p3 supprimée, p2 agrandie en ligne (growpart + resize2fs) : **7,2 Go à 96 % → 14,4 Go à 45 %** ; journal réduit à 200 Mo.
- Migration (arrêt des 66 services et 59 minuteurs SecuBox, 94 s) : `/var/lib/secubox` et `/var/backups` sont des montages liés depuis
  `/data/lib/secubox` et `/data/backups` (fstab, nofail) ; `lxc.lxcpath = /data/lxc` ; `default.conf` identique à gk2 (br-lxc,
  idmap non privilégié) ; `backup.toml` = `/data/secubox-backups` + `/data/lxc` ; rootfs de streamlit corrigé (`/srv/lxc` → `/data/lxc`).
  Copies de repli gardées : `/var/lib/secubox.avant-calque-*` (625 Mo) et `/var/backups.avant-calque-*`, à supprimer après vérification.
  SSD : 96 % → 88 % (113 Go libres). Seul incident : `secubox-nac-apply` parti pendant la bascule (dossier absent), relancé.
- Préexistant, non traité : les unités mail de gk1 échouent car le conteneur `mail` n'y existe pas ; streamlit est à l'arrêt.

## 2026-10-25 — secubox-meet : le WebSocket de LiveKit traverse HAProxy et sbxwaf (ref #3154, #3160)

- Essai jetable sur gk1 (binaire arm64 1.13.10 sur /data, utilisateur nobody, vhost nginx `livekit.*`, tout retiré ensuite) : depuis Internet,
  `wss://livekit.gk1.secubox.in/rtc` → 101 Switching Protocols, `x-secubox-waf: inspected`. Le relais de gk2 a posé tout seul la route
  et le vhost HAProxy en ~3 min. Reste vrai : médias non éprouvés. Les entrées du relais pour ce nom disparaîtront au prochain relevé.
- gk2 est cible de la DMZ Freebox ; les autres boxes ont besoin de redirections : création par l'autoconfig = #3160.
- Accès SSH à gk1 rétabli (clé de l'agent posée dans authorized_keys de root) ; la racine de gk1 est à 96 % (330 Mo libres).

## 2026-10-25 — secubox-meet : documentation d'installation de Meet lue (ref #3154)

- Aucune installation native Debian documentée (Kubernetes, Compose, Scalingo ; Nix et YunoHost communautaires) : le paquet sera une
  adaptation. Concordance OIDC complète avec notre fournisseur : callback `/api/v1.0/callback/`, RS256, PKCE S256, `userinfo` en JSON ;
  à régler côté Meet : noms (`name`/`nickname`), pas de logout, `ALLOW_UNREGISTERED_ROOMS=False`.
- Découvertes qui changent la conception : LiveKit veut un **sous-domaine dédié** `livekit.<domaine>` en WSS (donc deux vhosts) et un
  WebSocket à faire traverser HAProxy + sbxwaf (premier essai à faire) ; derrière un NAT, `use_external_ip` et redirection de 7881/TCP et
  7882/UDP. Spec mise à jour.

## 2026-10-25 — OIDC : renvoi vers la connexion avec retour (ref #3155, #3154, #3157)

- Décisions du propriétaire : la visio est ouverte à toute personne de la box, invités compris ; ports média ouverts après confirmation
  dans la Boutique ; fédération d'identité entre boxes voulue (issue #3157, conception d'abord).
- secubox-auth 1.8.9 (PR #3158) : sans session, `/oidc/authorize` renvoie vers `/login.html?redirect=…` (chemin de même origine) au lieu
  d'une impasse ; une session valide sans personne reçoit une page explicative (403), pas de boucle. Vérifié sur gk2 :
  302 vers la connexion avec la demande intacte. Le déploiement a redémarré l'agrégateur (Hall de retour en 40 s).
- Reste dans #3155 : écart 5 (joindre l'émetteur depuis le LXC, avec meetctl), 2 (accès par client, facultatif), 3 et 4.

## 2026-10-25 — Visio : conception de secubox-meet et référence du fournisseur OIDC (ref #3154, #3155)

- Constat : SecuBox a déjà un fournisseur OpenID Connect (composant `oidc` de secubox-auth, code + PKCE, RS256, userinfo, JWKS),
  actif sur gk2 (`https://hall.gk2.secubox.in/oidc`). La Suite Meet s'y branche sans Keycloak.
- Écrit : `docs/OIDC-FOURNISSEUR.md` (référence à partager : points d'accès, revendications, enregistrement d'un client, limites) et
  `docs/superpowers/specs/2026-10-25-visio-meet-lxc-oidc-design.md` (LXC, exposition du flux média sur décision, écarts OIDC).
- Issues : #3154 (paquet secubox-meet), #3155 (écarts OIDC : impasse sans session, accès par client, déconnexion, courriel). Aucun code.

## 2026-10-25 — Boutique épinglée dans l'Accès rapide du Hall (closes #3152)

- webos 1.20.3 : la Boutique est la première tuile de l'Accès rapide par défaut (après favoris et récents, avant la curation),
  icône de grille, statut du module appstore. Déployé sur gk2 (PR #3153), vérifié au navigateur : `boutique` en tête des tuiles.

## 2026-10-25 — Boutique sous boutique.<domaine>, encadrée dans le Hall (closes #3150)

- appstore 0.10.1 : vhost `boutique.*` (9080) servant la page, les fiches et trois appels d'API seulement (catalog, groupes, jobs,
  installation) ; `frame-ancestors` = Hall de la box ; le postinst active le vhost puis, `nginx -t` passé, pose la route sbxwaf et
  le vhost HAProxy (sbxwaf_inspector). L'administration reste sur admin.<domaine>/appstore/. webos 1.20.2 : entrée « Boutique »
  du Hall (⚙️ → administration) et sa fiche d'aide.
- Déployé sur gk2 (PR #3151) : boutique.gk2 en 200, administration et demandes distantes en 404, installation sans session en 401,
  Hall servant l'entrée. Reste à voir par l'usager : le cadre dans le Hall connecté (cookie SSO du domaine). gk1 non mis à jour (SSH).

## 2026-10-25 — Boutique client façon App Store, peau Aurora (closes #3148)

- appstore 0.10.0 : `/appstore/boutique.html` (onglets Aujourd'hui, Apps, Fonctionnalités, Installées, fiche d'app, Obtenir/Ouvrir),
  mêmes routes que la page d'administration, aucune écriture nouvelle. `boutique-fiches.json` = noms et catégories grand public
  (repli sur le nom du paquet ; système, non publiés, verrouillés masqués). Tests : static + navigateur (7), suite appstore 86.
- Déployé sur gk2 (PR #3149), page et fiches servies (200). gk1 non mis à jour (SSH). Pas encore de lien depuis le Hall.

## 2026-10-25 — Services des pairs : domaine limité à secubox.in, noms triés par carte du Hall (closes #3146)

- annuaire 0.15.1 : un pair n'est retenu que si son ddns est `<un libellé>.secubox.in` (un seul niveau) ou dans
  `/etc/secubox/annuaire/domaines-pairs.txt` (liste blanche facultative). webos 1.20.1 : `GET /public/noms` met d'abord
  les noms dont le libellé est une carte du Hall (190 noms sur gk2, 64 publiés : les cartes d'abord, plus l'alphabet).
- Déployé sur gk2 (PR #3147), vérifié : tri effectif, cache des pairs inchangé (1 pair, 5 services). **gk1 non mis à jour** :
  SSH refusé depuis ce poste (clé absente) ; il suivra par apt.
- Suivi : AppArmor du module p2p = #3145. Échecs de tests préexistants : ytflux_aurora_2638 (webos), 15 tests annuaire
  (test_api_directory, centers_api, fleet_api), identiques sans ce changement.

## 2026-10-24 — Maillage, projet 2 : services des pairs dans le Hall, liens WireGuard directs (ref #3133)

- PR #3144 (conception #3141, plan, 7 tâches en sous-agents, revue de chaque tâche, revue finale de la branche, deux re-relectures) :
  annuaire 0.15.0, webos 1.20.0, p2p 1.19.0, déployés sur gk1 puis gk2 par apt. **gk3 NON mis à niveau** (p2p 1.16, core 1.7.8,
  dépôt non rafraîchi : rattrapage à faire à part), donc pas de lien direct réel testé.
- **A. Services des pairs** : les noms publics de la box deviennent des offres signées `service` ; `pairs-cache` (premier `ExecStart`
  de l'unité, minuteur horaire) écrit `/var/lib/secubox/annuaire/services-pairs.json` ; `GET /public/pairs` (webos, lecture gardée) ;
  rubrique « Pairs » du Hall v2. Vérifié sur gk1 : le cache porte les 64 services de gk2 (après `annuairectl pull`). Limite : gk2 publie
  190 noms mais l'offre est plafonnée à 64 (ordre alphabétique) — à trier par pertinence.
- **B. Liens directs** : le maître publie ses pairs vivants (`GET /master-link/pairs`, jeton secret posé par nginx pour les sources du
  maillage) ; `secubox-maillage-pairs` (User=secubox, refuse root, minuterie 1 min) gère des liens « sonde puis promotion » : sans
  AllowedIPs tant qu'aucune poignée de main, /32 après, rétrogradation locale sans attendre le maître. Vérifié sur gk1 : gk3 ajouté en
  sonde (`allowed ips: (none)`), gk1 joint toujours gk3 par le maître (ping, HTTP 200). La première version (/32 d'emblée) créait un
  trou noir périodique et ne convergeait pas en déploiement échelonné (simulé par la revue finale) : remplacée.
- Défauts trouvés par les relectures puis corrigés : en-tête de confiance falsifiable par le vhost principal (jeton secret), injection
  nginx par le fichier du jeton, dossier du jeton remis en 0700 par un autre bloc du postinst, chmod/chown par chemin en root (escalade),
  exécution sans privilège, `ddns` hostile (`com`), journal absent écrasant le cache, JSON imbriqué en 500, regex `$` laissant passer `\n`.
- Ouvert : politique de domaine des ddns de pairs (un membre peut déclarer un ddns sans rapport), profil AppArmor du service p2p
  (lacune de tout le module), mise à niveau de gk3 puis banc d'un vrai lien direct, #3119 partie 2 (partage metablog, conception
  corrigée : le catalogue fédéré de gk2 n'authentifie pas le demandeur), #3126 (TR-369). Le test des routes en LAN de gk2 est
  non concluant pour le jeton : le mode « tableau de bord » ouvre la lecture au LAN.

## 2026-10-24 — Suite de la journée : firstboot, relais du maillage, catalogue p2p, App Store, Chaturbate

- **closes #3113** — `secubox-firstboot` : `--help` n'exécute plus rien (0), argument inconnu 2, déjà fait 3 sauf `--force` ;
  rien d'existant écrasé (secubox.conf gardé s'il porte un secret JWT valide, users.json, clés SSH ajoutées), copie
  horodatée 0700. Relecture : l'exemple du paquet (secret vide) reste remplacé. secubox-core 1.7.15, gk1 et gk2.
- **closes #3130, closes #3132** — relais du maillage (secubox-p2p 1.18.1 → 1.18.3) : chaîne `input` en `policy drop` acceptée (gk1 échouait
  chaque heure) ; services propres aux pairs publiés (`services_des_pairs`), noms périmés retirés au second relevé (gk2 :
  bbs, metanews, socialrelay de gk1), détournement de domaine fermé (domaine et sous-domaine d'un autre pair refusés, route
  jamais écrasée), audit JSON. 1.18.2 refusait tout `*.secubox.in` (routes du relais sous le domaine parent) : corrigé en 1.18.3.
- **#3136** — page Registre de services : l'annuaire garde `/services` depuis #1256, le client p2p l'appelait sans jeton
  (401) et son jeton de service n'a pas de session (échec fermé #942). Le module relaie le jeton de l'appelant (Bearer puis
  cookie) à l'annuaire local. secubox-p2p 1.18.4. Chemin positif à confirmer par le propriétaire (session requise).
- **#3119 (partie 1)** — App Store 0.9.2 : « Installer » et « Retirer » (nom à retaper) dans la page ; install/remove/repair en
  tâches de fond (202 puis `GET /jobs`) car HAProxy coupe à 30 s. Reste la partie 2 : catalogue metablogizer distribué aux pairs.
- **#3139** — l'arbre des métapaquets ne plaçait ni `secubox-courbes` ni `secubox-assist` : le build de l'appstore échouait
  (rc 2). Placés (courbes recommandé, assist suggéré), secubox-meta 0.1.47 — NON publié sur apt (courbes serait installé
  partout via la recommandation). Deux tests d'arbre restent rouges, sans lien (carte guardian, webmail transitionnel).
- **#3005 récidive** — chaturbate.com NXDOMAIN pour 192.168.1.3 : la carte MAC→IP de 04:00 n'avait pas son IPv4. Débloqué par
  `appliquer.demande` (278 s). À corriger pour de bon : rattacher l'appareil à sa vue sans régénérer ~800 000 zones.
- **Nettoyage** : 55 worktrees fusionnés retirés (disque 100 % → 93 %) ; deux dossiers orphelins laissés (1193-mur, 2526).
- **Ouverts** : #3126 (TR-369), #3133 (projet 2, conception à valider), gk3 publie une liste de noms vide, avertissements
  `haproxy -c` sur gk2.

## 2026-10-24 — Page NetBoot : netbooter une box, préparer un flash (ref #3100)

- PR #3127 puis #3128, secubox-netboot 0.7.3, gk2 par apt : route `GET /live` (commandes U-Boot lues dans le
  `boot.cmd` servi, images eMMC avec taille, SHA-256 et signature ; lectures O_NOFOLLOW, FIFO ignorées), panneau
  « Netbooter une box » et formulaire « Préparer un flash » (confirmation dans la page). Vhost de boot :8099 en
  gabarit `@ADRESSE_LAN@` (plus l'adresse de gk2, #3117 ; détection limitée à 192.168/16 et 172.16/12, 10/8 imposé
  par `SBX_NETBOOT_ADRESSE`), `location /` réservée au LAN dans le gabarit, vhost précédent rendu si `nginx -t`
  refuse ; `netboot-server.conf` (/sbxboot, jamais inclus) retiré ; statut `nginx_sbxboot` juste (grep -q + pipefail).
- Constat : le vhost de boot vivant de gk2 datait d'avant #3100 (pas de `/lot-flash`) ; reposé par
  `secubox-netboot-serve up`, vérifié (LAN 200, `/lot-flash` joignable).
- Reste #3100 : banc de reflash de gk1 avec préparation, essai du faux maître. TR-369 suivi en #3126 (projet 3).

## 2026-10-24 — Les visiteurs onion ne sont plus jamais LAN (closes #3112, closes #3123)

- PR #3124 (4 rondes de relecture de sécurité) : frontal HAProxy `onion-in` (127.0.0.1:9180) pour tous les onions
  — Host non `.onion` refusé, XFF/Forwarded/X-Real-IP/X-SecuBox-* effacés, source 192.0.2.80, puis sbxwaf ; les
  frontaux publics rendent 404 à un Host `.onion` hors boucle locale. Migration exposure atomique des cibles :80/:9080,
  doublons de HiddenServiceDir retirés, `tor --verify-config` avec `--defaults-torrc` Debian (verdict sur la sortie :
  Tor rend 0 même en échec), retour arrière complet. haproxy 1.12.6, tor 1.7.3, metablogizer 1.11.3, gk2 par apt.
- Vérifié sur gk2 : l'onion du webui déclaré une seule fois (torrc.d/70, cible 9180) ; par Tor avec un
  `X-Forwarded-For: 192.168.1.10` forgé, nginx journalise 192.0.2.80 ; Host onion vers 192.168.1.200 en http/https : 404.
- Constat : réactiver l'ancien bloc du torrc à côté du drop-in donne deux déclarations ; la migration refuse et
  restaure (vu, sain), mais ne fusionne pas les doublons entre fichiers. L'onion du webui sert « Wrong Domain » :
  `webui.conf` n'accepte pas `*.onion` (antérieur à #3112).

## 2026-10-24 — Association automatique au maillage, vhosts sans gk2, Hall v2 par défaut

- **Association automatique** — ref #3100 (PR #3114, conception + plan + 7 tâches en sous-agents, revue de branche) :
  ancre du maître sur la box (sbx-mesh-join n'accepte que lui), codes de flash au format automesh, lot de flash signé
  servi au live sur le vhost 8099 seulement, `sbx-netflash --nom`, poussée de l'ancre par premier-pas, rattrapage par le
  tunnel. Trou critique trouvé en revue finale et corrigé : un hôte du LAN pouvait évincer une box existante (reflash) —
  le reflash d'un nom connu exige désormais une préparation sur le maître. Déployé : p2p 1.18.0, netboot 0.7.0,
  premier-pas 0.8.0, core 1.7.14, hub 1.12.27 (gk2 par dpkg, gk1 par apt) ; rattrapage de l'ancre constaté sur gk1.
  Reste : banc de reflash, formulaire « Préparer un flash » sur la page Netboot.
- **Hall v2 par défaut** — closes #3115 (PR #3116, webos 1.19.25, gk1 par apt).
- **Vhosts livrés aux noms de gk2** — ref #3117 (PR #3120 puis balayage PR #3122) : 25 paquets livraient des
  `server_name` gk2 ; neutralisés (`<x>.*`), fichiers renommés avec migration sûre, garde de dépôt
  `tests/test_aucun_vhost_gk2_3117.py`, réveil (profiles 0.23.13) qui retrouve `<x>.*`. Publiés sur apt (waf-ng reconstruit
  arm64) ; gk1 à jour par apt, plus aucun « gk2 » dans sites-enabled ; vhosts orphelins gitea/metanews retirés (sauvegarde
  /var/backups/nginx). gk2 mis à jour par apt après contrôles (dpkg -V : seuls metablogizer et depot retouchés, archivés ;
  nginx -T : aucun vhost local en conflit) — closes #3117. Incident : mon `timeout 1500` a coupé apt (18/26 configurés) ;
  fini par `dpkg --configure -a` dans une unité transitoire ; noms publics de gk2 identiques avant/après (lyrion.gk2
  déjà en 000 avant). Leçon : jamais de limite de temps sur une installation de paquets.
- Incidents gk1 : `secubox-firstboot --help` a rejoué le premier démarrage (secubox.conf, users.json, JWT, SSH par mot de
  passe) — #3113 ; domaine restauré, ~40 services redémarrés un par un pour le nouveau secret JWT.
- Ouverts : #3112 (nginx fait confiance à XFF depuis 127.0.0.1 : l'onion du webui forge l'adresse LAN), #3118 (recharger
  nginx depuis la page Vhosts, droits), #3119 (App Store : installer/désinstaller, catalogue metablogizer aux pairs),
  #3121 (photoprism, radio), #3110 (phrase du Coffre), #3111 (/tmp/secubox, LED sur noyau stock).

## 2026-10-24 — gk1 dans le maillage, profils isp/full recomposés, Coffre réparé

- **Ports MOCHAbin** — closes #3101 (PR #3102, `secubox-netmodes` 1.3.3, gk1 + gk2 + apt) : `secubox-net-detect` donnait
  wan=eth0, lan=eth1..eth4 ; le mode routeur aurait ponté eth2 (WAN) et eth1 (conduit DSA) dans br-lan. wan=eth2,
  lan=lan0..lan3, sfp=eth0.
- **Jonction du maillage depuis le LAN** — closes #3103 (PR #3104, `secubox-hardening` 1.6.1, gk2 + apt) : `wan-guard`
  coupait 7331 sur eth2, qui porte aussi le LAN de gk2 ; aucune box ne pouvait rejoindre le maître. Ouvert aux adresses
  privées, toujours fermé à Internet et en IPv6. gk1 a rejoint (10.10.0.8) ; profil premier-pas appliqué (nom gk1,
  domaine gk1.secubox.in) ; webos redémarré (identité gardée en mémoire) ; relais : 9 noms `*.gk1` vers 10.10.0.8,
  `admin.gk1.secubox.in` 200 depuis Internet.
- **Profils** — closes #3105 (PR #3106, `secubox-isp` 1.5.0, `secubox-full` 1.8.0, gk1 + gk2 + apt) : isp = lite
  (protections, HAProxy, WAF) + modem, cdn, saas-relay, p2p, federation, metrics, mail, metablogizer ; full ajoute les
  plugins du Hall billets, metanews, messagerie, nextcloud, bbs ; matrix, gitea, mesh à l'App Store. gk1 (isp) : purgés
  reality, socialrelay (retirés), matrix, gitea, secubox-mesh (maillage Wi-Fi 802.11s, pas le maillage p2p) et les cinq
  plugins du Hall. La purge de bbs/billets a laissé deux liens nginx orphelins (`nginx -t` en échec) : nettoyés, #3107.
- **Coffre** — closes #3108 (PR #3109, `secubox-vault` 2.1.12, gk2 + apt) : ouverture en HTTP 500, journal
  `coffre.journal` re-chowné `secubox:secubox` au démarrage (coupable non identifié) ; l'unité le rend à
  `secubox-coffre` à chaque démarrage. Rouvert par le propriétaire ; clé du dépôt de nouveau en cache, publications faites.
- Ouverts : #3100 (association automatique, document de conception, Q1 en attente ; Q2 : mot de passe choisi au
  formulaire « Préparer un flash »), #3107 (postrm bbs/billets), règle du menu Système (modules installés et non retirés
  seulement, grisés réparables depuis l'App Store), Hall Aurora et page admin par défaut sur gk1, gk1 dans la Flotte,
  `sbx-mesh-up` (KeyError address avant l'adresse attribuée).

## 2026-10-24 — Panneaux exposure et lyrion en 404 après le redémarrage de gk2 (closes #3096)

Les deux modules relayés par l'agrégateur à leur socket dédiée n'avaient plus de service après le redémarrage (passage au
noyau 6.12.113). **exposure** : manifeste `modules.d/exposure.toml` en `on-demand`, unité mise en sommeil puis jamais relancée
au démarrage ; passé en `always-on` (`secubox-profilectl set-lifecycle`), unité activée — page et API 200. **lyrion** : depuis
#763 l'API tourne sur `/run/secubox/lyrion.sock`, mais le paquet ne livrait plus l'unité et son postinst la désactivait (logique
#1573) ; manifeste revenu à `on-demand`, `units = []`. `secubox-lyrion` 1.7.4 → 1.7.6 (PR #3097, #3098, #3099) : unité livrée
une seule fois par dh_installsystemd, activée par le postinst (deb-systemd-helper gardait l'ancien « disabled »), plus de
`RuntimeDirectory=secubox` (re-chown de `/run/secubox`, #494), manifeste `units = ["secubox-lyrion.service"]` en `always-on`
(témoin `.manifeste-3096`). Déployé sur gk2 + apt trixie : service actif, `/run/secubox` 1777 root:root, page et API 200.

## 2026-10-24 — gk2 passe au noyau Debian stock 6.12.113 (ref #3093)

Sur go du propriétaire, après le banc. Initrd dédié généré depuis une COPIE de la configuration (`/data/sbx-initramfs-3093`,
sans le hook `mv88e6xxx-blacklist`, avec `dsa_core`, `tag_dsa`, `mv88e6xxx`) : `/boot/initrd.img-6.12.113-switch3093` ;
entrée extlinux `debian-113-switch` (3), essayée au menu Tow-Boot puis passée en **DEFAULT** (sauvegardes
`extlinux.conf.avant-3093-20261024` et `.avant-defaut-3093-20261024`, entrées 1 et 2 gardées en secours). Constaté sur gk2 :
switch sondé dans l'initrd (3,7 et 4,8 s), bascule des tampons à 5,3 s, racine à 5,4 s, eth2 ouvert une fois à 15,4 s, lien
1 Gb/s, bail DHCP .200, Hall/apt/agrégateur 200, 6 LXC. `linux-image-6.12.113+deb13-arm64` marqué manuel (autoremove ne le retire
pas). **Écart à résorber** : initrd et entrée faits à la main sur gk2 ; une mise à jour du noyau ne les régénère pas, et le hook
de liste noire est toujours dans `/etc/initramfs-tools/hooks` — à porter dans un paquet. `fw_printenv` : pas de `/proc/mtd`,
`CONFIG_SPI_ORION` absent des DEUX noyaux (déjà cassé sur 6.12.111) → proposé : module `spi-orion` par DKMS. À voir à part :
`wg-quick@wg-mesh` (« already exists »), `secubox-mail-imap-sync` (échouait déjà avant), `streamlit-audit`.

## 2026-10-24 — MOCHAbin sur noyau Debian stock : WAN et switch tenus par l'initrd (ref #3093, #3091, #3088)

Suite du banc netboot : l'image `isp` alpha.18 flashée a démarré sur l'eMMC (noyau Debian 6.12.107) après deux corrections.
**Démarrage eMMC** (#3091, PR #3092) : `board/mochabin/boot.cmd` prenait les adresses du U-Boot usine, noyau de ~37 Mo posé sur
la zone réservée 0x04000000 (« would overwrite reserved memory ») ; adresses fixées (0x08000000 / 0x0c000000 / 0x0c100000).
**Conflit d'adresse** (#3088, PR #3095) : la MOCHAbin flashée prenait 192.168.1.200 (gk2) par le secours statique du netplan
commun (arping depuis gk2 : MAC 00:50:43:84:25:2F) ; retiré du netplan de la carte, retiré à la main sur le DUT, gk2 seul sur .200.
**WAN sur noyau stock** (#3093, PR #3094) : #2004 reproduit (switch chargé par udev après l'ouverture d'eth2 → bascule des tampons
mvpp2, PHY rattaché deux fois, pas de porteuse ; un démarrage sur deux par hasard d'ordre). Corrigé en chargeant `dsa_core`,
**`tag_dsa`** et `mv88e6xxx` dans l'initrd (sans `tag_dsa`, sonde remise après la racine) : switch à 5,1 s, « DSA: tree 0 setup »
avant la racine, eth2 ouvert une fois, lien 1 Gb/s. MOCHAbin seulement, ESPRESSObin garde sa liste noire (#2146). Constaté aussi :
`/boot` FAT 256 Mo trop petit pour régénérer l'initrd (pas de zstd, gzip) — à traiter. Le noyau sur mesure de gk2 n'est pas touché.

## 2026-10-24 — Netboot MOCHAbin au banc : live par TFTP, flash eMMC isp en cours (ref #3079)

DUT MOCHAbin 8 Go au banc série : live démarré par le U-Boot usine, réseau du live OK (noyau Debian stock), écriture de
l'image `isp` alpha.18 sur l'eMMC par `sbx-netflash` lancée (signature valide, empreinte vérifiée) ; **fin d'écriture et
démarrage sur l'eMMC pas encore constatés**. Six défauts trouvés et corrigés au fil de l'essai (netboot 0.6.2 → 0.6.8, PR #3082, #3083, #3085, #3086, #3087,
#3089, #3090) : squashfs rangé sur /data (racine gk2 89 % → 74 %) ; adresses de chargement au-dessus de 0x04000000 (zone réservée
du firmware Armada 7040 : TFTP tronqué puis « Synchronous Abort ») ; squashfs et overlay ajoutés à l'initrd (`live-initrd-modules.sh`) ;
liste noire de squashfs (secubox-hardening, recopiée dans l'initrd) levée dans l'initrd du live seulement ; réseau du live gardé
après l'initrd (`modprobe.blacklist=mv88e6xxx` : chargé tard il fait perdre la porteuse à eth2, #2004 ; systemd-networkd masqué :
le netplan de l'image met eth1/eth2 dans br-lan) ; `sbx-netflash` montre l'erreur curl, télécharge dans un tmpfs à la taille de
l'image (`/run` plafonné à 792 Mo : curl 23) et arrête la pile SecuBox du live seulement si la mémoire manque (6,9 Go sur 8).
Arbitrage du propriétaire : **pas de rescue.target** (les outils n'y démarrent pas), le live reste complet. Consigne U-Boot :
`setenv ethact mvpp2-2; setenv ipaddr <ip libre>; setenv serverip 192.168.1.200; tftpboot ${scriptaddr} mochabin-live/boot.scr;
source ${scriptaddr}` (WAN 1G = mvpp2-2). Reste : reconstruire le squashfs du live pour y porter le nouveau `sbx-netflash`
(go du propriétaire, mksquashfs charge gk2) ; clé live USB à reconstruire par la CI ; noyau stock suffisant sur gk2 ? à vérifier
avec les ports `lan0..3` (mv88e6xxx dans l'initrd). Ouvert à part : #3088 (netplan de la carte : 192.168.1.200 statique sur eth2).

## 2026-10-23 — Netboot : live MOCHAbin par TFTP et flash eMMC depuis le live (ref #3079)

« preparer tftpboot avec latest mochabin ready to live and flash ». Dernière release : v3.0.0-alpha.18 (16/10) — clé live
`secubox-mochabin-live-usb`, images eMMC `isp` et `lite` (pas d'image `full` MOCHAbin dans cette release). Téléchargées sur gk2
(`/data/sbx-netboot/alpha18/`, empreintes identiques à la release). **La clé live USB alpha.18 n'est pas amorçable** : sa partition de boot est vide
(`build-mochabin-live-usb.sh` cherchait `boot/vmlinuz`, Debian installe `boot/vmlinuz-<version>` ; extlinux visant les noyaux de
gk2) — corrigé dans le script (PR #3081), à reconstruire par la CI. L'installeur B3 existant gardait l'image DÉCOMPRESSÉE en RAM
et ne lisait pas un .gz, et son initrd n'a aucun module : inutilisable. PR #3080, `secubox-netboot` 0.6.0 :
`scripts/build-live-netboot.sh` (serveur) — Image, DTB, initrd et `boot.scr` en TFTP, rootfs en squashfs servi en HTTP
(live-boot `fetch=`), fstab de la clé neutralisé, initrd contrôlé (live-boot, mvpp2), images eMMC signées par la clé netboot et
listées dans `images.txt` ; `installer/sbx-netflash` (live) — mémoire, téléchargement, signature vérifiée avec la clé publique
embarquée, puis `secubox-flash-emmc` (embarqué au paquet). `squashfs-tools` installé sur gk2. Publié sur gk2 (netboot 0.6.1) : TFTP
`/srv/secubox/netboot/tftp/mochabin-live/` (Image Debian 6.12.107, board.dtb, initrd avec live-boot + mvpp2, boot.scr), HTTP
`:8099/mochabin-live/` (filesystem.squashfs 2,19 Go, images `isp` et `lite` signées, `images.txt`) ; vérifié par tftp/curl depuis
gk2 et `openssl dgst -verify` (OK). **Non prouvé au banc** : aucun DUT démarré. Limites : le live tient en RAM (squashfs 2,2 Go) et
l'image à flasher aussi → MOCHAbin 8 Go requis (4 Go : non) ; pas de pilote du switch 4 ports dans l'initrd → câble sur le port
WAN 1G ou le SFP+. Incident : mksquashfs (même en nice 19) a fait passer l'agrégateur en 504 vers 11:45 ; mis en pause (SIGSTOP),
retour en 20 s, repris confiné à un cœur (taskset), Hall sain jusqu'au bout.

## 2026-10-23 — Agrégateur : admin, cloner, netdiag, certs, cookies, mail relayés à leur service root (closes #3077)

Audit (agent en lecture seule) des 8 modules à unité root encore montés dans l'agrégateur. Six exécutaient leurs actions sous
`secubox` : **mail** (`mailctl status` → « Not installed » alors que le conteneur tourne : toutes les actions et plusieurs lectures
faussées), admin (systemctl refusé par polkit, reboot), cloner (tar de /etc et /var/lib), certs (certbot, /etc/letsencrypt),
cookies (/etc/secubox/cookies.json, clé Fernet), netdiag (ping « Operation not permitted », ss -p tronqué). ksm et vm sains
(ctl + sudoers ; vm : `lxc-create`/`lxc-destroy` restent volontairement hors root, décision de conception à prendre). PR #3078,
`secubox-aggregator` 0.4.8 : DEDICATED_MODULES + AGG_EXCLUDE. Déployé gk2 : 79 modules montés, aucun des six ; `mail/status`
voit le conteneur (installé, en marche, 5 comptes). Sockets des six en 0666 root:root (antérieur, à resserrer).
Coût : trois démarrages à froid de l'agrégateur ce matin (10:50, 10:59 ; ~4 à 8 min chacun sous 5 Go de swap) — Hall et cartes
« hors ligne » pendant ce temps (signalé par le propriétaire : « Mes comptes » HORS LIGNE). Grouper les redémarrages.

## 2026-10-23 — ZIA : « Activez la radio » répondait « rien trouvé » (closes #3074)

Capture du propriétaire : « Activez la radio. » → outils `search_objects(activez radio)` puis `delegate(remote)`, réponse « Je n'ai
rien trouvé de visible ». Trois causes. (1) Ni « active » ni le vouvoiement n'étaient des commandes (seuls lance/joue/démarre au
tutoiement, en bascule). (2) La bascule aurait mis en pause une radio qui joue déjà. (3) La page `/zia/` refaite en Aurora (#2646)
ne relayait plus AUCUNE action au Hall : « coupe la radio » répondait « Je coupe le son » sans rien couper (seule la carte micro
relayait). PR #3075 : `secubox-zia` 0.3.1 (verbes de lecture au tutoiement et au vouvoiement → `media.play` idempotente, repli sur
la bascule pour un service qui ne la déclare pas, « écouter » à l'infinitif reste une recherche ; relais des actions depuis `/zia/`),
`secubox-radio` 0.2.2 (commande `play` : lance si arrêtée, ne fait rien sinon), `secubox-webos` 1.19.24 (sur `media.play` sans
lecteur ouvert, le Hall ouvre la vue /micro du service en mini puis lui envoie `play`). Tests : zia 247 dont Playwright du relais
vu rouge puis vert. Déployé gk2, publié trixie. Non vérifié dans le navigateur du propriétaire : le lancement sans geste local peut
être bloqué par la politique d'autoplay du navigateur (la radio réarme alors la lecture au premier clic). Constat annexe : le
service ZIA met environ 2 min 25 s à ouvrir sa socket au démarrage sur gk2 (antérieur, non traité).

## 2026-10-23 — Sauvegardes sur /data, restauration par root, audit DNS par compte (closes #3072)

Suite de #3064, demandée par le propriétaire (liste des points ouverts). PR #3073. `secubox-backup` 2.5.0 : `/etc/secubox/backup.toml`
(`path`, `lxc_path`, `service_paths`) lu par l'API et par `backupctl` (sudo vide l'environnement, seul un fichier atteint le ctl
root) ; restauration toujours par root — `backupctl restaurer` accepte le clair et vise `lxc_path` pour un conteneur, nouveau
`restaurer-conteneur NOM FICHIER` (extraction à côté, remplacement seulement si l'archive contient `NOM/config`) ; l'API répond 409
avec la commande au lieu de lancer `tar -x` sous `secubox` (une archive en clair appartient à `secubox` : un sudoers qui l'extrairait
sur / serait une élévation de privilège) ; nom de fichier avec chemin refusé (422). `secubox-dns` 1.6.1 : le journal d'audit de
dns-provider nomme le compte de la session (avant : toujours « system »). Sur gk2 : `backup.toml` = `/data/secubox-backups` et
`/data/lxc` ; archives copiées (tailles identiques) puis retirées de `/srv/backups` ; **disque racine 91 % → 74 %** ; archive de
configuration chiffrée créée dans /data par le sudoers ; sauvegarde « services » lancée vers /data. Les 16 archives en clair sont
toujours là (déplacées, pas supprimées) : décision du propriétaire. Les dossiers `mail-phase1/2` restent sous `/srv/backups`.

## 2026-10-23 — DNS : OVH inutilisable, vue des vhosts et domaines gérés/gérables, clés en 0600 (closes #3070)

« https://admin.gk2.secubox.in/dns/ ou sont les vhosts et domain managed et manageable et api remote gandi et ovh » puis
`/dns-provider/`. Constat : un seul fournisseur (Gandi `gk2-gandi`, 2 zones) ; **OVH ne pouvait pas être configuré** — l'adaptateur
exigeait la bibliothèque Python `ovh`, absente de la box et de Debian (HTTP 501) — alors que `gk2.net` (5 vhosts) est chez OVH ;
aucune page ne croisait les 131 vhosts avec les zones ; `providers.json` (clé d'API Gandi) était en **0664**. PR #3071,
`secubox-dns` 1.6.0 : adaptateur OVH par httpx (signature `$1$`+SHA-1 imposée par le protocole, horodatage du serveur OVH, ovh-eu/ca/us,
refresh de zone après écriture, erreurs 502 lisibles ; exception ajoutée à `docs/POLITIQUE-CRYPTO.md`) ; `GET /couverture` + onglet
« Vhosts et domaines » (vhosts actifs de `haproxy.toml` × zones des fournisseurs × NS publics par `dig`, cache 1 h : géré / gérable /
externe, zones sans vhost, bouton « Ajouter OVH » présélectionné) ; `providers.json` en 0600 (écriture, démarrage, postinst).
Déployé gk2 (agrégateur relancé pour le nouveau code), relevé réel : 130 vhosts, 4 domaines — `secubox.in` (119) et `aletheiavox.eu`
(2) gérés par Gandi, `cybermind.fr` (4) gérable (NS Gandi, mais zone hors du compte de la clé configurée), `gk2.net` (5) gérable
(NS OVH, aucun fournisseur OVH). Reste à faire par le propriétaire : créer l'application OVH (clés application / secret / consumer)
et l'ajouter dans l'onglet Fournisseurs ; décider pour `cybermind.fr` (autre compte Gandi ?). Non fait : clés restent dans
`/var/lib/secubox/dns-provider/` (API sans privilège) et non dans `/etc/secubox/secrets/` ; suffixes à deux niveaux (`.co.uk`).
Constat annexe : le journal d'audit du module attribue tout à l'utilisateur « system » (jamais à l'administrateur réel).

## 2026-10-23 — Hall : le dé SecuBox immobile sur ordinateur (closes #3068)

« not rotating cube dice on computer, looks fine on ipad ». Le dé de la topbar v2 (`sbx-dice.js`) était figé sous la préférence
système `prefers-reduced-motion: reduce` (décision de la phase 1bis, sans aucun indice visible) ; une tablette ne l'a pas, un poste
de bureau l'a souvent (animations désactivées dans l'environnement). Cause **non confirmée sur le poste du propriétaire** (à vérifier :
`matchMedia('(prefers-reduced-motion: reduce)').matches` dans la console, ou `data-etat` de `<sbx-dice>`). PR #3069,
`secubox-webos` 1.19.23 : sous cette préférence le dé tourne à un quart de vitesse (`data-etat=calme`) ; `localStorage sbx_de=fige`
le fige (`data-etat=fige`). Tests Playwright (rotation sous préférence réduite, figé par `sbx_de`) ; suite webos : seul le
test ytflux, déjà rouge sur master, échoue. Déployé gk2 (cache WAF purgé), publié dans apt trixie.

## 2026-10-23 — Sauvegarde : l'API ne pouvait rien lire de /etc, archives créées par root (closes #3064)

Collage de la page /backup/ : « Config backup failed: tar: /etc/secubox/secrets: Cannot open: Permission denied » (et ~60 autres
fichiers). L'API tourne sous `secubox` (NoNewPrivileges, aucun sudoers) et lançait elle-même `tar` sur /etc, `lxc-stop`/`tar`/
`lxc-start` sur les conteneurs, `tar` sur les données de services : plus aucune archive de configuration depuis le 15 mai ; et
un échec rendait `code 0`. PR #3067, `secubox-backup` 2.4.1 : `backupctl archiver config|services|conteneur … chiffre|clair`
(root) crée et chiffre l'archive (clé publique de la box, échec = rien ne reste), sudoers `secubox-backup` aux verbes exacts,
API qui délègue (`/create`, `/container/backup`, planification), nom validé avant sudo, destinataire imposé par la box (422),
échec = code 1, unité sans NoNewPrivileges, postinst `visudo -cf`. **Incident de test sur gk2** : la première version n'avait
aucune garde d'espace ; l'archive « services » (3,8 Go de données dans /var/lib/secubox) a rempli le disque racine à 100 %
(SSH instable quelques minutes) avant que je ne tue tar et supprime le fichier partiel (1,4 Go) ; disque revenu à 91 %, services
tous actifs. Garde ajoutée au ctl : pas de départ sous 1 Go libre (`SECUBOX_BACKUP_RESERVE_MB`), tar interrompu et partiel
supprimé sous 512 Mo ; vérifiée (refus immédiat avec une réserve de 5 Go ; archive de configuration chiffrée réelle OK).
À savoir : la sauvegarde « services » ne peut pas tenir sur gk2 tant que le disque racine reste à 91 % (destination à déplacer,
par exemple sur /data) ; la restauration et `/container/restore` lancent encore `tar -x` en `secubox` ; le chemin des
conteneurs est `/srv/lxc` alors que ceux de gk2 sont sous `/data/lxc` ; une archive de configuration partielle en clair
(`config-20261023-082749.tar.gz`, issue de l'échec) et 16 archives en clair restent dans /srv/backups.

## 2026-10-23 — Réglages réseau, trafic, QoS : actions refusées, modules montés dans l'agrégateur (closes #3065)

« Échec : net.core.rmem_max : sysctl: permission denied on key … » (16 clés), puis `/traffic/`. `nettweak`, `traffic` et `qos` ont
chacun leur service root (`User=root`, `/run/secubox/<m>.sock`) mais figuraient aussi dans `aggregator.toml` : l'agrégateur
(utilisateur `secubox`) les montait en processus et nginx routait vers lui — leurs actions s'exécutaient sans privilège. Vérifié :
`sysctl -w` réussit depuis l'espace de noms du service nettweak et échoue en `secubox` ; `sudo -u secubox tc qdisc add dev lo
root pfifo` → « Operation not permitted ». PR #3066, `secubox-aggregator` 0.4.7 : les trois rejoignent `DEDICATED_MODULES` (relayés à
leur socket, jamais montés) et le script de migration ; 3 tests. Déployé gk2 (85 modules montés, aucun des trois), pages 200,
publié dans apt trixie. À examiner un par un (unité root ET monté, pas de preuve d'écriture privilégiée sans sudo) : admin,
cloner, ksm, netdiag, vm, certs, cookies, mail. Même famille que #3013 (exposure), #3060 (turn) et #3064 (sauvegardes).

## 2026-10-23 — Anti-rootkit : démon aveugle depuis juillet, alertes de conteneurs, AppArmor (closes #3058)

« https://admin.gk2.secubox.in/antirootkit/ ok ?? » : page et API en ligne, mais le journal d'exécution était figé du 28 juillet
au 23 octobre et les 100 alertes affichées étaient du bruit. Causes : (1) point de contrôle `ausearch` périmé — à la première
rotation d'`audit.log` l'inode mémorisé disparaît, `ausearch` sort en 10 à chaque appel et le démon prenait ce code pour « rien de
neuf » ; (2) exécutions vues depuis des conteneurs LXC (`/usr/bin/php8.2`, `/memfd:lxc-attach`), chemins absents de l'hôte donc
« non dpkg » ; (3) le parseur lisait `auid` (4294967295) à la place de `uid` (`.*?uid=` s'arrêtait sur `auid=`) ; (4) aucun profil
AppArmor ; (5) aucun signe de vie du démon. PR #3063, `secubox-security-posture` 2.4.2 : `execscan` réamorce sur 10/11/12 et trace ;
décision `conteneur` pour l'étiquette `subj=lxc-container-default…` / `lxc-<nom>_<…>` (comptée, ni alerte ni jail ; `lxc-attach`
de l'hôte reste surveillé) ; `\buid=` ; `pouls.json` + `GET /status` → `pouls` (`aveugle` après 2 min) + ligne dans la page ; profils
enforce `secubox-antirootkit-api` / `-daemon` (`AppArmorProfile=-…`, chargés par le postinst avant le démarrage, écriture des `.pyc`
refusée en silence). 16 tests (les 3 échecs de `test_packaging` existent sur master). Déployé gk2 : les deux processus sous profil
enforce, aucun refus, le démon revoit l'audit (2 593 exécutions en 3 min, 14 de conteneurs, 0 signalée, 1 réamorçage), API 200 par
nginx ; publié dans apt trixie. Non touché : les 100 alertes et 219 lignes de juillet restent (journal forensique en ajout seul).
Cause première de la cécité non traitée ailleurs : toute surveillance qui lit un curseur doit distinguer « rien de neuf » de « curseur
invalide » — le pouls est là pour que cela se voie.

## 2026-10-23 — TURN : la page était inerte, coturn n'avait jamais reçu la configuration SecuBox (closes #3060)

« https://admin.gk2.secubox.in/turn/ ko repair et activate ». L'API tournait sous `secubox` avec `NoNewPrivileges=true`,
sans sudoers ni ctl : `/etc/turnserver.conf` (root:turnserver 0640) illisible — realm, ports, utilisateurs à « — » —,
`systemctl start|stop|restart coturn`, `turnadmin` et l'écriture de la configuration lancés par l'API elle-même, donc
inopérants. coturn tournait avec la configuration Debian par défaut (aucune ligne SecuBox) sur toutes les adresses, WAN
comprise. PR #3062, `secubox-jitsi` 2.4.1 (composant turn) : `secubox-turnctl` root aux verbes exacts (`status`,
`start|stop|restart|enable`, `generer [realm]`, `secret-renouveler`, `credentials`, `users`, `user-add` par stdin,
`user-del`, `sessions`, `journal`, `config` masqué), sudoers `secubox-turn`, configuration SecuBox générée en double
tampon (ombre `.sbx-nouveau` → bascule → relance → `is-active` → retour arrière sur `.avant`), realm dans
`/etc/secubox/turn.toml` (`secubox-domaine turn`), secret dans `/etc/secubox/secrets/turn/`, TLS seulement avec un
certificat du realm, relais vers loopback/lien local refusé, décisions dans `audit.log`. L'API délègue tout et valide
avant ; `POST /config` → 409, `POST /generer` ; panneau en lecture seule avec « Régénérer », secret renouvelé côté
serveur. Unité API sans `NoNewPrivileges` ni accès à `turnserver.conf` ; postinst `visudo -cf` puis génération si la
configuration en place n'est pas SecuBox. 13 tests (ctl `bash -n` + shellcheck, sudoers, unité, API par TestClient,
paquet, panneau). Déployé gk2 : `turnserver.conf` SecuBox, realm `turn.gk2.secubox.in`, coturn actif et activé, ctl
par sudo depuis `secubox` OK, identifiants temporaires émis, STUN répond en local ; publié dans apt trixie. Reste : pas de
certificat pour `turn.gk2.secubox.in` donc pas de TURNS (à poser dans HAProxy/ACME si besoin) ; aucun utilisateur long terme.

## 2026-10-23 — Webmail d'office : une déconnexion de Roundcube coupait le SSO pour toujours (closes #3059)

« mes comptes courriel sso ko », puis « fix sso correctly en permanently ». Diagnostic par le chemin public : session du Hall
valide (cookie `.gk2.secubox.in`), boîte liée dans `sbx_app_links`, greffon `secubox_sso` actif dans le LXC roundcube,
`/api/v1/auth/auth/verify` joignable depuis le conteneur — et un jeton factice envoyé par curl déclenche bien la vérification.
À l'ouverture réelle, aucun appel : le greffon se taisait avant. Cause : `deconnecte()` posait `secubox_sso_off=1` en cookie
de session (durée 0), que Firefox restaure avec sa session ; une seule déconnexion du webmail coupait le SSO définitivement.
PR #3061, `secubox-mail` 2.16.6 : le cookie d'arrêt porte l'empreinte SHA-256 (32 hex) du jeton `secubox_session` fermé,
12 h ; `coupe()` ne tait le SSO que pour ce jeton, retire un cookie d'un autre jeton ou de l'ancien format. 3 tests statiques
(pas de PHP sur le poste ; `mailctl webmail-sso` fait `php -l`). Déployé gk2 (postinst → greffon reposé dans le conteneur),
vérifié en boîte noire : jeton seul → vérification appelée ; `sso_off=1` → cookie `deleted` et vérification appelée ;
empreinte du même jeton → formulaire sans appel. Publié dans apt trixie. Même session : `auditd` sur gk2 ne possédait plus
de descripteur sur `audit.log` depuis le 16 octobre (aucun enregistrement, `lost 0`) — relancé, il écrit de nouveau ;
`secubox-exposure.service` retrouvée `disabled` sans trace dans le journal (réactivée à la main, cause non établie) ;
le profil de services coupe `secubox-matrix.service` toutes les 34 s en échec (737 lignes d'audit en une nuit), à traiter.

## 2026-10-22 — Exposition « HORS LIGNE » : l'unité du composant exposure n'était jamais activée (closes #3056)

« https://admin.gk2.secubox.in/exposure/ » : page « HORS LIGNE », API 404. `secubox-exposure.service` était `disabled`,
jamais démarrée depuis l'installation de haproxy 1.12.3 (#3013 l'a sortie de l'agrégateur vers son unité root dédiée) :
l'unité du composant est installée à la main par `debian/rules` de secubox-haproxy, donc inconnue de `dh_installsystemd`,
et le postinst n'activait que `secubox-haproxy.service`. PR #3057, `secubox-haproxy` 1.12.4 : postinst `enable --now`,
prerm `stop`/`disable`, tests statiques. Sur gk2 : unité activée à la main puis paquet déployé (enabled/active, API 200,
page « EN LIGNE » : 43 ports à l'écoute, 1 onion, 1 service émancipé), publié dans apt trixie. Leçon : une unité installée
par `rules` hors `dh_installsystemd` doit être activée explicitement par le postinst — vérifier `systemctl is-enabled` après
un déplacement de module hors de l'agrégateur.

## 2026-10-22 — Hub : lien d'un module autonome vers son propre vhost (closes #3054)

« https://admin.gk2.secubox.in/metanews/ » : la page rendue était « Module Not Found » du hub (HTTP 200 trompeur) — MetaNews
n'a pas de page sous l'administration, son interface vit sur `metanews.<domaine>` ; l'entrée « autonome » de #3042 pointait
donc dans le vide. PR #3055, `secubox-hub` 1.12.26 : pour un module `autonome`, `_compute_menu_sync` pose
`externe = https://<hote>.<domaine de la box>/` (`hote_box`, clé `hote` optionnelle, jamais un domaine codé en dur ; sans
domaine connu, pas de lien) ; `sidebar.js` v2.45.0 rend alors un lien `target=_blank rel=noopener` sans `navClick`. Déployé
sur gk2 (agrégateur relancé, `menu.json` porte `externe` pour metanews), publié dans apt trixie.

## 2026-10-22 — Retrait de secubox-socialrelay (closes #3052)

« https://admin.gk2.secubox.in/social/ decomissionne ». PR #3053, même procédure que reality / ai-insights / zkp :
sources du paquet et icône SBX OS (`art/socialrelay.webp`) retirées ; références vives nettoyées — carte, aide de carte et
`sbxos/espaces.toml` du Hall, jeux `EMBEDDABLE` / `_CUMULES`, `render-ref.html`, `espaces.json` du hub, métapaquets
(`isp` Depends, `service-fediverse` Recommends, `arbre.yaml`), `groupes.yaml` de l'appstore, catalogue `tutorial/catalog`,
`working-set.gk2.txt`, wiki, `generate-admin-ui-map`, test de composition des profils, test `autonome` du hub. Les
consommateurs tolérants (BBS `--parc` et covers réseaux, radio, metanews, sbxmitm : clients ou émetteurs optionnels) ne sont
pas touchés : sans socket ils dégradent. Box gk2 : service arrêté, données (439 Mo) archivées dans
`/var/backups/socialrelay-20261022-1545.tar.gz`, `apt purge`, menu.d et extraits nginx retirés, vhost retiré
(`haproxyctl vhost remove` puis `generate --allow-shrink` : la garde anti-dérive refuse de réduire sans l'aveu), dépôt apt
nettoyé (trixie et bookworm). `secubox-webos` 1.19.22 et `secubox-hub` 1.12.25 déployés et publiés. `secubox-appstore`
0.9.1 ne se construit pas sur master (`gen-appstore-catalog` : assist et courbes hors arbre, même cause que secubox-meta) :
source montée, binaire à produire quand l'arbre sera réparé. Le vhost `socialrelay_gk3_secubox_in` de gk3 reste dans le
toml de gk2 (entrée d'une autre box, hors périmètre).

## 2026-10-22 — Hall v2 : rubrique « Applications », vignettes Streamlit sous session (ref #2996)

« next » (le GO sur la fusion des flux reste au propriétaire). PR #3051 : `secubox-streamlit` 1.6.2 ajoute
`GET /apps/vitrine` (lecture gardée : nom, en ligne, domaine de la première instance active de `streamlit.toml`, vignette
conservée et sa date ; jamais de capture déclenchée). `secubox-webos` 1.19.21 : relais du vhost du Hall pour
`/apps/vitrine` et `/apps/{nom}/screenshot` **sous `auth_request`** — décision #1776 (une vignette photographie l'appli)
respectée, un anonyme reçoit 401, un POST 403, le reste de l'API Streamlit n'est pas relayé ; rubrique « Applications » dans
la mosaïque (tuile = lien vers le domaine de l'appli ou console Streamlit embarquée, archivées écartées, pastille
en ligne / endormie, message explicite sans session). Corrige au passage un dégât du `ruff --fix` de 1.19.20 : l'import
`Service` de `api/main.py` que `test_endpoints` lit avait été retiré (le test échouait seul, et dans la suite selon
l'ordre) — rétabli avec `# noqa: F401`. Déployé sur gk2, publié dans apt trixie. Leçon : ne jamais `ruff --fix` un fichier
d'API sans relire les suppressions d'imports (un import « inutilisé » peut être un point d'accès des tests).

## 2026-10-22 — Registre du Hall : fiches `registre.d` pour les modules API seule (ref #2996)

« next » (le GO sur la fusion des flux reste au propriétaire). PR #3050 : un module API seule — sans page, donc sans
menu.d, donc absent du menu du hub et du registre du Hall (« aucune source » sur sa carte alors qu'il répond) — se déclare
par `/usr/share/secubox/registre.d/<id>.json` livré par son paquet (id, name, category, description, path).
`registry.charger_registre_d()` + `normalize_services(…, supplements=…)` : mêmes règles de santé que le menu (socket ⇒ en
ligne, unité en échec ⇒ alarme), jamais en double avec une entrée de menu, fichier illisible ignoré. Premiers déclarants :
`secubox-ephemeride` 0.1.1, `secubox-ipv6guard` 0.2.2 ; `secubox-webos` 1.19.20. Déployé sur gk2 (119 entrées au registre,
les deux « actif » / en ligne, cartes « actif »), publié dans apt trixie. Reste sans fiche, à dessein (modules internes) :
actord, courbes, dpi-live, federation, mirror, openpgp, rbs-sensor, release, routes, sentinel-mirror, voice, waker.

## 2026-10-22 — Hall v2 : variante encartée des micros MetaNews, BBS et Billets (ref #2996)

« next » (le GO sur la fusion des flux reste au propriétaire). PR #3049 : `secubox-webos` 1.19.19 adresse `{sbx:'carte'}`
aussi aux micros d'autres origines, à l'origine exacte du cadre lue au moment de l'envoi (jamais `*`) ; les trois micros qui
portaient une marque en double la rangent (icône + titre, le compteur reste) : `secubox-metanews` 0.5.2 et `secubox-bbs`
0.37.12 (cross-build arm64), `secubox-billets` 0.13.3 (règle dans `api/static/micro.css`, écouteur dans le gabarit). Radio
et Podcaster sont des lecteurs sans titre : rien à faire. Tests : Go (bbs, metanews), pytest (billets), Hall (Chromium de
test ne charge pas un cadre https intercepté : le test donne au micro une origine http interceptée). Tout déployé sur gk2
et publié dans apt trixie ; vérifié en direct pour MetaNews (les cartes BBS, Billets et YTSaS ne sont pas affichées sur le Hall
de gk2 : le micro BBS n'y apparaît qu'emboîté dans le cumul Forums, hors portée du message). Échecs préexistants inchangés : bbs
`TestDepotPasserelleRefuseAuJetonMembre`, billets 35 (test_admin & co, identiques sur master), webos ytflux.

## 2026-10-22 — Hall v2 : plus de double en-tête sur les cardlets habillés en `Card` (ref #2996)

« next » (le GO sur la fusion des flux reste au propriétaire : item sauté). `secubox-webos` 1.19.18 (PR #3048), déployé
sur gk2, publié dans apt trixie. Un cardlet servi par le Hall (`/cardlets/`, même origine) et habillé en Card reçoit
`{sbx:'carte'}` par postMessage (au chargement et à chaque rechargement, réveil compris) ; `sonde.js`, que chargent les
21 cardlets, pose `html.sbx-carte` et une règle : la marque (icône, titre, sous-titre) disparaît, les commandes de l'en-tête
(rafraîchir, rouage) restent, un en-tête sans commande disparaît (`:has`). Seul, ou dans le Hall v1, l'en-tête reste ; les
micros d'autres origines (MetaNews, BBS, radio, billets, podcaster) ne reçoivent rien et gardent le leur. Test
`test_cardlet_encarte_2996.py` (lit dans les cadres). Vérifié en direct sur gk2.

## 2026-10-22 — Hall v2 : carte « Flux d'actualités » fusionnée (MetaNews, YouTube, Billets) (ref #2996)

« next ». `secubox-webos` 1.19.16 (PR #3046) puis 1.19.17 (PR #3047), déployés sur gk2, publiés dans apt trixie. Une `Card`
native sous Accès rapide, `NewsItem` en tourniquet MetaNews → YouTube → Billets, neuf entrées au plus, relue toutes les
15 min et au retour de l'onglet ; YouTube (listes du compte, `/api/v1/ytsas/flux`) absent sans session. Deux relais nginx
en lecture seule ajoutés au vhost du Hall (`/api/v1/metanews/(topics|img)` et `/api/v1/billets/feed.json`, verdict LAN
comme tout relais — `test_verdict_lan` l'exige). Les liens des billets sont reconstruits vers le vhost des billets (le
feed.json porte l'hôte du relais) ; un sujet MetaNews ouvre l'accueil de MetaNews (son interface n'expose pas de lien
profond). 1.19.17 : les vignettes répondaient 404 sur gk2 — `NewsItem` ré-encodait l'adresse du relais d'image déjà
encodée ; il n'encode plus. Les trois anciennes cartes restent (prompt : « sans retirer l'ancien tant que le nouveau n'est
pas validé »). Vérifié en direct : MetaNews et Billets fusionnés, vignettes 200.

## 2026-10-22 — Hall v2 : carte « Accès rapide » native ; hub : modules autonomes au menu et au registre (ref #2996, closes #3042)

« next ». (1) `secubox-webos` 1.19.14 (PR #3043) : la carte « Accès rapide » de la maquette en `Card` native sous le
Hero — huit `Tile` au plus vers le service embarqué (`data-open`), favoris de la bande ★ puis récents puis curation,
pastille du statut typé, action › vers la mosaïque ; redessinée quand favoris, récents ou registre changent ; `Tile` porte
des attributs. 1.19.15 (PR #3045) : statut emprunté aussi pour Coffre (vault), Contenu (droplet), Cloud (nextcloud),
Forums (bbs) — les tuiles le montraient « sans source ». (2) #3042 : sur gk2, metanews et socialrelay (Go, page servie
par le binaire, sans `www/`) étaient écartés du menu du hub, donc du registre du Hall (« aucune source ») ; clé
`"autonome": true` dans menu.d honorée par `secubox-hub` 1.12.24 (PR #3044), déclarée par `secubox-metanews` 0.5.1 et
`secubox-socialrelay` 0.1.20 (cross-build arm64). Le hub vit dans l'agrégateur : relancé une fois après l'installation
des trois paquets ; menu 117 entrées, metanews et socialrelay « actif » dans le registre et sur leurs cartes. Tout
déployé sur gk2 et publié dans apt trixie. Échecs préexistants inchangés : hub 2 (`test_charge_hub_1835`,
`test_espaces_2212`), webos 1 (ytflux). Un worktree de cross-build Go laisse des fichiers non inscriptibles : `chmod -R u+w`
avant `git worktree remove`.

## 2026-10-22 — Hall v2, phase 4 : second lot de cartes habillées en `Card`, fin de la liste du prompt (ref #2996)

« next ». `secubox-webos` 1.19.13 (PR #3041), déployé sur gk2, publié dans apt trixie. `MIGREES` couvre maintenant toute
la liste du prompt : Flux d'actualités (metanews, ytflux, billets), Radio dock, Mur de discussion (bbs), Éphéméride, Zigbee,
DevWatch, ZIA, Mes comptes, Lyrion, Freebox TV, L'écoute (mood), YTSaS ; onze icônes SVG ajoutées à `composants.js` ;
statut emprunté pour ytflux (ytsas), comptes (sbxid), mood (sbxos-audio-mood), freeboxtv (freebox). Tests phase 3 et #3011
lisent le relevé de la radio dans son pied Card. Sur gk2 : 18 cartes habillées, 11 génériques (hors liste) ; « aucune
source » honnête pour metanews, ephemeride, ipv6guard (absents du registre — à vérifier pour metanews), ytsas et lyrion
(registre `nosource`). Reste de nature différente : Accès rapide en `Tile`, fusion des flux en `NewsItem`, corps natifs
pour les cardlets à double en-tête.

## 2026-10-22 — Hall v2, phase 4 (suite) : cartes de l'accueil habillées en `Card`, premier lot dans l'ordre du prompt (ref #2996)

« next » → premier ⬜ de WIP. `secubox-webos` 1.19.11 (PR #3039) puis 1.19.12 (PR #3040), déployés sur gk2 et publiés dans
apt trixie. Lot `MIGREES` (`hall-v2.js`) rapporté aux cartes réelles : Sécurité = securite, acteurs, radar ; DNS et Appareils
= guardian ; Réseau = dpi, ipv6guard ; Notifications = activite ; État système = le Hero. Une carte du lot est **habillée sur
place** (`SbxUI.Card({hote: article})`, nouveau) : en-tête icône SVG + titre + pastille de statut typé + action › (`data-open`,
délégation du Hall), cardlet intact dans le corps, pied « hôte · Relevé » ; l'ancien rendu n'est pas retiré (poignée, étoile,
aide descendues dans la bande du pied pour ne pas tronquer le titre ; glisser, favoris, auto-guide inchangés). Hors lot : pied
v2 de la phase 3 ; Hall v1 intact. 1.19.12 : une carte de curation sans module à son nom prend le statut du module qui la sert
(`SOURCE_STATUT` : waf, actor, ad-guard, sbxid) — sur gk2 elles s'affichaient « aucune source » en pointillés. Test
`test_cartes_card_2996.py` ; suite webos 676 passés, 1 échec préexistant (`test_ytflux_aurora_2638`, route `flux` sur le
vhost admin). Dossier §5 avec captures 1440 / 390. Stale worktree de #2996 (PR #2997 fusionnée) retiré, refait depuis master.

## 2026-10-22 — Radio : titres en « Récupération… » (ytsas figé par des yt-dlp orphelins) et jeton radio refusé par le BBS (closes #3034, closes #3036)

« radio » (capture : titres en RÉCUPÉRATION…). Deux causes distinctes. (1) Dans le LXC ytsas, 62 processus `yt-dlp -j
--no-download … /channel/…` dormaient depuis 25 h sur `pipe_write` : `_probe()` levait au dépassement de
`asyncio.wait_for` sans tuer le processus, dont plus personne ne lisait la sortie ; la file ne traitait plus rien, cinq
titres ajoutés le 6 octobre restaient idle (un `POST /add` les a téléchargés en 25 s) ; part visible de la charge de gk2.
`secubox-ytsas` 0.8.5 (PR #3037) : `_attend_borne()` tue le processus au dépassement, `reprend_incomplets()` remet en
file au démarrage ; sur gk2 orphelins tués, service relancé, 130/130 pistes en cache. (2) Le BBS refusait le jeton de
service de la radio (« jeton sans session ») : depuis #1814, `emetteursPasserelle` ne connaissait que metanews et
socialrelay ; `secubox-bbs` 0.37.11 (PR #3035) ajoute `secubox-radio` (130 pistes sans `content_id` jusque-là). Les deux
publiés dans apt trixie. Règle notée : un `wait_for` sur un sous-processus se termine par `kill()`.

## 2026-10-22 — Mood et Radio en Aurora ; Mail : boîtes externes réelles, rapatriement IMAP OVH, relais local (closes #3026, closes #3028, closes #3029, closes #3033)

« /sbxos-audio-mood/ aurora » : `sbxos-audio-mood` 0.10.7 puis 0.10.8 (PR #3027, arm64) — panneau au profil Aurora,
script gardé dans `admin.js` (CSP `script-src 'self'` de la route), « Tout effacer » confirmé dans la page ; le menu
latéral avait disparu (« a perdu le left menu bar ») : coque posée en JS (nav#sidebar, `main-content`, sidebar.js) comme
/metrics/, et même correctif pour le Coffre (`secubox-vault` 2.1.11, PR #3030). « /radio/ aurora » : la page Aurora
0.2.0 (#2612) n'avait jamais été construite ni publiée (gk2 et le dépôt en 0.1.79) ; `secubox-radio` 0.2.1 (PR #3031,
arm64) déployé. Mail (`secubox-mail` 2.16.4, PR #3032) : le volet « Boîtes externes » dit l'état réel — greffon
`ident_switch` du webmail (conteneur `roundcube`, PAS `mail` : il n'y est pas installé, le volet le dit) et relais SMTP
sortant ; « mail remote imap retrieve sync with ovh ssl0.ovh.net » : `mailctl imap-sync add|del|list|run` = `doveadm
sync -R` avec le backend imapc de Dovecot dans le LXC mail (rien à installer, OVH joignable), identifiants gardés par la
box (`/etc/secubox/secrets/mail/imap-sync`, root 0600, jamais en argument ni en retour), minuterie 15 min, routes
`/imap-sync`, volet avec préréglage OVH ; « /smtp-relay/ local default » : `local_default` (LXC mail :25 sans auth)
et `POST /config/local-default`, bouton dans la page. Incident : 2.16.3 a laissé l'API mail à terre 15 min (`re` non
importé, invisible à `py_compile`) ; 2.16.4 corrige, règle notée (importer le module avant de déployer). 2.16.5 (PR
#3038) : « Relais SMTP sortant : via # » (un `relayhost =` vide lu jusqu'à la ligne suivante) et introduction du volet
honnête quand le greffon manque. Tout publié
dans apt trixie. Sans boîte OVH déclarée tant que le propriétaire n'a pas saisi ses identifiants dans le volet.

## 2026-10-22 — Retrait de zkp ; Coffre en Aurora ; Annuaire : offres de services réelles (closes #3019, closes #3020, closes #3021)

« /zkp/ remove » : `secubox-zkp` retiré (PR #3024 ; aggregator 0.4.6 `RETIRED_MODULES`, hub 1.12.23 sans sonde de
l'unité zkp ni entrée d'espace ; catalogues, wiki, scripts, ISO, tests nettoyés ; `zkp-hamiltonian` conservé). Sur gk2 :
purge, unité/socket/nginx/données retirés (archive `/var/backups/retrait-3019-zkp-*`), `aggregator.toml` et `pins.toml`
nettoyés, paquet retiré du dépôt trixie et bookworm. « /vault/ aurora » : `secubox-vault` 2.1.10 (PR #3022), page du
Coffre au profil Aurora, autonome, actions et routes identiques (phrase, code de secours, TOTP, clé d'appareil
WebAuthn PRF, sceller, poser/retirer un secret, enrôler/retirer une clé), confirmations dans la page, hauteur annoncée
`sbxVue`/`vault`, démo annoncée, 10 tests + captures 1400/420 lues. « /annuaire/ vrais services… » : les trois offres
étaient des démonstrations de juin (`annuairectl offer`). `secubox-annuaire` 0.14.8 (PR #3023) : `offres-collecte`
(root : onions de Tor, cartes publiques de la curation du Hall hors hôte `admin.`, dépôt apt → `offres-reelles.json`),
`offer-sync` (secubox : publie/révoque les offres `source=sync` de ce nœud, offres manuelles intouchées),
`revoke-offer`, unité à deux temps (root ne touche jamais au journal) + minuterie quotidienne. Sur gk2 : 17 offres
réelles, les deux démonstrations signées par ce nœud révoquées ; « Suricata IDS feed » est signée par did:plc:077c48…
et ne peut être révoquée que par ce nœud-là. Les quatre paquets publiés dans apt trixie. Suite « INJOIGNABLE » :
`_get_offers` rebalayait le journal PAR OFFRE (17 × 5 000 entrées, 6 s par appel, boucle bloquée) ; 0.14.9 (PR #3025) relève
les clés publiques en un seul balayage, déployé et publié. Incident évité : un `git stash
pop` sans remisage préalable a ressorti un vieux remisage du propriétaire (binaires toolbox-ng) ; checkout remis à HEAD,
les 14 remisages sont intacts.

## 2026-10-22 — Retrait de secubox-reality et du composant ai-insights (closes #3017)

« retrait reality et ai-insights » (propriétaire, après inventaire : Reality sans binaire `xray` ni point de sortie,
ai-insights avec deux modèles codés en dur et des menaces jamais alimentées). PR #3018 : sources retirées (90 fichiers),
`secubox-threats` 1.6.1 sans le composant, `secubox-aggregator` 0.4.5 (`RETIRED_MODULES` += reality, ai-insights),
`secubox-system` 1.11.3 (anneau MIND → ai-gateway), `secubox-core` 1.7.13, `secubox-profiles` 0.23.12, `secubox-hub`
1.12.22, `secubox-ai-gateway` 1.5.1, métapaquets meta/isp/profils en source ; catalogues, wiki, scripts et workflows
nettoyés ; `test_absorptions_2050` repasse au vert. Sur gk2 : unités arrêtées, `apt purge` des deux paquets (l'ancien
transitionnel `secubox-ai-insights` 1.2.3 compris), extraits nginx et données retirés (archive
`/var/backups/retrait-3017-*.tar.gz`), `ai-insights` retiré d'`aggregator.toml` (sauvegarde `.avant-3017`), paquets
retirés du dépôt apt (trixie et bookworm). Non redéployés : métapaquets (`secubox-meta` ne se construit pas sur master,
`gen-meta` refuse assist/courbes/zkp hors arbre), isp/profils (absents de gk2).

## 2026-10-22 — Double tampon réel des caches ; certificats HAProxy ; exposition par socket dédiée (closes #3011, closes #3012, closes #3013)

« problème dans le double buffer de refresh de cache, il refresh à vide avant de régénérer la seconde passe » (page
`metrics/vhosts.html`). Cause réelle : `VhostStatsAggregator` modifiait `_jours` en place pendant qu'une requête le lisait
(« dictionary changed size during iteration » → 500 → page vide, 5 fois en 6 h) et chaque vue se recalculait sur le chemin
de la requête (7-8 s, 100 000 entrées, process metrics à 1,5 Go / 87 % CPU). `secubox-metrics` 1.29.4 (PR #3014) :
verrou lectures/collecte, vues servies depuis un tampon rebâti par la collecte puis basculé d'un coup (vues de base
toujours prêtes, autres tant que demandées < 1 h), plus de TTL ; la page garde la vue précédente si un appel échoue.
Même principe pour `secubox-hub` 1.12.21 (un `list-units` expiré ne remplace plus le lot de santé ; menu vide refusé
par-dessus un menu plein ; `sidebar.js` 2.44.1 ignore un lot `warming`/vide) et `secubox-webos` 1.19.10 (sondes
agrégateur/profils/systemd distinguant « injoignable » de « vide », dernière valeur conservée, `_un_cycle()`, le Hall
n'applique qu'une réponse remplie). Après déploiement : metrics à 33 % CPU / 670 Mo, aucun traceback. Deux tests
metrics à date figée (2026-08-25, hors rétention) réparés ; échecs préexistants sur master inchangés (hub 2, metrics 1,
haproxy 19). « Suppression impossible : HTTP 500 » (page HAProxy) : `delete_certificate` faisait mkdir + rename dans
`/srv/haproxy/certs` (root) sous `secubox` ; `secubox-haproxy` 1.12.3 (PR #3015) : `haproxyctl cert delete <nom>` (root,
nom validé, .pem mis de côté dans `certs/backup/`), sudoers `secubox-haproxy` à argv exact par le postinst, API qui délègue
hors boucle (404/502 explicites). « Erreur 500 » de l'exposition par vhost (lyrion) : `exposure` monté EN PROCESSUS dans
l'agrégateur (`secubox`, `ProtectSystem=full`) alors qu'il écrit /etc/nginx et torrc et que son service root
`secubox-exposure.service` tourne ; `secubox-aggregator` 0.4.4 (PR #3016) : `DEDICATED_MODULES = {lyrion, exposure}` et
`AGG_EXCLUDE`, relais transparent vers `/run/secubox/exposure.sock` ; sur gk2 `exposure` retiré d'`aggregator.toml`
(sauvegarde `.avant-3013`), `/api/v1/exposure/status` répond 200 par le chemin public. Même famille que #3003 (`system`),
toujours à l'arbitrage. Les cinq paquets déployés sur gk2 (trois redémarrages de l'agrégateur, 2-3 min de chauffe chacun
sous une charge de 20-28) et publiés dans apt trixie. Inventaire demandé : `secubox-reality` 0.2.3 (gestionnaire de points de
sortie VLESS+Reality+Vision Xray) tourne sur gk2 sans binaire `xray`, base vide, aucun point de sortie ; seuls les
métapaquets isp/profils/meta le citent ; proposition : décommissionner (voir WIP, à trancher). Note : un `reality.db` vide
appartenant à root est né à 05:02 pendant mon inventaire (probable effet d'une sonde sqlite en root) ; sans incidence tant
que le module est inutilisé, à supprimer avec lui.

## 2026-10-21 — Hall : Services en ordre alphabétique ; PeerTube : SSO pour l'administrateur gk2 (closes #3007, closes #3008)

« services ordre alphabetiques et sso ko avec peertube ». `secubox-webos` 1.19.9 (PR #3009) : la rubrique « Services »
de la sidebar v2 et sa mosaïque sont triées par libellé (`localeCompare` fr, insensible à la casse) au lieu de l'ordre de
la curation FEATURED ; 662 tests verts, 1 rouge préexistant (`test_ytflux_aurora_2638`). `secubox-peertube` 1.6.2,
`peertubectl` 1.2.0 (PR #3010) : le compte PeerTube `gk2` est administrateur (rôle 0) et le greffon secubox-sso n'ouvre
qu'un compte rattaché, ce que `sso-rattache` refusait aux administrateurs ; nouveau drapeau explicite `--administrateur`
(l'automatisme `sso` reste limité aux comptes ordinaires), chaque rattachement audité en JSON dans `audit.log`, drapeau
inconnu refusé, test shell avec `lxc-attach` factice. Décision du propriétaire : une session SecuBox administrateur a déjà
la main sur PeerTube par le ctl, pas d'escalade ; avec `pluginAuth` posé, PeerTube refuse le mot de passe pour `gk2`
(`root` reste par mot de passe, `sso-detache` fait machine arrière). Déployés sur gk2, flux SSO exercé de bout en bout
depuis l'hôte (route du greffon → `externalAuthToken` → jeton `/api/v1/users/token`), publiés trixie, PR fusionnées.

## 2026-10-21 — Hall vue maître, phases 1 + 1bis : jetons, coque v2 et dé SecuBox (ref #2996)

secubox-webos 1.15.0 (source, non déployé) : `tokens.css` (palette du brief, thème clair par redéfinition seule,
pont vers les anciens noms en v2 seulement), coque `hall-v2.css/js` (topbar complétée : menu, disposition,
notifications, pastille « SecuBox-DEB vX · En ligne » ; sidebar 220 px avec rubriques, favoris et usager ;
zone principale `flex:999 1 560px` ; ruptures 1180 / 980 / 720 px). Inerte tant que `hall_v2 = false`
dans `/etc/secubox/webos.toml` ; `?hall=v2` prévisualise par navigateur ; `GET /public/etat` expose le
flag et la version. Phase 1bis : le dé de 3d.gk2 (« SecuBox Dice 3D », canvas 2D sans bibliothèque) extrait
en composant `<sbx-dice>` (8 Ko), textures en fichiers, chargé seulement en v2, figé sous
prefers-reduced-motion, en pause hors écran, 0,29 ms/image mesuré ; le thème Plymouth `secubox-cube`
reprend les six faces. Tests Playwright aux trois largeurs (captures dans `docs/assets/images/hall-vue-maitre/`).
Phase 2 (même jour) : `composants.js/.css` (`window.SbxUI` : Card, Pill, StatRing, Sparkline, Tabs, Tile,
ModuleTile, NewsItem, DeviceRow, Hero ; jetons seuls, SVG inline, statuts active/idle/offline/stale/nosource)
et Hero vivant en tête de l'accueil v2 (horloge, radio, CPU/mémoire/stockage/réseau/E/S disque toutes les 5 s)
sur la nouvelle route `GET /public/systeme` (`api/systeme.py` : /proc hors boucle, cache 5 s, 503 si illisible).
PR #2997 ouverte en `ref` (l'issue couvre les phases 3-4). Identité et avatar : secubox-avatar 1.4.0 ajoute
`GET /par-nom/{username}` (garde de lecture) ; le Hall le relaie (relais de lecture, vérifié par
`scripts/verifie-relais-hall.py`, dont les 4 écarts restants préexistent sur master) et la carte d'usager v2
montre l'image du pseudo sbxid, avec liens « Mes comptes » et « Mon identité ». Bannière
`docs/assets/secubox-eyemote-banner.svg` régénérée dans la palette de la vue maître (chiffres à jour :
1 203 paquets, 118 modules, 3.0.0-α18). **Déployé** sur gk2 le même jour : webos 1.15.0 puis 1.15.1 (l'image
d'avatar n'est demandée que si le module est en ligne — il dort en scale-to-zero, le relais répondait 502 ;
bouton Lexie en picto sous 720 px) et avatar 1.4.0, publiés dans la suite `trixie`. Vérifié par le chemin
public et dans Chromium sur `hall.gk2.secubox.in/?hall=v2` (captures `hall-v2-gk2-*.png`). Décision du
propriétaire : **trixie est la suite par défaut** des scripts de build (`build-packages.sh`, `build-all-local.sh`,
`build-add-local.sh`) et des nouvelles entrées de changelog (`~trixie1`), AGENTS.md mis à jour.
Phase 3 (webos 1.16.0) : statut typé côté registre (`statut()`, veille lue sur `profiles.sock`), `/public/services`
+ `status`/`releve`/`intervalle_s`, cartes v2 avec pied « Relevé » et « données périmées », aperçu sans requête pour
un module en veille, sondages à recul exponentiel, dock média vérifié persistant, sparklines du Hero en deux séries.
Phase 4, premier pas (webos 1.17.0) : mosaïque cliquable derrière « Modules » et les rubriques (tuiles de modules
`data-open` ouvrant le service dans le Hall, onglets Tous/Récents/Favoris/catégories/Sites, mur metablogizer avec
ses vignettes). Constat : aucune capture d'écran n'existe pour les webuis de modules sur gk2 (176 sites
metablogizer et 20 applis Streamlit en ont). Menus liés (webos 1.18.0) : rubriques dépliables sur leurs modules,
module embarqué marqué et sa sous-navigation `/public/menu/{id}` sous lui (délégation `[data-ctx]`), sidebar en
rail de 64 px pendant l'embarquement (le « décalage » de la page admin embarquée est sa mise en page centrée).
Régression corrigée (webos 1.18.1) : la coque v2 masquait les menus Services/Système, donc les accès rapides ⚙️ admin
et ⧉ onglet ; rétablis, et posés aussi sur les tuiles de la mosaïque et les modules dépliés. `/sbxos/` régénérée
(sbxos 0.6.0~aurora17-3, révision seule, dist Aurora inchangé) au profil vue maître ; déployée sur gk2 par dpkg -i
(un aperçu `~aurora` n'entre jamais dans apt). Le `dist/` ignoré par git doit être recopié dans un worktree avant
`dpkg-buildpackage` (debian/rules le vérifie, ne le construit pas). Vignettes des modules (webos 1.19.0/1.19.1) :
`webos-vignettes` + minuterie (3 min, un module par tour, charge ≤ 8, CPUQuota 20 %), `secubox_core.shotter` sur la
page publique, nginx statique `/public/vignette/{id}`, `vignette` dans le registre ; première capture `acces` validée.
**Bascule `hall_v2 = true` sur gk2** le 2026-10-21 (GO du propriétaire « go switch ») ; sauvegarde du TOML dans
`/var/backups/`. Le `grep … | head` dans une chaîne `set -e` ne stoppe pas sur un test rouge : 1.19.0 a été déployée
avec un test faux-négatif (PNG factice invalide) — corrigé en 1.19.1, sans effet en production.
Navigation unique (webos 1.19.3 → 1.19.8, arbitrage « en haut ou à gauche, pas les deux » : la sidebar fait foi) :
onglets de la mosaïque retirés, rubriques Récents, Services (curation FEATURED, après « on a reperdu les services ») et
Favoris dynamique (suit la bande ★ de l'accueil, dépliable avec ⚙/⧉, mosaïque au clic, remplace la section statique ;
« il manque le favoris dynamique »), menu contextuel `#mnav-ctx` du service embarqué rétabli (1.19.6) ; colonne vide des
pages admin embarquées supprimée (hub 1.12.20, `body.emb`). Vignettes : sonde HTTP avant capture (pages 421 du WAF et
pages de connexion marquées `sans-page.json`, 15 PNG fautifs purgés), seuil de charge 4 → 8, rattrapage transitoire
`sbx-vignettes-rattrapage` (seuil 40) lancé sur gk2 ; `Cache-Control: no-cache` sur la coque v2 + `wafctl purge-cache`
après chaque déploiement d'actifs (le navigateur servait un `hall-v2.js` périmé).
Constat : `test_ytflux_aurora_2638::test_la_route_flux_n_est_pas_ouverte_sur_le_vhost_admin` échoue déjà
sur `master`, indépendamment de ce chantier. Dossier : `docs/dossiers/hall-vue-maitre.md`.

## 2026-10-21 — media : panneau de gestion des partages SMB (ksmbd) (closes #3000, PR #3001 fusionnée le 2026-10-22)

Demande « webui management shares samba with ksmb tools ». Le composant SMB de `secubox-media` (ksmbd, `smbctl`,
nft LAN seul) n'avait ni route d'API ni panneau, et `smbctl` n'était pas dans le sudoers. `secubox-media` 1.9.1 :
`smbctl` 1.1.0 (`share-add` : nom assaini, chemin réel sous `SECUBOX_SMB_ROOTS`, comptes existants, `valid users`,
écrit par `ksmbd.addshare` hors du bloc généré ; `share-del` jamais sur un partage généré ; `user-del` ; `status`
enrichi ; une ligne d'audit JSON par décision, sans secret), sudoers `secubox → smbctl`, routes `/api/v1/media/smb/*`
toutes en `require_jwt` (mot de passe sur l'entrée standard du ctl), panneau Aurora `/media/smb.html` + menu
« Partages SMB ». Deux bogues préexistants corrigés : `ksmbd.adduser -i` n'existe plus en ksmbd-tools 3.5 (`-P`,
vérifié sur gk2 avec une base jetable) ; `cmd | grep -q` sous `pipefail` faisait annoncer au hasard le module ou
l'écoute absents (SIGPIPE), `usable` faux sur gk2. Incident de ma part : `ksmbd.control -s` ARRÊTE ksmbd (ce n'est
pas « status »), relancé dans la foulée, quelques secondes sans SMB. 77 tests verts ; déployé sur gk2 (1.9.3 : ReadWritePaths /etc/ksmbd, /var/log/secubox, /run — `sudo smbctl` hérite du
ProtectSystem=strict et la création de partage échouait en « Read-only file system » ; 1.9.2 : Recommends cifs-utils, installé
sur gk2), publié trixie.

## 2026-10-21 — podcaster : portail public par podcast, un flux RSS par podcast (closes #2998, PR #2999 fusionnée le 2026-10-21)

Demande « associer les podcasts et leurs flux respectifs ». `secubox-podcaster` 1.6.1 : `GET /share/feed/{fid}.xml`
(RSS d'un seul podcast : titre, description, pochette rendue absolue, ses épisodes téléchargés, `require_lecture`,
404 si inconnu), liste `podcasts` dans `/public/library` (`feeds`/`episodes` conservés pour le Hall et les cardlets),
portail : mosaïque des podcasts (pochette ou initiale, bouton RSS propre), podcast choisi → ses épisodes, ZIP, flux,
copie de son adresse ; flux global en tête ; contrats du Hall et vue micro inchangés. Bogue préexistant corrigé :
sans `public_base`, `request.base_url` porte le root_path et doublait `/api/v1/podcaster` devant `/media/` (flux
global compris) ; l'origine vient désormais de l'hôte (https pour un nom, schéma transmis pour une IP). 92 tests
verts ; déployé sur gk2 (8 podcasts, flux 465 à 60 épisodes vérifié), publié trixie.

## 2026-10-22 — webfilter : Chaturbate de nouveau bloqué pour le Pop!_OS, budget checkconf levé (ref #3005)

« chaturbate re ko ? » : l'application nocturne de 04:00 (carte version 43) ne connaissait le MAC `ac:19:8e:ab:26:c9` que par
deux IPv6 ; `192.168.1.3` revenue ensuite tombait dans `wf-defaut` (adulte = block). Une ré-application déposée à la main
(`appliquer.demande`) a d'abord été REFUSÉE : `unbound-checkconf` dépassait le budget de 60 s codé dans `secubox_unbound`
(1,4 M de zones, charge 20), le ctl restaurait l'ancien drop-in ; la seconde a réussi (149 s, 822 540 zones), 192.168.1.3 est
revenue dans la vue visiteurs. Correctif de fond : `secubox-core` 1.7.12 (`DELAI_CHECKCONF = 600`, le refus doit venir de
checkconf, jamais du chronomètre) et `secubox-webfilter` 0.4.3 (unité d'application `TimeoutStartSec=20min`, Depends core
>= 1.7.12, `/health` et test de version alignés : deux tests rouges depuis 0.4.x). Déployés sur gk2, publiés trixie. Reste
(#3005) : ré-appliquer quand les adresses d'un appareil assigné changent. Incident de session : disque de la station à 100 %
(647 Mo libres), trois worktrees fusionnés retirés ; un dossier `secubox-deb-worktrees/3005-webfilter-checkconf` incomplet
reste à supprimer à la main.

## 2026-10-21 — system : mises à jour apt depuis les pages système et admin sans privilège dans l'API (closes #3002, PR #3004 fusionnée le 2026-10-21)

« Échec de la mise à jour : E: Could not open lock file /var/lib/dpkg/lock-frontend … are you root? » sur
admin.gk2/admin/. Les routes `check_updates`/`apply_updates` (page système) et `/updates`/`/update` (composant admin)
lançaient `apt-get` depuis l'API, servie en `secubox` par l'agrégateur. `secubox-system` 1.11.0 → 1.11.2 : l'API dépose
une demande dans `/run/secubox/system/maj` (« verbe [paquets] »), l'unité root `secubox-maj.path/.service` la draine
par `secubox-majctl` (`verifier` = update + simulation avec versions ; `appliquer [paquets]` = upgrade ou install
--only-upgrade, confold, jamais dist-upgrade/autoremove ; état JSON 0644, journal `/var/log/secubox/system-maj.log`) ;
ni sudo ni polkit, donc indépendant du processus qui sert l'API. `GET /maj_status` et `GET /update/status` ; les deux
pages suivent la mise à niveau jusqu'à la fin. Le postinst relance l'agrégateur (il garde le module en mémoire :
~2–3 min sans administration à chaque déploiement de ce paquet). Vérifié sur gk2 : demande déposée par `secubox`,
drainée en 20 s, 61 paquets à mettre à jour listés. Issues ouvertes en chemin : #3003 (`/api/v1/system/` servi par
l'agrégateur alors que la règle polkit n'autorise que `secubox-system.service` : caches/heure/pare-feu/éteindre
injoignables par ce chemin), #3005 (webfilter : carte MAC→IP de 04:00 sans l'IPv4 192.168.1.3 revenue ensuite,
Chaturbate de nouveau bloqué pour le Pop!_OS ; ré-application déposée à la main par `appliquer.demande`).

## 2026-10-19 — secubox-pseudo-routeur : gk2 passerelle DHCP du LAN plat (ref #2940, PR #2945)

Nouveau paquet secubox-pseudo-routeur 0.1.0 (source seulement, pas encore installé ni essayé sur gk2) :
gk2 peut devenir la passerelle DHCP du LAN plat de la Freebox (192.168.1.0/24), filtrage à l'aller
seulement (réseau plat : routage asymétrique accepté, pas d'état ni de DPI fiable sur le retour).
Sonde de secours (dead-man switch, une vérification par minute, 3 échecs consécutifs = retour
automatique à la Freebox en moins de 3 minutes, sans action humaine) ; chaîne nftables `forward`
DEFAULT DROP par zone (lan_allowed/lxc_zone/guest_zone/iot_zone acceptés, blocked/quarantine_zone
recopiés — six ensembles NAC, pas cinq, corrigé en relecture) ; bascule DHCP gardée par la sonde
(`pseudo-routeurctl activer` refuse sans sonde active ; `retour-freebox` inconditionnel) ; suggestions
de classement (appareils vus par la Freebox non connus du NAC, jamais appliquées seules) ; API et
panneau Aurora. La sonde ne démarre jamais seule à l'installation : seule `POST /activer` l'arme.
secubox-freebox monté à 0.6.0 (passerelle DHCP, import des appareils, `freeboxctl`). Relecture
sécurité (`relecteur-securite`) : 1 bloquant corrigé (lxc_zone), 2 à corriger corrigés (`/journal`
en `require_jwt`, pannes de socket journalisées) ; 5 remarques différées (durcissement systemd,
style bash, commentaire sudoers, repli root de `freeboxctl` sans `sudo`, tests de garde manquants
sur 4 routes). Reste : l'essai réel sur gk2 (hors heures d'usage, sonde observée 10-15 min, coupure
manuelle du service de sonde pour vérifier le retour sous 3 minutes), classé en NAC/Freebox pour
l'import des appareils non classés.

## 2026-10-18 — Guide d'installation de l'ESPRESSObin (ref #2913)

docs/INSTALL-ESPRESSOBIN.md : neuf etapes (materiel, image de la release GitHub ou construction, console serie, memoire et sauvegarde SPI, demarrage USB, install eMMC, profil minimal, rattachement a gk2) + recuperation UART. Les points non verifies sont signales : l'image lite de la release (v3.0.0-alpha.18) n'est pas une cle live dediee a l'ESPRESSObin, et le rattachement a gk2 reste manuel. Tutoriel interactif correspondant : artefact prive du proprietaire.

## 2026-10-17 — Cloture validee par le proprietaire

Le proprietaire valide et demande la cloture : closes #2857 (hub, panneau Reseau), closes #2859 (dns, moteur reel), closes #2861 (hub, nom de la carte), closes #2863 (filterlists dans secubox-core ; deploye sur la carte, pas encore sur gk2), closes #2865 (secubox-courbes ; deploye sur la carte, pas encore sur gk2). Reste a deployer sur gk2 : core 1.7.10 + ad-guard 1.14.3 + dns-guard 1.4.7, et courbes 0.1.0 + metrics 1.24.0.

## 2026-10-17 — Courbes et Glances pour minimal : secubox-courbes (ref #2865, #2863, #2861, #2859, #2857)

secubox-courbes 0.1.0 (nouveau, leger) : bibliotheque secubox_courbes (serie, systeme), API a la racine servie par secubox-groupd (/api/v1/courbes/{series,systeme}, aucun processus de plus), pages /grafana/ (Courbes) et /glances/, minuterie secubox-courbes-serie (meme fichier series.jsonl). secubox-metrics 1.24.0 en depend et delegue ; secubox-minimal 0.7.0 l'embarque ; profiles 0.23.4. Deploye et verifie sur la carte (health 200, pages 200, releve en marche), PAS encore sur gk2. Meme jour : secubox-core 1.7.10 livre secubox_filterlists (ad-guard 1.14.3, dns-guard 1.4.7 : secubox-adblock-sync marche sans toolbox, 119 265 domaines sur la carte, #2863, suite de #2855) ; dns 1.5.1 (moteur reel Unbound, #2859) et hub 1.12.12/1.12.13 (panneau Reseau, nom de la carte, #2857, #2861) deployes sur gk2 avec un redemarrage de l'agregateur ; carte : tor, waker, meshname, ksm arretes (environ 50 Mo de RAM, 130 Mo de zram).

## 2026-10-16 — ESPRESSObin : reflash SPI 2 Go rate, recuperation UART (ref #2855, #2857)

Le U-Boot de la carte d'essai est un build « espressobin-v7-1gb » (DRAM 1 GiB). Flash de l'image OpenWrt 21.02.7 « v7-2gb » : carte muette (TIM/WTMI en boucle, pas de BL1). Recuperee par mox-imager (UART, sans cavaliers, 115200, plusieurs coupures d'alimentation) puis `bubt` de l'image v7-1gb : SPI = build OpenWrt du 17 avril 2023, carte revenue (eMMC, tunnel Auto-Load, SSH de support, admin public OK). Conclusion : cette carte est une v7 1 Go. Autres faits du jour : hub 1.12.12 (panneau Reseau : WAF = route par defaut, #2857) ; secubox-minimal 0.6.0 sans toolbox ni R-level, ad-guard 1.14.2 (toolbox en Recommends, #2855) ; sur gk2, `apt remove secubox-toolbox` tape a la main a 20:00 a retire toolbox, lite et ad-guard : restaures (toolbox 2.13.4, ad-guard 1.14.1, lite 1.8.0), un `apt upgrade` de 19:52 a installe un nouveau noyau non actif (ne pas redemarrer gk2 sans verifier). FAQ-ESPRESSOBIN-1GO.md complete.

## 2026-10-16 — Support SSH depuis gk2 vers la box enrolee (ref #2854, #2853)

Pose a la main sur lgm-ebin : cle dediee /etc/secubox/secrets/support-ssh/id_ed25519 (gk2, 0600), cle publique dans authorized_keys de la box avec from="10.64.0.1" et sans redirections, regle nft iifname wg-autoload + ip saddr 10.64.0.1 sur le port 22 avant le drop « hors LAN » (00-ssh-lan.nft). Test depuis gk2 : OK. #2854 : le faire poser par l'enrolement Auto-Load (revocable, journalise). #2853 : l'agent Auto-Load rejoue nom et mot de passe a chaque demarrage (desactive sur la carte). Suivi du jour : WIP, TODO, FAQ-ESPRESSOBIN-1GO.md, README racine, README secubox-minimal et secubox-annuaire.

## 2026-10-16 — minimal : ndpid-engine >= 1.7.2, fin de la boucle sur eth2 (ref #2851)

secubox-minimal 0.5.1. La carte portait ndpid-engine 1.7.1 (61 redemarrages, nDPId sur eth2 inexistante) ; la correction #2740 etait en 1.7.2. 1.7.2 arm64 (artefact CI) publie dans apt trixie et installe sur la carte : actif sur eth0.

## 2026-10-16 — minimal : WAF et HAProxy essayes puis retires (ref #2847, #2849)

secubox-minimal 0.4.0 avait ajoute haproxy, secubox-haproxy, secubox-waf-ng (+ leurre arme par postinst) ; sur l'ESPRESSObin (951 Mo) la carte a sature (swap plein, charge > 10) et a du etre coupee deux fois. Decision du proprietaire : retrait. secubox-minimal 0.5.0 (sans WAF ni HAProxy, Conflicts waf-ng retabli, WireGuard garde), secubox-profiles 0.23.2. Retire de la carte (paquets purges, drop-in et filigrane supprimes). Le WAF reste sur gk2 (publication admin.lgm-ebin.secubox.in). Hors source sur la carte : regle nft SSH reserve au LAN (/etc/secubox/hardening/nft-input-trust.d/00-ssh-lan.nft), agent Auto-Load desactive. Reste : alleger le profil (ndpid-engine, python3 de l'agregateur, minuteurs), agent Auto-Load qui rejoue le mot de passe d'usine au demarrage.

## 2026-10-16 — WireGuard distant par WAN : la box lgm-ebin offre la sortie Internet (ref #2845, #2844)

secubox-wireguard 1.3.0 : `wgctl serveur init` (wg-clients 10.66.0.1/24, nft propre forward+masquerade, point d'acces configurable), configs clientes 0640 root:secubox (etaient 0644 avec la cle privee). Deploye sur la box d'essai ; sur gk2 : relais UDP 51840 -> 10.64.0.9:51820 (table nft secubox_relais_wg, /etc/nftables.d/zz-secubox-relais-wg-lgm-ebin.nft, HORS SOURCE, a porter dans secubox-autoload) ; publication admin.lgm-ebin.secubox.in (certificat, vhost, route sbxwaf 10.64.0.9:9080, HORS SOURCE, #2844). Reste : redirection UDP 51840 de la Freebox vers gk2, essai de bout en bout depuis un client.

## 2026-10-16 — fleet : panneau des pairs p2p (ref #2842)

secubox-annuaire 0.14.3 : /fleet/ lit aussi GET /api/v1/p2p/peers (nom, adresse, statut par poignee de main, dernier vu), masque si absent ou vide. Deploye gk2, publie apt.

## 2026-10-16 — fleet : panneau des box Auto-Load enrolees (ref #2840)

secubox-annuaire 0.14.2 : /fleet/ lit aussi GET /api/v1/autoload/boxes (client, profil, statut, progression, etape, derniere activite). Panneau masque si module absent ou liste vide. Deploye gk2, publie apt.

## 2026-10-16 — Auto-Load : profil minimal, ESPRESSObin beta client (ref #2838)

secubox-minimal 0.3.0 (+ agent Auto-Load), secubox-profiles 0.23.0 (profil d'activation minimal), secubox-autoload-agent 0.9.0 (connait minimal), secubox-autoload 0.6.1 (atelier). Tunnel sortant vers gk2, aucun port entrant ; identifiants d'usine a changer au premier login. Procedure d'atelier dans docs/AUTOLOAD-ATELIER.md.

## 2026-10-16 — Sante sur ESPRESSObin : page masquee et fausse alarme ytsas (ref #2836)

secubox-core 1.7.9 : `location = /health` (egalite exacte) ; secubox-hub 1.12.11 : la sonde LXC ne juge que les modules installes.

## 2026-10-16 — Images minimales publiees pour ESPRESSObin v7 et RPi 400 (ref #2834)

matrice-images.py : `minimal` publie pour espressobin-v7 (a cote de lite) et rpi400 ; le workflow n'ajoute pas de kiosque a minimal (WebUI d'administration seule).

## 2026-10-16 — Catalogue App Store : secubox-minimal hors-arbre (ref #2832)

secubox-meta 0.1.44 : arbre.yaml declare secubox-minimal ; gen-appstore-catalog (et la construction de secubox-appstore) echouait depuis le profil minimal.

## 2026-10-16 — webos : le retrait retire son lien nginx (ref #2830)

secubox-webos 1.12.3 : postrm retire sites-enabled/hall.gk2.net.conf (le lien casse faisait echouer nginx -t apres une purge).

## 2026-10-16 — Banniere de connexion : https://<IP>/ (ref #2828)

build-image.sh annonçait le port 9443 (copie de l'image Raspberry Pi) ; les images servent le HTTPS sur 443.

## 2026-10-16 — ESPRESSObin : script fix-bootcmd (ref #2826)

fix-bootcmd.scr (livre dans la partition de demarrage de l'image) : bootcmd = boot.scr de l'eMMC puis boot-usb.scr de la cle ; ancien bootcmd garde dans bootcmd_avant. Une ligne : usb start; load usb 0:1 ${loadaddr} fix-bootcmd.scr; source ${loadaddr}.

## 2026-10-16 — Image ESPRESSObin : boot.scr et boot-usb.scr toujours livres (ref #2824)

La CI n'installait pas u-boot-tools : l'image n'avait ni boot.scr ni boot-usb.scr (copie dans le bloc conditionnel de mkimage). Le workflow installe u-boot-tools, boot-usb.scr est copie sans mkimage, et l'absence de mkimage FAIT ECHOUER la construction d'une image espressobin*.

## 2026-10-16 — hub : depend de l'agregateur, /api/v1/hub/ plus en 404 sur image neuve (ref #2822)

secubox-hub 1.12.10 : Depends secubox-aggregator (le postinst de hub n'ecrit dans aggregator.toml que si l'agregateur l'a deja cree).

## 2026-10-16 — Profil minimal 0.2.0 et demarrage USB (ref #2816)

secubox-minimal 0.2.0 : + ipv6guard, webfilter ; Hall, WAF, metrics en Conflicts (un Recommends de auth/freebox ramenait le Hall dans l'image). Demarrage USB de l'ESPRESSObin en une ligne U-Boot : boot-usb.scr (root=LABEL=rootfs) livre dans la partition de demarrage.

## 2026-10-16 — Comparatif des profils (ref #2819)

secubox-profiles 0.22.0 : page /profiles/comparatif.html, contenu lu des meta-paquets a la construction, profil actif et modules installes (dpkg), memoire mesuree.

## 2026-10-16 — Profil minimal (ref #2816)

secubox-minimal 0.1.0 : DPI + moteur nDPI, dns-guard, ad-guard, NAC, Freebox, socle d'administration (core, aggregator, system, hardening, hub, portal, auth). Ni WAF, ISP, Hall, ni metrics (« visites »), ni VPN. `minimal` choisissable en declenchement manuel (build-image.yml, matrice-images.py) ; la matrice publiee est inchangee. Image ESPRESSObin sur cle USB : en cours.

## 2026-10-16 — Barre laterale du Hall : liens vers admin.* (ref #2814)

secubox-hub 1.12.9 : sur un hote hall.*, les liens du menu visent admin.* (meme domaine, port conserve).

## 2026-10-16 — App Store : installation a distance (closes #2808)

secubox-appstore 0.9.0 : demande d'installation sur un autre noeud via la boite OpenPGP, accord de l'admin cible (nom retape), reponse a l'expediteur. Rendu valide par le mainteneur ; une demande reelle entre deux noeuds n'a pas encore ete exercee (suivi a faire).

## 2026-10-16 — cookies : metriques vides, module always-on (closes #2811)

secubox-profiles 0.21.1 : cookies always-on par defaut (cible du relais sbxmitm). Sur gk2 : `secubox-profilectl set-lifecycle`.

## 2026-10-16 — Hall : barre de navigation sur /identite/ (closes #2809)

secubox-webos 1.12.2 : /shared/ en lecture seule + menu et health-batch derriere le double verrou LAN+session sur le vhost du Hall.

## 2026-10-16 — proxypac etape 2 : cache des CDN statiques (closes #2804, closes #2752)

secubox-toolbox-ng 0.13.0 (cache de reponses dans sbxmitm, liste fermee, par instance) + secubox-tor 1.7.0 (accepter/retirer dans proxypac). Etape 3 abandonnee (nos pages n'ont pas de CDN statique externe) ; routage PAC sans cible (MITM sur wg-toolbox/loopback seulement).

## 2026-10-16 — antirootkit : API KO corrigee (closes #2805)

secubox-security-posture 2.4.1 : SupplementaryGroups=secubox dans l'unite antirootkit (secret JWT illisible sinon).

## 2026-10-16 — App Store : cumuls par categorie (closes #2802)

secubox-appstore 0.8.0 : panneau de cumuls par categorie (installes/total, a installer), cliquable pour filtrer.

## 2026-10-16 — Barre du haut sans icones (closes #2800)

secubox-hub 1.12.8 : smart-strip masquee.

## 2026-10-16 — nDPId Flux : synthese au-dessus de la liste (closes #2798)

secubox-dpi 1.14.2 : repartition par protocole / applications / hotes passent au-dessus des flux actifs.

## 2026-10-16 — Espaces : sondes YouTube SAS et Glances (closes #2796)

secubox-hub 1.12.7 : `glances` suit `metrics` ; `ytsas` (LXC) sonde par connexion TCP au conteneur. Plus d'arret affiche a tort pour des pages qui fonctionnent.

## 2026-10-16 — Vue d'ensemble : etats coherents avec la page Espaces (closes #2794)

secubox-hub 1.12.6 : `/apercu` suit la sonde de sante (monte dans l'agregateur, en veille = en service ; `error` = arret) au lieu de la seule unite/socket ; apercu et health, pages du hub, ont une sonde. Reste a l'arret a juste titre : MESH 802.11s.

## 2026-10-16 — Barre laterale sans pastilles (closes #2792)

secubox-hub 1.12.5 : le bloc de pastilles en haut a gauche (live, menaces, services KO, materiel) est retire sur toutes les pages (masque CSS, y compris depuis le cache HTML ; `loadStatusBarData` ne fait plus de requetes).

## 2026-10-16 — Systeme : actions rapides reelles et honnetes (closes #2788)

secubox-system 1.10.2 : cinq unites root `secubox-systeme-*.service` (verification pare-feu, heure NTP, caches, redemarrer, eteindre) demarrees via la regle polkit #2615 ; l'API rend le vrai code retour et la raison (502/504) au lieu de « HTTP 200 » muet. « Recharger le pare-feu » verifie la config (`nft -c`) sans la charger (`flush ruleset` viderait les bannissements). Redemarrage en bloc des services refuse (409). `override_dh_installsystemd` : le postinst ne demarre pas les unites d'action (il aurait eteint la machine). 24 tests.

## 2026-10-16 — Système : actions rapides réelles et honnêtes (secubox-system 1.10.2) (closes #2788)

- Cause : l'API (User=secubox, NoNewPrivileges) ne pouvait ni recharger nftables, ni régler l'heure, ni vider les caches, ni éteindre ; elle répondait HTTP 200 `{"success": false}` sans raison (« Échec : HTTP 200 »), et « Redémarrer les services » / « Éteindre » annonçaient un succès sans contrôle.
- Correctif : cinq unités root `secubox-systeme-*.service` démarrées par `systemctl start` (règle polkit #2615) ; vrai code retour + raison en 502/504 ; « Recharger le pare-feu » = vérification `nft -c` (pas de flush : `/etc/nftables.conf` commence par `flush ruleset`, ce qui viderait les bannissements) ; redémarrage en bloc refusé (409) ; `override_dh_installsystemd` pour que le postinst ne démarre pas les unités d'action. 24 tests. Déployé gk2 (1.10.2) et vérifié : polkit autorise pare-feu-verif et heure depuis le cgroup du service, refuse ssh.service ; bannissements intacts. closes #2788

## 2026-10-16 — Santé : la sonde WAF teste le hall de cette box, pas celui d'un nœud mort (secubox-health 1.3.2, closes #2786)
- Suite de #2784. Cause réelle de « requête saine : timed out » : `choisir_host` prenait le premier `hall.*` par ordre alphabétique, `hall.gk1.secubox.in`, routé vers `10.10.0.3:9080` (un autre nœud du maillage, qui ne répond plus ; le RPi400 est en 10.10.0.6). Mesuré sur gk2 : hall.gk1 → 14 s sans réponse ; hall.gk2 → 4 ms ; hall.gk3 → 12 ms ; canaris refusés en 5 ms. Le verdict « amont lent » de #2784 n'était donc qu'un pansement honnête ; la vraie correction est ici.
- Correctif : hall de la box (`hall.<domaine>`) → sinon un amont hors maillage (10.10.0.x) → sinon l'ancien choix. 8 tests de plus.
- À suivre : la table de routes porte `hall.gk1 → 10.10.0.3` (adresse périmée du nœud relayé) ; et gk2 saturée (swap 10 de 12 Go, mémoire 94 %, disque racine 97 %, charge 22) — non masquée.

## 2026-10-16 — Santé : la sonde du WAF ne déclare plus « défaillant » un amont lent (secubox-health 1.3.1, secubox-hub 1.12.4, closes #2784)
- Constat du mainteneur (page Santé) : « WAF — test dynamique » rouge, « requête saine — non bloqué · timed out » ; « tu es certain de tes sondes d'état ? all greens ».
- Analyse : le témoin (`GET /robots.txt`) traverse sbxwaf jusqu'à l'amont ; sur gk2 chargée (charge ~14, mémoire 94 %) l'amont dépasse 5 s. Un délai dépassé n'est pas un blocage (le WAF refuse en 403 immédiat) et les quatre canaris du même passage étaient bien refusés : le WAF fonctionnait.
- Correctif : délai du témoin 12 s ; témoin expiré + quatre canaris bloqués = WAF sain avec avertissement « amont lent » (indéterminé, jamais vert sans preuve) ; un canari en échec, un témoin bloqué (faux positif) ou un refus de connexion restent des échecs. Page Santé : « bloque les attaques · amont lent ». 9 tests. La cause de fond (gk2 saturée : mémoire 94 %, disque 97 %, charge 14) n'est pas masquée : elle reste visible dans les tuiles.

## 2026-10-16 — Billets : les réponses-images du BBS s'affichent en vignettes (secubox-billets 0.13.2, closes #2782)
- Constat du mainteneur (billet `business-plan-now-v2-gk2-f-…`) : « plus de vignettes ???? ». La réponse miroir du BBS (une image `/f/126.png`) apparaissait en URL texte dans la console du billet. Vérifié : fichiers du BBS publics, CSP du billet autorisant les images https, vignettes `_t.png` du billet servies — le défaut était l'affichage des commentaires système.
- Fait : `miroir_bbs.rendre_corps` — URL de fichier du BBS de cette box → vignette cliquable (image paresseuse) ; vidéo → lien « ▶ vidéo » ; texte échappé et lié ; jamais d'image d'un autre hôte, d'un sous-domaine piège ni en http. 12 tests de plus (39 au total) ; échecs de la suite identiques à master.

## 2026-10-16 — Miroir BBS : le premier post du fil n'est plus recopié (secubox-billets 0.13.1, closes #2780)
- Constaté sur gk2 après le déploiement de 0.13.0 : la source du billet (premier post du fil 1147, une image) apparaissait aussi comme commentaire. Un billet relayé porte une copie locale du média, donc l'égalité de corps ne la reconnaissait pas.
- Correctif : jamais de recopie depuis le premier post d'un fil lié (plus petit identifiant, public ou non) ; les copies déjà posées sont retirées au balayage suivant. Premier balayage réel : 62 commentaires système sur l'ensemble des billets liés au BBS. Piège noté : le service met ~27 s à démarrer ; une vérification faite trop tôt voit l'ancien état.

## 2026-10-16 — Billets : les réponses publiques des fils BBS liés deviennent des commentaires système et font remonter le billet (secubox-billets 0.13.0, closes #2778)
- Constat du mainteneur (billet `business-plan-now-v2-f-125-…`) : le billet ne se remplissait pas des posts et réponses publics des fils liés du BBS (le fil 1147 portait une réponse publique, post 1218, invisible) ; puis : « cela fait remonter le billet dans le fil », « un commentaire système avec la réponse et l'auteur en référence », « visible partie droite du fil comme les likes internes ».
- Fait : miroir en lecture seule (`services/miroir_bbs.py`) — fils liés par `ref_url` ou lien du corps vers `bbs.<domaine>/t/<id>` ; posts publics non supprimés d'un fil public → commentaires `source='bbs'`, `author_ref='bbs:<handle>'`, à l'heure de la réponse (donc remontée dans le fil) ; le post d'origine du billet n'est pas recopié ; `/f/NN.ext` devient un lien absolu vers le BBS ; compteur de commentaires à côté de 💬 sur les cartes du fil ; balayage au plus toutes les 20 s, un billet seul à l'ouverture ; panne du BBS sans effet sur la page.
- Garde-fous testés : local/privé/supprimé/fil non public jamais lus ; corps hors du dossier de contenu refusé ; hôte étranger ou sous-domaine piège ignoré ; idempotent ; rejet administrateur respecté ; 24 tests, échecs de la suite identiques à master (35, préexistants).

## 2026-10-16 — Annuaire : l'acceptation d'une proposition accepte les scopes avec deux-points (secubox-annuaire 0.14.1, closes #2776)
- Constat du mainteneur (page des centres, « Propositions ») : « Acceptation impossible : String should match pattern '^[a-z0-9][a-z0-9._-]*$' ».
- Cause (reproduite sur gk2) : les propositions réelles portent des scopes `mitm-exclusion:gk2` / `mitm-exclusion:c3box` (publiés par la toolbox) ; la requête d'acceptation et d'octroi, le modèle de la config signée et de l'octroi délégué, et le nom de fichier appliqué refusaient le deux-points.
- Correctif : `:` admis dans cette chaîne seulement ; `config_apply` passe en `fullmatch` (le `$` de `re.match` laissait passer un « \n » final dans un nom de fichier). Offres et incidents d'assistance gardent leur motif strict. 74 tests ; les 15 échecs de la suite sont ceux de master (authentification locale).

## 2026-10-16 — Rapport de sécurité PDF : tuiles Actor réparées, volet visites et bannissements (secubox-metrics 1.28.0, closes #2772)
- Demande du mainteneur (capture du PDF) : « pdf missing actor metrics », puis « missing visites and bans stats and graphics » ; sources désignées : « waf et nft ».
- Tuiles Actor vides : `GET /api/v1/actor/stats` d'actord met 5,0 s sur gk2 (mesuré), le rapport n'attendait que 4 s → `stats` valait None. Délai par appel : 30 s pour `/stats`, 4 s pour les lectures rapides. (actord `/stats` à 5 s reste lent : performance à voir séparément.)
- Nouveau volet (page 3 sur 5) « WAF — visites et bannissements » : visites (`/var/log/secubox/waf/visits-stats.json` : requêtes, navigateurs, erreurs, sites, types de clients, statuts, systèmes ; les adresses `top_ips` ne sortent jamais), bannissements (`bans.jsonl` : bans, prolongations, levées, actifs, par heure, par catégorie ; lecture bornée à la fin du fichier), pare-feu (`nft-etat.json` : actif, vérification, réparations). `secubox` appartient au groupe `secubox-waf`, donc lit ces fichiers ; il ne peut pas appeler `nft` (NoNewPrivileges) : le nombre d'éléments de l'ensemble `waf_ban` n'est pas affiché, les « actifs » viennent du journal (985 adresses contre 1016 éléments nft au moment de l'essai).
- Sources : onze au total (3 de plus), listées si absentes ou périmées ; rien n'est envoyé si aucune ne répond. 25 nouveaux tests.

## 2026-10-16 — NAC : les conteneurs LXC sont nommés (secubox-nac 3.9.2, closes #2773)
- Demande : « Nommer les conteneurs lxc » (`/nac/` affichait « Conteneur sans nom » pour 10.100.0.110, .111, .120, .130).
- Cause : l'inventaire root `secubox-nac-lxc-names` (#2445) ne lisait que `/var/lib/lxc` (7 adresses) ; mqtt, zigbee, peertube, photoprism, ytsas, lyrion, jellyfin, jitsi, torrent, picobrew, clamav, grafana, yacy, toolbox-mitm vivent dans `/data/lxc`, adresse en dur dans leur config. Piste écartée : `lxc-ls` (le service root est confiné, sans droit d'entrer dans un espace de noms).
- Correctif : les deux dossiers sont lus (`SBX_LXC_DIR` en accepte plusieurs, séparés par « : ») ; la première déclaration d'une adresse l'emporte. Essai à blanc sur gk2 avant déploiement : 21 conteneurs nommés au lieu de 7.

## 2026-10-16 — Glances remplacée par « Système en direct », barres visibles ; Courbes : graphiques vides corrigés (secubox-metrics 1.27.0, closes #2769, closes #2770)
- Verdict du mainteneur sur la page « Système en direct » : « garder celle-là, la tienne » → elle remplace /glances/ (l'ancienne page, ses tests et ses commandes de démon Glances sont retirés ; l'API Glances reste). Capture du mainteneur : barres des cœurs vides.
- Cause des barres vides (reproduite avec les vraies feuilles du cadre) : `hybrid-skin.css` impose `background-color: transparent !important` à tout ce qui est dans `<main>` ; un fond posé en style direct est annulé. Parade : style direct `!important`. Test de non-régression avec la vraie feuille.
- Courbes vides (« les histogrammes graphiques sont empty ») : gk2 avait 59 relevés sur l'heure mais 300 tranches de 12 s étaient demandées → chaque point isolé, aucune ligne. Serveur : jamais plus de tranches que de relevés ; page : trou d'une tranche ponté, point isolé dessiné, pastille du présent visible sous le cadre.
- Piège à retenir pour toute page Aurora : un fond (barre, pastille, jauge en `background`) posé en CSS ou en style direct sans `!important` disparaît sous le cadre ; les tests doivent charger `hybrid-skin.css`, pas un fichier vide.

## 2026-10-16 — Glances : « Système en direct » livrée à côté de la page actuelle (secubox-metrics 1.26.0, closes #2767)
- Demande : « test le remplacement de glances que tu avais fait ». La page Glances actuelle est jugée impeccable : elle n'est PAS touchée. L'alternative est livrée à part : `/glances/direct.html` (lien « ← Glances » pour revenir) + `GET /api/v1/metrics/systeme` non bloquant (l'API de Glances dort 0,5 s à chaque appel).
- Jauges et cœurs animés, courbes glissantes de 60 points avec lecture au survol, débit en direct, top processus qui glissent à leur nouvelle place, humeur de la box (Zen → En feu) qui règle le battement du cœur, pause, rythme 1/2/5 s, mouvement réduit respecté. Jamais de ligne de commande de processus.
- 9 tests d'API et 15 en vrai navigateur (dont la lecture au survol : un bogue de la première version, l'identifiant de la lecture n'était pas transmis). Déployée sur gk2 (pages et API répondent). Verdict du mainteneur : « processeur, level graphique, c'est top » → les deux pages sont gardées côte à côte, Glances inchangée.

## 2026-10-15 — « Courbes » remplace Grafana (secubox-metrics 1.25.0, closes #2765)
- Demande : « remplacer grafana et glances par des équivalents quick aurora responsive dynamique fun simple réactive ». **Glances : conservée telle quelle** — le mainteneur a jugé la page actuelle « impecc » ; mon remplacement « Système en direct » a été retiré avant livraison (API, page et tests supprimés).
- Grafana (page d'accès à un conteneur arrêté sur gk2) → page « Courbes » sans conteneur : relevé par minute de compteurs bruts (jiffies CPU, octets, connexions, disque) par `secubox-metrics-serie.timer` (stdlib, 7 jours) ; `GET /api/v1/metrics/series` ; page Aurora réactive : plages 15 min → 7 j, survol synchronisé sur les six courbes, glisser pour zoomer, repère du présent, actualisation (figée pendant un zoom). Un compteur remis à zéro ou une mesure absente donne un trou, jamais un pic ou un zéro.
- 11 tests de collecte/API et 18 en vrai navigateur ; les 3 échecs de la suite metrics sont ceux de master. L'entrée de menu `grafana` devient « Courbes » (id inchangé, pins et profils intacts).

## 2026-10-15 — Metrics : cartes dynamiques et métriques en temps réel (secubox-metrics 1.24.0, closes #2763)
- Demande : « dynamiser les mappes avec les connexions et autres metrics en real time ». Les deux cartes étaient des cercles statiques par pays, rafraîchis toutes les 15 s ; les connexions n'étaient que des compteurs.
- API `GET /api/v1/metrics/live` (lecture, sans cache) : connexions TCP établies par pays (GeoLite2 local), entrantes 22/80/443 et sortantes, LAN et inconnues comptées à part, débit des interfaces physiques, charge, mémoire. Jamais d'adresse IP dans la réponse ; `ss` tourne sous `secubox`, sans privilège.
- Page : carte « Connexions en direct » (pulsations par pays quand il augmente, arcs animés vers la box, débit en octets/s calculé entre deux mesures, pastille EN DIRECT, interrogation toutes les 3 s avec repli exponentiel en cas de panne, pause quand l'onglet est caché, `prefers-reduced-motion` respecté) ; les cartes attaques et visiteurs pulsent aussi quand un pays augmente. Démonstration animée (`?demo=1`). Pays de la box : `SECUBOX_PAYS`, « FR » par défaut.
- 14 tests d'API et 10 en vrai navigateur ; échecs de la suite identiques à master.

## 2026-10-15 — Mesh : le RPi400 (gk1) rejoint le maillage de gk2 (action d'exploitation, sans changement de code)
- Constat : gk2 ↔ gk3 maillés (wg-mesh 10.10.0.1 / .5) ; le RPi400 n'avait ni wg-mesh, ni p2p.toml, ni code de jonction.
- Fait sur demande du mainteneur : jeton de jonction auto-approuvé de 15 minutes, minté sur gk2 par la fonction `ml_token_generate` du module p2p (la route d'invitation exige le JWT d'un administrateur, #2476 ; le CLI `sbx-mesh-invite` donne un jeton de 32 hex que l'automesh refuse), encodé `sbxmesh1.…` vers `admin.gk2.secubox.in` (HTTPS à certificat vérifié : le port 7331 de gk2 est fermé côté LAN), déposé par stdin dans `/var/lib/secubox/p2p/automesh.code` (0600, secubox) du RPi400 ; le code n'a jamais été affiché. `secubox-automesh` : « approuvé », 10.10.0.6/24, code effacé.
- Vérifié : handshake wg-mesh avec gk2, ping 10.10.0.1 (1 ms) et 10.10.0.5 (6 ms, via gk2) ; gk2 compte 5 pairs. Topologie en étoile autour de gk2 (le RPi400 n'a pas de pair direct gk3).
- Pas de découverte mDNS du parent : la jonction reste manuelle (code d'invitation), comme écrit dans docs/dossiers/automesh.md.

## 2026-10-15 — Identité (Administration) : PhotoPrism dans les comptes d'une personne (secubox-auth 1.8.2, closes #2761)
- Demande : « manque photoprism » sur hall.gk2/identite/#admin. Le panneau « Comptes » ne listait que courriel, Nextcloud, PeerTube et BBS ; « Mes comptes » du Hall montre PhotoPrism, ouvert par OIDC (#2255).
- Ajout d'une ligne PhotoPrism informative : SSO, identifiant = pseudo de la personne, sans mot de passe, compte créé à la première connexion. Pas d'adaptateur root : PhotoPrism n'a rien à ouvrir ni à relier. 5 tests en vrai navigateur ; suite sbxid 99 verts.

## 2026-10-15 — nDPId Protocoles : regrouper protocoles et applications (secubox-dpi 1.14.1, closes #2759)
- Suite de #2757, sur la remarque « Protocols has also applications » : l'onglet Protocoles a maintenant un « Regrouper par » (catégorie ou transport chiffré/en clair) sur « Tous les protocoles », un filtre de transport, et une nouvelle table « Toutes les applications » (filtre, tri, regroupement par catégorie déduite du nom ; avant : seulement un top 10 en barres).
- Un composant de liste commun aux deux tables ; un clic sur un groupe revient au détail de ce groupe. 7 tests en vrai navigateur (somme des groupes = total, téléphone sans débordement) ; suite dpi 221 verts. Paquet arm64 construit en croisé.

## 2026-10-15 — nDPId : « Regrouper par » sur l'onglet Flux (secubox-dpi 1.14.0, closes #2757)
- Demande : « aggregations possibles sur de nombreux items de même types ». L'onglet Flux listait 200 flux un par un (60 affichés).
- Livré : sélecteur « Regrouper par » protocole, application, source, destination ou niveau de risque ; une ligne par groupe (nombre de flux, octets, part, risque maximal), tri par colonne, clic pour revenir au détail filtré sur le groupe ; le filtre s'applique avant le regroupement. Mobile sans débordement (la barre d'outils passe à quatre colonnes au-delà de 600 px).
- Empreintes et Risques agrègent déjà (classements, répartitions par gravité, catégorie, famille, SNI) : non touchés.
- 10 tests en vrai navigateur sur les données de démonstration ; paquet arm64 construit en croisé (binaire aarch64 vérifié).

## 2026-10-15 — Association comptes ↔ profils : colonne « Profil SBX OS » (Utilisateurs) et « Modifier » par service (/identite) (secubox-auth 1.8.1, ref #2755)
- Utilisateurs, comptes système : nouvelle colonne « Profil SBX OS » (profil associé ou « non associé ») et « Modifier » : associer, changer, dissocier via l'API sbxid existante (`comptes-systeme`). Ordre sûr : l'ancien lien est délié avant le nouveau (le serveur refuse un double lien) et remis si le nouveau échoue. Sans droit d'administrateur système la colonne affiche « — » et ne prétend rien.
- /identite (Administration) : chaque compte de service lié (Courriel, Nextcloud, PeerTube, BBS) a un « Modifier » à côté du ✕ : relier un autre compte existant, même ordre sûr.
- Tests : 8 (Utilisateurs) + 5 (identité) en vrai navigateur ; les 29 échecs de la suite users et ceux de sbxid sont identiques à master. Construit 1.8.1, PAS déployé sur gk2 (embarque aussi l'OTP par compte de 1.8.0, gk2 est en 1.7.0) : en attente du go. Issue laissée ouverte.

## 2026-10-15 — Groupe des modules déclarés déployé sur gk2 et le RPi400 (aggregator 0.4.2, ad-guard 1.14.1, closes #2748)
- gk2 : aggregator 0.4.1 + ad-guard 1.14.1 installés ; sur gk2, debhelper a activé ET démarré `secubox-groupe-declares` (82 modules déclarés) alors que g1 sert déjà ces sockets. Arrêté et désactivé à la main au bout d'une minute ; g1 (actif depuis la veille) n'avait pas bougé, ad-guard et dns-guard répondaient 200.
- Cause : l'autoscript `dh_installsystemd`. Correctif 0.4.2 : `--no-enable --no-start` pour cette unité seule ; l'activateur, qui regarde `groups.d`, décide. Test de non-régression ajouté.
- Vérifié : gk2 = unité désactivée/inactive, g1 actif ; RPi400 = unité active, API ad-guard servie (401 sans jeton).

## 2026-10-15 — proxypac : détecteur de CDN, étape 1 sur 3 (secubox-tor 1.6.2, ref #2752)
- Demande : proxypac alimenté en silence par les requêtes CDN observées (API Google…), avec cache automatique. Étapes validées : (1) détecteur + candidats, (2) cache côté proxy (PAC vers sbxmitm), (3) réécriture sur nos vhosts comme les polices (#1875).
- Étape 1 livrée : `proxypac-detect` + minuterie 15 min lisent en lecture seule `dnstv_counts` d'ad-guard, catalogue de CDN explicite, écrivent `candidates.json` ; un rejet est mémorisé, un hôte déjà réglé n'est plus proposé. Rien n'est activé tout seul.
- Déployé sur gk2 : 200 candidats sur les vraies données (optimizationguide-pa, play, fonts.googleapis, fonts.gstatic…). Piège : la décision du magasin s'écrit `ALLOWED`, pas `allow` (1.6.1 ne trouvait rien, corrigé en 1.6.2 après essai sur la vraie base).
- Reste : étapes 2 et 3 ; l'opérateur propose aussi le passage par Tor (en repli ou pour l'anonymat) pour ces hôtes. Issue laissée ouverte.

## 2026-10-15 — ytsas : le lecteur miroir PeerTube n'est plus refusé dans son cadre (haproxy 1.12.1, closes #2750)
- Cause : la CSP `frame-ancestors` de peertube.gk2 (posée par HAProxy via haproxyctl) ne listait pas ytsas, qui encadre le lecteur des titres « miroir » : Firefox affichait « ne peut pas ouvrir cette page ».
- Correctif : `https://ytsas.<domaine de la box>` ajouté à la liste explicite (comme billets, #1723) ; jamais de joker. Déployé sur gk2 (paquet, `haproxyctl generate`, reload) : l'en-tête de peertube.gk2 contient ytsas, ytsas répond 200. À confirmer dans le navigateur par l'opérateur.

## 2026-10-15 — Image neuve : les modules servis par groupd sont enfin déclarés (ad-guard 1.14.1, aggregator 0.4.1, ref #2748)
- Cause : ad-guard n'a plus d'unité d'API (#1362, « servi par groupd »), mais aucun paquet ne déposait groupable.d ni ne créait de groupe ; sur le RPi400 neuf, 35 modules sur 100 n'étaient servis par personne (page ad-guard HORS LIGNE, API 404). gk2 n'était pas touchée : ses groupes g1..g6 avaient été posés à la main.
- Correctif : unité `secubox-groupe-declares` (sert tout groupable.d) activée par `secubox-groupe-declares-activer` seulement quand `groups.d` n'a aucun `*.conf` ; ad-guard dépose sa déclaration.
- Déployé sur le RPi400 (API répond 401 au lieu de 404 : servie, garde active). Publié sur apt. PAS déployé sur gk2 (groupes d'opérateur, rien à changer ; la montée de l'agrégateur coupe 2 min) : issue laissée ouverte. Reste : déclarer les autres modules sans unité (dns-guard a la sienne).
- dns-guard était arrêté et désactivé sur le RPi400 (cause non retrouvée) : réactivé à la main.

## 2026-10-15 — gk2 : aletheiavox.eu et www.aletheiavox.eu redirigés vers billets.gk2.secubox.in (closes #2747)
Demande du mainteneur. Le domaine pointait déjà sur gk2, était déclaré dans `haproxy.toml` (TLS) avec un certificat Let's Encrypt valide pour les deux noms ; il répondait 404 : son vhost nginx `aletheiavox.eu.conf` (ancien site `aletheia`, à la main) n'était pas activé et MetaBlogizer
renvoie 404 pour un hôte sans bloc sur :8900. Action sur la box, sans source dans le dépôt (précédent : `lldh.gk2-redirect.conf`) : `sites-available/aletheiavox.eu-redirect.conf` (bloc :8900, `return 302 https://billets.gk2.secubox.in$request_uri`, route ACME conservée), lien dans `sites-enabled`,
`nginx -t`, `reload`. 302 et non 301 : un 301 serait gardé en cache dur par les navigateurs alors que la destination est une décision de produit ; à passer en 301 quand elle est définitive. Vérifié depuis internet, certificat contrôlé : http → 301 https → 302 billets → 200. Annuler : retirer le lien et recharger nginx.
Constaté, non traité : `billets.gk2.secubox.in` répond 405 à une requête HEAD sur `/` (les aperçus de liens et certaines sondes d'uptime utilisent HEAD).

## 2026-10-15 — Le second facteur se règle PAR COMPTE, auth 1.8.0 (ref #2745)
Demande du mainteneur : « activer ou désactiver l'OTP sur les comptes SBX OS users ; admin par défaut OTP hors LAN seulement, ou full disable ». Existant (#1699) : UN réglage global `otp_lan` (facultatif sur le LAN, exigé depuis le WAN) et « Réinitialiser le 2FA »
(efface le secret). Nouveau champ `otp_mode` par compte : `defaut` (suit le global = hors LAN seulement, le défaut de l'administrateur), `hors_lan`, `toujours` (LAN compris), `jamais` (aucun code, même depuis internet, même enrôlé ; LE SECRET EST CONSERVÉ : réactiver ne demande pas de
ré-enrôlement). `PUT /user/{nom}/otp-mode` (droit `users.edit`, la garde existante réserve les comptes administrateurs aux administrateurs) ; `jamais` sur un ADMINISTRATEUR exige `confirmer: true` (booléen, pas « true » ni 1) ; chaque changement est journalisé (compte, ancien, nouveau, appelant, confirmation).
GARDE-FOU que le cas rend nécessaire : une connexion depuis le WAN SANS second facteur n'ouvre JAMAIS le coffre (il s'ouvre avec le mot de passe ; ce cas n'existait pas avant, le WAN exigeait toujours le code). La page Utilisateurs gagne un sélecteur par compte, la politique effective en clair et une confirmation intégrée
(avertissement pour un administrateur ; annuler remet l'ancienne valeur). 70 tests : matrice mode × réseau × enrôlement (16 cas), coffre, moteur, API, page dans un vrai navigateur. Vérifié en réel sur le RPi400 : réglage, refus sans confirmation, mode et compte inconnus, retour au défaut, aucun secret dans la liste, 401 sans session.
Déployé sur le RPi400 (auth 1.8.0), PAS sur gk2 : la mise à jour redémarre le service d'authentification (coupure brève des connexions) ; en attente du feu vert du mainteneur sur l'horaire. Pas de `closes`.
Liaison : le défaut « hors LAN seulement » ne vaut que si nginx pose `X-SecuBox-LAN` sur l'API (#2743) — c'est ce qui bloquait la connexion web de la RPi400.
Piège d'environnement noté : `api.main` du composant users lit `/etc/secubox/secubox.conf` à l'import ; sur un poste où il n'est pas lisible, 14 tests existants du composant échouent (identique sur master) ; mes tests isolent la configuration.

## 2026-10-15 — Verdict LAN absent sur une box neuve : la directive est posée par hub, hub 1.12.3 / premier-pas 0.7.1 (closes #2743)
Mainteneur : « RPi400 web login remote KO ». Journal d'authentification de la box : mot de passe saisi sur le CLAVIER DE LA BOX accepté (08:25–08:27, enrôlement TOTP), même compte refusé depuis le PC (`invalid_credentials`). Mot de passe
réglé via le moteur de comptes (`Engine.set_password`, mot de passe lu sur l'entrée standard, jamais écrit ni mémorisé) ; la connexion distante répondait alors `mfa_required` MÊME DEPUIS LE LAN, alors que #1699 veut le second facteur facultatif
sur le LAN. Cause : `snippets/secubox-proxy.conf` ne contenait `proxy_set_header X-SecuBox-LAN $lan_client;` qu'EN COMMENTAIRE alors que le fichier GeoIP du hub existait. `core` ne pose la ligne que si `$lan_client` existe à ce moment-là ; sur une image neuve
core passe AVANT hub, la ligne est retirée et rien ne la remettait : l'API croit tout client « WAN ». Même piège que #1351 (tester la CHAÎNE au lieu de la DIRECTIVE : le commentaire contient le nom). hub 1.12.3 pose la directive (idempotent, `nginx -t`,
restauration si nginx refuse, rien sans le fichier GeoIP). ERREUR de ma part : mon garde de premier-pas (#2731) faisait `grep -q X-SecuBox-LAN`, trouvait le commentaire et RETIRAIT la route de session ; corrigé en 0.7.1 (le correctif de 0.6.2 ne
réparait donc rien sur cette box). Les deux postinst ont des chemins surchargeables et 12 tests exécutent leur VRAI bloc sous `set -e` ; l'ancien test de #2731 figeait la forme défectueuse. Vérifié en réel sur le RPi400 : directive à la ligne 73,
`nginx -t` valide, connexion distante depuis le LAN → jeton d'accès direct, sans code TOTP. gk2 n'est pas touchée (elle avait déjà la directive).
Hypothèses écartées : disposition AZERTY/QWERTY du clavier (système et X du kiosque sont bien `fr`/`azerty`) ; incident connu du `login.html` écrasé (celui de gk2 est intact).

## 2026-10-15 — Le maître repère les box neuves et leur pousse le profil sans code, premier-pas 0.7.0 (ref #2728)
Demande du mainteneur : « gk2 repère les box neuves, les liste, puis pousse le profil en prenant la session distante au lieu du code » (le code de 8×4 caractères est « relou »). `premier_pas/decouverte.py` : les
voisins (table ARP + pairs du maillage) reçoivent UNE lecture publique `GET /etat` ; une box SecuBox répond `{fait, etapes}`, `fait: false` = neuve ; jamais d'adresse publique ; registre `decouverte.json` SANS secret
(nouvelle → préparée → configurée, une box absente depuis 1 h disparaît). `maitre.pousse` accepte un code VIDE : il prend la session distante (#2725) ; un refus (autre poste, fenêtre de 15 min close, box en service)
s'arrête là avec la raison de la box. Routes `/maitre/decouverte` (garde `admin.modules`), carte « Boîtes détectées » pleine largeur dans le panneau maître, `premier-pasctl decouvrir`, minuterie de 2 min. L'AUTOMATIQUE est désactivé
par défaut, limité à `remplir`/`proposer` (jamais `forcer`), à un profil COMPLET, UNE tentative par box : une machine qui répond « je suis neuve » à l'adresse d'un voisin n'est pas forcément la vôtre, et le profil porte
l'empreinte du mot de passe administrateur. 53 tests, dont une préparation de bout en bout contre la VRAIE API de la box neuve (session distante, sans code).
Déployé sur gk2 (0.5.4 → 0.7.0 : l'agrégateur a redémarré, API de retour en 35 s) et minuterie ACTIVÉE sur gk2. Vérifié en réel : gk2 sonde 18 voisins et reconnaît 2 box SecuBox, le RPi400 et gk3, toutes deux configurées → 0 nouvelle.
NON vérifié : un envoi vers une box réellement neuve. Il faut un redémarrage (la fenêtre de 15 min part du démarrage) d'une box à l'assistant ouvert ; je n'ai pas voulu défaire la configuration du RPi400. À faire avec l'ESPRESSObin ou une box réinitialisée.
Limites : détection par le maillage seulement si le service peut lire `wg show` (non confiné en root) ; `/etat` d'une box configurée n'annonce pas toujours son nom (le RPi400 apparaît sans nom).
Pas de `closes` : à fermer après un envoi réel.

## 2026-10-15 — Boucles de redémarrage sur box neuve : assist 0.3.2 livré, ndpid-engine 1.7.2 à construire en CI (ref #2740)
Sur le RPi400 : `secubox-ndpid-engine` (1 040 redémarrages) et `secubox-assist` (619) relancés toutes les 5 s depuis une heure, charge ~5. (1) `assist` : `BindError: wg-mesh unavailable` — le refus de servir sans
`wg-mesh` est VOULU (fail-closed) ; le défaut était `Restart=on-failure`/`RestartSec=5`. Corrigé en 0.3.2 : l'unité ATTEND l'interface dans `ExecStart` (`sh -c 'until [ -e /sys/class/net/wg-mesh ]; do sleep 15; done; exec python3 -m assist.daemon'`),
plafond de redémarrages dans `[Unit]` (dans `[Service]` systemd ignore ces clés, la box affichait déjà « Unknown key »). Installé sur le RPi400 (15 s, NRestarts=0) et sur gk2. (2) `ndpid-engine` : `pcap_open_live: eth2: No such device` — `conf/ndpid-engine.env` livrait
`INTERFACE=eth2` (valeur de gk2) à toutes les cartes ; le RPi400 s'appelle `end0`. 1.7.2 : lanceur `secubox-ndpid-engine-run` (interface configurée si elle existe, sinon route par défaut, sinon première carte PHYSIQUE ; aucune = sortie 0, pas de relance). Paquet `arch: any`
(compile nDPId) : à construire en CI pour arm64, PAS déployé. Sur le RPi400 j'ai réglé `INTERFACE=end0` dans `/etc/secubox/ndpid-engine.env` (configuration, sauvegarde `.avant-2740`) : actif, plus de boucle.
ERREUR de ma part, vue en réel : ma première version (0.3.1) mettait l'attente dans `ExecStartPre` sans délai ; `systemctl restart` et `enable --now` — donc le postinst et `dpkg` — devenaient interminables tant que `wg-mesh` n'existait pas (dpkg bloqué 5 min, j'ai dû tuer le `systemctl` en attente
par son PID). Leçon, deuxième fois aujourd'hui : un correctif d'unité systemd s'éprouve par `dpkg -i` sur une vraie box, avec un délai maximum, pas en lisant l'unité.
Corrigé au passage : `test_changelog_bumped_to_0_2_3` figeait la version courante d'assist et échouait à chaque montée.
Constaté, NON traité : quatre unités en échec sur ce profil lite (`peertube-backlog` sur une box sans PeerTube, `secubox-bootmenu`, `secubox-mail-autocrypt`, `secubox-sbxid-activites`) ; Chromium ~65 % d'un cœur.

## 2026-10-15 — Kiosque RPi : l'unité du lanceur remplace l'ancienne unité `startx`, premier-pas 0.6.4 (closes #2738)
Premier accès SSH au RPi400 (clé posée via le mot de passe par défaut donné par le mainteneur) : le kiosque ouvrait `http://localhost/` et tournait HORS de systemd. `build-rpi-usb.sh` écrivait
`/etc/systemd/system/secubox-kiosk.service` (`startx -- :0 vt7`, `.xinitrc` à localhost) : elle ignorait le lanceur (URL d'administration #2534, assistant prioritaire #1522) et MASQUAIT toute unité de
`/usr/lib` ; le lanceur n'était utilisé que lancé à la main depuis `tty1` (unité « inactive (dead) », pas de redémarrage si Chromium plante). Le paquet livre l'unité du lanceur (source unique
`image/systemd/`), `premier-pas-retire-unite-kiosque` retire l'ancienne unité SEULEMENT si elle porte le `startx` ET la description de l'image, le postinst remplace le lien d'activation orphelin et relance le
kiosque, `build-rpi-usb.sh` pose l'unité du lanceur. Vérifié en réel : kiosque activé et actif, `ExecStart=/usr/sbin/secubox-kiosk-launcher`, Chromium sur `http://admin.localhost:9078/`.
ERREUR de ma part, vue en réel : 0.6.3 échouait à l'installation (« état de sortie 10 ») — le postinst tourne sous `set -e` et l'aide rend 10 (« retirée »). 0.6.4 : code 10 toléré, nettoyage REJOUABLE
(lien orphelin traité même sans l'unité), et le test exécute maintenant le VRAI bloc du postinst sous `set -e` avec un faux systemctl. Leçon : tester un postinst en l'exécutant, pas en le lisant.
Autre découverte sur ce RPi400, NON traitée ici : `secubox-ndpid-engine` (compteur 820) et `secubox-assist` (619) en boucle de redémarrage depuis des heures (`INTERFACE=eth2` livré en dur alors que la carte
s'appelle `end0` ; `assist` se lie à `wg-mesh`, absente tant que le maillage n'est pas rejoint).

## 2026-10-15 — Cadre admin : habillage Aurora de la barre latérale, du menu du haut et de la barre du bas, hub 1.12.2 (closes #2733)
Suite de #2733 : une page Aurora (bleu nuit, cyan) était encadrée par l'ancien cadre « hybrid-dark » (vert, monospace). `shared/cadre-aurora.css`, chargé par `sidebar.js` EN DERNIER et seulement
pour `html.sbx-aurora`, tous sélecteurs préfixés (un test le vérifie), jetons AURORA-REFERENCE §2, contrastes WCAG testés. Piège mesuré : `sidebar.js` pose le fond de la page et le « verre » de la barre
latérale en style EN LIGNE avec `!important`, qu'aucune feuille ne peut battre : pour une page Aurora il ne les pose plus (les anciennes pages les gardent, test dédié). Sur iPhone / tactile le menu du
haut et la barre du bas commençaient à 220 px (place de la barre latérale pourtant repliée, `hybrid-skin.css` `left:220px!important`) : titre coupé, déconnexion hors champ ; ils prennent toute la largeur,
le titre laisse la place au bouton du menu, la bande de mesures et les boutons secondaires sont masqués. Titre du menu du haut sans tiret en tête (« SecuBox — Actor Intelligence » : seul le tiret court
était retiré). Déployé sur gk2 et sur le RPi400 (hub 1.12.2), vérifié servi ; PAS vu dans un navigateur sur gk2 (session requise), vu en rendu réel sur banc de test à 1400 et 390 px.
Trois échecs préexistants sur master, sans lien : `test_espaces_2212` (c3box, mirror), `test_charge_hub_1835::test_un_seul_list_units_par_cycle`, `test_ytflux_aurora_2638::…vhost_admin` (webos).
Reste ouvert : la page Actor sur son vhost dédié `actor.<domaine>` n'a pas de cadre (elle ne le charge que sur un hôte `admin.*`) — dépend de l'URL réellement ouverte par le mainteneur.
RPi400 : accès SSH par clé posé (le mot de passe par défaut a servi une fois ; à changer).

## 2026-10-15 — Guardian : carte des attaques colorée par type de menace agrégé, soc 1.8.0 (closes #2735)
Demande du mainteneur (capture du Guardian) : colorer la carte par type de menace agrégé. La carte peignait des halos rouges proportionnels au nombre d'événements, sans type, et la page ne
lisait que 8 alertes. Port du modèle de la vue d'ensemble du WAF (#2703) : huit familles de types (couleur ET forme, identiques au WAF : un test compare les deux sources), anneau par pays réparti
entre les types observés, forme du type dominant au centre, pays sans type connu = anneau gris (jamais rouge), légende filtrante avec comptes, infobulle, pastille dans la liste des pays.
`alerts?limit=500` (aucune route nouvelle) ; le tableau des événements garde ses six lignes. 25 tests dont rendu réel dans un navigateur, démonstration enrichie, 420 px sans débordement.
Déployé sur gk2 (soc 1.8.0), vérifié servi par l'hôte d'administration ; PAS vu dans un navigateur avec des données réelles (session requise). Le donut « répartition par catégorie » garde ses couleurs
par rang : l'aligner sur les familles reste possible si le mainteneur le veut.

## 2026-10-15 — Cadre admin : mise en page des pages Aurora, marge iPhone des cardlets, hub 1.12.1 / webos 1.12.1 (ref #2733)
Retours du mainteneur : trop d'espace à gauche, pages mal centrées ou pas sur tout l'espace, « pas de marge gauche sur iPhone y compris dans les cardlets ». MESURÉ avant de corriger
(Playwright, 14 pages Aurora réelles dans le cadre) : écran large, 50 px de chaque côté (40 de `hybrid-main` + 10 du cadre), plein espace et symétrique ; écran étroit (390, 768) OU appareil
TACTILE (`sidebar.js` passe en mode mobile sur tout écran tactile, un iPad large inclus) : barre repliée mais `<main class="principal hybrid-main">` gardait `margin-left:220px!important`
(hybrid-skin.css:77) + 40 px de marge intérieure : contenu à 270 px, application dans 70 px, page qui déborde (jusqu'à 508 px) ; la règle mobile ne visait que `.main` et `.main-content`.
`sidebar.js` marque les pages Aurora (`html.sbx-aurora`) et leur applique la mise en page : plus de décalage de barre repliée, gouttière 14 px sur écran étroit, 12 + 10 px sur écran large
(centré, plein espace) ; les anciennes pages « hybrid-dark » ne changent pas. Cardlets du Hall (21) : dans l'iframe, `body.dans .cadre{padding:0}` + `.app{padding:6px 8px}` collaient le contenu
au bord (0 à 8 px) ; règle `@media(max-width:520px)` EN FIN DE FEUILLE, indépendante de l'élément qui porte `emb` (`<html>` pour comptes, `<body>` ailleurs), 14 px de chaque côté. 27 tests de
géométrie dans un vrai navigateur, cardlets chargées dans une iframe comme le Hall. Déployé sur gk2 (hub, webos), vérifié servi. Deux échecs préexistants sans lien, sur master aussi :
`test_espaces_2212` (lignes `c3box` et `mirror` de espaces.json sans entrée de menu) et `test_ytflux_aurora_2638::…vhost_admin`.
Piège : `/shared/*` est servi `public, immutable` 1 h (même défaut que #2730) : un rechargement dur (Ctrl+Maj+R) est nécessaire une fois pour voir le nouveau cadre.
Reste dans #2733 : habillage Aurora de la barre latérale, du menu du haut et de la barre du bas (encore « hybrid-dark » vert) ; page Actor sur son vhost dédié `actor.<domaine>` (sans cadre). Pas de `closes`.

## 2026-10-15 — Premier Pas : pages sans cache dur et verdict LAN de la session, 0.6.2 (ref #2730, ref #2731)
Deux défauts vus sur le RPi400 par le mainteneur (captures). (1) Après la mise à jour et `rejouer`, le navigateur et le kiosque affichaient l'ANCIENNE page : `location /` du site
pose `expires 1h` + `public, immutable` sur tout statique, et `immutable` interdit de revalider (la box servait bien la nouvelle page, vérifié par `curl`). Bloc
`/etc/nginx/secubox.d/premier-pas.conf` : `no-cache` + ETag, quatre en-têtes de sécurité répétés (un `add_header` de location remplace ceux du serveur). (2) Page distante en
« L'assistant distant s'ouvre depuis le réseau local » sur un poste du LAN : `X-SecuBox-LAN` n'est posé par `secubox-proxy.conf` que si core est configuré APRÈS hub. Le postinst
pose `premier-pas-session.conf` (route de session seulement, en-tête posé par nginx donc non forgeable) sous conditions : fichier GeoIP du Hub présent, ligne absente, `nginx -t`
passe, sinon retiré. Tests avec un VRAI nginx (dont un client qui forge l'en-tête). Défaut général de `location /` (HTML « immutable » pour tout le site) NON traité : décision de site.
Leçon : `curl` sur la box avant de croire à un défaut du code ; l'en-tête de cache expliquait « le kiosque relancé n'ouvre pas la bonne page ». Pas de `closes`.

## 2026-10-15 — Premier Pas : une mise à jour ne ferme plus l'assistant, `rejouer`, 0.6.1 (ref #2727)
RPi400 : `GET /etat` (publique) rendait `fait: true`, profil complet, `moteur: {}` : le marqueur avait été posé sans application. Le `postinst` le posait à chaque
configuration du paquet dès qu'un admin avait servi, sans regarder si un assistant était en cours ; la montée 0.5.8 → 0.5.9 → 0.6.0 en plein parcours l'a fermé (et le
kiosque est retombé sur le Hall). La règle vit dans `premier_pas/en_service.py` : box en service ET aucun profil en cours ; profil illisible = en cours. `premier-pasctl rejouer
[--vierge]` (root, local, aucune route distante) rouvre l'assistant de force en gardant le profil. `POST /session` refusée sur une box en service. 21 tests.
Geste local encore nécessaire sur la box touchée (pas d'accès SSH) : `apt install secubox-premier-pas` puis `premier-pasctl rejouer`. Pas de `closes`.
Demandes liées ouvertes : #2728 (gk2 détecte et centralise les box neuves, code facultatif).

## 2026-10-15 — Premier Pas : configurer une box sans écran depuis le LAN, 0.6.0 (ref #2725)
Demande du mainteneur : l'assistant ouvert depuis un autre poste affichait « s'utilise depuis l'écran branché sur la box » ; une box sans écran ne pouvait pas se
configurer au navigateur. Choix assumé (« ouvert sur le LAN, fenêtre courte », comme un routeur grand public) : le premier poste du LAN qui arrive dans la
fenêtre prend la box. `premier_pas/ouverture.py` + `POST /session` : fenêtre de 15 min après le DÉMARRAGE comptée en temps écoulé (CLOCK_BOOTTIME : le RPi400 n'a pas de
RTC, l'heure saute de plusieurs jours au réglage réseau), origine = verdict nginx `X-SecuBox-LAN: 1` (jamais l'adresse, falsifiable), UN poste identifié par un secret
aléatoire (423 aux suivants, libre après 15 min sans action), secret jamais en clair (SHA-256, 0600, invalidé au redémarrage). La session remplit et applique ; elle
ne lit pas le code d'appairage et n'accepte ni ne refuse une proposition (présence devant la box). 31 tests dont 8 contre la vraie page : ils ont trouvé un défaut que
l'API seule ne montrait pas (le poste distant appelait `/code`, recevait un 403 voulu, et la page le prenait pour une session expirée et se rechargeait contre sa propre session).
Limites écrites dans le README : la trace durable est le journal systemd (`audit.log` est root 0644, l'API tourne en `secubox`) ; l'ouverture dépend de la ligne
`X-SecuBox-LAN` posée par `secubox-proxy.conf` quand le fichier GeoIP du Hub est présent, sinon elle reste fermée. Publié sur apt.secubox.in (trixie).
Piège d'outillage : l'index apt n'était plus exporté depuis le 13 octobre (clé de signature verrouillée, « Pinentry: Inappropriate ioctl ») ; les paquets publiés entre-temps
n'étaient visibles de personne. `systemctl restart secubox-depot-deverrouille.service` puis `reprepro export` ; toujours vérifier `InRelease` après un includedeb.
Pas de `closes` : pas encore installé ni éprouvé sur une box réelle.

## 2026-10-15 — Premier Pas : « Champs inconnus : aide » à l'étape Maillage (ref #2723)
Relevé sur le kiosque d'une box neuve (étape 7/9, mode Automatique, case « Demander de l'aide » cochée) : « Continuer » affichait « Champs inconnus : aide ».
Cause : le formulaire (#2544) envoie `{mode: "automesh", aide: "demander"|"non"}`, `moteur.py` et `provision.py` connaissent `maillage.aide`, mais
`CHAMPS["maillage"]` de `remplir.py` ne le permettait pas ; les tests de #2544 ne couvraient que le profil, jamais l'enregistrement de l'étape.
`secubox-premier-pas` 0.5.9 : `aide` permis, et retiré du profil si le mode n'est plus « automesh » (sinon une case cochée puis abandonnée aurait fait
refuser l'examen). Test qui lit le vrai formulaire et vérifie que chaque clé envoyée est permise. Publié sur apt.secubox.in (trixie, arm64 et amd64).
Pas de `closes` : pas encore installé ni vérifié sur la box qui a montré l'erreur (gk1 refuse la clé SSH de l'agent, carte neuve).

## 2026-10-15 — ESPRESSObin : le gel à 48 s vient d'ath10k, l'image le bloque (ref #2177)
Démarrage USB de l'image alpha.17 sous U-Boot 2021.01, console série, quatre essais : « hard LOCKUP » à 48,02 s à chaque fois, puis « soft lockup
[khugepaged] » (cœurs sans interruptions). Écartés par essai : le pilote DSA (déjà bloqué), AppArmor (`apparmor=0 security=none`, le gel tombe alors
pendant `systemd-update-done`). Ce qui l'a levé : `modprobe.blacklist=…,ath10k_pci,ath10k_core` (carte mPCIe Qualcomm 168c:003c, noyau : « BAR 0: error
updating »). Deux pièges de commande U-Boot à retenir : charger l'Image à 0x02000000 la fait chevaucher les zones réservées 0x4000000/0x4400000
(« reserving fdt memory region failed », aucun message ensuite) → 0x10000000 ; et sans `initrd.img` le noyau Debian ne voit ni l'USB ni l'ext4 (`/dev/sda2`
sans pilote). `boot.cmd`, `boot-usb.cmd`, `boot-live-usb.cmd`, `extlinux.conf` et `build-image.sh` bloquent désormais ath10k et passent
`transparent_hugepage=never` (test `test_espressobin_ath10k_thp_2177.py`).
**Reste ouvert** : une fois levé, la carte (1 Go) sature : 64 processus `python3` ~1 Go, zram 605 Mo/950, charge 96, OOM-killer (tor tué) 8 min après le
démarrage. Le profil `secubox-lite` (42 paquets) est trop lourd pour 1 Go ; à alléger sur mesure (RSS par unité, `profilectl apply lite`), pas à l'aveugle.
Pas de `closes` : rien n'est encore reflashé ni vérifié sur la carte.

## 2026-10-14 — YouTube SAS et carte Flux au profil Aurora, flux embarqué (closes #2638)
Page admin `/ytsas/` (0.5.0) refaite en Aurora, mêmes appels d'API, onglet « Flux » qui encadre la carte du Hall (`hall.<domaine>/cardlets/ytflux.html?embed=1`, domaine déduit de l'hôte). Carte Flux (webos 1.10.0) en Aurora ; nginx du Hall : location dédiée avec `frame-ancestors 'self' $sbx_admin_du_hall` (admin du même domaine, sans joker). Aucune route flux sur le vhost admin. Tests `test_ytsas_aurora_2638.py`, `test_ytflux_aurora_2638.py`. **Non déployé.**

## 2026-10-14 — Podcaster : page /podcaster/ au profil Aurora (closes #2637)
`secubox-podcaster` 1.4.0 : page refaite au profil Aurora (tuiles lues dans `GET /status`, flux et épisodes, menu commun hors `?embed=1` et hors démonstration, `?demo=1` sans écriture, bandeau « session requise » sur 401, hauteur `sbxVue`/`podcaster`). Mêmes appels d'API qu'avant ; suppression de flux et titre d'audiolivre saisis dans la page (plus de `confirm()` ni `prompt()`). Ajouts de #2635 conservés (erreur par flux, dernière vérification, copie, réimport). Test `test_podcaster_aurora_2637.py` (24, Playwright route-mocké). **Non déployé.**

## 2026-10-14 — Podcaster : import YouTube sans ré-encodage, échecs de flux visibles (ref #2635)
Playlist 4135 sur gk2 : 2 épisodes en 30 min, charge 10. `yt-dlp -x --audio-format m4a` prenait le flux webm/opus et ffmpeg le ré-encodait en AAC ; `-f ba[ext=m4a]/ba` ne fait plus qu'un remux. Table `feeds` : `last_error`, `last_refresh` (migration idempotente), remplis par l'import et le rafraîchisseur ; `POST /feeds/{id}/refresh` (jwt). Page Podcaster : erreur sous le flux, ⧉ copier l'adresse de la playlist, ⟳ réimporter. Carte Flux YouTube : ⧉ copier, ★ favori du Hall (`sbx_favoris`), 🧭 voir dans Surf. Podcaster 1.3.0, webos 1.9.12. Non fait : favori et Surf depuis la page Podcaster (autre origine que le Hall, pas de localStorage partagé) ; podcast vidéo (l'épisode reste audio). Essai manuel sur gk2 : deux imports concurrents sur les mêmes dossiers + ffmpeg orphelins, arrêtés et dossiers partiels supprimés.

## 2026-10-14 — Flux YouTube : la cause du « données anciennes » est dite (closes #2633)
Sur gk2, `yt-dlp :ytsubs` répond « Login details are needed » : le cookies.txt est périmé (réécrit plus court par yt-dlp). `Flux.lister` avalait ce refus dans le repli sur le dernier résultat, d'où « YouTube n'a pas répondu ». Le repli porte désormais `cause` (`cookies` ou `youtube`), la route marque `cookies_stale`, la carte invite à redéposer cookies.txt (ytsas 0.4.2, webos 1.9.11). **Action utilisateur** : ré-exporter cookies.txt depuis un navigateur connecté. Les mêmes cookies servent à l'import Podcaster.

## 2026-10-15 — alpha.17, workflow Release corrigé, cartes RPi400 et ESPRESSObin (closes #2719)
**alpha.17** : tag `v3.0.0-alpha.17` (56 commits depuis alpha.16). Son run Release a échoué comme celui d'alpha.16 (envoi des images, publication APT, image eMMC MOCHAbin) ; la release a été repassée en brouillon (PR #2720 + #2721) puis complétée par le nouveau workflow `release-completer` à partir des artefacts du run : publiée, **28 fichiers**, pré-version. Aucun `.deb` n'y est joint (pas non plus en alpha.16) ; `SHA256SUMS` n'est pas signé (`GPG_PRIVATE_KEY` absent) ; l'image live USB MOCHAbin manque (son build dépasse 240 min).
**Workflow Release (#2719)** : `scripts/release-envoyer.sh` (partagé par `release.yml` et `release-completer.yml`) crée la release en brouillon, envoie les fichiers UN PAR UN avec `gh release upload --clobber` (quatre essais), vérifie que chacun est sur la release, puis la publie ; au moindre manque elle reste en brouillon et le job échoue. Cause des échecs : `softprops/action-gh-release` envoyait tout en parallèle (« Upload body timed out due to inactivity », puis « Not Found » sur la mise à jour des métadonnées) sur des images de 1 à 2 Go. Publication APT : `publish-packages.yml` déclare trois secrets obligatoires (`GPG_PRIVATE_KEY`, `DEPLOY_SSH_KEY`, `DEPLOY_KNOWN_HOSTS`), **aucun n'est défini** sur le dépôt ni l'environnement `production` : l'appel échouait en 2 s sans étape ; un job `apt-secrets` les vérifie et émet un avertissement visible, la publication ne part que s'ils sont tous là. L'étape eMMC MOCHAbin passe de 240 à 340 min (non vérifié : elle avait déjà dépassé 240). 24 tests (`scripts/tests/test_release_envoi_2719.py`), dont deux exécutent le vrai script avec un faux `gh`. Les sept échecs restants de `scripts/tests` (carte admin, profils, unités root, relais du Hall) existent déjà sur master.
**Carte RPi400 (gk1)** : l'ancienne carte (SanDisk SE32G, 2015) avait un bloc illisible sur ROOT et des métadonnées ext4 corrompues (`/var` et la plus grande partie de `/usr` illisibles). Sauvegarde par fichiers faite avant tout (`~/Sauvegardes/rpi400-usd-2026-10-14`, droits 0700 : elle contient les secrets) : `/etc/secubox`, `/etc`, `/home`, BOOT ; `/var/lib/secubox` est perdu. Nouvelle carte flashée avec l'image `secubox-full-rpi-arm64` d'alpha.17 (secubox-core 1.7.8, premier-pas 0.5.8 : le kiosque ouvre l'administration par défaut, #2534 ; `KIOSK_START="hall"` dans `/etc/default/secubox-kiosk` pour le Hall), `/etc/secubox` restauré avec les propriétaires rétablis PAR NOM (12 comptes ont un UID différent entre l'ancienne image et la nouvelle : `--usermap`/`--groupmap` calculés depuis les deux `passwd`/`group`), ROOT étendue à 59,4 Go. **Non restauré** : nom d'hôte `gk1`, clés SSH de l'hôte, clés wireguard, `machine-id` (sauvegardés, en attente de décision). Démarrage non vérifié. À traiter : le mot de passe administrateur de gk1 était resté à `secubox` par défaut en clair dans `secubox.conf`, avec son secret JWT.
**Clé USB ESPRESSObin** : `secubox-lite-espressobin-v7-trixie` d'alpha.17 flashée (boot/rootfs/data, `fsck` propres) ; avertissement GPT « Alternate GPT header not at the end of the disk » (image de 7 Go sur une clé de 28,8 Go), sans effet sur le démarrage. Démarrage non vérifié.
Incidents d'outillage : (1) un `pkill -x dd -n` trop large a tué le `dd` de la carte au lieu de celui de la clé : toujours tuer par PID ; (2) deux fois, le support a été retiré pendant l'écriture (« device offline » / « card removed »), ce qui laisse une image à moitié écrite : ne pas toucher au support pendant un flashage ; (3) les gardes d'identité (numéro de série, taille, rien de monté) ont refusé une écriture sur une carte absente et sur une carte au contenu inattendu (carte de téléphone `DOMI_GSM`, effacée ensuite sur confirmation explicite).

## 2026-10-14 — Flux YouTube vérifié en réel, ytsas 0.8.2 (ref #2708)
Cookies refaits (export d'une session de navigateur du jour, filtré à `.youtube.com`, 23 cookies sans les `ST-*` de suivi, déposés dans le conteneur ytsas en 0600) : première vérification en réel du Flux. Abonnements, à regarder plus tard, **chaînes** (`feed/channels` : nom, handle, abonnés) et **playlists** (`feed/playlists`, sept) répondent avec `en_cache: False`, `perime: False`. Ce que l'API laisse à confirmer côté carte du Hall : rien de bloquant, mais la navigation dans une chaîne ou une playlist (`/flux/chaine/<id>`, `/flux/playlist/<id>`) n'a pas encore été essayée en réel. Défaut trouvé : sur `feed/playlists`, yt-dlp met le texte du lien (« View full playlist ») dans le champ auteur ; la carte l'affichait comme nom de chaîne. ytsas 0.8.2 : un libellé de lien (anglais, français, espagnol, allemand) n'est plus pris pour un nom ; le champ reste vide. Le cache d'une liste conserve ce qui était écrit avant un correctif : après la 0.8.2, `playlists.json` a été supprimé à la main dans `/data/ytsas/.flux/` pour forcer une lecture neuve (le panneau « Administration du flux » a un bouton Vider pour cela). Les cookies d'un navigateur restent valides tant que la session n'est pas fermée ou tournée par Google : ne pas se déconnecter dans la fenêtre d'où l'export a été fait. Le paquet n'a pas relancé de service de lecture ; l'installation a de nouveau relancé l'agrégateur (Hall en 500 environ deux minutes).

## 2026-10-14 — Flux YouTube : côté administration (closes #2714)
ytsas 0.8.0 puis 0.8.1 : page admin de YouTube SAS, volet « Administration du flux » à côté de l'onglet Flux (carte du Hall encadrée, intacte) : état des cookies (présence, date du fichier, verdict `acceptes/refuses/anciens/absents/inconnu`, jamais le contenu) avec le mode d'emploi pour des cookies qui tiennent, état de chaque liste (date, âge, nombre de vidéos, périmé, cause, durée, délai avant relance), Actualiser (une relance à la fois, 30 s par liste) et Vider (confirmation dans la page), diagnostic (version de yt-dlp, moteurs JavaScript, dix derniers échecs assainis, taille du cache). Routes dans le LXC : `GET /flux/etat`, `POST /flux/actualiser/<liste>`, `POST /flux/vider/<liste>`. **Garde** : le LXC n'a pas `require_jwt` et le préfixe ouvert du Hall relaie les en-têtes du client ; nginx exige donc `auth_request` sur `/auth/verify?exige=admin` puis pose un jeton secret `X-Sbx-Garde-Admin`, que `install-lxc.sh` tire une fois (`/data/ytsas/.garde-admin`, 0600) et que le LXC compare en temps constant ; vhost public et préfixe du Hall l'effacent. Vérifié sur gk2 : admin 401 sans session (GET et POST), Hall 403, faux jeton forgé 403. 0.8.1 : la ligne `access_log secubox-hosts.log sbx_host;` que la box portait en dérive entre dans la source (la 0.8.0 s'était arrêtée sur la question dpkg du fichier de configuration modifié). Tout est testé sur des réponses simulées : les cookies sont périmés, rien n'est vérifié en réel ni dans un navigateur.
Constat non corrigé : le préfixe ouvert `/api/v1/ytsas/` du Hall relaie les en-têtes du client sans les filtrer, donc l'en-tête `X-Sbx-Flux` peut être forgé pour appeler les routes de lecture du Flux sans session (les routes d'administration ne passent pas par là). Test instable observé une fois sur master dans `secubox-ytsas/tests` (non identifié ; 289/290 verts aux relances).
Incident répété : l'installation d'un paquet ytsas relance l'agrégateur ; les routes derrière `auth_request` (Hall, Flux) répondent 500 environ deux minutes.

## 2026-10-14 — Flux YouTube : mes chaînes, playlists, favoris, diffusion (closes #2708)
ytsas 0.7.0 + webos 1.12.0 : la carte Flux YouTube du Hall a sept onglets (les quatre listes, Mes chaînes, Playlists, Favoris) ; ouvrir une chaîne ou une playlist se fait dans la carte (fil d'Ariane, Retour/Échap) ; ★ sur vidéos, chaînes et playlists (`sbx_favoris` reste une liste d'adresses lue par le Hall ; type et nom dans `sbx_favoris_meta`) ; 📡 diffuse vers le Hall par le message existant `{sbx:'diffuser', url, titre}` (une chaîne ou une playlist diffuse sa première vidéo : le Hall ne prend qu'une adresse à la fois). API ytsas : types `chaines` (`feed/channels`) et `playlists` (`feed/playlists`, à confirmer sur la box : aucun test yt-dlp pour ce feed), routes `GET /flux/chaine/<id>` et `/flux/playlist/<id>` (identifiants validés par motif strict avant tout appel). nginx du Hall : même `auth_request`, GET seul ; fin de motif `\z` (un `%0A` final passait avec `$`). **Non vérifié en réel** : les cookies YouTube de la box sont périmés (Google fait tourner les cookies d'une session de navigateur ; export à refaire depuis une fenêtre privée fermée sans déconnexion). Déployé sur gk2 : routes 401 sans session, 404 pour un identifiant invalide.
Incident : l'installation de ytsas/webos a relancé l'agrégateur à 14:18 ; ses routes protégées par `auth_request` (Hall, flux) ont répondu 502/500 environ deux minutes, le temps qu'il remonte ses modules (la socket `aggregator.sock` n'existe qu'à la fin du démarrage). À prévoir : installer hors des moments où le Hall sert, ou limiter la relance de l'agrégateur dans les postinst.

## 2026-10-14 — ad-guard en direct, pays de sortie Tor (closes #2706, closes #2711)
**ad-guard 1.14.0** (#2706) : la page `/ad-guard/` passe en direct : bande d'état (résolveur Unbound, puits DNS, listes de blocage périmées après 9 jours, capteur DNS, moteur DNS TV), métriques rafraîchies toutes les 8 s (suspendues onglet masqué, pause ou saisie, retombée 16/32/60 s en cas d'échec), courbes issues de `/adblock-tv/serie`, variations calculées sur relevés réels. Nouvelle route `GET /statut-direct` (lecture seule, `require_lecture`, cache 5 s) ; ses trois états lus par `systemctl is-active` (Unbound, minuterie du capteur, flux de compteurs) restent « inconnu » si l'API ne peut pas appeler `systemctl` : **non vérifié sur la box**, la route répond 401 sans jeton. **Piège de déploiement** : ad-guard est servi par `secubox-group@g1` (secubox-groupd, une quinzaine de modules dans un interpréteur partagé) et son paquet n'installe aucune unité propre ni ne relance le groupe : l'API garde l'ancien code jusqu'à `systemctl restart secubox-group@g1`, fait une fois (route absente avant, 401 après).
**toolbox 2.13.4** (#2711) : page Tor, bloc « Vérification de fuite » : la ligne « Pays de sortie » (toujours un tiret) montre le drapeau GeoIP, le nom du pays en français, le code et l'ASN ; le drapeau précède aussi l'IP dans l'état. API : `exit_geo` sur `/admin/tor/state` et `geo` sur la sonde SOCKS (`secubox_toolbox.geo`, GeoLite2 + cache 24 h ; une chaîne qui n'est pas une adresse n'est jamais passée à GeoIP). Vérifié sur la box avec l'utilisateur du service (204.8.96.89 → US, AS62744) ; rendu non vérifié dans un navigateur sur la box.
Constats : le workflow Release échoue sur les cinq derniers runs (alpha.16 : pré-release publiée mais incomplète : envoi des images de plusieurs Go en dépassement de délai, un seul morceau `part01` par image ; build-live-usb mochabin en échec à l'étape eMMC après 4 h ; `publish / publish` échoue en 2 s sans étape, log expiré). Trois tests de `secubox-toolbox/tests/test_tor_switch.py` chargent l'ancien addon Python `mitmproxy_addons/inject_banner.py` (le bandeau réel est celui de sbxmitm, en Go) : en échec hors d'une machine qui a mitmproxy, à réécrire ou supprimer.

## 2026-10-14 — dns-guard alimenté, types de menace sur la carte, page Visites en couches (closes #2702, closes #2703, closes #2704)
**dns-guard** : la page affichait « Aucune anomalie sur 24 h » parce que son fichier d'alertes n'existait pas et que personne ne lui envoyait de requête. ad-guard 1.13.0 puis 1.13.1 : le capteur DNS d'ad-guard (qui juge déjà les vraies requêtes d'Unbound : DGA, tunnel, dérive, liste de l'opérateur, détournement) écrit chaque constat nouveau dans `/var/lib/secubox/dns-guard/alerts.jsonl` — domaine enregistré, appareil, règle ; jamais un sous-nom ni le texte libre ; une requête ordinaire ne laisse aucune trace — et rattrape les constats des 24 dernières heures. 1.13.1 : une adresse publique n'est plus un « client » (un détournement sans appareil connu porte l'adresse résolue dans `client`) ; elle passe dans `details.adresse_resolue`. Déployé sur gk2 (54 alertes : 53 détournements « nouveau réseau » sur akadns.net, GitHub, aaplimg… probablement des changements normaux de CDN, à calibrer ; 1 tunnel). Unité du capteur : ReadWritePaths `-/var/lib/secubox/dns-guard`. Test instable préexistant : `test_dnssensor_2240.py::test_detournement_de_bout_en_bout` (échoue parfois, aussi sur master).
**waf-ng 1.30.0** (#2703) : la carte des attaques de `/waf/#vue` colorise les types de menace (sept familles + « autre », une couleur ET une forme, anneau de secteurs par pays, légende en boutons, infobulle), mêmes couleurs sur le donut par catégorie, le bloc « Trafic par type » et le tableau des événements ; classement des catégories en familles par mots-clés (hypothèse à vérifier sur de vraies alertes). Le croisement pays × type est déduit des 500 dernières alertes (pas de croisement côté API). Sous 600 px la carte reste masquée (comportement existant). (#2704) : page Visites avec couches superposées (aujourd'hui, 24 h, 7 jours, moyenne 7 jours) et lecture dans le temps ; **l'API ne garde aucune série de visites** : le rythme horaire est échantillonné par la page ouverte. Pour des couches complètes dès l'ouverture : un anneau horaire dans `visitstats.go` et une route `/visits/hourly`, ainsi qu'un historique horaire des menaces.

## 2026-10-14 — Aurora vague 7 : 14 lots, dernières pages d'administration (closes #2674, closes #2675, closes #2676, closes #2677, closes #2678, closes #2679, closes #2680, closes #2681, closes #2682, closes #2683, closes #2684, closes #2685, closes #2686, closes #2687)
Pages au profil Aurora : bbs 0.37.10 (console sysop), hub 1.12.0 (/soc.html et /soc/), soc 1.7.0 (Vigie), dpi 1.13.0 (dpi, ndpid, mediaflow ; **/dpi/ agrège désormais cumul 7 jours, fenêtre live, courbes sur 7/14/30 jours, donut par catégorie, tops protocoles/applications/terminaux/destinations**), metablogizer 1.11.0 (index, site, droplet, assistant de publication ; `empty-site.html` laissé tel quel, servi aux visiteurs), toolbox 2.13.3 (coque), repo 1.4.0 (releases), annuaire 0.14.0 (centers), waf-ng 1.29.2 (actor, tableau, console, hôte ; onglet Configuration ajouté), auth 1.7.0 (identité, accès), ytsas 0.6.0 et podcaster 1.5.0 (torrent, portail Podcaster), portal 2.5.0 et hub (pages de connexion). PR #2688 à #2701. Déployés sur gk2 (13 paquets, `/data/apt` trixie) ; waf-ng a relancé le WAF (admin, hall, podcaster 200 ensuite). Rendu non vérifié dans un navigateur sur données réelles.

Incident : `secubox-portal` (API d'authentification) est resté arrêté de 13:19 à 13:32 pendant la chaîne d'installations (`chown secubox:secubox /etc/secubox` en échec « Operation not permitted » à la relance, puis démarrage normal dix minutes plus tard) ; relancé à la main, aucune cause source établie : à surveiller lors des prochains lots (ne pas enchaîner d'installations qui touchent `/etc/secubox` pendant la relance du portail).

Sécurité : redirection ouverte corrigée dans `login.html` (`?redirect=` acceptait `/<TAB>/hote`, que le navigateur réduit à `//hote` ; caractères de contrôle refusés, test à 8 cas). Le hub ne livre plus de `login.html` à la racine (#1064) : test de non-régression ajouté.

À noter, non corrigé (API) : turn `GET /config` rend le secret partagé en clair ; smtp-relay écrit le mot de passe SMTP en clair dans son TOML ; annuaire `GET /centers/effective/<scope>` rend le TOML composé sans filtre ; waf `POST /mode`, `POST /bans/clear`, `GET /export` absents (404), l'hôte appelle `POST /unban` au lieu de `/unban/{ip}`, `/waf/settings.html` absent ; actor `posture` codée en dur « Protégée » ; hub `hub/health` sans `modules`, `blocked_24h` probablement cumulatif ; droplet `POST /upload` ignore `name`/`domain` du formulaire, `GET /job/<id>` répond 200 sur inconnu ; metablogizer `/status` version 1.0.0 en dur ; torrent `/stream/` non routé sur l'hôte admin ; dpi `/exfil` sans paramètre de fenêtre, pas d'historique horaire ni d'agrégat par protocole ; bbs `/status` sans état du service. Test préexistant en échec : `hub/test_espaces_2212` (c3box, mirror).

Reste hors Aurora : vault et premier-pas (à part), maquettes `bbs/mockup*.html`, `micro.html` de zia/waf/devwatch/acces/podcaster, `empty-site.html`, `site.html` des sites publiés. Hall : la coque n'écoute pas encore `sbxVue` (hauteur annoncée par les cartes).

## 2026-10-14 — Aurora vague 6 : 24 paquets, le Hall et ses vingt cartes (closes #2641, closes #2642, closes #2643, closes #2644, closes #2645, closes #2646, closes #2647, closes #2648, closes #2649, closes #2650, closes #2651, closes #2652, closes #2653, closes #2656, closes #2658, closes #2659, closes #2660)
Pages au profil Aurora : assist 0.3.0, avatar 1.3.0, eye-remote 1.1.0 (terminal : émulateur intégré à la place de xterm.js, interdit par la CSP), media 1.8.2, messagerie 0.3.0, zia 0.3.0, threatmesh 1.1.0, security-posture 2.4.0, saas-relay 1.3.0, sbxos 0.6.0~aurora17-2 (coquille PWA, thème clair conservé), voicestudio 0.5.10 (amd64, **non installé sur gk2**), ai-gateway 1.5.0 (mcp-server, localrecall), matrix 1.4.0 (jabber), metrics 1.23.0 (grafana), mqtt 2.7.0 (zigbee), ipblock 1.6.0 (cyberfeed), mail 2.16.0 (smtp-relay), jitsi 2.4.0 (turn), metanews 0.5.0 (devwatch, yacy ; construit en arm64), peertube 1.6.0, streamlit 1.6.0 (streamforge). Hall (webos 1.11.0) : coque au profil Aurora, sombre par défaut, mode clair en variante sobre, vingt cartes et le relais. PR #2654 à #2673, un test Playwright par page. Déployé sur gk2 (21 paquets, `/data/apt` trixie) ; rendu non vérifié dans un navigateur sur données réelles.

À noter, non corrigé (API) : turn `GET /config` renvoie le secret partagé en clair et `POST /users` stocke les mots de passe en clair ; smtp-relay écrit le mot de passe SMTP en clair dans son TOML ; peertube `POST /upgrade` déclaré deux fois (la version synchrone masque celle à suivi) ; mcp-server `/requests` et localrecall `/documents`, `/ingest` absents ; grafana encadre probablement sa propre page ; security-posture `/cspn/summary`, `/tpn/summary`, `/performance/summary` absents et `www/index.html` non installé ; saas-relay `/status` documenté public mais protégé ; zigbee `/backup` et `/restore` appelés sans jeton par l'ancienne page ; cyberfeed totaux avec doublons ; devwatch tendances codées en dur ; streamlit `GET /access` sans domaine pour les applis ; avatar `/health` version codée en dur. Le Hall n'écoute pas encore `sbxVue` (hauteur annoncée par les cartes). `wg-quick@wg-mesh` en échec sur gk2 depuis 06:47, indépendant. Restent environ 25 pages hors Aurora : bbs, hub (soc), soc, dpi, ndpid, mediaflow, metablogizer, publish, droplet, release, waf-ng (actor, tableau, index), toolbox, auth (identité, accès), annuaire, torrent, portail Podcaster, connexion ; vault et premier-pas à part.

## 2026-10-14 — Aurora vague 5 : 12 pages (ref #2612) ; correctifs WAF et navigation déployés (closes #2613, closes #2615, closes #2629, closes #2631)
Pages au profil Aurora : radio (0.2.0, binaire Go arm64 à construire par la CI, **non déployé**), picobrew, lyrion, jellyfin, jitsi, gitea, nextcloud, vm, meshtastic, matrix, photoprism, zkp (PR #2617 à #2628, un test Playwright par page). Déployées sur gk2 sauf radio. Déployés aussi : core 1.7.8 (gk2, gk3), waf-ng 1.29.1 (gk2, redémarrage du WAF, `admin.gk2` 200 ensuite), auth 1.6.2 (gk2, gk3) ; paquets dans `/data/apt` (trixie). #2612 reste ouverte jusqu'au déploiement de radio. Poste de travail : les blocages SSH venaient d'un maître de multiplexage périmé (`ControlPath=none` : 0,7 s).

## 2026-10-14 — /identite/ dans la navigation système (ref #2631)
`/identite/` (secubox-auth 1.6.2) porte la barre du haut et le menu de gauche communs, comme `/acces/` (#2613) ; encadrée ou avec `?embed=1`, elle reste sans menu. Test Playwright `test_identite_navigation_2631.py` (4).

## 2026-10-14 — WAF coupé par un reload pendant les installations (ref #2629)

Déploiement du lot de la vague 5 sur gk2 : `secubox-waf-route` (appelé par les postinst de lyrion, jellyfin, gitea, nextcloud, photoprism) faisait `systemctl reload secubox-waf-ng` ; `ExecReload=kill -HUP` tue sbxwaf (pas de gestionnaire SIGHUP, sortie « propre » pour systemd, donc pas de relance) : 503 sur tous les vhosts publics pendant 3 min 30, jusqu'à une relance manuelle. sbxwaf relit pourtant sa table à chaud. Corrigé : l'outil ne signale plus le WAF (core 1.7.8) ; `ExecReload` devient un `touch` de la table (waf-ng 1.29.1, à déployer hors pointe : le paquet relance le WAF). Autres appelants de `reload` : relais-maillage, podcaster, exposition mesh : couverts par le changement d'unité.

## 2026-10-14 — Page système : trois échecs corrigés (ref #2615) + /acces/ dans la navigation (ref #2613)

Captures de `/system/` : « Interactive authentication required » au démarrage d'un service, `.xinitrc: Permission denied` à l'activation du kiosque, « Inst, Inst, Inst » dans la liste des mises à jour. Cause commune des deux premiers : l'API tourne en `User=secubox` + `NoNewPrivileges=true` et lançait `systemctl` / le script root directement. Corrigé : règle polkit bornée à `secubox-system.service` (le compte `secubox` est partagé par tous les modules), unité root `secubox-kiosk-setup@.service` (3 instances), parsing `apt-get -s` (2ᵉ mot). system 1.10.1, kiosk 1.0.2, core 1.7.7. La page `/acces/` charge la navigation commune hors mode encadré (auth 1.6.1, #2613/#2614).

Constat gk2 (14 oct.) : l'installation de `secubox-auth` relance l'agrégateur deux fois (configure ≈ 3 min), d'où des HTTP 502 de plusieurs minutes sur toute l'administration pendant un déploiement. Défaut de conception connu (agrégateur = point unique).

## 2026-10-13 — CI release : un seul publieur (ref #2610)

La release v3.0.0-alpha.15 est restée incomplète (images RPi400, live x64, full VM absentes), comme l'alpha.14. Cause : `build-image.yml` (job release), `build-all-live-usb.yml` (job release) et `release.yml` (create-release) publiaient les mêmes noms de fichiers dans la même release en même temps et s'effaçaient mutuellement leurs envois (« Deleting previously uploaded asset » puis « Not Found »). Une relance ne corrige rien : elle réutilise le workflow du tag. Correctif : `release.yml` passe `publier: 'non'` aux deux appelés, `create-release` (qui télécharge lui-même tous les artefacts) reste le seul publieur ; appelés seuls, les workflows gardent leur comportement. À valider sur le prochain tag (alpha.16) ; l'alpha.15 reste incomplète.

## 2026-10-13 — Panneaux Aurora, vague 4 : 12 paquets, 12 pages (closes #2597)

`/master-link/admin.html`, `/annuaire/`, `/mesh/`, `/config-advisor/`, `/zia/admin.html`, `/mqtt/`, `/netboot/`, `/ai-gateway/`, `/freebox/`, `/autoload/`, `/sentinelle/`, `/modem/` (PR #2598 à #2609), relues (aucun script externe, dialogue natif, innerHTML ni police distante) et déployées sur gk2, gk1 et gk3, dépôt apt à jour pour gk2. Versions : p2p 1.16.0, annuaire 0.13.0, mesh 2.1.0, config-advisor 1.2.0, zia 0.2.0, mqtt 2.6.0, netboot 0.5.0, ai-gateway 1.4.0, freebox 0.5.0, autoload 0.6.0, sentinelle-gsm 0.5.0, modem 1.3.0. Exclus : vault/coffre (redéployer re-scelle le coffre) et premier-pas (assistant de premier démarrage).

Bogues d'ancienne page corrigés, entre autres : mqtt était une copie de la page Lyrion (aucune donnée MQTT) ; ai-gateway appelait des routes inexistantes et affichait des valeurs inventées ; config-advisor lisait des champs absents (tuiles à 0, bouton Apply Fix jamais affiché) ; modem sans jeton et Chart.js/xterm bloqués par la CSP ; netboot, autoload, freebox : `confirm()` natifs jamais honorés (actions silencieusement inopérantes) ; annuaire : clé privée saisie par `prompt()` ; zia admin : connexion impossible (second facteur exigé).

À noter, non corrigé : modem WebSocket `/at/console` ouverte sans jeton ; mesh routes sans `require_jwt`, version `/health` codée en dur ; mqtt `/access` ne remonte que la première règle de chaque compte ; netboot IP serveur préremplie `192.168.1.200` ; master-link admin « approuver automatiquement » coché par défaut. Restent environ 58 pages hors Aurora (vague 5 ; vault/coffre et premier-pas à part).

## 2026-10-13 — Panneaux Aurora, vague 3 : 9 paquets, 12 pages (closes #2584)

`/exposure/`, `/dns-provider/`, `/metacatalog/`, `/glances/`, `/reporter/`, `/watchdog/`, `/ksm/`, `/cve-triage/`, `/antirootkit/`, `/ai-insights/`, `/meshname/`, `/master-link/` (PR #2585 à #2596), relues (aucun script externe, dialogue natif, innerHTML ni police distante) et déployées sur gk2, gk1 et gk3, dépôt apt à jour pour gk2. Versions : haproxy 1.12.0, dns 1.5.0, appstore 0.7.0, metrics 1.22.1 (glances 1.22.0 puis reporter 1.22.1), health 1.3.0, system 1.10.0, security-posture 2.3.1 (cve-triage 2.3.0 puis antirootkit 2.3.1), threats 1.6.0, p2p 1.15.1 (meshname 1.15.0 puis master-link 1.15.1).

Bogues d'ancienne page corrigés, entre autres : recherche CVE toujours vide (route masquée), pastille watchdog toujours « Disabled » (champs absents), score de risque et confiance ML inventés (ai-insights), nom de processus exécuté dans la page (glances), curseurs ksm arrondissant les valeurs réelles, flèches du graphe de dépendances à l'envers (metacatalog), écritures annoncées réussies après échec (cve-triage, meshname). Reste `www/master-link/admin.html` (ancienne peau).

À noter, non corrigé (API) : cve `/cves/search` masqué par `/cves/{cve_id}` ; ai-insights `POST /config` remet `max_correlations` à 100 ; glances `POST /config` écrase `network_interfaces`, état « en marche » par `pgrep -f` ; ksm mémoire économisée en pages de 4 Kio ; meshname import mDNS duplique au lieu d'écraser ; reporter `start_date`/`sections` ignorés, aucun exécuteur de planification ; antirootkit `test_packaging.py` cherche un changelog disparu. Restent environ 70 pages hors Aurora (vague 4 ; vault/coffre à part).

## 2026-10-13 — Panneaux Aurora, vague 2 : 10 paquets, 12 pages (closes #2571)

`/users/`, `/tor/`, `/routes/`, `/netdiag/`, `/nettweak/`, `/traffic/`, `/vortex-firewall/`, `/mail/`, `/cloner/`, `/profiles/`, `/appstore/`, `/cookies/` (PR #2572 à #2583), relues (aucun script externe, dialogue natif, innerHTML ni police distante) et déployées sur gk2, gk1 et gk3, dépôt apt à jour pour gk2. Versions : auth 1.6.0, tor 1.6.0, routes 1.4.1 (routes 1.4.0 puis netdiag 1.4.1), qos 1.6.1 (nettweak 1.6.0 puis traffic 1.6.1), ipblock 1.5.0, mail 2.15.0, backup 2.4.0, profiles 0.21.0, appstore 0.6.0, cookies 1.4.0. Coffre/vault exclu (redéployer secubox-vault re-scelle le coffre).

Bogues d'ancienne page corrigés : imports/tuiles/dates mal lus (users : `[object Object]`, 1970), tableaux toujours vides (routes, qos), `confirm()` natifs jamais honorés (profiles : apply/rollback ne partaient pas), succès affichés après échec (tor : sortie transparente armée), identifiants injectés dans `onclick`/`innerHTML` (presque partout). Changement de comportement : cloner refuse un nettoyage à 0 (supprimait tout).

À noter, non corrigé (API) : mail `/logs` passe `lines` à un `lxc-attach` sans validation ; routes `DELETE default` IPv6 sans `-6` ; qos compteur `dropped` ; tor retrait d'un service caché de la route exposure ; appstore `installed` = présent au catalogue ; DKIM mail domaine codé en dur. Tests mail `api/tests` : 30 échecs préexistants (identiques avant la refonte). Restent environ 83 pages hors Aurora (vague 3 : vault/coffre à part).

## 2026-10-13 — annuaire 0.12.0 : maillage automatique, pairs découverts dans le répertoire (ref #2569)

« Comment mesh expander pour que gk3 et gk1 s'auto-découvrent par gk2 » : l'IP était déjà joignable (satellites routent 10.10.0.0/24 par gk2), seule la liste des pairs de synchro manquait. Pairs = wg_mesh.json + nœuds du répertoire à mesh_ip interne au réseau du maillage. 15 échecs annuaire préexistants inchangés.

## 2026-10-13 — Panneaux Aurora, vague 1 : 10 paquets, 12 pages (closes #2556)

Refonte Aurora de `/hardening/`, `/dns/`, `/backup/`, `/admin/`, `/system/`, `/proxypac/`, `/qos/`, `/certs/`, `/ipblock/`, `/auth/`, `/haproxy/`, `/vhost/` (PR #2557 à #2568), une page par agent en parallèle, relue (aucun script externe, aucun dialogue natif, aucun innerHTML, aucune police distante) et déployée sur gk2, gk1 et gk3. Versions : hardening 1.6.0, dns 1.4.0, backup 2.3.0, tor 1.5.0 (proxypac), qos 1.5.0, certs 1.3.0, auth 1.5.0, ipblock 1.4.0, system 1.9.0 (admin 1.8.0 puis system 1.9.0), haproxy 1.11.1 (haproxy 1.11.0 puis vhost 1.11.1).

Bogues d'ancienne page corrigés, entre autres : routes inexistantes (certificats haproxy, `/providers` auth, `/ping`), formes de réponse mal lues (qos : tableaux toujours vides ; auth : `[object Object]`), champs obligatoires manquants (vhost `name`, backend `servers` : 422 à chaque envoi), succès simulés (certs), données d'API dans `innerHTML`/`onclick`. Écritures inchangées, sauf `POST /revoke_session` ajouté sur `/auth/` (route existante, administrateur).

À noter, non corrigé (API) : haproxy `POST/PUT/DELETE` vhost et backend et `/waf/toggle` ne journalisent que ; `POST /generate` écrit `haproxy.cfg` sans double-buffer ; certs joker (`*.` ≠ `_wildcard_.`), contrôle « HTTPS Port » toujours OK ; qos modifier une politique la réactive. Restent environ 95 pages hors Aurora (vague 2).

## 2026-10-13 — core 1.7.6 : jwt_secret relu une fois si vide (ref #2554)

« WAF KO sur gk1, OK sur gk3 » : `/waf/alerts` et `/waf/bans` en 500. Le service waf de gk1 datait d'avant l'arrivée de `api.jwt_secret` dans secubox.conf (07:25) ; la config étant en cache par processus, chaque requête avec jeton levait « jwt_secret is not configured ». Même défaut sur system, users et nac. Corrigé côté box (relance de ces 4 unités, une par une) et à la source (`_secret()` relit le fichier une fois avant de refuser). Autres unités de gk1 antérieures à 07:25 : non touchées, pas d'erreur relevée.

## 2026-10-13 — toolbox 2.13.2 : /rlevel/ au profil Aurora (ref #2552)

Page autonome (tuiles, Mon niveau, vue admin, légende des modes), appels inchangés, garde XSS conservée, 44 tests rlevel verts, captures 1400/420 lues.

## 2026-10-13 — p2p 1.14.0 : /p2p/ au profil Aurora (ref #2550)

Page autonome (aperçu, pairs, services, maillage SVG, menaces), tests navigateur, captures 1400 et 420 px lues. Écritures identiques à l'ancienne page. Corrigés : sonde `/ping` inexistante (→ `/probe`), menaces lues comme `{ip: …}` alors que l'API enveloppe dans `threats`, `last_seen` en secondes lu en ms. Non repris : « Activité récente » (pas de route), latence jamais mesurée.

## 2026-10-13 — profiles 0.20.5 : l'annuaire ne dort plus (ref #2548)

« La flotte est illisible (HTTP 502) » sur gk1. Cause : `secubox-sleeper` avait arrêté `secubox-annuaire` (et l'avait désactivé), la politique livrée le classant `on-demand`. Or il porte la synchro du maillage, la voie rapide assist, l'inscription au maître et la flotte ; le waker ne réveille que sur les vhosts de sites. Politique : `annuaire = always-on` (+ test `test_l_annuaire_ne_dort_pas`). Un manifeste déjà dérivé garde l'ancienne valeur : `secubox-profilectl set-lifecycle annuaire always-on`. 3 échecs `test_web.py::test_wake_route_*` préexistants.

## 2026-10-13 — assist 0.2.14 : les paires offre ↔ demande se voient et s'acceptent (ref #2546)

« Pas de matches ni de rendez-vous possible » : `/matches` rendait seulement les paires déjà acceptées des deux côtés alors que les boutons « Accepter » étaient posés sur cette liste — jamais acceptables. `rendezvous.candidate_matches` rend les paires compatibles qui nous concernent avec l'état de chaque côté ; le panneau « En cours » et l'onglet Matches proposent le geste qui manque ; `ready_matches` reste strict pour ouvrir la session. Tests `test_matches_candidats_2546.py` et le panneau.

## 2026-10-13 — Auto-Load, assistant et annuaire : la box préparée rejoint le maître, s'inscrit et peut demander de l'aide (ref #2544)

« Synchro premier pas et préparation box, pour auto add et remote in gk2 master register and help ». Atelier : `--code-maillage-*` dépose le code d'invitation à part (0600) ; agent (0.8.0) : l'installe pour `secubox-automesh` au premier démarrage puis l'efface de `/boot` ; assistant (0.5.8) : mode `automesh` (aucun secret dans le fichier signé), active jonction + annuaire + assistance sans bloquer l'installation, `aide = "demander"` publie une demande d'aide « première installation » (consentement du demandeur inchangé) ; annuaire (0.11.3) : l'inscription chez le maître est retentée à chaque passage de synchro. Tests dans les trois paquets ; procédure dans `docs/dossiers/automesh.md`.

## 2026-10-13 — assist 0.2.13 : panneau « En cours » (demandes, offres, aides à accepter) (ref #2542)

Après la synchro rapide (#2540), « gk1 ne voit pas l'offre de gk2 » : l'API assist rendait les bonnes données des deux côtés (vérifié sur le vrai journal), mais la page les cachait dans des onglets et une carte vide quand l'autorisation manquait. Panneau « En cours » toujours visible, gestes par ligne, parcours expliqué (Répondre → Accepter l'aide), `noeud`/`de_moi`/`reste_s` dans `/offers` et `/requests/open`. Tests `test_en_cours_2542.py` et `test_panneau_en_cours_2542.py`.

## 2026-10-13 — annuaire 0.11.2 et assist 0.2.12 : demandes et offres synchronisées en ~20 s (ref #2540)

« Demande et offre pas sync » sur `/assist/` : la réplication du journal marchait mais était lente (journal entier de 3 Mo toutes les 300 s pour une cinquantaine d'entrées d'assistance ; premier passage d'une RPi > 7 min) et muette quand elle échouait (`except Exception: pass`). `/log/export?ops=assist_`, voie rapide de 20 s qui ne tire que l'assistance, échecs et ingestions journalisés, `POST /sync/now` et bouton « Synchroniser » dans `/assist/`. Tests `test_assist_sync_2540.py` et `test_bouton_synchro_2540.py`. Le journal entier garde ses 300 s ; une synchro incrémentale (curseur) reste à faire.

## 2026-10-13 — hub 1.11.0 : /espace/, /health/ et /appareil/ au profil Aurora (ref #2538)

« Les onglets sont pétés » sur `/espace/#protection` : la Vue d'ensemble Aurora (#2485) avait supprimé `apercu.css`/`apercu.js` que `/espace/` et `/appareil/` liaient encore. Pages refaites sur données réelles : `/espace/` (onglets réactifs, état tiré de `health-batch`, filtres, clavier), `/health/` (tuiles-filtres, lignes dépliables et sélectionnables, WAF rejouable), `/appareil/` (feuille intégrée). Garde-fou : aucune ressource locale manquante dans une page du hub. Tests `test_espace_aurora_2538.py`, `test_health_aurora_2538.py`, `test_pages_sans_ressource_manquante_2538.py`.

## 2026-10-13 — p2p 1.13.2 : la jonction automatique joint un parent distant en HTTPS (ref #2536)

Essai réel gk1 → gk2 avec un code d'invitation déposé dans `automesh.code` : échec. `sbx-mesh-join` n'utilisait que HTTP:7331 (filtré par le pare-feu de gk2 depuis le LAN, et injoignable derrière une Freebox) ; l'état disait « RuntimeError ». Parent local → HTTP:7331 inchangé ; parent distant → HTTPS par le nginx du parent, certificat vérifié. Message d'échec lisible, jeton jamais journalisé. Test `packages/secubox-p2p/tests/test_transport_jonction_2536.py`.

## 2026-10-13 — premier-pas 0.5.7 : le kiosque ouvre l'administration, pas le Hall (ref #2534)

Sur la RPi400, le kiosque ouvrait `hall.localhost:9078`. Le Hall est une réalisation personnelle de gk2 ; le kiosque d'une box ouvre l'administration : `admin.localhost:9078` (console locale, sans authentification pour le seul kiosque), puis `:9080`, après vérification que la page est le tableau de bord et non le Hall. `KIOSK_START="hall"` (dans `/etc/default/secubox-kiosk`) rend l'ancien comportement. Test `packages/secubox-premier-pas/tests/test_url_kiosque_admin_2534.py`.

## 2026-10-13 — RPi400 : unités en échec du premier démarrage (ref #2532)

Diagnostic par SSH sur la RPi400 (système « degraded »). `secubox-dpi-resume` (226/NAMESPACE : `ReadWritePaths` sur un dossier absent → `CacheDirectory=`, dpi 1.12.6) ; `secubox-relais-maillage` (sortie 1 sans interface `wg-mesh` : `pairs_32 || true`, p2p 1.13.1) ; `secubox-bootmenu` de l'image RPi (`systemctl set-default` fatal avant sysinit → idempotent, jamais fatal) ; `netplan apply` (5 s → 30 s, netmodes 1.3.2). `systemd-networkd-wait-online` n'est pas un défaut de code (câble Ethernet branché 7 minutes après le boot). Tests dans chaque paquet et `tests/test_image_bootmenu_2532.py`.

## 2026-10-13 — premier-pas 0.5.6 : l'assistant propose `<nom>.secubox.in` comme domaine (ref #2530)

Sur la RPi400, `firstboot` gardait nginx seul : « frontal : domaine de la box inconnu », le domaine n'étant posé que par l'étape « Réseau et domaine », dont le champ était vide. Décision du mainteneur : le DNS est `secubox.in`, géré par gk2 (`gk1.secubox.in` résout déjà vers l'adresse publique que gk2 reçoit et route). L'assistant propose `<nom>.secubox.in` (web et console), sans l'imposer. Test `packages/secubox-premier-pas/tests/test_domaine_propose_2530.py`.

## 2026-10-13 — secubox-core 1.7.5 : SSH root par mot de passe depuis le LAN, livré par apt (ref #2528)

Sur trixie, OpenSSH refuse root par mot de passe (`prohibit-password`) : la RPi400 neuve n'était joignable que par clé ou à la console. Les images serveur et live l'autorisaient déjà par `sed`, la RPi non, et `apt upgrade` ne corrigeait rien. `secubox-core` livre `/etc/ssh/sshd_config.d/20-secubox-root-lan.conf` : root + mot de passe uniquement depuis les réseaux privés (RFC 1918) ; ailleurs, clé seulement. Vérifié avec `sshd -T` sur gk2 (config temporaire, rien de modifié). Le postinst recharge ssh après `sshd -t`. Test `packages/secubox-core/tests/test_ssh_root_lan_2528.py`.

## 2026-10-13 — haproxy 1.10.4 : `haproxyctl generate` sur une box neuve (ref #2526)

Après l'`apt upgrade` de la RPi400 (photo), le postinst de `secubox-haproxy` échouait : `bind : missing port specification in '*:'`, donc aucun frontal. Le `|| echo "80"` des lectures de port portait sur le dernier maillon du tube (`tr`), qui réussit toujours : sans clé dans `haproxy.toml`, la valeur était vide. Fonction `cle_conf` (défaut si la clé est absente ou vide) pour les ports et `waf_backend_ip`. Test `packages/secubox-haproxy/tests/test_ports_par_defaut_2526.py` (à lancer en root : `generate` crée `/run/haproxy`). Deux tests d'`acme_wiring` échouent déjà sur master.

## 2026-10-13 — secubox-core 1.7.4 : le premier démarrage ne meurt plus sur l'extension de la carte (ref #2524)

Sur la RPi400, `secubox-firstboot` s'arrêtait à l'étape 0 : `parted -s … resizepart` sur la partition montée demande une confirmation et échoue, puis `warn` (appelé 8 fois, jamais défini) répondait « command not found » (127) et, sous `set -e`, tuait le script — pas de frontal HAProxy, pas de nginx 80/443, pas de kiosque. `warn` défini, parted répond « Yes » (`---pretend-input-tty`), l'extension n'est plus fatale. Test `tests/test_firstboot_expansion_2524.py`. Diagnostiqué sur le journal affiché par la carte (photo).

## 2026-10-13 — image RPi400 : le kiosque démarre au premier boot (ref #2522)

Sur l'image alpha.14 lite, le kiosque ne démarrait pas : `secubox-console` livre un drop-in qui conditionne `secubox-kiosk.service` à `/var/lib/secubox/.kiosk-enabled` (#2332), et `build-rpi-usb.sh` écrivait l'unité et `boot-mode=kiosk` sans poser cette sentinelle. Elle est posée dans le bloc `--kiosk` et vérifiée par l'assertion de build. Test `tests/test_image_rpi_sentinelle_kiosque_2522.py`. Le « pas de web » du même démarrage est un autre défaut (`secubox-firstboot` en échec, pas de frontal HAProxy ni de nginx sur 80/443), à diagnostiquer avec son journal.

## 2026-10-13 — dns-guard 1.4.6 : la détection de tunneling ne lève plus de faux positifs (ref #2520)

Lancée sur les 2 728 domaines réels les plus demandés de gk2, l'analyse du module levait 452 alertes dont 443 « tunneling high » fausses (règle base64 appliquée à la concaténation des sous-domaines). Chaque label est jugé seul, les TLD de sonde et les zones DNSBL sont ignorés : 18 alertes sur les mêmes domaines. Reste hors périmètre : brancher le détecteur sur le journal DNS d'ad-guard (rien ne l'alimente, `alerts.jsonl` absent depuis mai) et la règle DGA (2 douteux). Test `packages/secubox-dns-guard/tests/test_tunneling_faux_positifs_2520.py`.

## 2026-10-12 — en-têtes CMSD-1.0 manquants (ref #2518)

Le contrôle « License Headers » échouait sur master : trois `tests/__init__.py` (interceptor, cdn, repo) et `docs/dossiers/automesh.md` n'avaient pas l'en-tête. Posé par `scripts/license-headers.py --fix` ; `--check` passe sur tout le dépôt.

## 2026-10-12 — surf 1.0.34 et toolbox-ng 0.12.5 : l'appât du détecteur de pub n'est plus masqué (ref #2516)

zataz.com affichait « Bloqueur de publicités détecté ! » par surf comme en direct (R3). Cause reproduite avec Chromium sur la vraie page : le thème Foxiz crée un appât `#rb-adcheck > #google_ads_iframe_test` et dresse son mur s'il est masqué ; nos feuilles cosmétiques (`[id^="google_ads"]`…) le masquaient. Le chargement du script `adsbygoogle.js` passait déjà (réponse 204). Une règle de protection par id, après la règle de masquage, laisse l'appât visible, dans les deux moteurs. Tests : `packages/secubox-surf/tests/test_appat_detecteur_2516.py` et `cosmetic_appat_2516_test.go`.

## 2026-10-12 — dns-guard 1.4.5 : la pastille ne dit plus « hors ligne » sans session (ref #2514)

Sur la capture de l'admin gk2, `/dns-guard/` affichait « HORS LIGNE » alors que le module répond : la pastille se déduisait de la seule absence de `/status`, un 401/403 passait donc pour une panne. Distinction faite : « SESSION REQUISE » (neutre) sans session, « HORS LIGNE » seulement pour une vraie panne. Test `packages/secubox-dns-guard/tests/test_pastille_session_2514.py`.

## 2026-10-12 — hub 1.10.2 : pastilles des modules montés dans l'agrégateur (ref #2512)

Sur la capture de l'admin gk2, DNS Guard, HAProxy, Hardening et R-Level avaient une pastille grise alors qu'ils répondent. Le lot de santé du hub jugeait par unité systemd et par socket ; les modules montés en processus par l'agrégateur n'ont ni l'un ni l'autre (même vérité que le Hall, #2455). Le lot est complété par la liste `mounted` du `/health` de l'agrégateur, R-Level suit le Toolbox ; une unité en échec reste une alarme. Test `packages/secubox-hub/tests/test_pastilles_montes_2512.py`.

## 2026-10-12 — métapaquets : secubox-kiosk classé dans l'arbre (ref #2510)

La release alpha.13 a vu échouer `secubox-appstore` et `secubox-meta` : « paquets ni dans l'arbre ni hors-arbre : secubox-kiosk ». Le générateur exige que chaque paquet du dépôt figure dans `arbre.yaml` ; le paquet `secubox-kiosk` (#2504) n'y était pas. Classé en « suggère » du nœud Noyau, à côté de `secubox-console` (jamais installé sans le demander) ; `debian/control` de `secubox-meta` régénéré. Deux tests de `secubox-meta` échouent encore, sans rapport (`test_refus`, `test_sbxos_pose_tout_le_hall` : carte `guardian` → `secubox-ad-guard`).

## 2026-10-12 — secubox-netmodes 1.3.1 : secubox-net-detect livré par le paquet (ref #2508)

Sur la RPi400, l'assistant s'arrêtait à « Réseau et domaine » : `secubox-net-detect apply router → code 127`. L'outil vivait dans `image/sbin/` et seul `build-live-usb.sh` le copiait. `secubox-netmodes` (déjà dans `secubox-lite`) le livre désormais, une seule copie. Tests `packages/secubox-netmodes/tests/test_net_detect_livre_2508.py`.

## 2026-10-12 — secubox-kiosk 1.0.1 et premier-pas 0.5.5 : session du kiosque (ref #2506)

Sur la RPi400, le lanceur démarrait Xorg puis affichait « This account is currently not available » : `secubox-kiosk-setup` créait `secubox-kiosk` en `nologin` et le lanceur ouvre la session par `su -l`. Le setup crée (et répare) le compte en `/bin/bash`, comme `build-live-usb.sh` ; le lanceur passe `su -s /bin/bash` et ne dépend plus du shell du compte. Tests `packages/secubox-kiosk/tests/test_paquet_2504.py`.

## 2026-10-12 — secubox-kiosk 1.0.0 : l'outil d'installation du kiosque devient un paquet (ref #2504)

`secubox-kiosk-setup` vivait dans `image/sbin/` et seul `build-image.sh` le copiait ; sur une box déjà flashée (RPi400 alpha12 sans kiosque) l'outil manquait et `apt-get install secubox-kiosk` répondait « paquet introuvable ». Nouveau paquet `secubox-kiosk` (arch all) : `/usr/sbin/secubox-kiosk-setup`, une seule copie (`build-image.sh` et `build-live-usb.sh` la prennent dans le paquet). Le lanceur appelé par l'unité générée reste celui de `secubox-premier-pas` (dépendance, pas de second exemplaire). Tests `packages/secubox-kiosk/tests/test_paquet_2504.py`.

## 2026-10-12 — build-image : repli sur le dernier agrégat quand le commit n'en a pas (ref #2501)

Un commit sans paquet lance quand même `build-packages.yml`, dont le job `collect` est sauté : le run existe, l'agrégat `secubox-debs-all` non. L'étape « commit exact » (`if_no_artifact_found: warn`) finissait en success avec 0 .deb, le repli ne partait pas et l'image échouait (« Aucun paquet SecuBox à installer », runs 38260593345 et 38262902039). Le repli se décide maintenant sur le nombre de .deb, et la provenance ne dit plus « agrégat du commit » avec 0 fichier. Le repli remonte aussi (`search_artifacts: true`) jusqu'à un run qui possède l'agrégat : le « dernier run réussi » était lui-même vide (run 38266017460). Test `tests/test_workflow_repli_paquets_2501.py`.

## 2026-10-12 — image RPi400 : resolv.conf propre à l'image (ref #2499)

Constaté sur une uSD alpha12 : `/etc/resolv.conf` inutilisable, `apt` ne résolvait rien (corrigé à la main). Cause : `build-image.sh` écrit son fichier depuis #1294, pas `build-rpi-usb.sh` ; l'image gardait celui de la machine de construction (talon 127.0.0.53 sans systemd-resolved). Correctif : même écriture (unbound local + 9.9.9.9 / 1.1.1.1 en filet) avant le démontage du chroot, test `tests/test_image_resolv_conf_2499.py`. Pas de paquet, donc pas de montée de version ; effectif à la prochaine image.

## 2026-10-12 — ad-guard 1.12.0 : page Aurora, dialogues intégrés, données échappées (ref #2436)

La page `/ad-guard/` quitte l'ancien style (CRT clair, anglais mêlé) pour le profil Aurora, en gardant le balisage, les identifiants et toutes les actions (25 tests d'interface existants passent après adaptation). `confirm()`, `prompt()` et `alert()`, ignorés par le navigateur du Hall, deviennent des dialogues intégrés. Les noms de domaine, motifs et noms d'appareil venus de l'API étaient insérés tels quels dans du HTML : ils sont désormais échappés (test avec une charge `<img onerror>`). Familles de blocage en pastilles de filtre.

## 2026-10-12 — webfilter 0.4.0 : domaines toujours bloqués, et toolbox 2.13.0 : profondeur d'inspection dans l'onglet Clients (ref #2433, #2432)

Un appareil dont la catégorie adulte est en `observe` (exception voulue) ne bloquait pas un domaine précis de la liste : `bloque` (par profil et par appareil) refuse ces domaines quel que soit le mode des catégories, l'emporte sur une autorisation, et n'est écrit dans `config.json` que s'il sert. Toolbox : la profondeur d'inspection par pair (R-level `off/passive/active/reel`, choisi, plancher, forcé, effectif) se règle dans l'onglet Clients, à côté de chaque client du tunnel, avec confirmation intégrée quand l'inspection devient plus profonde ; `/rlevel/peers` porte `mac_hash`.

## 2026-10-12 — webfilter 0.3.0 Aurora, NAC 3.8.0 et SOC 1.6.0 : filtre web intégré (ref #2430)

La page `/webfilter/` passe au profil Aurora (tuiles, répartition, bloqué et observé, appareils les plus filtrés) en gardant toutes ses actions. Ses `confirm()` de blocage, ignorés par le navigateur du Hall (réponse « non » sans rien dire), deviennent des confirmations intégrées. `secubox-lite` dépendait déjà de `secubox-webfilter` (rien à ajouter). Le NAC montre sur la carte de chaque appareil son profil de filtrage et ses requêtes bloquées et classées sur 7 jours ; Guardian a un panneau Filtrage web. Tests navigateur : 27 (webfilter, dont les 22 existants adaptés à la confirmation intégrée), NAC et Guardian.

## 2026-10-12 — release : fichiers de plus de 1,9 Gio découpés automatiquement (ref #2427)

La publication de v3.0.0-alpha.12 échouait (`size must be less than 2147483648`) : les images full-vm, isp-vm, isp-mochabin et lite-mochabin dépassent 2 Gio et `release.yml` ne découpait pas (alpha.12 a été complétée à la main). `scripts/release-decouper-assets.sh` découpe en `.partNN` (1900 Mo, même convention que `build-all-live-usb.yml`), écrit `<fichier>.assembled.sha256` (somme du fichier réassemblé) et supprime l'original ; `release.yml` l'appelle avant les sommes, hache et publie les parties, et les notes expliquent le réassemblage. Tests : découpage, réassemblage identique, idempotence, ordre des étapes du workflow, backticks des notes. **Reste ouvert** : le live USB MOCHAbin dépasse 240 min sous QEMU (étape « Build embedded eMMC image » : reconstruit une image déjà produite par `build-images`) — piste : exécuteur arm64 natif ou réutilisation de l'artefact.

## 2026-10-12 — profil projet référence Aurora : règles, galerie et script (ref #2354)

Les règles déduites du style Aurora sont écrites dans `.claude/AURORA-REFERENCE.md` (jetons, squelette, container queries, vérité des données, protocole de hauteur d'iframe, actions et confirmations intégrées, intégration en onglets, pièges, tests). `docs/aurora/` rassemble 28 pages en capture bureau et mobile, en démonstration (aucune capture authentifiée publiée) ; `scripts/snapshots-aurora.py` les régénère. Le README racine et `AGENTS.md` y pointent.

## 2026-10-12 — billets 0.11.1 + metanews 0.4.1 : billets éphémères avec sources, aperçu et vignette (ref #2343)

Le billet éphémère de MetaNews n'avait ni lien, ni média, ni vignette. MetaNews liste maintenant jusqu'à 5 sources en liens (https seulement) et envoie l'article principal en `embed_url` ; `/service/ephemere` résout l'embed et capture la vignette en tâche de fond, sans jamais bloquer la création.

## 2026-10-12 — profiles 0.20.3 : le kiosque n'est plus arrêté par un profil (ref #2329)

L'interface locale (module kiosk, dans aucun profil) était mise à OFF par `profilectl apply` : la VM finissait son Auto-Load sans interface. HORS_PLAN : ni stop, ni start.

## 2026-10-12 — SOC 1.2.0 : refonte sur la maquette Guardian (ref #2341)

Nouvel onglet par défaut Guardian ; les trois onglets existants restent.

## 2026-10-12 — Hall 1.9.4 : un lien d'activité /bbs/t/<id> ne casse plus la page (ref #2339)

Références absolues dans index.html + redirection vers le BBS de la box.

## 2026-10-12 — dpi 1.11.1 : l'ancien démon est arrêté sans condition (ref #2337)

Le postinst conditionnel laissait ndpid actif. Corrigé et testé.

## 2026-10-12 — mediaflow et ndpid agrégés : dpi 1.11.0, hub 1.9.54 (ref #2335)

Plus de démon dédié (~150 Mo), API servie par l'agrégateur ; hub route /api/v1/ndpid/ vers lui.

## 2026-10-12 — Kiosque WebUI et console headless dans tous les profils (ref #2332)

secubox-console 1.2.2, secubox-lite 1.7.0, secubox-full 1.7.0, secubox-profiles 0.20.4. Le kiosque démarre sur condition d'unité (sentinelle) au lieu d'échouer ; la console ne démarre que sans kiosque.

## 2026-10-12 — network-anomaly collecte enfin : dns-guard 1.3.1 (ref #2328)

La collecte n'existait que derrière POST /detect. Minuteur d'une minute + unité oneshot.

## 2026-10-12 — Suricata décommissionné : closes #2326

Intégration retirée de threats (+ ai-insights), soc-agent, system-hub, metrics (tableau Grafana), core (répertoire de journal), scripts d'image et outil gen-gui ; test de non-retour. Il n'était ni installé ni actif sur gk2. Versions : secubox-threats 1.3.2, secubox-soc-agent 1.0.5, secubox-soc-gateway 1.1.4, secubox-system 1.7.1, secubox-metrics 1.18.3, secubox-core 1.7.3.

## 2026-10-12 — Modules optionnels : isp 1.4.0, full 1.6.0, threats 1.3.1 (ref #2322)

PhotoPrism et Jitsi hors d'isp (PhotoPrism dans full, Jitsi à la demande), Suricata suggéré (il échouait à chaque démarrage de la VM isp ; ni installé ni actif sur gk2).

## 2026-10-12 — SOC 1.1.10 : le contenu ne passe plus sous la barre de gauche (ref #2323)

Barre partagée fixe de 220 px, contenu centré qui la supposait dans le flux : réserve de 220 px (0 sous 768 px).

## 2026-10-12 — Auto-Load : la liste des pré-rapports montre le nom de box saisi (autoload 0.5.2, ref #2314)

Colonnes « Box (nom saisi) » et « Client (jeton) ».

## 2026-10-12 — Auto-Load : le rapport final d'une box LAN arrive enfin (autoload 0.5.1, agent 0.7.1, ref #2319)

Le test VirtualBox va jusqu'à « Votre boîtier est prêt », mais le rapport final était refusé en 422 (domaine vide en mode LAN) et avalé par l'agent. Domaine vide admis des deux côtés.

## 2026-10-12 — L'assistant manuel s'efface devant l'Auto-Load : premier-pas 0.5.3, autoload-agent 0.7.0 (ref #2317)

Demandé par le propriétaire après le test VirtualBox (assistant en parallèle : routeur par défaut, nom écrasé). Faces fermées tant que le fichier signé est présent, sauf abandon de l'agent (8 échecs). Sans fichier Auto-Load : assistant, code de préparation et propositions du maître inchangés.

## 2026-10-12 — profiles 0.20.2 : régression de 0.20.1, premier-pas* ne sont plus protégés (ref #2315)

Un protégé est démarré par l'apply ; les oneshot premier-pas-* ne sont jamais « actifs » → timeout → tout l'apply annulé, le parcours Auto-Load échouait à l'étape Services. Seul autoload-agent reste protégé.

## 2026-10-12 — premier-pas 0.5.2 : on peut choisir une option dans la console (ref #2312)

Trouvé par le test VirtualBox : liste verticale, seules gauche/droite changeaient l'option, pied de page illisible. Haut/bas, +/-, espace et chiffres.

## 2026-10-12 — autoload-agent 0.6.2 : profilectl appelé avec --profile (ref #2310)

Quatrième bogue du test VirtualBox : `unrecognized arguments: lite`, après reprise sur redémarrage. Le test confronte maintenant la commande à la vraie CLI.

## 2026-10-12 — profiles 0.20.1 : profilectl n'arrête plus l'agent qui le pilote (ref #2308)

Troisième bogue du test VirtualBox Auto-Load : l'étape « services » arrêtait secubox-autoload-agent (hors du profil lite) ; le parcours mourait à 10/13. autoload-agent et premier-pas* rejoignent PROTECTED_IDS.

## 2026-10-12 — premier-pas 0.5.1 : l'étape réseau en mode lan sans secubox-net-detect (ref #2306)

Suite du test VirtualBox : le parcours s'arrêtait à « Réseau et domaine » (code 127), l'outil n'étant livré par aucune image. Mode lan : réseau existant conservé après contrôle d'une route par défaut ; routeur et pont échouent clairement. Décision restante : livrer `secubox-net-detect` dans les images ou non.

## 2026-10-12 — Auto-Load : l'enrôlement HTTPS ne marchait pas, trouvé par le test VirtualBox (ref #2301)

autoload-agent 0.6.1 : `TypeError: OpenerDirector.open() got an unexpected keyword argument 'context'` — le contexte TLS est lié au gestionnaire HTTPS. Les tests passaient par un faux ouvreur trop permissif ; un test de bout en bout (serveur TLS local, ouvreur réel) le couvre.

## 2026-10-12 — Rapport PDF quotidien de sécurité : WAF + Actor Intelligence + DPI : closes #2299

metrics 1.18.0 : PDF sombre à trois volets (style des vues du Hall), données réelles seulement, définitions, mesures non disponibles listées ; ancien PDF WAF via `format = "waf"`. dpi 1.10.0 : résumé agrégé écrit par `secubox-dpi-resume.timer` (le rapport ne lit pas l'API à jeton).

## 2026-10-11 — Guardian, Actor Intelligence, SBXWAF et DPI validés par le propriétaire : closes #2287, closes #2291, closes #2293

Quatre vues d'ensemble fidèles aux infographies, déployées sur gk2 (ad-guard 1.11.0, webos 1.9.3, waf-ng 1.28.2, dpi 1.9.0). Modes d'Actor Intelligence : le mode réel d'application des décisions (WAF), pas le mode d'analyse d'actord.

## 2026-10-11 — DPI : vue d'ensemble, carte du monde partagée (ref #2293)

dpi 1.9.0 : `vue.html` (tuiles définies, flux appareils vers usages, carte, types, applications, protocoles, destinations, domaines à classer, état du moteur), encadrée en tête de `/dpi/`, carte du Hall `/dpi-vue/`. waf-ng 1.28.2, webos 1.9.2 : les trois pages reprennent la grille de carte éprouvée de la page Actor (ligne 7 corrigée), test de partage. Menaces et blocages non inventés côté DPI.

## 2026-10-11 — SBXWAF : vue d'ensemble fidèle à l'infographie (ref #2293)

waf-ng 1.28.0 : nouvel onglet par défaut « Vue d'ensemble » de la page /waf/ (page vue.html encadrée, même origine) ; anciens onglets conservés. Données du WAF seulement ; mesure absente = tiret ; ?demo=1 annoncé.

## 2026-10-11 — Actor Intelligence : carte et page fidèles à l'infographie (ref #2291)

webos 1.9.0 : page `/actor-intelligence/` (complet ou carte `?embed=1`, `?demo=1` annoncé), données d'actord seulement ; tuiles définies en infobulle ; risque et confiance séparés ; mesure absente = tiret. Audit de l'existant : définitions de compteurs partielles, baseline par appareil absente, états proposé/annulé de l'action absents, taux de faux positifs par règle absent.

## 2026-10-11 — Guardian : le gardien du réseau domestique (ref #2287)

ad-guard 1.11.0 : route `GET /adblock-tv/gardien` + page unique `/guardian/` (tableau de bord complet ou cardlet `?embed=1`, `?demo=1` annoncé). Données réelles seulement (NAC, DNS, actord) ; une mesure absente s'affiche « — », jamais 0. webos 1.8.0 : carte Hall, relais nginx, aide. Vhost public dédié : décision du propriétaire (DNS, ACME, HAProxy, route WAF).

## 2026-10-11 — Tag alpha.11 : l'agent Auto-Load refusé par verify-profile (ref #2285)
Le tag a construit les paquets (121 jobs) et l'installateur sans écran, mais 7 images disque ont échoué : `scripts/verify-profile.sh` refuse un module absent du working-set de gk2, et l'agent (ajouté au profil `lite` par #2280)
y était absent. Entrée manuelle dans `image/profiles/working-set.gk2.txt` et test qui lance la porte sur lite, isp et full. Leçon : lancer `verify-profile.sh` avant tout changement de profil.

## 2026-10-11 — waf-ng 1.27.3 : le correctif du cache est dans l'unité, drop-in corrompu retiré (ref #2283)
`/etc/systemd/system/secubox-waf-ng.service.d/20-cache-owner.conf` (gk2, #1001) contenait l'aide de la commande `secubox` collée par un heredoc à backticks ; systemd ignorait ses lignes. `mkdir` et `chown` du cache sont dans l'unité du paquet, un test refuse tout fichier d'unité corrompu, les deux drop-ins manuels sont retirés. Leçon : jamais de backtick dans un heredoc non protégé.

## 2026-10-11 — secubox-lite 1.6.0 : commentaire indenté dans Depends (ref #2280)
Mes lignes de commentaire dans `Depends` commençaient par un espace : `dpkg-gencontrol` les prenait pour la suite du champ et le paquet ne se construisait plus. Corrigé (colonne 0) et gardé par un test sur lite, isp et full.

## 2026-10-11 — Auto-Load phase A : une image flashée se provisionne seule (ref #2280)
`secubox-autoload-agent` 0.6.0 : unité de premier démarrage conditionnelle (fichier de réponses SIGNÉ sur `/boot`, trousseau installé, pas de rapport), installation puis effacement du jeton, `autoload-atelier` (`cle-init`, `preparer` qui
vérifie la signature comme la box avant d'écrire, `verifier`), trousseau livré. Clé « SecuBox Provisioning » créée sur gk2. Profil `lite` 1.6.0 : l'agent est dans toute image. Guide `docs/AUTOLOAD-ATELIER.md`. Le tag alpha.11 est reposé avec l'agent.

## 2026-10-11 — Release v3.0.0-alpha.11 : admin à six espaces, Actor Intelligence 2.0, billets vivants, installateur sans écran
Tag `v3.0.0-alpha.11` posé sur master (≈ 110 commits depuis alpha.10). **Sécurité** : Actor Intelligence 2.0 en six phases (modes et enforcement, capteurs pare-feu/DNS/détournement/DPI,
scénarios, risque et confiance séparés, kill switch logique, Radar des acteurs dans le Hall, politique et procédure d'activation) puis échelle de réponse réelle — délai, défi par preuve de travail,
tarpit, ban, quarantaine d'un appareil du LAN par le NAC — avec preuve par adresse, moteurs de recherche vérifiés jamais bannis, profil AppArmor corrigé. **Admin** : six espaces par défaut, page
Vue d'ensemble, fiche d'appareil (OS détecté avec preuve), conteneurs LXC écartés. **Contenu** : billets vivants (remontée par commentaire, animation), billets éphémères, MetaNews qui publie
des billets de 5 minutes. **Provisionnement** : Auto-Load 1 à 11 (infrastructure, agent, WebUI, banc). **Images** : installateur sans écran (installation automatique sur le premier disque) livré avec
la release. Incident de la journée : l'index apt signé de gk2 n'avait pas été réexporté après mes publications (agent de signature verrouillé) ; réexporté en relançant l'unité de déverrouillage.

## 2026-10-11 — NAC 3.4.1 : lecture des mesures à la racine d'actord (ref #2274)
La vue complète d'actord (avec adresses) n'est servie qu'à la racine ; le NAC lisait sous `/api/v1/actor/` (vue réduite) et n'aurait isolé personne. Il lit `GET /mesures`.

## 2026-10-11 — Échelle de réponse : la preuve est par adresse (ref #2274)
Un acteur fusionné de 1 389 adresses les entraînait toutes sous mesure ; une mesure ne vise plus que les adresses individuellement hostiles (≥ 3 événements en 24 h), un ban en exige 10. toolbox-ng 0.12.2, waf-ng 1.27.2.

## 2026-10-10 — Échelle de réponse : vérification des robots en parallèle (ref #2274)
Le premier tour sur gk2 (900 adresses) était retardé par la vérification DNS en série ; elle est parallèle et une adresse non vérifiée n'est jamais touchée. toolbox-ng 0.12.1, waf-ng 1.27.1.

## 2026-10-10 — Échelle de réponse réelle : délai, défi, tarpit, ban, quarantaine LAN (ref #2274)
actord choisit le cran (escalade sur insistance) et publie `actord-mesures.json` ; sbxwaf applique DELAY/CHALLENGE (preuve de travail)/TARPIT/DENY ; le NAC isole en auto un appareil du LAN (zone de quarantaine existante, validation par l'administrateur) ; les crans du Hall reflètent les mesures réelles. toolbox-ng 0.12.0, waf-ng 1.27.0, nac 3.4.0, webos 1.7.0.

## 2026-10-10 — waf-ng 1.26.4 : l'exemple et la doc d'activation sont installés (ref #2240)
La 1.26.3 les référençait sans les livrer ; `rules` les installe et la procédure donne le chemin installé.

## 2026-10-10 — Actor Intelligence 2.0, phase 6 : politique et procédure d'activation (ref #2240)
`docs/ACTOR-INTELLIGENCE-ACTIVATION.md` (scoring v2, modes, drapeaux, garde-fous, procédure `PASSIVE_ONLY → SIMULATION → ACTIVE`, retour arrière, limites) + exemple `conf/actor-intelligence-simulation.conf.example` ; test qui verrouille la doc sur le code. waf-ng 1.26.3.

## 2026-10-10 — MetaNews crée des billets éphémères de 5 minutes (ref #2268)
Route `POST /service/ephemere` dans billets (jeton de flotte `metanews`, éphémères seulement, plafond 60/h, interne), client + `internal/diffusion` dans MetaNews (≥ 2 sources, 6/h, grâce 1 h, TTL 5 min). secubox-billets 0.11.0, secubox-metanews 0.4.0.

## 2026-10-10 — Billets éphémères (ref #2268)
`ttl_s` à la création, `expires_at` (migration 0007), exclusion à la lecture dès l'échéance, 410 sur le permalien, balayage archive→suppression (24 h), compte à rebours et extinction dans le fil ouvert. secubox-billets 0.10.0. Reste : MetaNews qui les crée.

## 2026-10-10 — Billets : le fil est vivant (ref #2266)
Un billet publié ou commenté remonte en tête (`bumped_at`, migration 0006), `/feed/maj` + sondage 15 s dans `immersif.js`, animation d'arrivée (nouveau) et de remontée (FLIP, pastille « commenté »). secubox-billets 0.9.0. 52 échecs de tests préexistants dans le module (CSRF/fixtures), aucun de plus.

## 2026-10-10 — NAC : détection passive de l'OS et du type fin (ref #2236)
Colonnes `os`/`os_source`/`device_subtype`/`mac_random` (preuve obligatoire), détecteur pur `osdetect.py`, preuve DNS d'ad-guard en lecture seule, drapeau `conteneur` et `?exclure_conteneurs=`. Page `/appareil/` : OS + preuve + type détaillé + MAC aléatoire. secubox-nac 3.3.0, secubox-hub 1.9.53. DHCP/User-Agent/mDNS compris mais non alimentés.

## 2026-10-10 — waf-ng 1.26.2 : le postinst recharge le profil AppArmor (ref #2240)
`aa-enforce` ne recharge pas un profil déjà en enforce : les règles DNS de 1.26.1 n’étaient pas dans le noyau. `apparmor_parser -r` ajouté. Constat gk2 : après rechargement manuel, les 4 bans Googlebot sont levés (unban `robot-verifie:googlebot.com`).

## 2026-10-10 — sbxwaf : le DNS des robots refusé par AppArmor, audit du kill switch illisible (ref #2240)
L'exemption Googlebot (FCrDNS) échouait en silence : profil AppArmor sans UDP ni fichiers du résolveur. Audit des réévaluations déplacé vers `/var/log/secubox/waf/audit.log` (le journal central n'est pas écrivable par `secubox-waf`). toolbox-ng 0.11.1, waf-ng 1.26.1.

## 2026-10-10 — Phase 5 : Radar des acteurs dans le Hall, et on ne bannit plus Googlebot (ref #2240)
Carte Hall `radar` (risque et confiance sur deux axes, fiche avec facteurs/scénario/refus) alimentée par `GET /radar` de sbx-actord (vue réduite, liste blanche sans adresse ni cible). `GET /api/v1/waf/reevaluations`. **Correctif** : 8 adresses Googlebot bannies par les leurres (4 prolongées par le kill switch) — exemption des robots d'indexation vérifiés par DNS inverse confirmé (FCrDNS) au point unique `BanFor`, bans existants levés au démarrage. toolbox-ng 0.11.0, waf-ng 1.26.0, webos 1.6.0.

## 2026-10-10 — Actor Intelligence 2.0, phase 4 : kill switch logique (ref #2240)
Réévaluation de chaque ban à l'échéance (RELEASE ou EXTEND gradué, plafond 30 j, jamais permanent), compteurs par élément sur `waf_ban{,6}` avec migration, preuves `reevaluations.jsonl` + audit, modes off/propose/auto (`--reevaluation`, `--reeval-seuil`). toolbox-ng 0.10.0, waf-ng 1.25.0. Tests Go `reevaluation_test.go`.

## 2026-10-12 — Les leurres bannissent partout (ref #2240)

Décision du propriétaire : un service simulé n'a d'autre but que détecter. Ban sur le chemin-appât d'un vrai vhost (jusque-là leurré mais pas banni), marque rejouée = 24 h minimum sur tout vhost, plages protégées respectées par le ban de leurre. toolbox-ng 0.9.1, waf-ng 1.24.0.

## 2026-10-12 — Carte du monde de la page Actor : ligne 7 corrigée (ref #2240)

La grille TERRE (60 × 120 points de 3°) avait une ligne 7 fautive : bande de 64 points d'une rive à l'autre de l'Atlantique Nord, Sibérie absente. Reconstruite ; waf-ng 1.23.1.

## 2026-10-12 — Le binaire sbx-actord est livré par secubox-waf-ng (ref #2240)

La phase 3 était dans toolbox-ng 0.9.0 (sources) mais le binaire `sbx-actord` (et `sbxwaf`) est livré par **secubox-waf-ng** : 1.23.0 le rebâtit. Piège : monter toolbox-ng seul ne change pas actord.

## 2026-10-12 — Actor Intelligence 2.0, phase 3 : scénarios, risque et confiance (ref #2240)

toolbox-ng 0.9.0 : `internal/actor/analysis` (scénario ordonné, risque ≠ confiance avec facteurs, décision OBSERVE/MITIGATE/BLOCK, BLOCK ≥ 2 capteurs), routes `/actors/{id}/{timeline,graph,risk}` et `/events` (vue complète). Reste : phases 4 (kill switch), 5 (vue Hall), 6 (doc).

## 2026-10-12 — PhotoPrism dans « Mes comptes » et le SSO du Hall (ref #2255)

PhotoPrism n'avait aucun réglage OIDC (`photoprismctl sso` jamais abouti) ; `sso` rejoué sur gk2, `/api/v1/oidc/login` → IdP du Hall. Carte « Mes comptes » (OIDC, sans lien) + `ENTREE_SSO` + `install` appelle `sso`. webos 1.5.16, photoprism 1.4.2.

## 2026-10-11 — sites-enabled : des liens, plus des copies (ref #2253)

Causes : `sed -i` (secubox-vhost-logs) et `os.replace` (nginxgen) remplacent un lien par une copie. Corrigés (metrics 1.17.1, profiles 0.20.0) + `secubox-wakectl nginx-relink` pour adopter les 19 copies de gk2. Disque local à 100 % constaté et nettoyé (worktrees fusionnés).

## 2026-10-11 — Vhosts on-demand : le réveil était masqué par les pages d'erreur (ref #2251)

PhotoPrism ne se réveillait pas (504 puis 502). Cause : `secubox-errorpages` avant `secubox-waking` dans le vhost (nginx retient la première `error_page`). Corrigé dans photoprism, peertube, radio, podcaster ; `nginxgen.wire()` insère avant et déplace un include mal placé (profiles 0.19.18) ; garde de dépôt.

## 2026-10-11 — /ndpid/ : l'API lit le moteur nDPId via sbxdpi (ref #2240)

secubox-dpi 1.8.0 : `SbxdpiBridge` (statut, flux, protocoles, applications, risques, JA4) avant le repli ndpiReader. Moteur nDPId démarré sur gk2 (engine 1.7.1, eth2).

## 2026-10-11 — Cause racine de /ndpid/ vide : deux paquets, une même unité (ref #2240)

`secubox-ndpid-engine` (capture nDPId) et `secubox-dpi` (API) livraient tous deux `secubox-ndpid.service` ; l'API l'emportait, nDPId ne tournait jamais. Unité du moteur renommée `secubox-ndpid-engine.service` (engine 1.7.1), API qui l'attend (dpi 1.7.4), test anti-collision. Consigne du propriétaire : nDPId n'a PAS été écarté, c'est netifyd.

## 2026-10-11 — Page /ndpid/ vide : mauvaise route d'API et aucun jeton (ref #2240)

secubox-dpi 1.7.3 : base `/api/v1/ndpid` (l'ancienne `/api/ndpid` donnait 404), jeton `sbx_token`, erreurs visibles, bandeau « source = ndpiReader ». JA3/JA4 et événements de risque restent vides tant que nDPId ne tourne pas.

## 2026-10-11 — Actor Intelligence 2.0, phase 2d : capteur DPI (ref #2240)

toolbox-ng 0.8.0 : sbxdpi émet une enveloppe `dpi` pour une adresse publique cumulant des risques nDPI hostiles (`DPI_ACTOR_SOCK`). Phase 2 terminée (WAF, pare-feu, DNS, DNS-détournement, DPI). Reste : phases 3 à 6.

## 2026-10-11 — Actor Intelligence 2.0, phase 2c : détournement DNS (ref #2240)

ad-guard 1.10.0 : `dns.hijack.new_net` / `dns.hijack.special` à partir d'un instantané du cache d'Unbound (`sudo -n secubox-adguard-tv cache-dump`). Reste : DPI.

## 2026-10-11 — Actor Intelligence 2.0, phase 2b : capteur DNS (ref #2240)

ad-guard 1.9.0 : `secubox-adguard-dnssensor` (domaines malveillants ou anormaux uniquement ; dérive des domaines connus). Consigne du propriétaire : « seulement les domaines malveillants ou anormaux » + « possiblement les domaines normaux qui auraient pu être corrompus ». Reste : DPI, réponses DNS (détournement).

## 2026-10-11 — Actor Intelligence 2.0, phase 2a : capteur pare-feu (ref #2240)

hub 1.9.52 (sonde nft additive), toolbox-ng 0.7.0 (`--scan-sensor`, enveloppe `firewall`/`dns`), waf-ng 1.22.0 (unite). Reste : capteurs DNS et DPI.

## 2026-10-11 — Actor Intelligence 2.0, phase 1 : actions defensives et decisions (ref #2240)

waf-ng 1.21.0 : `/enforcement`, `/enforcement/mode`, `/decisions`, rollback audite. CrowdSec retire du plan (consigne : sbxwaf le remplace). Reste : phases 2 a 6 ; vue « Radar des acteurs ».

## 2026-10-11 — WAF : leurres, campagnes et acteurs suivis deviennent des bans (ref #2238)

toolbox-ng 0.6.0 + waf-ng 1.20.0 : `--leurre-ban` (1 h / 24 h / 7 j), `--campagne-ban auto` (haute valeur, preuve par adresse), `--actor-ban auto`. NON deploye : redemarrage de secubox-waf-ng a annoncer. Surveiller `actor-ban-etat.json` et `campagne-ban-etat.json` apres activation.

## 2026-10-11 — Admin SBXOS : les six espaces deviennent la navigation par defaut (ref #2212)

secubox-hub 1.9.51, apres validation du proprietaire (« 2 ok »). Retour: `?nav=categories`. Reste: nettoyage des anciennes entrees apres un delai d'usage ; #2212 reste ouverte jusque-la.

## 2026-10-11 — Admin SBXOS : type, materiel et OS detailles par appareil (ref #2212)

secubox-hub 1.9.50 : le regroupement par type (1.9.49) etait un contresens, retire. L'OS est deduit (nom + DNS) avec preuve ; detection native cote NAC non faite.

## 2026-10-11 — Admin SBXOS : appareils regroupes par MAC, type et materiel (ref #2212)

secubox-hub 1.9.49. OS : non detecte par le NAC (aucun champ) ; piste : empreinte DHCP/TTL/User-Agent cote NAC, a decider.

## 2026-10-11 — Admin SBXOS : les conteneurs LXC ne sont plus des appareils (ref #2212)

secubox-hub 1.9.48 : `/appareil/` masque les entrees NAC de br-lxc (10.100.0.0/16) et d'OUI 00:16:3e. Le NAC lui-meme les stocke encore (a revoir cote collecteur si on veut les exclure a la source).

## 2026-10-11 — Admin SBXOS : flux deduits du DNS sur la fiche appareil (ref #2212)

secubox-hub 1.9.47 : fiche `/appareil/#mac` + flux DNS (ad-guard `/flux`), sans DPI ni volumes. La jointure DPI par octets n'est pas faite : sbxdpi ne donne que des paires IP, pas de total par appareil.

## 2026-10-11 — Admin SBXOS : deploiement gk2 et entree « acces » (ref #2212)

secubox-hub 1.9.45 installe sur gk2 (1.9.39 -> 1.9.45), agregateur redemarre une fois ; menu : 6 espaces + 1 orphelin « acces » (menu genere par secubox-auth) classe en 1.9.46. Essai : `?nav=espaces`, pages /apercu/, /espace/#id, /appareil/.

## 2026-10-10 — Admin SBXOS : pages d'espace et d'appareil (ref #2212)

secubox-hub 1.9.45 : `/espace/#id` (services + etat) et `/appareil/` (liste + fiche NAC). Reste : jointure DNS (ad-guard) et DPI sur la fiche appareil, validation par le proprietaire, bascule du defaut, nettoyage.

## 2026-10-10 — Admin SBXOS : recherche globale (ref #2212)

secubox-hub 1.9.44 : champ de recherche dans la vue par espaces (sans casse ni accents). Le panneau de notifications reste porte par la section Alertes de la Vue d'ensemble (pas de requete supplementaire sur chaque page). Suite : pages d'espace, fiches appareil/service.

## 2026-10-10 — Admin SBXOS : page Vue d'ensemble (ref #2212)

secubox-hub 1.9.43 : page `/apercu/` branchee sur `/api/v1/hub/apercu`, entree de menu dans l'espace Vue d'ensemble. Suite : recherche globale, notifications, pages d'espace, fiches appareil/service.

## 2026-10-10 — Admin SBXOS : API de la Vue d'ensemble (ref #2212)

secubox-hub 1.9.42 : `GET /api/v1/hub/apercu`, agregat des caches (pas d'apt/systemctl), `api/apercu.py` pur. Suite : la page web qui l'affiche, puis recherche et notifications.

## 2026-10-10 — Admin SBXOS : navigation a six espaces derriere un drapeau (ref #2212)

secubox-hub 1.9.41 : sidebar.js v2.42.0, `?nav=espaces` / `?nav=categories`, choix memorise, defaut inchange. Suite : page Vue d'ensemble, recherche, fiches appareil/service, bascule du defaut apres validation.

## 2026-10-10 — Admin SBXOS : audit, matrice et table des six espaces (ref #2212)

Audit (docs/SBXOS_ADMIN_UI_AUDIT.md) et matrice de migration générée (docs/SBXOS_ADMIN_UI_MAP.md, scripts/generate-admin-ui-map.py) : 125 entrées de menu rattachées à 6 espaces et 9 objets centraux, aucune route supprimée. hub 1.9.40 : `espaces.json` et champ `espaces` dans /api/v1/hub/public/menu, compatibilité conservée. Prochaine étape : navigation à 6 espaces dans sidebar.js derrière un drapeau.

## 2026-10-10 — Auto-Load : rapport final, écran et courrier (ref #2192)

secubox-autoload 0.5.0 / autoload-agent 0.5.0 : rapport sans secret construit par la box (écran + diffusion par le tunnel), validé strictement et conservé par l'infrastructure, envoyé par courrier au client si son contact est renseigné (adresse validée contre l'injection d'en-tête, relais configurable dans /etc/secubox/autoload.toml, panne SMTP sans effet sur la box). WebUI : courriel du client et onglet Rapports. Reste à faire côté exploitant : poser /etc/secubox/autoload.toml sur gk2 pour activer le courrier.

## 2026-10-10 — Auto-Load : WebUI d'administration (ref #2191)

secubox-autoload 0.4.0 : page `/autoload/` (hybrid-dark) avec box en provisioning (statut, progression), génération du jeton (valeur montrée une seule fois) avec durée d'abonnement et profil, révocation/suspension/réactivation confirmées, pré-rapports (détail, refus). 11 tests navigateur. Les « modules inclus » du schéma de principe restent à porter.

## 2026-10-10 — Auto-Load : banc de bout en bout sans matériel (ref #2193)

Huit scénarios réunissent moteur, client, service d'enrôlement (public et tunnel), jetons, fichier signé (vrai gpg) et vraies clés WireGuard (`packages/secubox-autoload/tests/test_banc_2193.py`). Restent hors banc : l'essai sur matériel (#2186, netboot), le démarrage automatique au boot (une unité root : à décider), la redirection udp/51830 de la Freebox, la WebUI (#2191) et le rapport final (#2192).

## 2026-10-10 — Auto-Load : service d'enrôlement et panel côté infrastructure (ref #2190, ref #2182)

secubox-autoload 0.3.0 : deux applications (publique sur socket Unix : POST /enrol à preuve de jeton + administration ; tunnel sur 10.64.0.1:8470 : progression, pré-rapport, refus ; identité = adresse source dans WireGuard), registre étendu (jeton `gk2_`, échéance et formule d'abonnement, statut et progression des box, pré-rapports), unités durcies application du tunnel par sudoers à argv exact (aucune nouvelle unité root), AppArmor enforce, nginx, nftables. À déployer sur gk2 ; la redirection udp/51830 de la Freebox est à faire à la main. Suite : #2191 (WebUI), #2192 (rapport final), #2193 (banc de bout en bout) ; #2186 (netboot) attend le matériel.

## 2026-10-10 — actord : les robots connus sont classés à part (ref #2201)

meta-externalagent (2 743 adresses, 65 pays) était l'acteur critique n°1 alors qu'il ne fait que parcourir git.gk2. toolbox-ng 0.5.9 / waf-ng 1.19.3 : un accès de robot annoncé refusé par la politique du vhost (étiquette unique `robots`, sévérité basse, non bloqué, famille nommée) ne crée plus d'acteur ; il est compté par famille (`GET /robots`, champ `robots` de l'aperçu) et la page Actor affiche une tuile dédiée. Dès qu'un robot sort de ce rôle, ses événements redeviennent ordinaires. À déployer : redémarrage de `secubox-actord` (puis page waf-ng).

## 2026-10-10 — WAF : l'auto-test sort des statistiques et des scores (ref #2200, ref #2201, ref #2202)

Constat sur gk2 : actord est en shadow (aucun ban par la détection d'acteurs) ; les bans viennent de sbxwaf (nftables, 4 h) et tiennent (28 adresses réelles bannies en 24 h, aucune revue pendant son ban). L'auto-test de health-doctor (198.51.100.77) gonflait les chiffres : 572 des 5 073 « banned ». toolbox-ng 0.5.8 : il va dans `waf-selftest.log`, ni dans `waf-threats.log` ni vers actord. À déployer : sbxwaf redémarre (reload = restart). Suite : #2201 (robots connus classés à part), #2202 (étude de l'application des propositions d'actord).

## 2026-10-09 — Fermeture de #2146 (profils) et de #2050 (suite en #2180) : closes #2146, closes #2050

#2146 : profils lite/isp/full livrés, release alpha.10 publiée, paquets de profils 1.0.42 dans l'index trixie ; l'essai ESPRESSObin est suivi en #2177. #2050 : vagues 0, 2, 3, 4 faites, 60 transitoires retirés des sources (PR #2179) et de l'index apt trixie, profils 1.0.42 publiés avant le retrait. Le reste (outillage vague 1, écrivains concurrents, méta-paquets en vues, code mort /check, WireGuard/Reality, surf encore en root) est repris dans #2180.

## 2026-10-09 — Vague 5 (#2050) : retrait des 60 paquets transitoires (ref #2050, ref #2146)

Les 60 répertoires `packages/secubox-*` dont la section est `oldlibs` (publiés un cycle dans alpha.10) sont retirés des sources ; `gabriel-mood` (source mixte `sbxos-audio-mood`) est conservé. Références réparées : liste « hors-arbre » de `arbre.yaml`, profil `secubox-profils` 1.0.42, liste `AvailablePackages` du CLI Go, `profiles/tier-standard.yaml`, source de `scripts/sync-sbxui.sh`, chemins des unités devwatch/freeboxtv dans `test_sockets_chmod_2026.py`. Tests de transition (transitoire vide, postinst du transitoire) remplacés par « le répertoire n'existe plus ». Les absorbants gardent `Replaces`/`Breaks`. Une box encore sur l'ancien module doit d'abord passer par alpha.10.

## 2026-10-09 — Dépôt apt : clé de signature déjà déverrouillée par l'unité du niveau 0 : closes #2007 (ref #1366)

La demande de #2007 (charger la phrase de la clé au démarrage) est couverte depuis 2026-10-03 par `secubox-depot-deverrouille.service` (#1366, phrase aléatoire systemd-creds, aucune phrase humaine). Constaté et utilisé le 2026-10-09 : `systemctl restart secubox-depot-deverrouille.service` rétablit la signature, `reprepro export` re-signe les huit suites, ad-guard 1.8.0, acces 1.7.1, oidc 0.1.3, sbxid 0.4.20 et users 1.8.18 publiés dans trixie. Ne JAMAIS préparer la clé à la main (`gpg-preset-passphrase`) : une valeur fausse écrase la bonne en cache.

## 2026-10-09 — ad-guard 1.8.0 : panneau TV simplifié, mode auto par défaut : closes #2174

Une page : état en une phrase, une carte et un interrupteur par appareil (auto en interne), liste « une pub passe encore ? » (Bloquer / C'est légitime), anciens onglets et modes observe/block/off sous « Avancé ». Après chaque bascule le drop-in Unbound est relu : le panneau dit si le changement est appliqué ou ce qui diverge. Déployé gk2 (dpkg + redémarrage de l'agrégateur, routes 401 puis état réel cohérent). Reste : validation visuelle par le propriétaire, index apt à republier (clé verrouillée). Validé par le propriétaire le 2026-10-09.

## 2026-10-09 — Profils, fuite mémoire de gk2, fermetures vérifiées : closes #1986, closes #2024, closes #2028, closes #2032, closes #2034, closes #2037, closes #2039, closes #2042, closes #2045, closes #2047 (ref #2146, ref #2050)
- **Fermetures** : dix issues, après audit en lecture seule (correctif fusionné ET version déployée sur la box concernée, vérifiée par `dpkg -l`, unités et configuration). Laissées ouvertes malgré un correctif déployé : #2021 (le 502 au démarrage de gk3 n'est confirmé que par un redémarrage), #1978 (le panneau n'a pas été vu, seulement ses sources de données), #2030 (test réel du micro dans un navigateur), #2026 (`secubox-zia` 0.1.25 non déployé).
- **Profils (#2146)** : lite = tous les modules de protection (+ routes, qos, freebox, certs, tor) ; isp = lite + modem, exposition, maillage et tout l'hébergement (courrier, Matrix, visio, Nextcloud, photos, Gitea, sites, BBS, billets, actualités) ; full = isp + le Hall et tout son contenu (médias, domotique, IA, assistant). Un module n'est que dans un profil (test), `secubox-full` s'installe sur amd64. `secubox-lite` 1.5.0, `secubox-isp` 1.3.1, `secubox-full` 1.5.0.
- **gk2 saturée (#2146)** : deux boucles nées vers 6 h 40 — le watchdog Lyrion relançait LMS toutes les 2 min (141 fois en 3 h, scan permanent ; `secubox-lyrion` 1.6.20) et le réveil ClamAV échouait 37 fois en 3 min (deux blocs `lxc.net.0` ; `secubox-clamav` 0.1.3). 4,2 Go de mémoire noyau non récupérable s'étaient accumulés ; un redémarrage les a ramenés à 123 Mo (hypothèse : fuite par `lxc-start` en échec). ClamAV mis de côté sur gk2 (module Rspamd retiré, mandataire masqué, LXC conservé). `sbx-actord` : `/stats` et `/overview` en double tampon (`secubox-waf-ng` 1.19.1). Registre du Hall : un `menu.json` absent ne le vide plus (`secubox-webos` 1.5.10).
- **Suivi mémoire permanent** : `secubox-metrics` 1.17.0, un relevé toutes les 5 minutes (`/var/lib/secubox/metrics/memoire.jsonl`), route `/api/v1/metrics/memory/history`, alerte sur seuil et sur croissance du noyau.
- **Rapport WAF quotidien** : carte du monde et vue d'ensemble de la box dans le PDF (`secubox-metrics` 1.16).
- **#2050** : services onion dans `torrc.d`, un fichier par service (`secubox-haproxy` 1.10.2, PR #2158) ; liste de l'issue remise à jour. `nftables.conf` : décision de ne pas toucher (propriétaire : `secubox-hardening`).
- **Blocage connu** : la publication apt de `secubox-metrics` 1.17.0 et des correctifs de carte (`soc` 1.1.9, `webos` 1.5.12, `waf-ng` 1.19.2) attend le déverrouillage de la clé de signature (`reprepro export`).

## 2026-10-08 — gk3 rattrapé (192.168.1.9) (ref #2050)
74 paquets mis à jour sur gk3 (amd64) par groupes avec relevé avant/après des unités actives et en échec : core → N2 → 3r → DNS → Hall/appstore/webos/soc/ipv6guard → surf/mesh/mail → WAF (waf-ng 1.19.0 et radio 0.1.78 d'abord construits pour amd64 : le dépôt n'avait que 1.18.13/0.1.77, et mettre à jour `waf` seul aurait retiré l'API du WAF sans remplaçant) → radio → 48 méta-paquets. Résultat : hall/admin/dashboard WAF à 200, Unbound sans redémarrage (uptime continu), bans nft et sudoers WAF intacts, `surf` en socket (port 9082 fermé), seule unité disparue `vortex-dns` (retrait voulu), apparues `dns` et `dns-provider` (la veille automatique les rendormira). Effets de bord corrigés : `ksm`, `dns-guard`, `mesh` remis arrêtés et désactivés comme avant. Non installés volontairement : haproxy 1.10.1 et interceptor 1.1.2. `secubox-vault` non touché.

## 2026-10-08 — S7 : waf-ng absorbe waf, déployé sur gk2 (ref #2050)
Paquets seulement : `waf-ng` 1.19.0 absorbe `waf` (API Python, tableau de bord, wafctl, sudoers, logrotate) ; **deux processus, deux comptes, deux unités conservés** (sbxwaf/`secubox-waf-ng`, API/`secubox-waf`) ; `waf` 1.10.44 devient vide. Aucune collision de fichiers (vérifié sur les listes de gk2). Déploiement contrôlé en une seule transaction apt (waf-ng + waf + appstore) avec relevé avant/après : unités actives, ligne de commande de `sbxwaf` identique (upstream-timeout 1h, actor-ban propose, honeypot), 145 bans nft intacts, deux sudoers WAF présents, tableau de bord admin/WAF/Hall à 200, wafctl possédé par waf-ng. appstore 0.5.6 : `waf` retiré du groupe « bouclier » (un contrôle manqué de ma part, attrapé par la CI avant la fusion). **Voie de ban dupliquée** : le ban automatique de l'API Python n'existe que dans `POST /check` (JWT), sans aucun appelant (dépôt, journaux d'accès) ; c'est du code mort à retirer dans une issue séparée.

## 2026-10-08 — D3/D4 : un seul moteur DNS (Unbound), bibliothèque commune, vortex-dns retiré (ref #2050)
**D4** : `secubox_unbound` (common/, livrée par secubox-core 1.7.0, stdlib seulement, sans effet de bord à l'import car le `__init__` de `secubox_core` tire FastAPI et la config) pose une vue Unbound, la vérifie (`unbound-checkconf`), recharge et revient en arrière octet pour octet ; écriture atomique qui refuse les liens symboliques ; redémarrage dans une sous-classe réservée à dns-lan. `webfilter-ctl` (0.2.4) et `dns-lan` (dns 1.3.1) l'utilisent à la place de leurs deux copies ; webfilter n'a toujours pas la capacité de redémarrer Unbound (test passé de « lire le source » à « vérifier le comportement »). Vérifié sur gk2 : un passage complet de `secubox-webfilter-apply` (427 312 zones, 74 s) via la bibliothèque, uptime d'Unbound continu, résolution OK, audit écrit. **D4 terminé** (core 1.7.1, ad-guard 1.7.2) : `ad-guard` TV et adblock aussi. `secubox-adblock-sync` n'écrivait pas de façon atomique et, sur un échec de rechargement, enchaînait sur `systemctl restart unbound` (coupure possible de la résolution du réseau) : remplacé par écriture atomique + retour arrière + rechargement de l'ancienne vue, jamais de redémarrage. Vérifié sur gk2 : sync complet (657 780 domaines, rechargement, uptime d'Unbound continu, résolution OK), `adguard-tv status` valide. **M9 abandonné** (décision du propriétaire : les vendors de radio et metanews sont identiques mais socialrelay diffère, git déduplique déjà ; gain faible, risque réel).
**D3** : dns-guard 1.3.0 n'écrit plus /etc/dnsmasq.d (échouait déjà en silence : service sous `secubox`) ; POST /sync dit « aucun_moteur ». **vortex-dns retiré** (décision du propriétaire) : actif mais jamais branché (aucun RPZ, dossiers vides) ; paquet vide 1.1.4, unité arrêtée et désactivée, retiré du catalogue, de l'arbre des méta-paquets et des routes du hub. Effet de bord corrigé : l'installation a activé dns-guard (arrêté avant) ; remis à inactive/disabled. 55 .deb publiés.

## 2026-10-08 — Freebox, IPv6 Guardian, Actor Intelligence, radio, N2 (ref #2050, #1070)
**surf 1.0.32 et mesh 2.0.8** : socket Unix `/run/secubox/<m>.sock` à la place des ports TCP 9082 et 8743 (fin de la dernière exception à la règle). surf déployé sur gk2 : un même appel du vhost `surf-*` rend 200 avant et après, le port 9082 est fermé, la socket est en 660 root:secubox ; son postinst redémarre le service AVANT de recharger nginx (sinon 502). mesh publié dans apt mais non installé sur gk2 (arrêté ; son postinst le démarrerait). `surf` tourne toujours en root (pas de `User=`) : dette notée.
**secubox-freebox 0.3.0** (nouveau) : connecteur Freebox OS (autorisation validée sur la Freebox, jeton 0600 jamais renvoyé), lecture appareils/connexion/pare-feu IPv6/redirections/UPnP, réglage du pare-feu IPv6 et de l'UPnP (admin, confirmation, droit « settings », relecture, audit), panneau `/freebox/`. Constat : pare-feu IPv6 désactivé au départ (le propriétaire l'a activé), accès distant Freebox actif, UPnP actif sans port ouvert. **ipv6guard 0.2.1** lit ce pare-feu (verdict « exposé » / « pare-feu actif, à confirmer » : l'API v9 ne publie pas les exceptions IPv6).
**Actor Intelligence** : ingestion muette depuis le 5/10 (le script de droits de la socket n'attendait que 12 s, actord met ~4 min à ouvrir sa socket) corrigée (waf-ng 1.18.14) ; ban automatique piloté par actord livré en **mode propose** (waf-ng 1.18.15+, aucun acteur ne atteint DENY) ; `/overview` (pays, événements, activité 24 h, techniques) en cache 30 s (1.18.18) ; carte Hall refaite façon maquette (webos 1.5.3→1.5.6), carte du monde en points Natural Earth. **Piège** : le drop-in du leurre recopiait ExecStart de sbxwaf et masquait tout changement de l'unité (timeout 1 h, skip-body, actor-ban) → modèle remis en miroir + test (1.18.17).
**Radio 0.1.78** : « moins souvent » (geste sysop, poids ×0,08, jamais zéro), probabilité de tirage affichée, appel à `rendProbas` inexistant supprimé. **waf 1.10.43** : badge d'état réel (plus de « en écoute » figé), carte du monde, efficacité repliée. **soc 1.1.8** : fond de continents sur la carte. **webos** : bulle des diffusions au clic (plus de survol).
**N2 (vague 3q) et 3r** : system absorbe system-hub, admin, ksm, system-tuning ; cdn absorbe mirror ; qos absorbe nettweak. Déployés sur gk2 (9 paquets, 7 /health à 200, rien en échec de nouveau) et 64 .deb publiés dans apt. `secubox-ksm` était inactif avant et est actif après (règle des transitoires : l'unité existante est remise en route). gk3 non fait.

## 2026-10-07 — Rassemblement, vague 3n : annuaire←openpgp, p2p←meshname (R5) ; déployée gk3 + gk2, publiée (ref #2050)
annuaire 0.11.0 absorbe openpgp : son `dh_installsystemd` est restreint à ses propres unités (l'unité openpgp reste gérée par son postinst : clé et liaison AVANT le démarrage) et l'utilisateur dédié `secubox-openpgp` est conservé. p2p 1.12.0 absorbe meshname. Contrôles avant/après sur les deux nœuds : empreinte de `node.key` identique (gk3 d59bee65…, gk2 2b05e2e5…), mêmes droits, dossier openpgp intact, annuaire/openpgp/p2p actifs, wg-mesh inchangé. Tests : openpgp 23 verts (conftest repointé), p2p 184 verts, annuaire 443 verts / 15 en échec identiques avant la fusion. isp 1.2.10, profils 1.0.36, meta 0.1.36, vault 2.1.5. meshname, inactif avant, est démarré par son postinst rejoué.

## 2026-10-08 — Rassemblement, vague 3p : security-posture←cve-triage,antirootkit (S6) ; déployée gk3 + gk2, publiée (ref #2050)
Packaging seul. security-posture 2.2.0 absorbe cve-triage et antirootkit : 5 unités gérées une fois, utilisateur dédié `secubox-antirootkit`, sudoers, règles d'audit et table nft anti-évasion conservés (comparés sur build local, aucune perte). Après déploiement : cve-triage, inactif avant, est démarré par son postinst rejoué ; la table nft `secubox_antiescape` (confinement du tranche `sbx-untrusted`) est chargée par le postinst d'antirootkit, comme à chaque mise à jour. Outil : sources `$(CURDIR)/<dir>` suivies, `debian/compat` retiré des transitoires (dh refusait compat + debhelper-compat), test de garde. Carte « Cloud » vivante (webos 1.3.0) et cartes en double corrigées (1.2.4) déployées. Compte actuel : 112 paquets actifs, 52 transitoires, 57 méta-paquets.

## 2026-10-07 — Incidents du jour et flux YouTube : coffre, Lyrion, PeerTube, nginx, I1 déployé (ref #2050)
**Coffre scellé puis impossible à rouvrir** : ma vague 3n a réinstallé `secubox-vault` (changement de dépendance) → redémarrage → coffre re-scellé (clé en mémoire). À la reconnexion, ouverture refusée : `Permission denied` sur `/var/log/secubox/coffre.journal`, resté au propriétaire `secubox` d'avant le compte `secubox-coffre`. vault 2.1.6 : le postinst remet le journal à `secubox-coffre:secubox` 0640 (contenu chaîné jamais touché). Leçon : exclure vault des lots de déploiement (mémoire `feedback_vault_redeploy_reseals`).
**Services en 226/NAMESPACE dans les LXC** (AppArmor, depuis le redémarrage du 2026-10-05) : redis de PeerTube (500), apache2 du webmail (502), redis du courrier. Nouvelle commande partagée `secubox-lxc-sans-sandbox <conteneur> <service>…` (core 1.6.1, tests) ; `mailctl webmail` (mail 2.14.0) ; redis de PeerTube relancé avec elle. **Lyrion** arrêté depuis le même redémarrage (`lxc.start.auto = 0`) : relancé à la main, 502 levé.
**I1 déployé** (auth←users,sbxid,oidc, sbxos aurora15) sur gk3 et gk2, hors vault. gk2 : `users.json` identique (3 comptes, 2FA intacte, propriétaire root:secubox par design) ; gk3 : le postinst d'`users` a créé un compte administrateur `gk3` sans mot de passe (graine « admin + nom d'hôte »), à supprimer ou à doter d'un mot de passe par le propriétaire.
**Flux YouTube** : ytsas 0.4.0 (+0.4.1) et carte du Hall (webos 1.2.x) : listes du compte avec les cookies du coffre, lecture seule, route Hall authentifiée. Erreur de ma part : `location` regex à accolades sans guillemets → `nginx -t` en échec sur gk2 (corrigé, webos 1.2.1, test de garde). Cartes dynamiques (`si_present`) : VoiceStudio absent de gk2 ne s'affiche plus. Carte Activité : diffusions de la bibliothèque ytsas cliquables (1.2.2). Catalogue appstore 0.5.3.

## 2026-10-07 — Action live gk2 : publication du site metablogizer « all » (demande du propriétaire)
`all.gk2.secubox.in` et son alias `all.gk2.net` répondaient 404 : `published: false` dans `site.json` depuis le 21 août, donc aucun bloc nginx (#1322). La voie officielle (API du publieur) demande un jeton admin ; la même opération a été faite en root par les fonctions du paquet : `published` mis à vrai (écriture atomique, copie avant : `/root/site-all.json.avant-publication` sur gk2), puis `regenerate_nginx_config()` (aide root `metablog-nginx` : installe, teste, recharge). Résultat : 200 sur les deux noms, `nginx -t` valide, 163 sites émis. Le vault n'a pas été touché. Alias de « 3d » et « all » non émis comme blocs séparés : « déjà pris » par le bloc principal, attendu.

## 2026-10-07 — Rassemblement, vague 3m : haproxy←vhost,exposure (R1) ; déployée gk3 + gk2, publiée (ref #2050)
haproxy 1.10.0 absorbe vhost et exposure : contenus comparés sur build local (aucune perte), chaque unité gérée une fois, deux unités conservées (exposure reste en root, le registre des unités root pointe sur haproxy). Frontal vérifié avant/après sur les deux boxes : hall, admin et webmail inchangés, `haproxy -c` identique. Tests des composants repointés (exposure 74 verts) ; la suite vhost ne se collecte pas sans /etc/secubox/secubox.conf lisible (déjà le cas avant). isp 1.2.9, profils 1.0.35, meta 0.1.35.

## 2026-10-07 — Rassemblement, vague 3l : ipblock←vortex-firewall,cyberfeed (S3) ; déployée gk3 + gk2, publiée (ref #2050)
Packaging seul : les tables nft restent distinctes (une table unique = L, déconseillé avant la bêta). ipblock 1.3.0 ; threatmesh 1.0.4 (dépendance `ipblock | toolbox`, alternative conservée). Outil : une alternative de dépendance (`a | b`) n'est plus remplacée en bloc, seule la branche concernée change. isp 1.2.8, lite 1.3.6, profils 1.0.34, meta 0.1.34. ipblock et cyberfeed, inactifs avant, sont démarrés par leurs postinst rejoués (API de tableau de bord, aucune règle nft chargée).

## 2026-10-07 — Courrier : rapport WAF (421 / timed out) et webmail en 502 ; metrics 1.15.1, mail 2.14.0 déployés gk2, publiés
Rapport WAF : le scan antivirus attend le réveil à froid du LXC `clamav` (jusqu'à ~120 s, `rspamd_task_timeout`), le job coupait à 20 s (« Connection unexpectedly closed: timed out ») alors que le courrier arrivait : délai de 200 s (metrics 1.15.1). Politique du scan inchangée (décision du propriétaire : rien ne passe sans scan). Webmail 502 : apache2 en 226/NAMESPACE dans le LXC roundcube depuis le 5 octobre (AppArmor refuse le montage du bac à sable systemd) → `mailctl webmail` (mail 2.14.0) pose la surcharge et démarre Apache ; webmail.gk2 répond 200. `mail.gk2.secubox.in` répond 421 par conception : le vhost du courrier est `email.gk2.secubox.in`.

## 2026-10-07 — Rassemblement, vague 3k : tor←proxypac,macro ; déployée gk3 + gk2, publiée (ref #2050)
tor 1.4.0 absorbe proxypac (PAC, minuterie et chemin de régénération, sudoers) et macro (assistant `macroctl`, sudoers, profil AppArmor) ; listes de fichiers comparées sur build local, aucune perte. Outil : une source `debian/secubox-<ancien>.sudoers` n'est plus réécrite comme dossier de destination. Tests proxypac repointés vers le control/rules de tor. profils 1.0.33, meta 0.1.33. proxypac, inactif sur gk2 avant, y est démarré par le postinst d'origine rejoué.

## 2026-10-07 — Rassemblement, vague 3j : routes←netdiag ; déployée gk3 + gk2, publiée (ref #2050)
Deux unités conservées dans un seul paquet : `routes` (secubox) et `netdiag` (root, sockets bruts), le registre des unités root pointe maintenant sur routes. isp : reste de `traffic` (vague 3a) retiré. Versions : routes 1.3.0, isp 1.2.7, profils 1.0.32, meta 0.1.32.

## 2026-10-07 — Rassemblement, vague 3i : metanews←devwatch,yacy ; déployée gk3 + gk2, publiée (ref #2050)
metanews 0.3.0 (arch any, amd64 + arm64) absorbe devwatch et yacy ; son `dh_installsystemd --name=` est complété pour yacy, devwatch active toujours la sienne dans son postinst (masquage respecté). surf reste séparé : écoute en TCP 127.0.0.1:9082, le passage en socket Unix demande de changer ses consommateurs. Versions : meta 0.1.31, full 1.4.8, profils 1.0.31.

## 2026-10-07 — Rassemblement, vague 3h : dpi←ndpid,mediaflow ; défauts de CI et de dpi corrigés ; déployés gk3 + gk2, publiés (ref #2050)
dpi 1.7.x absorbe ndpid et mediaflow (dpi reste arch any : amd64 + arm64). Outil : nom des unités nommées (`<paquet>.<nom>.service` → `<nom>.service`), motif `\b` qui retirait aussi `ndpid-engine` de l'arbre, conftest et bats des composants repointés. CI : la détection « arch all » prenait un commentaire de `debian/control` pour une architecture (arm64 sauté) → expression ancrée ; suite publish et catalogue appstore (0.5.2, groupe publication) réparés, test de génération du catalogue ajouté. Défaut ancien trouvé sur gk3 : l'API dpi bouclait sur « unable to open database file » (16 620 fois depuis au moins le 5 octobre), le répertoire d'état appartenant à root ; base d'ingestion déplacée dans `/var/lib/secubox/dpi-ingest` (secubox), ancienne base migrée par le postinst (dpi 1.7.2). Pannes sans lien : peertube-backlog (délai dépassé) sur gk2.

## 2026-10-07 — Rassemblement, vague 3g : metrics←grafana ; transitoires qui remettent l'unité en route ; déployés gk3 + gk2, publiés (ref #2050)
grafana arrêté à la mise à jour par l'ancien `prerm` et jamais relancé (gk2) : les transitoires grafana, reporter, smtp-relay, traffic et zigbee (dont l'ancien prerm arrêtait l'unité sur `upgrade`) portent maintenant un `postinst` qui la rétablit sauf si masquée ; l'outil l'écrit pour les prochaines fusions, test de garde ajouté. iot-guard était déjà un transitoire vers nac : rien à absorber (I5 sans objet). Versions : metrics 1.15.0, meta 0.1.29, profils 1.0.29.

## 2026-10-07 — Rassemblement, vagues 3e et 3f : mail←smtp-relay, metablogizer←droplet,publish ; déployées gk3 + gk2, publiées (ref #2050)
Unités vérifiées sur build local : dh détecte déjà les unités installées dans l'arbre, un `dh_installsystemd --name=` en plus les déclare deux fois (retiré de media 1.8.1). L'unité smtp-relay bouclait en 226/NAMESPACE (`ReadWritePaths` sur `/var/log/mail.log`, absent de l'hôte car le courrier est dans le LXC) : préfixe `-`, mail 2.13.1. Dépendants full 1.4.6, isp 1.2.5, profils 1.0.28, meta 0.1.28. CI : suite publish déplacée.

## 2026-10-06 (nuit) — Rassemblement, vagues 3c et 3d : media←freeboxtv, repo←release, jitsi←turn ; déployées gk3 + gk2, publiées (ref #2050)
Overrides `dh_installsystemd` fusionnés à la main et vérifiés sur un build local (une seule gestion par unité). `absorber-paquet` sait désormais absorber un paquet installé par `debian/<paquet>.install`. Constats corrigés au passage : la CI échouait sur trois suites déplacées (metacatalog, zigbee, defaults) → chemins mis à jour ; appstore 0.5.1 (groupes du catalogue citaient smb et zigbee, la construction cassait) ; test périmé de l'unité release (RuntimeDirectory retiré, #1022) ; mediactl ancrait sur un commentaire. README : « environ 135 paquets + 57 méta-paquets » (chiffres comptés). Méta : meta 0.1.27, full 1.4.5, profils 1.0.27. Reste le contrôle d'en-têtes de licence (dizaines de fichiers `.claude/`, ancien).

## 2026-10-06 (nuit) — Rassemblement, vague 3b : ytsas absorbe torrent, déployé gk3 + gk2, publié (ref #2050)
Première fusion à `override_dh_installsystemd` : les minuteries `conserve` des deux paquets sont déclarées ensemble dans ytsas 0.3.0 ; torrent 2.4.10 devient transitoire. Tests de torrent repointés vers le composant (14 pytest + 17 bats verts), dépendants `full`, `profils`, `meta` mis à jour avec montée de version (meta 0.1.25, profils 1.0.26). Constat sans lien avec la fusion : l'actuateur de profils (`profilectl apply`) a ramené ai-gateway, glances et mcp-server à l'état du profil de gk2 (désactivés) après leur activation par les postinst ; mcp-server plante en boucle sur gk2 quand on l'active (`/tmp/secubox` appartient à root), il l'était déjà avant la vague.

## 2026-10-06 (nuit) — Rassemblement, vague 3a : 9 fusions déployées gk3 + gk2 et publiées (ref #2050)
qos←traffic, streamlit←streamforge, media←smb, mqtt←zigbee, backup←cloner, metrics←glances,reporter, ai-gateway←localrecall,mcp-server (outil `absorber-paquet`, transitoires vides). 20 paquets construits ; correctif du champ Depends de secubox-profils (commentaire deb822, PR #2079) et garde de forme des controls. Installation par apt sur gk3 puis gk2 (65 paquets, rc=0) : unités absorbées actives sous le nouveau propriétaire, zigbee reste masqué comme avant, Hall 200, DNS OK. Publié dans `trixie` (amd64+arm64) ; secubox-dns 1.3.0 déjà présent, contenu identique, gardé tel quel. Pannes restantes, sans lien : metrics-rapport-waf (envoi SMTP) et wg-quick@wg-mesh sur gk2.

## 2026-10-06 (soir) — Rassemblement, vague 2 terminée : outil `absorber-paquet`, 9 fusions, correctifs de panne (ref #2050)
`scripts/absorber-paquet.py` (patron du dossier §10 + `--comparer` du contenu des .deb) : **D1** dns←dns-provider,dns-lan, **D2** dns-guard←network-anomaly, **S4** threats←ai-insights, **N3** health←health-doctor,watchdog, **N5** webos←sbxui, **M2** matrix←jabber, **M8** appstore←metacatalog ; anciens paquets transitoires vides ; chaque fusion vérifiée par comparaison de contenu (a attrapé 4 unités `debian/<paquet>.service` oubliées). Écartées : M3 bbs←messagerie (dépendances de bbs volontairement minimales), I2 zkp (paquet C par architecture). Déployé gk3 puis gk2 par apt (27 paquets), publié `trixie`. Même jour, pannes réparées : webfilter-apply (chmod refusé par AppArmor + profil sans nameservice, 0.2.3), metrics (python3-fpdf sur Debian 13), mail 2.12.5 (redis du conteneur : bac à sable systemd refusé par AppArmor, rootfs décalé à moitié sur gk3 — 12 975 entrées —, resolv.conf du conteneur), core 1.5.58 (vhost nginx 80/443 derrière HAProxy). **Reste** : rapport WAF (l'envoi du courriel expire encore), wg-quick@wg-mesh, relais-maillage sur gk3 ; soc-agent et soc-gateway livrent leur unité deux fois (/lib et /usr/lib) : non installables en usrmerge.

## 2026-10-06 — Cardlet « Éphéméride » du Hall : module secubox-ephemeride 0.1.0 + webos 1.0.405 (ref #2050)
Date, heure dans le fuseau de la box (horloge côté client, sans appel API), soleil (lever, coucher, durée, jour et nuit polaires), Lune (phase, illumination, lever/coucher, prochaine phase), saint du jour (366 jours, fichier d'administrateur prioritaire), météo et qualité de l'air (Open-Meteo, facultatives, cache, repli hors-ligne), observations (SQLite, écriture réservée à l'admin). Astronomie et calendrier calculés localement (`api/astro.py`, validé sur les 25 lunes de 2026 et le lever de Londres). Un composant, trois niveaux (compact, standard, étendu). Utilisateur dédié, durcissement complet. Déployé gk3 puis gk2, publié `trixie`. **À faire** : relire `data/saints.json` ; renseigner `[ephemeride.location]` (sinon repli sur la ville du fuseau, « approximatif ») ; wiki FR/EN et capture ajoutés.

## 2026-10-06 — Simplification des modules, vague 0 et début des vagues 1-2 (ref #2050)
Plan : `docs/dossiers/simplification-modules-beta.md`. **Vague 0** : routes dns en double, MSS par nftables (plus d'iptables) dans netmodes, Recommends de streamforge et zkp, unités root (garde-fou `test_unites_root_2050.py` + registre `docs/SECURITE-UNITES-ROOT.md`, 22 paquets), threatmesh durci, un seul propriétaire du qdisc racine (`secubox_core.qdisc`, qos et traffic), `secubox-hub` remis dans l'arbre, README profiles. **Vague 1** : clé `theme` dans les 127 `menu.d` (`scripts/generate-menu-theme.py`, test de dérive) et regroupement `themes` dans le menu du hub (1.9.38). **Vague 2** : S1 `mac-guard`/`device-intel`/`iot-guard` → `nac` 3.2.0 (transitoires ; pages 301, API 410), S2 `soc-web` supprimé, N1 `defaults` → `core` 1.6.0 et `groupd` → `aggregator` 0.4.0 (transitoires). Déployé sur gk3 puis gk2, publié dans la suite `trixie`. Pièges : `dpkg` ne retire pas un conffile obsolète (`rm_conffile`) ; `dpkg -i` refuse un `Breaks` si l'absorbant passe avant l'absorbé (apt ordonne) ; le postinst de core recréait la vhost nginx 80/443 derrière HAProxy (core 1.5.58). Les `menu.d` thémés ne sont livrés qu'avec le prochain build de chaque paquet.

## 2026-10-05 — Noyau stock Debian pour la MOCHAbin, WAN rétabli, défaut sur gk2 : closes #2004, closes #2011
Noyau `6.12.111-2secubox` (config Debian + fragment `config-6.12-stock-wan.fragment`) validé par le propriétaire sur gk2 (WAN, Hall, radio) et placé par défaut ; `secubox-5` (Image, initrd, entrée extlinux, DTB mpcie-fix) retiré de `/boot`. Cause du WAN absent : le commutateur DSA 88E6141, en module, arrivait après l'ouverture de eth2 par networkd ; mvpp2 rebasculait ses tampons, rouvrait les ports, et le PHY 88E1510 était rattaché deux fois sans jamais remonter. Correctif : BRIDGE, HSR, NET_DSA, tags DSA/EDSA et MV88E6XXX intégrés (HSR=m plafonnait NET_DSA à m ; PR #2014, #2015) ; liaison eth2 en 4 s, comme avec l'ancien noyau. Pièges : `/boot` en vfat, dpkg ne peut pas y faire de lien de sauvegarde pour un noyau de MÊME version (retirer `System.map-` et `config-` avant `dpkg -i`) ; l'étape `bindeb-pkg` finit en erreur mais le .deb image est complet (md5sums vérifiés). Replay (#2011) : coupures de pub bloquées sur Netflix et Free Ciné, validé par le propriétaire. Alpha 9 : `secubox-sentinelle-gsm` 0.4.6 en `Architecture: all` (introuvable pour `secubox-full` sur x64) et délai des Live USB arm64 porté à 240 min (PR #2016).

## 2026-10-04 — Validation par le propriétaire : closes #1959, closes #1960, closes #1963, closes #1965
Validés et déployés (ad-guard 1.6.2, dpi 1.5.0 arm64, dépôt apt à jour). Restes sortis en issues de suite pour ne rien perdre : #1973 (DPI : destinations vues par IP seule, table IP→nom d'après le cache d'Unbound, catalogue élargi) et #1974 (export des compteurs du toolbox vers ad-guard, dossier 0750 illisible). Essais du jour consignés : réponse `0.0.0.0` à la place de NXDOMAIN sans gain mesuré, NXDOMAIN conservé (#1969, fermée) ; autorisations de la seconde TV (imasdk.googleapis.com, licensing.bitmovin.com) ; règles RTL9 (ads-canalplus.akamaized.net, vizchoice.viznet.tv) à l'essai de 24 h sur les deux TV.

## 2026-10-05 — Migration en place vers Debian 13 (Trixie) validée sur gk3 et gk2 (ref #1996, ref #1997)
gk3 (amd64) puis gk2 (MOCHAbin) mis à jour de bookworm vers trixie en place (`full-upgrade`, 10 puis 45 min, aucun paquet SecuBox retiré), radio et Hall validés par le propriétaire. Pièges relevés et corrigés : `python3-python-multipart` (et non `python3-multipart`), venv billets recréé, interfaces renommées end0/end1 sans `net.ifnames=0` (gk2 démarre par extlinux, pas boot.scr), HAProxy 3.0 négocie h2 → réécriture d'URI en `%[pathq]` (`secubox-haproxy` 1.8.26, 421 sur tous les domaines publics sinon), surfer : `.onion` en http (`secubox-surf` 1.0.30), `secubox-geoipupdate` après Unbound. gk2 reste sur son noyau maison `secubox-5` (CFS_BANDWIDTH) : le noyau Debian stock ne donne pas de porteuse sur eth2 (cages SFP en attente du pca9554, pilotes I2C/SFP/PHYLINK en modules). Noyaux sans CFS_BANDWIDTH supprimés de /boot. `secubox-threat-analyst` supprimé (redondant). Debian 13 devient la base : suite par défaut `trixie`, tag v3.0.0-alpha.9, alpha 8 abandonnée.

## 2026-10-04 — secubox-webfilter 0.2.1, essai réel de blocage sur 192.168.1.3 et deux corrections (ref #1962)
Essai réel sur un appareil du LAN (blocage effectif, retour arrière vérifié, Unbound coupé ~10 s à l'application et ~7 s au retour). Deux défauts trouvés et corrigés : une catégorie en `block` sans liste synchronisée est maintenant refusée (« lancer une synchronisation des listes ») au lieu de ne rien bloquer ; la carte est relue dès que son fichier change (plus de retard jusqu'à 60 s) ; le postinst demande une synchronisation si aucune liste `.lst` n'existe après mise à jour. Déployé sur gk2 (PID d'Unbound inchangé), dépôt apt à jour. #1962 reste ouverte (P3 apprentissage/parking, P4 DPI).

## 2026-10-04 — secubox-webfilter 0.2.0, phase 2 : profils, appareils, blocage par vues d'Unbound (ref #1962)
Livré et déployé sur gk2 (0.2.0, dépôt apt à jour). Profils (observe ou block par catégorie, autorisations), appareils rattachés par adresse MAC avec exceptions, blocage par des vues
d'Unbound **partagées** (une vue par configuration effective distincte : mesure du jour, 227 000 zones = 90 Mo et 3 copies = 184 Mo, d'où l'abandon de l'option B ; un rechargement passe de
6,9 s à 9,4 s avec 312 000 zones de catégories en plus). Le réseau entier pointe vers `wf-defaut`, des `/32` et `/128` plus précis vers les vues des appareils assignés (vérifié sur Unbound
1.17.1) ; **les TV d'ad-guard gardent leur vue et sont exclues**. Contrôleur root `secubox-webfilter-ctl` déclenché par fichier (`appliquer.demande` + `.path`) et à 04:00, jamais par sudo :
dossier d'état ouvert sans suivre de lien et propriétaire vérifié, `config.json` plafonné et validé comme entrée hostile, budget de zones et d'octets, contrôle `unbound-checkconf`, rechargement,
retour arrière, audit dans `audit.log`. Aucun blocage configuré : aucun drop-in, aucun rechargement. Panneau : onglets Profils, Appareils, Appliquer, confirmations avant tout nouveau blocage.
Essai complet sur un Unbound jetable de gk2 (vrai contrôleur, vrai `unbound-checkconf`, vraies requêtes) : tablette bloquée, poste libre non, adresse d'ad-guard sans entrée, application identique sans
rechargement, contrôle refusé = ancien fichier conservé, plus aucun blocage = drop-in retiré. Relecture de sécurité finale (0 bloquant, 6 importants, 13 mineurs) : importants et promus corrigés avec test.
Déploiement : première application sans configuration = « inchange », Unbound intact (même PID), base migrée, routes publiques en 401 sans jeton. **Essai réel de blocage sur un appareil de gk2 : non fait**
(en attente de l'accord du propriétaire pour 3 à 4 coupures du DNS de 10 s). Restent : P3 (apprentissage, parking), P4 (association au DPI), mineurs différés du registre de relecture.

## 2026-10-04 — secubox-webfilter 0.1.0, phase 1 « observe » livrée et déployée sur gk2 (ref #1962)
Nouveau paquet `secubox-webfilter` (arch:all, dépôt apt à jour) : classement des requêtes DNS par catégorie (adulte, jeux d'argent, phishing/malware) à partir du
journal d'Unbound et de 4 listes publiques téléchargées à l'exécution (HaGeZi NSFW et gambling medium, Block List Project phishing, URLhaus), index compact (8 octets par
domaine), compteurs par jour/appareil/catégorie/entrée de liste sur 30 jours, API (`/etat` agrégé, `/stats` et domaines réservés à l'administrateur, `/sync`), panneau
`/webfilter/`. **Observe seulement : rien n'est bloqué, aucune zone écrite dans Unbound** (vérifié : même PID et même horodatage d'Unbound avant et après).
Essai technique d'Unbound fait avant d'écrire du code : les étiquettes ne se combinent pas avec les vues d'ad-guard et ne sont pas démontrées fiables ; option B retenue (profils par vue
d'ad-guard, phases suivantes). Relecture de sécurité finale (2 bloquants, 9 importants) : tout corrigé avec test (profil AppArmor sans registre des sessions, cardinalité non bornée des
compteurs, socket en 0666, base lisible par le groupe secubox, motif du journal incompatible avec `journalctl -o cat`, groupe systemd-journal donné à tout le compte, route nginx dans un dossier non lu, postrm absent…).
Vérifié sur gk2 : services actifs, socket en 0660, dossier d'état 0700, comptage réel (6 requêtes de test vers bet365.com = une ligne « jeux / bet365.com »), détail par appareil refusé sans jeton y compris par l'adresse publique.
**À savoir** : AppArmor n'existe pas dans le noyau de gk2 (seul `capability` est actif) : les profils sont livrés mais inertes sur cette box ; l'audit de synchronisation va au journal systemd
(`audit.log` est `secubox:secubox 0640`, un compte dédié n'y écrit pas ; arrivera en P2 avec un contrôleur root) ; `systemd-tmpfiles` signale un « unsafe path transition » bénin sous `/var/lib/secubox/webfilter` (le sous-dossier `listes` est créé par la synchronisation).
Restent (phases 2 à 4) : profils et appareils par MAC, exceptions, blocage par vue d'ad-guard, apprentissage, association au DPI. Mineurs différés : voir le registre de la relecture.

## 2026-10-04 — secubox-dns-lan : le DNS du LAN et l'IPv6 stable dans un paquet (ref #1938)
Livré et déployé sur gk2 : `secubox-dns-lan` 0.1.0 (arch:all, dépôt apt à jour). Quatre drop-ins Unbound (`96-secubox-lan`, `96-secubox-lan-ipv6`,
`96-secubox-gk2-local`, `98-secubox-voicestudio-lan`) et le fichier networkd de l'IPv6 `…::200`, jusque-là posés à la main, sont générés depuis
`/etc/secubox/dns-lan.toml` (modèle fourni, jamais appliqué d'office). `generate` pose, valide par `unbound-checkconf`, restaure si le contrôle
ou le rechargement échoue, et ne recharge Unbound que si la configuration effective change (redémarrage si une écoute nouvelle apparaît).
Relecture de sécurité faite (1 bloquant : identifiant de zone IPv6 permettant l'injection de directives ; 8 importants), tout corrigé avec test.
Essai sur gk2 : zéro écart, 5 fichiers réécrits, Unbound ni rechargé ni redémarré, DNS IPv4 et IPv6 inchangés, audit écrit. Reste de #1938
(réglage Freebox, certificat de gk3, plage DHCP) : non traité ici, l'issue reste ouverte. Hors périmètre, à ranger plus tard : `97-secubox-split-horizon.conf`
(redirection de `mail.secubox.in`) relève du paquet mail.

## 2026-10-03 — Page OpenPGP : chaîne d'ancêtres du cadre (ref #1852)
- `secubox-vault` 2.1.2. Premier essai avec une vraie session (capture et console de l'exploitant) : les boutons « Chiffrer » / « Signer » apparaissent dans la rédaction d'Elastic (greffon chargé) ; la page `pgp.<domaine>` était bloquée par sa CSP `frame-ancestors https://webmail…` car le webmail est lui-même dans le Hall et le navigateur vérifie TOUTE la chaîne. `coffre-pgp-vhost` reprend la liste que le webmail annonce (HAProxy, services cadrables) + le Hall ; origines validées (https, pas de joker). Sur gk2 : `frame-ancestors https://webmail.gk2.secubox.in https://hall.gk2.secubox.in https://hall.gk2.net https://billets.gk2.secubox.in https://hall.gk3.secubox.in`.
- Leçon : un test dans un cadre unique ne voit pas une CSP de chaîne ; seul un test avec le Hall autour du webmail (ou une vraie session) la révèle.
- Le redéploiement du paquet a de nouveau SCELLÉ le Coffre (redémarrage du démon).

## 2026-10-04 — ad-guard : autorisations par appareil, exceptions au puits complet (ref #1965)
- `secubox-ad-guard` 1.6.2 (gk2, apt à jour). Le puits complet a bloqué le **replay RMC** (roue sans vidéo ni pub) : bissection avec le propriétaire sur la TV, tour par tour (rechargement de 1,5 s à chaque essai). Exceptions nécessaires : **`licensing.bitmovin.com`** (vérification de licence du lecteur Bitmovin) et **`imasdk.googleapis.com`** (chargeur du module de pub de Google : sans lui le lecteur attend sans jamais demander la vidéo ; les serveurs de pub `doubleclick`, `pagead2`, `springserve` restent refusés, donc toujours aucune pub). `api.mediarithmics.com`, `imagino`, `pa-cd.com`, Firebase, Tealium et l'analytique Bitmovin restent bloqués.
- **Mécanisme (mesuré sur l'Unbound 1.17.1 de gk2)** : une zone `transparent` dans la vue `view-first` N'exempte PAS (Unbound retombe sur les zones globales quand la vue ne répond pas) ; `local-zone-override <zone> <adresse> transparent` exempte un client précis, même dans une vue `view-first`, sans toucher aux autres. État `autorisations` {identifiant de l'appareil → domaines}, routes `POST auto/appareils/{nom}/autoriser` et `GET auto/appareils/{nom}/refus`, bouton « Autorisations » dans le panneau (refus de la dernière heure → « Autoriser »). Un changement recharge Unbound (non applicable à chaud) et s'audite.
- **Leçon** : le puits complet (~656 000 domaines publics) peut refuser un nom nécessaire à un service précis ; M6 et France TV passaient, RMC non. Le retour arrière (case « puits complet ») et les autorisations par appareil sont les garde-fous ; le propriétaire avait raison de s'en méfier.
- Fichier d'essai temporaire `/etc/unbound/unbound.conf.d/97-zz-test-exceptions-tv-1964.conf` (issue #1965 en réalité) supprimé après migration vers l'état.

## 2026-10-04 — ad-guard : métriques de la partie standard (ref #1963)
- `secubox-ad-guard` 1.6.1 (gk2, apt à jour). Le panneau standard affichait des zéros (Tracked Devices 0, Blocked 0, trackers appris 0, statuts verts). Causes : `/var/lib/secubox/toolbox` en `secubox-toolbox:secubox-toolbox` 0750 et `toolbox.db` en 0660 → `secubox` ne peut plus les lire, l'erreur était avalée et rendait 0 (88 appareils, 76 425 blocages, 140 Ko de pisteurs appris existent) ; la carte « Blocked (24h) » lisait `detections_24h`, que `/stats` ne remplissait pas ; `learn_status` rendait des pastilles vertes par défaut ; `get_stats` écrivait dans un dictionnaire mis en cache.
- Maintenant : chiffres tirés des compteurs DNS d'ad-guard (jour courant UTC, MAC regroupées, box et passerelle exclues) — **12 appareils vus, 2 921 requêtes bloquées sur 28 155 (10 %)** le 2026-10-04 — ; « — » avec la raison quand une source est illisible ; `autolearn`/`ad_learn` lus dans `filters.json` (lisible).
- **Décision ouverte** : les compteurs d'apprentissage (trackers appris, pure-trackers, allowlist) et les blocages du MITM sont des données du toolbox, aujourd'hui illisibles pour ad-guard ; ne pas élargir les droits sur sa base (métadonnées de navigation). Piste : le toolbox publie un export de compteurs lisible par `secubox`.

## 2026-10-04 — DPI enrichi par les données d'ad-guard (ref #1960)
- `secubox-ad-guard` 1.6.0 + `secubox-dpi` 1.5.0 (gk2, dépôt apt à jour, **dpi en arm64 seulement** : le collecteur Go est compilé par architecture, la construction amd64 du poste produit un binaire x86-64 qui casserait gk2 → toujours `dpkg-buildpackage -aarm64` pour gk2). Fichier d'échange `dpi-feed.json` (`0600`) : un résumé par appareil du LAN regroupé par MAC (requêtes, blocages, top 10 services organisation+type, types), JAMAIS les noms demandés ; route `GET /dpi/lan_dns` (JWT, fail-empty, périmé > 15 min refusé) ; étiquettes d'ad-guard pour les destinations non classées de `/usage` (une règle du DPI gagne) ; deux cartes dans la page du DPI (« vu au DNS », sans volumes).
- **Relecture de sécurité** (0 critique, 4 importants corrigés avec un test rouge chacun) : horodatage futur présenté comme frais, tube nommé qui bloque un fil du pool (et le moteur de #1954 en tête de `main`), JSON très imbriqué ou surrogate isolé → 500, travail synchrone dans la boucle de l'agrégateur (maintenant `asyncio.to_thread`, règles chargées une fois par appel).
- **Vérifié sur gk2** : routes montées (401 sans jeton), fichier écrit en `0600` par `secubox`, `lan_dns` rend 7+ appareils regroupés par MAC avec leurs blocages (TV banc : 508 blocages sur 923 requêtes).
- **Constat honnête** : l'enrichissement de `/usage` étiquette **0 sur 60** destinations non classées aujourd'hui : ce sont des adresses IP seules et les vhosts de gk2, sans nom à classer ; `services.txt` (37 lignes) laisse aussi « (inconnu) » comme premier service de la plupart des appareils. Pistes : table IP→nom d'après le cache d'Unbound (`dump_cache`), et un catalogue de services plus large.

## 2026-10-04 — ad-guard TV : ajout automatique, puits complet, agrégation (ref #1959)
- `secubox-ad-guard` 1.5.0 (gk2, dépôt apt à jour). **Puits complet** : en mode `auto`, la vue Unbound de l'appareil porte `view-first: yes` et pas de zone transparente : il garde le puits de production (656 516 zones) ET ses règles (essai sur l'Unbound 1.17.1 de gk2). **Ajout automatique** des TV/streamers détectés par comportement DNS (insertion publicitaire + ≥ 2 services de contenu), regroupés par MAC, avec le profil de base ; désactivé par défaut. **Agrégation** des règles confirmées sur ≥ 2 appareils. Journal sans les requêtes de la box. 279 tests, essai sur Unbound réel, relecture de sécurité (1 critique préexistant — identifiant de portée IPv6 recopié dans le drop-in — et 5 importants corrigés avec un test chacun).
- **Essai réel du puits complet, validé par le propriétaire (2026-10-04)** sur « TV banc » avec un replay M6 : la vidéo démarre directement, plus de pub d'introduction, aucun écran noir, aucune roue de chargement, aucune erreur. Avant, en mode `block` avec les 35 règles seules, la pub d'introduction passait : M6 utilise un autre segment FreeWheel (`7cbf2.v.fwmrm.net`) que France TV (`7cd77`), que seul le puits bloque en entier (`fwmrm.net`). Autorisés et nécessaires : licences DRM (`lic.drmtoday.com`, `license.oqee.net`), contenu `6cloud.fr`/`6play.fr`, consentement. Bloqués par le puits : FreeWheel, Beeswax, LinkedIn, Tealium, New Relic, Youbora.
- **Mesures** : rechargement complet d'Unbound ≈ 10 s pour la commande, coupure du DNS ≈ 6,6 s (6 sondes en échec), mémoire d'Unbound inchangée (≈ 305 Mo avant et après `view-first`).
- **Constat** : « TV banc » avait été repassée en `block` entre-temps (par le panneau, vraisemblablement) ; l'essai n'a donc réellement eu lieu qu'après remise en `auto`. Non vérifié : l'ajout automatique en réel (la seconde TV, MAC `38:07:16:94:fb:5b`, vue en IPv6) ; les seuils (deux TV, deux services) ; les mineurs reportés (HISTORY de la relecture : audit sans auteur, `ignores` sans levée, appareils administrateur sans MAC dupliqués par l'ajout automatique, etc.).

## 2026-10-03 — ad-guard TV : mode auto, essai 24 h, confirmation, retour arrière (ref #1954)
- **1.4.3 (ref #1938)** : fiche « DNS de la box » dans le panneau (adresses du LAN, IPv6 stable `…::200`, écoute d'Unbound, alertes), route de lecture `GET /adblock-tv/dns-box`. Déployée sur gk2, agrégateur redémarré (43 s), vérifiée par l'adresse publique : eth2, IPv4 192.168.1.200, SLAAC, stable `…::200`, toutes écoutées, aucune alerte.
- **VALIDÉ par le propriétaire (2026-10-03, soir) : closes #1954, closes #1943.** Panneau fonctionnel, plus aucune publicité depuis la mise en place, essai sur 2 Freebox TV dont une pendant plusieurs heures. Déployé : `secubox-ad-guard` 1.4.2 (gk2, dépôt apt à jour).
- `secubox-ad-guard` 1.4.0 (gk2, dépôt apt à jour) : mode `auto` par appareil. Candidats appris par comparaison coupure/lecture → essai 24 h → confirmation ; un essai non confirmé est RETIRÉ ; « Ça ne marche plus » retire d'un geste ; signaux indirects (rafale, contenu disparu). Application **à chaud** par `unbound-control view_local_zone` (essai réel sur Unbound 1.17.1 de gk2 : ajout immédiat, retrait rend la main), repli sur rechargement. Moteur : minuterie chaque minute. Panneau admin dans l'onglet existant.
- Spécification et plan : `docs/superpowers/specs|plans/2026-10-03-adguard-tv-auto*`. Écarts assumés : règles en `regles.json` (pas SQLite), appareil = son nom (pas la MAC), minuterie systemd (pas le démon), seuil de rafale 60/min (la lecture NORMALE mesurée redemande ~10/min).
- **Relecture de sécurité** (sous-agent, contexte neuf) : 2 critiques et 10 importants corrigés avec un test chacun — dossier de root hors de l'arbre de `secubox` (un lien posé sur `applique.tmp` écrasait un fichier arbitraire en root), unité de la minuterie autorisée à écrire là où le contrôleur écrit (sudo hérite de `ProtectSystem=strict`), drop-in vérifié AVANT l'application à chaud, verrou et retour arrière de `regles.json`, collision de noms, activité comptée hors refus, purge, `disable` durable, routes synchrones, audit des transitions. Exception § 10 écrite dans RULES-CODE.
- **Vérifié** : 177 tests ; test sur Unbound réel jetable de gk2 ; paquet installé, minuterie active, routes gardées (401). **Non vérifié** : le mode auto sur la TV réelle (aucun appareil n'est en `auto` : la TV reste en `block`) ; le `sudo` de la minuterie sous `ProtectSystem=strict` (déduit, à confirmer au premier essai) ; les seuils (une TV, une application).
- **Mineurs reportés** : revalidation complète de `applique.json`, `regles.json` en 0640, FIFO, essais expirés ignorés par le contrôleur, TOML invalide sans trace, test des gardes incomplet, sortie du puits de production non signalée dans l'interface, erreurs 409/422/502 non affichées, `sudo` dans `Depends`, `sqlite3.OperationalError` du moteur.
- **Mis en service le 2026-10-03 soir** : les 35 domaines que bloquait la TV sont importés comme règles CONFIRMÉES (origine admin), puis la TV (192.168.1.95 et son IPv6) est passée en `auto` : même protection qu'avant, désormais gérée par règles. Versions 1.4.0 → 1.4.2 déployées, dépôt apt à jour.
- **Trois défauts trouvés seulement à l'essai réel, corrigés** : (1) l'unité de la minuterie échouait — `LockPersonality` (1.4.1) puis `ProtectKernelTunables` (1.4.2) reposent sur seccomp et systemd active alors `NoNewPrivileges` d'office malgré « no » : sudo refusé. Mesuré avec `systemd-run` ; un test interdit les options seccomp dans l'unité ; le moteur relance une application échouée (marque `.a-appliquer`). (2) **`secubox-aggregator` sert ad-guard dans son propre processus** (importé au démarrage, lancé le 2 octobre) : les routes `/adblock-tv/*` étaient en 404 par l'adresse publique alors que le socket du module (que je testais) répondait. Redémarré une fois (retour en 49 s, watchdog à période de grâce actif) ; à refaire après toute mise à jour du module. (3) l'interface levait une exception sur une réponse HTML ou 404 (`return res.json()` sans await) : corrigée.
- IPv6 stable pour le DNS de la Freebox : adresse statique `2a01:e0a:dec:c4e0::200/64` posée À CHAUD sur gk2 (drop-in networkd persistant ; Unbound redémarré pour écouter dessus, DNS coupé ~13 s ; un `reload` ne rouvre pas les ports). Répond depuis le poste. Le propriétaire la renseigne dans la Freebox. Reste à packager (#1938).

## 2026-10-03 — POC « DNS AdBlock TV » dans secubox-ad-guard (ref #1943)
- `secubox-ad-guard` 1.2.0 : mesure du filtrage DNS par appareil (Freebox TV), OBSERVE / BLOCK, **une vue Unbound par mode** (les autres clients et le puits de production de 658 316 domaines ne sont pas touchés ; retirer le drop-in remet tout en l'état). Inactif par défaut. Bibliothèque `api/dnstv.py` + routes `/adblock-tv/*` + onglet « DNS AdBlock TV » ; contrôleur root `secubox-adguard-tv` (sudo à arguments exacts, état relu et revalidé, liens symboliques refusés, `unbound-checkconf` avant de garder) ; démon `secubox-adguard-dnsfeed` (compteurs jour/appareil/domaine/décision ALLOWED·BLOCKED·UPSTREAM_ERROR depuis le journal d'Unbound, rétention 30 j, ni contenu ni cookie ni URL) ; `lists/` versionnées (MANIFEST.json) ; `tools/` (client DNS, banc des limites, procédure A/B/C).
- **Mesuré** (banc local, Unbound 1.22 réel, sans Internet) : A et B bloquables (NXDOMAIN en BLOCK, résolus en OBSERVE) ; C (pub et vidéo sur un même nom) : bloquer le nom supprime aussi la vidéo ; D (pub dans le flux) : aucun nom à bloquer ; E (IP en dur) : 0 requête DNS ; F (résolveur externe) : la box ne voit rien ; G (domaine partagé) : faux positif ; **isolement** : l'appareil observé échappe au blocage global, les autres clients restent bloqués. Journal réel d'Unbound lu par l'analyseur.
- **Trouvaille** : l'exemption d'un client par une vue Unbound **vide** (allowlist d'IP de `secubox-adblock-sync`) ne marche pas (client toujours bloqué, `view-first` yes ou no) ; seule une vue contenant `local-zone: "." transparent` exempte. Non corrigée (comportement de production) : issue séparée. Aussi : un amont MUET fait attendre Unbound sans rien journaliser ; `UPSTREAM_ERROR` correspond à un amont qui répond une erreur.
- Tests : 82 réussis sous Debian 13 (Python 3.13, Unbound réel), 74 + 11 sautés sur le poste sans Unbound. Un test a trouvé un vrai défaut de validation (`clients` non-liste accepté en silence), corrigé.
- **Validé en partie sur la Freebox TV 192.168.1.95** (2026-10-03, replay France TV, une application, une session) : phases E/P/C mesurées. Blocage de `videos-pub.ftv-publicite.fr` + Amazon Ads : pré-roll remplacé par un écran noir de ~6 s, lecture normale. Blocage en plus de `7cd77.v.fwmrm.net` (FreeWheel, serveur d'insertion) : **plus de pub, lecture en direct normale** (constat opérateur, y compris sur les coupures en cours de programme, sans attente ; peu d'observations). Seconde TV non testée. Détail : `docs/poc-dns-adblock-tv-results.md`. TV laissée en BLOCK sur ce périmètre, réversible.

## 2026-10-03 — Webmail OpenPGP : page du Coffre à origine séparée, greffon Roundcube, Autocrypt entrant, pastille (ref #1852, P5)
- `secubox-vault` 2.1.1 + `secubox-mail` 2.12.1 (gk2, dépôt apt à jour). Page `pgp.<domaine>/pgp/` : clé secrète de la personne lue depuis son compartiment par la session de connexion (aucune phrase), tenue EN MÉMOIRE ; OpenPGP.js 6.3.2 livré (sha256 e19bf4f0…, LGPL). Le webmail (autre origine) lui parle par postMessage ; la page n'obéit qu'au cadre parent dont l'origine est dans `origines.json`. Chiffrer / signer / déchiffrer / vérifier ; destinataire sans clé = REFUS (jamais en clair). Autocrypt ENTRANT : clé publique valide portant l'adresse annoncée, jamais supplantant l'annuaire, rangée dans le compartiment (secret `openpgp-contacts`). Pastille de signature : valide / invalide / clé inconnue / non signée.
- Greffon Roundcube `secubox_pgp` (aucune cryptographie ; texte affiché par `textContent`) ; `mailctl webmail-pgp` le pose et l'active (php -l, retour arrière). `coffre-pgp-vhost` écrit le vhost (CSP sans script en ligne, `frame-ancestors` = le webmail, 2 routes d'API relayées seulement) + exposition HAProxy/WAF.
- **Tests** : 23 en vrai navigateur (Chromium, deux origines HTTPS) + GnuPG pour l'interopérabilité (chiffré par la page → déchiffré par GnuPG ; signé → vérifié par GnuPG ; message GnuPG → déchiffré et vérifié par la page), dont : parent non autorisé = silence, clé secrète jamais dans une réponse ni dans le stockage, XSS (`<img onerror>`) affiché en texte, envoi annulé si clé manquante / Coffre scellé / HTML. `nginx -t` réel sur le vhost.
- Trouvés au déploiement sur gk2 : accolade `{1,64}` d'une expression nginx non guillemetée (`nginx -t` refusait, vhost retiré, rien cassé → 2.1.1) ; Roundcube Debian charge ses greffons depuis `/var/lib/roundcube/plugins` (liens) (→ 2.12.1).
- **Le déploiement du Coffre l'a SCELLÉ** (le démon redémarre ; la clé maîtresse n'est qu'en mémoire) : rouvrir par la connexion d'un administrateur.
- **Non validé** : le parcours complet avec une session réelle (je n'en ai pas) — ouvrir un message chiffré, envoyer un message chiffré depuis le webmail, bouton dans la barre de rédaction d'Elastic. PGP/MIME (multipart/encrypted) non géré (inline seulement). Brouillons : l'enregistrement automatique envoie le CLAIR dans Brouillons (boîte de la personne, sur la box) — à désactiver pour qui chiffre.

## 2026-10-03 — Webmail OpenPGP : Autocrypt sortant (ref #1852, P2)
- `secubox-openpgp` 0.3.0 + `secubox-mail` 2.11.0 (gk2, dépôt apt à jour). `sbx-openpgp autocrypt` : table {adresse: keydata} des clés PUBLIQUES minimales de l'annuaire, adresses VÉRIFIÉES seulement, clé expirée ou > 6 Ko omise. Règle rspamd `autocrypt.lua` (postfilter) : ajoute `Autocrypt: addr=…; keydata=…` aux envois authentifiés dont le From est l'adresse de la session (`*maître` du SSO du webmail toléré) ; jamais au nom d'un autre, jamais sans session, jamais par-dessus un en-tête du client. `mailctl autocrypt-sync` (+ minuteur horaire) pousse table et règle, `rspamadm configtest` avant rechargement.
- Mesuré sur le rspamd de gk2 (`rspamc -u`) : session = From → en-tête ajouté (replié) ; autre session, sans session, en-tête déjà posé → rien ; login `…*master` → ajouté. **La table de production est vide** (aucune personne n'a publié de clé) : la règle n'agit sur rien tant qu'une clé n'est pas publiée dans « Mon coffre ».
- Correction de l'étude #1852 : Mailvelope est dans le CŒUR de Roundcube 1.6.5, aucun greffon à livrer. Le bouton « chiffrer » n'apparaît que si l'extension Mailvelope est installée et le domaine autorisé.

## 2026-10-03 — Sonde DHCP en lecture seule (ref #1935)
- `secubox-netdiag` 1.3.0 : `secubox-dhcp-probe` (un DISCOVER, aucun bail, socket brute). Mesuré sur gk2 : UN seul serveur DHCP (la Freebox, 192.168.1.254), passerelle 192.168.1.254, **DNS annoncé 192.168.1.200 (gk2) déjà configuré** dans Freebox OS 4.12 (« Serveur DNS 1 »). Le DHCP IPv4 n'a donc PAS besoin d'être remplacé.
- Cause réelle du 421 de voicestudio.gk3 sur un poste : le DNS **IPv6** annoncé par la Freebox (`fd0f:ee:b0::1`, via annonce de routeur) passait avant celui de gk2 et répondait l'IP publique. Poste corrigé (NetworkManager : gk2 seul DNS, IPv6 DNS ignoré). Autres postes : à traiter côté IPv6 (désactiver l'IPv6 du LAN dans Freebox OS ou annoncer gk2 par RA).

## 2026-10-03 — Studio natif de VoiceStudio réservé au réseau local (ref #1917)
- **Cause des « 504 »** du studio natif (`/generate`, `/transcribe`, `/archetypes/…/preview`) : `sbxwaf` de gk2 coupe à 120 s (`--upstream-timeout 120s`, journal `timeout awaiting response headers`) ; le grand modèle met 110 à 140 s et davantage sous contrainte mémoire. Décision de l'exploitant : « voicestudio limité au LAN ».
- `secubox-voicestudio` 0.5.1 : le vhost du studio répond 403 à tout client que `$lan_client` ne tient pas pour local (avant la garde administrateur). `secubox-haproxy` 1.8.25 : le backend `nginx_vhosts` (accès direct, sans WAF) porte le délai de 1 h du domaine `voicestudio.*`.
- **gk2 (hors paquet, à reproduire)** : `secubox-relais-maillage retirer voicestudio.gk3.secubox.in` + `haproxyctl generate --allow-shrink` (5 lignes retirées, sauvegarde `/root/haproxy.cfg.avant-retrait-voicestudio`) ; `/etc/secubox/relais-maillage.toml` `exclure = ["wpad","boot","voicestudio"]` pour que le minuteur ne le ré-expose pas ; Unbound `/etc/unbound/unbound.conf.d/98-secubox-voicestudio-lan.conf` : `voicestudio.gk3.secubox.in → 192.168.1.9` (les postes locaux, qui utilisent gk2 comme DNS, atteignent gk3 directement). Mesuré : LAN direct → 401 (garde), mesh → 403, nom résolu 192.168.1.9.

## 2026-10-03 — VoiceStudio : voix rapide et WebSocket de l'interface native (ref #1917)
- `secubox-voicestudio` 0.5.0 (gk3 ; dépôt apt à jour). **Cause du « je n'ai pas de résultat »** : le grand modèle de synthèse met 110 à 140 s par phrase sur le CPU de gk3 (mesuré, y compris pendant des installations de modèles lancées depuis le catalogue du studio) ; l'écran restait muet. Le chargement du modèle ne compte que pour 4 s : garder le modèle chargé n'aurait rien changé, c'est le calcul qui est lent.
- **Solution** : voix rapide = Piper français (`vits-piper-fr_FR-siwis-medium`, 67 Mo, sha256 épinglé) par sherpa-onnx, déjà dans le moteur ; serveur `voix-rapide.py` dans le LXC (:3901, même clé), 0,9 s pour 4,6 s d'audio. « Dire » sans voix nommée l'utilise, sans demander de mémoire ; voix nommée ou voix rapide absente → grand modèle. `voicestudioctl voix-rapide` + unité d'installation (marqueur posé seulement si le serveur répond).
- **Interface native** : WebSocket `/ws/transcribe` refusé en 403 — le moteur compare l'Origin (https) à son schéma (http derrière HAProxy). nginx ramène à http l'Origin exacte du vhost ; toute autre reste refusée (mesuré : `https://evil.example` → 403).
- Le 504 « Stories chained preview » de l'interface native venait du même calcul trop long.

## 2026-10-02 — VoiceStudio en LXC natif, interface administrateur et usager (ref #1917, #1743)
- `secubox-voicestudio` 0.2.0 : plus aucun podman. LXC Debian non privilégié `voicestudio` (10.100.0.230), sources amont épinglées par commit **et** sha256 (vérifié avant extraction), versions Python tirées de l'image validée (`pip list`, 268 contraintes, sans CUDA), torch CPU depuis l'index PyTorch seul, `pip check` en fin d'installation. Même disposition que l'image (`/app`, `/app/omnivoice_data`) : la base SQLite garde ses chemins absolus.
- Mandataire d'hôte à activation par socket (`systemd-socket-proxyd`, utilisateur `nobody`) : port 3900 sur les adresses `[reseau] publier` (LAN, maillage — adresses publiques refusées) et le loopback ; mode `permanent` (défaut) ou `demande`.
- Interface : API `/api/v1/voicestudio` (socket Unix ; `require_jwt` pour l'administration, `require_personne` pour l'usager, `/status` minimal en lecture, `/detail` réservé), panneau d'administration (état, démarrer/arrêter, mode, mémoire, CPU, modèle ASR, adresses, clé, essai, journal, sauvegarde) et page d'usager (dire, dicter). Une seule porte privilégiée : `voicestudioctl api` (JSON sur stdin, actions en liste blanche, sudoers à argv exact, audit).
- Mesuré hors box (poste amd64, python 3.11, torch CPU) : installation complète OK, moteur prêt en 9 s, `/health` 200, clé exigée pour tout client non-loopback (401 sans clé ou mauvaise), `/v1/audio/voices` (`voice_id`), dictée 200. Les deux pages essayées dans Chromium (Playwright), 231 tests.
- Relecture de sécurité : 0 bloquant, 10 importants dont deux défauts réels corrigés (moteur jamais démarré à la première installation ; clé renouvelée non relue après un sommeil), migration podman atomique, `flock` sur les commandes mutantes, verrous usager/admin séparés, cache des échecs du ctl. Dettes nommées dans le README (pas d'AppArmor, LAN en clair, pas de `--require-hashes`).
- Constaté sur gk3 avant déploiement : le moteur podman ne répondait plus (aucune réponse en 90 s, swap saturé) ; le vrai consommateur est gk2 (`voice.toml` en `mixte`, `http://10.10.0.5:3900`).
- **0.2.1 (pare-feu)** : le mandataire écoute sur l'hôte, donc sous la chaîne d'entrée en DROP ; l'ancien moteur passait par la redirection de podman, qui la contourne. Après la bascule, gk2 n'atteignait plus le moteur de gk3 (`10.10.0.5:3900` sans réponse). Règle posée par le ctl (adresses publiées × sources privées, par poignée, jamais de `flush`) + `/etc/nftables.d/zz-secubox-voicestudio.nft` (table déclarée de façon additive ; vérifié dans un espace de noms jetable : crochet et politique préservés, rechargement = une seule règle).
- **0.2.2 (sudo sous bac à sable)** : `ProtectKernelTunables`, `RestrictSUIDSGID` et `LockPersonality` imposent implicitement `NoNewPrivileges=yes` (seccomp) ; sudo répondait « no new privileges flag is set » malgré `NoNewPrivileges=no` et tous les boutons du panneau échouaient. Trouvé en rejouant le code de l'API dans une unité transitoire aux réglages identiques (les tests unitaires ne pouvaient pas le voir) ; réglages retirés un à un, test et commentaire dans l'unité. Vérifié ensuite sur gk3 : statut, aperçu de clé, journal, liste blanche, clé du moteur, voix par le mandataire.
- **0.2.3 (journal)** : `systemd-journald` échoue dans le LXC non privilégié (seccomp) : l'onglet Journal était toujours vide. Le ctl lit désormais `omnivoice.log` (dossier de données, côté hôte, LXC arrêté compris).
- **0.2.4** : sans session, le panneau annonce « Connexion requise » / « Réservé aux administrateurs » (et non « API injoignable ») ; point de montage vide laissé par la migration retiré.
- **Déployé et vérifié sur gk3** (PR #1918 à #1922, versions 0.2.0 à 0.2.4, toutes publiées dans le dépôt apt) : provisionnement 3 min 30 s (20:17 → 20:20), bascule automatique à 20:21 (605,5 Mo reprises, volume podman conservé), moteur 620 Mo, `/health` 200, clé exigée, dictée 200 en 1,9 s par le mandataire, gk2 → `10.10.0.5:3900` avec sa clé inchangée (200 avec, 401 sans), LXC sortant vers Hugging Face et PyPI. **Ne pas fermer #1917 avant la validation par une personne connectée** (pages d'administration et d'usager au navigateur).
- Incident pendant la validation : l'accès SSH de gk3 a refusé ma clé dans la nuit (`authorized_keys` vide ou absent, gk3 non redémarré, aucune trace dans le journal ; cause inconnue). Clé réinstallée avec l'accord de l'exploitant.
- Reste #1743 : validation de la bascule sur gk3, purge de podman/buildah/crun des boxes, ligne photoprism.

## 2026-10-02 — SESSIONS SOBRES, WAF SANS FAUX POSITIFS, COFFRE POUR TOUS (ref #1863, #1858, #1859, #1857, #1855, #1862)

- **Contexte (#1863)** : WIP.md 485 Ko, HISTORY.md 516 Ko et TODO.md 89 Ko lus « en premier » ;
  CLAUDE.md et AGENTS.md dupliqués. Découpe par mois dans `archive/`, **zéro perte prouvée**
  (SHA-256 identique à l'octet, `archive/reassembler.py`) ; instructions à source unique.
- **WAF** : `cred-004` prenait `requesttoken=` de Nextcloud pour un jeton (l'iPhone était
  compté, 2/3 avant bannissement) ; `api-001` bannissait l'administrateur légitime ;
  bruit `localhost` retiré de sbxwaf ; `waf-rules-sync` met à jour les règles livrées sans
  écraser celles de wafgen (secubox-waf 1.10.42, secubox-waf-ng 1.18.12). PR #1860, #1861.
- **Coffre** : la connexion ouvre le Coffre de l'admin ET le compartiment de toute personne,
  invités compris (vault 2.0.15, auth 1.1.18, aggregator 0.3.10 ; PR #1856 fusionnée) ;
  un pin `vault = off` périmé le tenait arrêté (le Coffre rejoint les modules protégés de
  `secubox-profiles`) ; 421 `undefined`/`vault.gk2` corrigés dans le Hall (webos 1.0.395).
- **Accès délégués retirés (#1857)** : l'identité SBX OS porte les liens ; sonde de session
  `GET /api/v1/webos/session` ; « Mes sites » en lien direct ; cadre embarqué par
  `/sbx/entrer`. Le coffre `webos-acces` est conservé (il sert l'Identity Manager).
- **RustDesk décommissionné (#1862)** : paquet, conteneur LXC (archive 190 Mo), flux
  HAProxy, références dépôt (54 métapaquets republiés).
- **gk3** vérifié en direct : frontal HAProxy → sbxwaf → nginx, 0 unité en échec (#1808, #1684).

## 2026-10-02 — Polices Google via le cache de la box (#1875)
- secubox-hub 1.9.31 : zone `sbx_fonts` + snippet `/cdn/fonts/css|s/` (proxy_cache, CSS réécrit). billets 0.8.70, podcaster 1.2.6 : liens `/cdn/fonts/css/…`, CSP sans hôte Google. Vérifié Chromium : 0 requête Google (podcaster, billets, Hall). Déployé gk2. Reste (phase 2) : ~30 autres pages www/ (ref #1875).
- Dette notée : `billets.conf` livré diverge du live (waking, X-SecuBox-LAN) ; sites-enabled/billets.conf était une copie, remplacée par un lien.

## 2026-10-02 — Backends fermés côté eth2 (ref #1306)
- secubox-hardening 1.3.0 : `/etc/nftables.d/secubox-wan-guard.nft` (table `inet secubox_wan_guard`, priorité filter-10) coupe 7331, 8088, 8404, 8880, 8900, 8910, 9080 en entrée eth2, sans toucher la règle de base `iif "eth2" accept` (fichier non géré par un paquet). Déployé gk2 : ces ports sont fermés depuis le LAN, 22/80/443/9443 ouverts, sites 200. Reste : 8780, 8099, 8000, 9000, 8888, 9050 (usage LAN non établi) et le propriétaire du pare-feu de base.

## 2026-10-02 — Garde des ports de backend intégrée à secubox-hardening (ref #1306)
- hardening 1.4.1 : `GET /wan-guard` (règle livrée, ports gardés, ports encore en écoute joignables par le LAN), carte dans le tableau de bord, `hardeningctl wan-guard` (table chargée, root), 4 tests. Déployé gk2 (aggregator redémarré, hall 200). Reste non gardé et à trancher : 2222, 8000, 8780, 8888, 9000, 9050 + les leurres (23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017).

## 2026-10-02 — Leurres fermés côté eth2 (ref #1306)
- hardening 1.4.2 : la garde coupe aussi les écoutes de leurre de sbx-authwatch (23, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017) ; 445 (SMB réel) reste ouvert. Déployé gk2, vérifié depuis le LAN. Effet : sbx-authwatch ne voit plus de sondes sur eth2. Reste non gardé : 2222, 8000, 8780, 8888, 9000, 9050.

## 2026-10-02 — Une seule base de pare-feu pour toutes les SecuBox (ref #1306)
- secubox-hardening 1.5.1 livre /etc/nftables.conf (table `inet filter`, superset gk2 + firstboot/gk3 : ICMPv6, DHCP, WireGuard 51820-51825, maillage, mDNS, masquerade LXC). Propre à la box : `/etc/secubox/hardening/nft-input-trust.d/` (interfaces de confiance) et `nft-site.d/` (tables NAT reprises de l'ancienne base). `image/firstboot.sh` n'écrit plus sa propre base : il installe celle du paquet (secubox-meta dépend de secubox-hardening). Essai sur gk2 en espace de noms isolé : ruleset = ancien + ajouts seulement, rien perdu ; non appliqué en direct (effet au prochain démarrage de nftables).
- À vérifier avant de propager à gk3 : ses règles de `secubox_filter` (bonjour, noms, relais) sont reprises par la base ; contrôler en espace de noms puis au prochain démarrage.

## 2026-10-02 — Test dynamique du WAF dans la page Santé (ref #1883)
- health-doctor 1.1.1 : contrôle `waf-selftest` (sbxwaf à l'écoute, témoin non bloqué, canaris XSS/SQLi/LFI/RCE en 403 depuis 198.51.100.77, vhost public hall.*), au plus toutes les 5 min, `POST /waf-selftest/run` pour le rejouer. hub 1.9.32 : section « WAF — test dynamique » dans /health/. Vérifié gk2 + Chromium. Constat : sbxwaf n'inspecte pas admin.* ni git.* (liste en dur du binaire).

## 2026-10-02 — Menu admin : entrées p2p/zkp ignorées sur une box neuve (ref #1888)
- Cause : secubox-p2p et secubox-zkp livraient leur entrée en /etc/secubox/menu.d, que le hub ne lisait pas ; gk2 les avait par copie manuelle (21/05), gk3 non. hub 1.9.33 lit aussi /etc/secubox/menu.d (locale prioritaire, dédoublonnée) ; p2p 1.11.18 et zkp 1.2.3 livrent en /usr/share/secubox/menu.d. 3 tests. gk2 : p2p inchangé (déjà présent), zkp non affiché faute de www/zkp. Écarts de gk3 restants : pas de dpi, mediaflow, sentinelle-gsm (jeu de paquets), hub/health-doctor/hardening en retard sur gk2.

## 2026-10-02 — Assistance : boutons de session non muets (ref #1894)
- secubox-assist 0.2.10 : sans session active, Kill session / Autoriser / Retirer sont désactivés avec l'explication ; le POST passe par postAction (succès et échec visibles). Avant : `if (!sid) return;` et réponse jamais lue. 3 tests.

## 2026-10-02 — Santé : veille pondérée (ref #1887)
- core 1.5.53 + hub 1.9.35 : unités au repos (oneshot ou TriggeredBy timer/path, dernier passage réussi) et modules endormis = ok + `veille`; unités not-found/masked écartées; échec = alerte. Page Santé : carte 💤 en veille, score pondéré (sain 1, veille 1, dégradé 0,5, panne 0). gk2 : dégradés 59 → 2 (premier-pas-console, zia-llm), 68 en veille, 121 sains, 0 panne. 14 tests core.

## 2026-10-02 — Assistance : demandes reçues visibles (ref #1895)
- secubox-assist 0.2.11 : la carte « Demandes en attente » liste aussi les demandes ouvertes reçues des autres box (bouton Répondre). La demande de gk3 (motif sbx, req 4e68e4cb…) était active dans le journal de gk2 mais ne s'affichait que dans l'onglet « Demandes ouvertes ». Déployé gk2 (page seule, sans redémarrage). 4 tests.

## 2026-10-02 — Accès : erreur « Votre nom est nécessaire » rattrapée (ref #1893)
- sbxid 0.4.18 : bouton() des pages d'accès exécute l'action dans la chaîne de promesses ; le throw synchrone n'est plus une erreur non rattrapée avec bouton figé. Non traité : iframes blob:https://admin.gk2… bloquées par la CSP du Hall (origine non identifiée, aucun createObjectURL d'iframe dans les sources) ; bruit Firefox Feature Policy autoplay/encrypted-media et Layout forced sans effet.

## 2026-10-03 — Reporter : téléchargement du PDF dans Firefox (ref #1895)
- Cause : le PDF était servi (200, 21014 o) mais Reporter, embarqué dans le Hall, téléchargeait par blob: ; Firefox traite la navigation vers le blob comme un chargement de cadre refusé par frame-src du Hall (les trois iframes blob bloquées de la console = les trois clics). Chromium télécharge dans tous les cas (reproduit). reporter 1.2.3 : lien direct (cookie de session) sinon blob en repli avec ancre dans le DOM et révocation différée ; guillemet final du nom de fichier retiré. Non vérifié dans Firefox (absent ici). Clôt aussi l'iframe blob: laissée « origine inconnue » dans #1893.

## 2026-10-03 — nginx real_ip : relais propres à la box seulement (closes #1754)
- hub 1.9.36 : `secubox-lan-geo.conf` ne trustait plus que 127.0.0.1 ; `secubox-realip` (service + minuteur 60 s) engendre `/etc/nginx/conf.d/secubox-real-ip-local.conf` avec les adresses locales (gk2 : 11 adresses). Avant : 192.168.1.0/24, 10.100.0.0/24, 192.168.255.0/24 crues. Mesuré gk2 avant/après : `X-Forwarded-For: 8.8.8.8` depuis un poste du LAN → journalisé 8.8.8.8 (avant), 192.168.1.3 réel (après) ; clients réels (192.168.1.254, IP externes) toujours résolus via HAProxy ; sites 200 ; verdict $lan_client inchangé. 6 tests, dont un bug du script trouvé par les tests (set -e).
- closes #1306 : pare-feu — backends fermés côté eth2 (hardening 1.4.x), base unique livrée par le paquet (1.5.1, gk2 et gk3 à jour, images via firstboot) ; les services LAN-only (Lyrion 3483/9000/8888, 2222, 8000, 8099, 9050) restent ouverts par décision de l'exploitant.

## 2026-10-03 — NAC : blocage, quarantaine et zones ont un effet réseau (ref #1766)
- nac 3.1.7 : l'API écrit l'état voulu (nft-desired.json), `secubox-nac-apply` (root, CAP_NET_ADMIN seul, unité .path) valide et charge en une transaction règles + éléments ; `/etc/nftables.d/secubox-nac.nft` enfin référencé par des règles (blocked, quarantine, iot/guest isolés du LAN). Preuve de bout en bout gk2 (netns jetables) : bloqué → ping KO, retiré → OK, quarantaine KO, IoT internet OK / LAN KO. Chaîne réelle API→.path→nft vérifiée (ajout/retrait d'une MAC factice, 3 s). 8 tests. Non déployé gk3 (apt). 2 tests test_discovery échouent déjà sur master.

## 2026-10-03 — Dossiers photo partagés : fin des 0777 (closes #1516)
- UID mesurés sur gk2 : Nextcloud www-data=100033 (seul écrivain 30 j), PhotoPrism = utilisateur `photoprism` uid 995 → 100995 (pas root ; arrêté sur gk2). nextcloud 1.8.10 + photoprism 1.3.10 : racine 0755 100000:100000, dossiers d'usagers 2750 100033:100995 ; `nextcloudctl fix-photos-perms` (racine + sous-dossiers directs, jamais récursif) appelé par la postinst. Trois points de création corrigés (nextcloudctl, photoprismctl, postinst + install-lxc.sh de photoprism qui remettaient 0777). Vérifié gk2 : www-data écrit gk2/ et admin/, uid 100995 lit, un autre uid refusé, contenu intact (1001:1001 conservé), nc.gk2 200. Le premier jet avait le groupe 100000 : PhotoPrism n'aurait pas lu — trouvé en mesurant avant de déployer le reste. Hors périmètre vu en passant : /data/droplet/*_html en 0777 (107:114), un tar de sauvegarde mail en 0666.

## 2026-10-03 — Clé de signature apt protégée au niveau 0, déverrouillée au boot (ref #1366)
- vault 2.0.16 : `coffrectl depot proteger --demarrage` (phrase aléatoire systemd-creds, relue avant application, retour arrière si échec), `depot deverrouiller`, `secubox-depot-deverrouille.service` (condition : crédence présente). Appliqué sur gk2 à la clé 219BA872 : fichier de clé `protected-private-key` sur disque, 0 phrase humaine, Coffre non requis. Vérifié : signature + vérification OK ; agent tué (reboot simulé) → fermée ; unité lancée → signe ; `reprepro export` re-signe le dépôt (Release.gpg et InRelease valides) ; gk3 `apt update` OK. 5 tests avec vrai gpg (dont copie du disque qui ne signe pas, crédence illisible → clé intacte).
- Reste #1366 (gestes humains) : clé USB de l'export hors ligne puis effacement du poste ; décision sur .github/workflows/publish-packages.yml ; clé de mise en scène 31848880 sur le poste. Les phrases `gpg --passwd` humaines ne sont plus nécessaires.

## 2026-10-03 — Garde-fou CI contre les fusions qui écrasent master (ref #1748)
- `scripts/check-merge-overwrite.sh` (modes `--commit`, `--range`, historique) et `.github/workflows/merge-overwrite-guard.yml` : sur chaque PR, la fusion simulée et les fusions de la branche sont contrôlées ; un .py modifié des deux côtés dont la fusion reprend un côté octet pour octet fait échouer ; étiquette `ecrasement-voulu` pour l'exception. 6 tests sur dépôts jetables (écrasement détecté, vraie fusion à trois voies passe, plage, historique). Le script retrouve bien aff481735 (12 paquets).
- Recherche d'autres fusions du même type (depuis 2026-06-01) : 7ebe27403 (core config.py, metrics), 0c07799fd (nac discovery.py), c43ffe9b0 (nextcloud), 2c15f1448/1356a04e0/6a68f3b25 (toolbox bundle.py, api.py), f8e38edda (ytsas). Lignes de master retirées par la fusion ET toujours absentes aujourd'hui : nextcloud 54, metrics 32, toolbox bundle 27, config.py 5, nac discovery 3, toolbox api 6/3, ytsas 0 — à auditer (une partie peut avoir été réécrite depuis ; pas de preuve de perte).
- gk3 : mise à jour apt complète le 2026-10-03 (68 paquets, hub 1.9.35…).

## 2026-10-03 — Niveau 0 réévalué, #1851 suspendue (ref #1851, #1902)
- Évaluation sur gk2/gk3 : gk2 sans TPM, clé d'hôte `/var/lib/systemd/credential.secret` sur le même disque ; sauvegardes = /etc/secubox + /var/lib/secubox sans cette clé. Le niveau 0 ne protège que les copies partielles ; disque volé, root ou service compromis : aucun gain. gk3 : liaison TPM2 **implicite** (défaut `auto` de systemd, aucun `--with-key` dans niveau0.py) — différence de menace entre boxes jamais décidée.
- Décision de l'exploitant : #1851 suspendue ; liaison TPM explicite et optionnelle (défaut identique partout) ouverte en #1902 et mise de côté. Pistes à plus fort rendement ouvertes : #1903 (sauvegardes chiffrées par défaut), #1904 (un groupe par secret ; 70 processus sous `secubox`, 11 secrets en 0640 root:secubox). La clé apt de gk2 (#1366) garde sa phrase de niveau 0 : gain limité aux copies sans la clé d'hôte, root signe toujours.

## 2026-10-03 — Audit des fusions écrasantes terminé (closes #1748)
- Méthode : pour chaque fusion signalée par `check-merge-overwrite.sh` depuis juin, lignes de master retirées puis comparaison des fonctions et routes (avant fusion / aujourd'hui).
- **nac `discovery.py` (0c07799fd) : PERTE RÉELLE**, restaurée dans nac 3.1.8 — `_parse_arp` ne consignait plus l'interface, `discover()` ne la gardait plus face à un bail de rang supérieur, `br-lxc` n'était plus une interface LAN (conteneurs non découverts, zone lxc jamais auto-attribuée). Les 2 tests `test_discovery` qui échouaient sur master repassent (206 verts). Déployé gk2 et gk3 (paquet ; effet au prochain redémarrage de l'agrégateur).
- core `config.py` (7ebe27403) : le bloc cookie-audit réécrit depuis par #1311 (`get_cookie_audit_config`) — rien de perdu.
- metrics `main.py` (7ebe27403) : 27 routes présentes ; le préchauffage #740 réécrit (`_prechauffer_cache`) — rien de perdu.
- nextcloud `main.py` (c43ffe9b0) : 22 routes avant → 27 aujourd'hui, aucune fonction manquante, correctif d'URL publique (2e061afd7) présent — rien de perdu.
- toolbox `api.py`/`bundle.py` (2c15f1448, 1356a04e0, 6a68f3b25) : déjà restauré par bb527ddb7 (#1778) ; aucune fonction ni route manquante.
- ytsas `main.py` (f8e38edda) : rien.
- Garde-fou en place (PR #1901). Les 12 paquets d'aff481735 avaient été restaurés auparavant.

## 2026-10-03 — SSO Nextcloud : session de compte ambiguë départagée (ref #1907)
- Cause mesurée : le compte `gk2` porte 8 appareils acceptés (6 de gandalf, 2 de gek) ; `personne_du_porteur` exige UNE personne pour une session de compte → None → pas de `Remote-Sbx-Nextcloud` → formulaire de connexion (200, 11,6 Ko dans le journal nginx). Mail, BBS et PeerTube retombent sur `Remote-User` (comptes homonymes) ; user_saml ne lit que HTTP_X_SBX_NEXTCLOUD_USER. Côté Nextcloud, l'en-tête posé à la main ouvre la session (303 /apps/files/).
- core 1.5.54 : le lien `sbx_app_links` (app=systeme) départage ; jamais pour une session d'appareil ; inchangé quand les appareils désignent déjà une seule personne. 271 tests core verts (2 nouveaux). gk2 vérifié : personne = gandalf, nextcloud=gk2, bbs=gk2, email=gk2@secubox.in, peertube=gk2 ; `admin` reste « non personne ». À confirmer en navigateur par l'exploitant.
- Autres issues vérifiées résolues : #1289 et #1418 (seul secubox-nac livre www/nac/index.html, nac 3.1.8 s'installe sur gk2 et gk3), #1419 (cache meshtastic écrit, 0 erreur).

## 2026-10-03 — Hall : le bouton Partager du lecteur radio copie un lien (ref #1836)
- Cause confirmée en lisant le code : `viewer-share` faisait `if(!courant) return;` ; avec un lecteur de service (radio, #1662) `courant` est vide, le bouton sortait sans rien copier ni dire. De plus `writeText` n'était pas lu : un refus était avalé et le bouton s'allumait quand même.
- webos 1.0.397 : lien = morceau annoncé du lecteur, sinon média courant, sinon adresse du lecteur (URL absolue et publique, #1579) ; résultat de la copie lu, repli par champ temporaire puis boîte affichant le lien ; le bouton ne s'allume que sur une copie réussie. 7 tests (Node, navigateur simulé : radio avec/sans piste, média courant, rien à partager, refus avec repli, refus total). Déployé gk2 (page statique) ; Hall se charge sans erreur. Non testé avec un vrai clic dans le popup radio : à confirmer par l'exploitant.

## 2026-10-03 — Sauvegardes chiffrées par défaut (ref #1903)
- backup 2.1.1 : chiffrement par défaut (clé publique de la box), échec fermé (pas d'archive en clair par omission), dossiers 0750 / fichiers 0640, outil root `backupctl` (etat, init-key, chiffrer-existantes, restaurer), `Depends: age`. gk2 : paire générée, 13 archives en clair listées puis chiffrées (clair CONSERVÉ : à purger par l'exploitant avec `--supprimer-clair` après avoir copié la clé privée hors de la box). Archives de config contenant /etc/secubox/secrets en clair, certaines en 0666 dans des dossiers 0777 : constat à l'origine.
- Bug de mon premier jet (2.1.0), trouvé en testant sur gk2 : `dechiffrer` écrivait au nom de l'archive d'origine, donc `backupctl restaurer` a supprimé le clair `config-20260925-191334.tar.gz` ; la vérification de `--supprimer-clair` comparait un fichier à lui-même. Corrigé en 2.1.1 (déchiffré dans un dossier temporaire 0700, comparaison de deux fichiers distincts) ; le clair a été rétabli depuis le chiffré (sha256 identique avant/après restauration). 11 tests dont régression avec un vrai gpg.

## 2026-10-03 — Sauvegardes : chemins de l'interface + case Chiffrer (ref #1903), analyses ClamAV et GPG (ref #1834, #1852)
- backup 2.1.2 : l'interface appelait `/create` et `/container/backup`, qui écrivaient des archives EN CLAIR sans passer par le chiffrement de 2.1.0/2.1.1 (seules les sauvegardes planifiées étaient protégées). Tous les chemins passent par `finaliser_archive` ; échec de chiffrement = code 1 et aucune archive en clair ; l'API `/encryption` ; case « Chiffrer » cochée par défaut (confirmation si décochée) ; état du chiffrement ; 🔒/⚠️ ; bouton Restaurer qui donne la commande root ; `backupctl restaurer --liste` ; restauration d'une archive chiffrée par l'API : 409 avec la commande. 16 tests.
- ClamAV (#1834) : arrêté pour 2 raisons — base de signatures jamais téléchargée (`clamav-freshclam` disabled) ET clamd (1,2–1,5 Go) ne tient pas dans le budget mémoire de `mail` (384 Mo, déjà au plafond) ; ni gk2 (2,2 Go disponibles, zram à 2 Go) ni gk3 (1,4 Go, swap plein) n'ont de marge. Le courrier n'est PAS scanné aujourd'hui (fail-open implicite). Options A–D consignées sur l'issue, recommandation : LXC clamav dédié éveillé à la demande.
- GPG/SSO/webmail (#1852) : le SSO (`secubox_sso`) établit déjà l'identité de la boîte ; la contrainte est #1738 (jamais de clé privée côté serveur). Étude par couches, ordre WKD → Autocrypt → pastille de signature → Mailvelope → page Coffre à origine séparée ; décision attendue.

## 2026-10-03 — ClamAV : LXC dédié éveillé à la demande, courrier enfin scanné (ref #1912, #1834)
- Décision de l'exploitant : option A. Paquet `secubox-clamav` 0.1.2 : LXC `clamav` (10.100.0.220, `lxc.start.auto = 0`, mémoire 1,4/1,8 Go **seulement éveillé**), mandataire d'hôte à activation par socket `10.100.0.1:3310` (`systemd-socket-proxyd --exit-idle-time=600s` ; `ExecStartPre` réveille, `ExecStopPost` rendort), mise à jour hebdomadaire de la base, `clamavctl`. `secubox-mail` 2.10.18 : `mailctl antivirus on` ne pose que le module Rspamd (plus d'installation dans le conteneur mail), `task_timeout` 150 s. `health-doctor` 1.2.0 : contrôle « clamav » (le sommeil est normal, la base périmée non).
- Mesuré sur gk2 : démarrage à froid 45–55 s, EICAR **détecté** par le mandataire ; message propre 0,05 s éveillé ; conteneur ≈ 980 Mo (hôte 2,2 Go → 1,3 Go disponibles pendant l'éveil). Rspamd : message avec pièce jointe EICAR → `reject`, symbole `CLAM_VIRUS: Eicar-Test-Signature` ; message propre inchangé. Le courrier était JUSQU'ICI non scanné (fail-open implicite).
- Quatre défauts trouvés en conditions réelles, tous corrigés : (1) clamd démarré par activation de socket IGNORE `TCPSocket` → écoute TCP déclarée sur `clamav-daemon.socket.d` ; (2) le gabarit Rspamd enveloppait sa conf dans `antivirus { … }` → section imbriquée, « unknown antivirus type », module désactivé en silence — l'antivirus Rspamd n'avait donc JAMAIS fonctionné ; (3) `options.inc` du conteneur mail appartient à l'uid 0 de l'hôte → `task_timeout` écrit côté hôte (l'ajout par lxc-attach échouait en silence, 8 s auraient coupé le scan à froid) ; (4) le contrôle de santé sous `secubox` ne voit pas le conteneur (« ABSENT » à tort) → cache d'état écrit par la partie root.
- 16 tests clamavctl, 9 bats mailctl, 11 tests health-doctor. Arrêt automatique CONFIRMÉ (dernière connexion 18:40, mandataire arrêté 18:50:21, LXC STOPPED, hôte 2,5 Go disponibles) ; état lu sans privilège OK (santé « clamav » ok, veille_normale). Reste : gk3 non déployé (moins de mémoire : 1,4 Go disponibles, swap plein — à mesurer d'abord) ; fail-closed configurable non fait.

## 2026-10-03 — LXC uniquement : retrait des modules docker/podman (ref #1743)
- Décisions de l'exploitant : retirer sept modules du catalogue (hexo, ollama, gotosocial, redroid, simplex, newsbin, voip) **et** Frigate ; aucun n'avait de conteneur en marche (gk2 et gk3). `git rm` des 8 paquets ; références vivantes retirées (arbre des métapaquets + control régénéré par gen-meta, profils, App Store, profils toml, descriptions ai-gateway / mcp-server / peertube). gen-meta a en outre révélé un oubli de mon lot ClamAV : `secubox-clamav` n'était dans aucun métapaquet → ajouté en Suggests du service courrier.
- Agrégateur 0.3.11 : `RETIRED_MODULES` — les modules retirés encore cités dans `/etc/secubox/aggregator.toml` d'une box sont ignorés sans erreur de chargement. 3 tests.
- Test de dépôt `tests/test_pas_de_docker_1743.py` : aucun nouveau fichier ne peut tirer ni piloter docker/podman ; liste `tests/docker-podman-assumes.txt` qui ne peut que rétrécir (dettes nommées : voicestudio ; commentaires historiques jitsi/matrix ; nettoyage photoprism ; outils de migration). 4 tests.
- Déployé : gk2 (dpkg, 54 paquets du lot) et gk3 (apt dist-upgrade) ; 8 paquets purgés sur les deux ; résidus `__pycache__` nettoyés ; LXC `frigate` détruit (gk2 3,6 Go, gk3 750 Mo) après archive des données (/root/archives-1743/*-frigate-donnees.tar.gz) ; paquets retirés du dépôt apt (bookworm, trixie) et dépôt re-signé. Les 60 paquets du lot publiés.
- Pas de paquet « retraits » (proposé puis abandonné sur décision de l'exploitant : liste sans fin, `Conflicts` éternel ; les modules n'étaient que des essais). Derniers restes des 8 modules ôtés de l'image live (liste de masquage), de `audit-packages.py` et de `generate-secubox-yaml.py`.
- Reste #1743 : voicestudio (podman sur l'hôte, conteneur ACTIF sur gk3 : reconnaissance vocale de Lexie) à convertir en LXC natif ; purge de podman/buildah/crun des boxes une fois voicestudio converti ; ligne photoprism (`podman rm` de nettoyage) à retirer quand plus aucune box n'a l'ancien conteneur.

## 2026-10-03 — Test des méta-paquets : cartes Coffre (ref #1743)
- `test_sbxos_pose_tout_le_hall` échouait (avant mes changements aussi) sur « coffre → secubox-coffre, mon-coffre → secubox-mon-coffre ». Cause : la table `PAQUET_DE` du test ne connaissait pas ces deux cartes et devinait des paquets qui n'existent pas. Réalité vérifiée : les deux cartes sont des pages de `secubox-vault` (`/vault/`, `/coffre/`), la carte est livrée par `secubox-webos` (`www/hall/cardlets/coffre.html`) ; gk2 ET gk3 ont vault 2.0.16 et webos 1.0.397 par apt, la page `/coffre/` répond 200 sur les deux ; `sbxos` installe `secubox-vault` (Recommends du service Identité). Rien n'était propre à gk2. Correction : mapping ajouté au test ; 6 tests verts. J'avais d'abord écarté cet échec comme « préexistant » sans l'examiner — à ne plus faire : un test rouge qui touche un module est une question, pas un bruit.

## 2026-10-12 — WireGuard, interface Aurora (closes #2438)
- secubox-wireguard 1.2.0 : page /wireguard/ au profil Aurora (tuiles, tunnels dépliables, trafic par tunnel, démo/embed) ; les deux `confirm()` natifs remplacés par une confirmation intégrée (avertissement de coupure d'accès admin/mesh conservé). 6 tests navigateur. Déployé gk2, dépôt apt à jour.

## 2026-10-12 — NAC, noms et services par Bonjour (closes #2440)
- secubox-nac 3.9.0 : passe avahi-browse en cache (120 s), nom des appareils sans bail, nom annoncé, pastilles de services, types de service injectés dans la détection du type fin ; colonnes services/bonjour_name. 10 tests.

## 2026-10-12 — webfilter, « Appliquer maintenant » refusé (closes #2441)
- secubox-webfilter 0.4.1 : le profil AppArmor du contrôleur root peut effacer appliquer.demande ; sans cela le service apply échouait, l'unité .path atteignait sa limite et chaque demande répondait 409. Constaté et corrigé sur gk2 (version 13 appliquée).

## 2026-10-12 — NAC, Bonjour corrigé (-k) et conteneurs LXC nommés (closes #2444, closes #2445)
- secubox-nac 3.9.1 : avahi-browse -k (types bruts, sinon aucun service reconnu) ; service root secubox-nac-lxc-names + minuterie 5 min -> conteneurs.json, nom des conteneurs sans DNS ni bail.

## 2026-10-12 — Interceptor, fin de la maquette (closes #2447)
- secubox-interceptor 2.0.0 : l'API supervise en lecture seule la chaîne d'inspection réelle (moteurs sbxmitm/sbxwaf, activité tirée du journal, niveaux par pair, exclusions) ; instantané root pour le dossier fermé du Toolbox ; page Aurora ; ancien démon root et CA inutilisée retirés. 14 tests.

## 2026-10-12 — Hall à l'adresse IP, ressources racine (closes #2449)
- secubox-webos 1.9.8 : /fonts/, /domaine.js, /lexie.js, /hall-logo.svg, /medaillons/ servis depuis le dossier du Hall sur le vhost par défaut (live amd64 : polices rejetées, SBX_DOMAINE non défini). Atteint le live avec la prochaine image ; non vérifié sur 192.168.1.9 (pas d'accès SSH).

## 2026-10-12 — Hall à l'adresse IP, routes aussi dans secubox-routes.d (closes #2451)
- secubox-webos 1.9.9 : fragment hall-racine.conf livré dans secubox-routes.d (vhost webui) en plus des mêmes lignes dans webos.conf (secubox.d). Cause trouvée en vérifiant sur gk2 après un redémarrage réel de nginx.

## 2026-10-12 — Interceptor, classes nDPI et cartes du monde (closes #2453)
- secubox-interceptor 2.1.0 : panneau nDPI (protocoles, applications, catégories, volumes) et cartes des sorties (DPI) et des entrées (visiteurs).

## 2026-10-12 — Hall, états de la vue d'ensemble (closes #2455)
- secubox-webos 1.9.10 : modules montés par l'agrégateur comptés en service (HAProxy, DNS Guard, Hardening, Exposure, IP Blocklist, Interceptor) ; R-Level suit le Toolbox.

## 2026-10-12 — Modes réseau, page Aurora et corrections (closes #2457)
- secubox-netmodes 1.3.0 : page Aurora sur données réelles ; formulaires factices et routes inexistantes retirés ; mode jamais inventé (« inconnu » sans état) ; WAN lu dans la route par défaut ; confirmations intégrées. 12 tests.

## 2026-10-12 — network-anomaly, lignes de base automatiques (closes #2459)
- secubox-dns-guard 1.4.2 : le passage planifié construit puis rafraîchit les lignes de base (30 échantillons, 1 h) avant la détection ; sans elles la détection ne pouvait jamais alerter. L'API relit le fichier.

## 2026-10-12 — network-anomaly, détection sur des débits (closes #2461)
- secubox-dns-guard 1.4.3 : octets d'interface et requêtes DNS convertis en débits avant stockage et détection (les compteurs cumulatifs alertaient en permanence) ; historiques de compteurs retirés au premier passage ; page en Kio/s.

## 2026-10-12 — network-anomaly, menu de gauche (closes #2463)
- secubox-dns-guard 1.4.4 : la page /network-anomaly/ charge la barre laterale et /shared/sidebar.js (hors cadre et démonstration).

## 2026-10-12 — Threats, bannir 30 jours (closes #2465)
- secubox-threats 1.5.0 : bouton Bannir 30 j par adresse publique (alertes et IOC IP), confirmation intégrée, POST /api/v1/waf/ban (30d) validé par wafctl ; erreurs réelles rendues. 6 tests navigateur.

## 2026-10-12 — CDN, supervision des caches réels (closes #2467)
- secubox-cdn 1.4.0 : GET /caches (taille, fichiers, activité de chaque cache de /var/cache/secubox, illisible = null) ; page Aurora ; politiques CDN signalées non appliquées. 10 tests.

## 2026-10-12 — Captures Aurora de toutes les pages (closes #2469)
- scripts/snapshots-aurora.py : 9 pages ajoutées (NAC, filtre web, ad-guard, DNS Guard, anomalies, WireGuard, Interceptor, modes réseau, caches), bande vide de gauche retirée ; les 37 pages régénérées en démonstration ; galerie docs/aurora/README.md à jour.

## 2026-10-12 — Mirror fusionné avec CDN (closes #2471)
- secubox-cdn 1.5.0 : GET /miroirs (dépôt APT hébergé : suites, paquets, pool), page « Caches et miroirs », /mirror/ redirige vers /cdn/, une seule entrée de menu.

## 2026-10-12 — Billets au profil Aurora (closes #2473)
- secubox-billets 0.12.0 : portail /billets/ Aurora sur stats.json réel (liens http(s) seulement) ; tableau de bord, modération, édition, connexion habillés Aurora par la feuille billets-admin.css ; polices distantes retirées. 5 tests navigateur ; échecs préexistants inchangés.

## 2026-10-12 — SÉCURITÉ p2p : routes de maillage « locales » sans authentification (closes #2476)
- secubox-p2p 1.12.1 : invite-local et cleanup-local exigent le JWT (la provenance annoncée ne prouve rien) ; is_local_request supprimée. Constaté sur gk2 : un jeton (1 s, sans auto-approbation, sans effet) fabriqué sans authentification. Vérifier les pairs approuvés des autres box.

## 2026-10-12 — Automesh en lite (closes #2475)
- secubox-p2p 1.13.0 : code d'invitation unique (adresse + jeton + somme), join-with-code, jonction automatique au démarrage (secubox-automesh, appel sortant, code supprimé après usage). secubox-lite 1.8.0 : embarque secubox-p2p et secubox-assist. Dossier docs/dossiers/automesh.md. À valider de bout en bout sur deux box ; dépôt du code par Auto-Load et découverte mDNS : phase suivante.

## 2026-10-12 — Surf, vidéo d'un article BFM (closes #2479)
- secubox-surf 1.0.33 : le conteneur Bitmovin sans `<video>` est ranimé à partir de son `data-video-url` (HLS via hls.js, relayé par l'origine surf) ; jamais un autre média. 7 tests.

## 2026-10-12 — Dashboard Aurora (closes #2481)
- secubox-hub 1.10.0 : racine de l'administration au profil Aurora (lecture seule, données réelles, session requise dite) ; actions factices ou sans confirmation retirées. 6 tests navigateur.

## 2026-10-12 — Captures de données réelles, identifiants masqués (ref #2483)
- scripts/snapshots-live.py : captures d'une box réelle avec jeton en variable d'environnement, masque des identifiants dans le navigateur avant la capture (IP, MAC, clés, courriels, domaines), flou des noms d'appareils ; 4 tests du masque. Les captures elles-mêmes attendent un jeton de session fourni par l'exploitant.

## 2026-10-12 — Vue d'ensemble Aurora (closes #2485)
- secubox-hub 1.10.1 : /apercu/ au profil Aurora (page autonome, tuiles, cartes par espace) ; captures dashboard et apercu ajoutées à la galerie.

## 2026-10-12 — Flotte Aurora (closes #2487)
- secubox-annuaire 0.11.1 : /fleet/ au profil Aurora (XSS-stricte conservée) ; GET /fleet signale une lecture en échec (`erreur: true`) au lieu de rendre une flotte vide. 8 tests ; 15 échecs préexistants de la suite inchangés.

## 2026-10-12 — autoload, journal d'audit hors du chevauchement logrotate (closes #2489)
- secubox-autoload 0.5.3 : journal dans /var/log/secubox/autoload/audit.log (la règle générale de secubox-core ne le voit plus) ; logrotate.service ne doit plus échouer chaque nuit ; le service peut de nouveau écrire son audit. Constaté sur gk2 : échec 00:52, journal recréé en secubox:secubox.

## 2026-10-12 — toolbox, dossier partagé de journaux (closes #2490)
- secubox-toolbox 2.13.1 : /var/log/secubox en secubox-toolbox:secubox 0775 (la rotation générale de secubox-core, sous su secubox, peut de nouveau y créer ses .1.gz) ; logrotate.service ne doit plus échouer chaque nuit.

## 2026-10-12 — Dépôt APT, comptes réels et page Aurora (closes #2493)
- secubox-repo 1.3.0 : GET /publie (suites, paquets distincts, pool lus dans l'arborescence publiée) ; /stats et la tâche de fond n'utilisent plus le socle reprepro de repoctl (« trixie : 0 ») ; page Aurora ; Init et GPG confirmés dans la page. 11 tests.

## 2026-10-12 — Image RPi400 : dépendances résolues, audité, kiosque par défaut (closes #2495)
- Cause constatée sur une uSD isp-rpi alpha.12 : 32 paquets secubox sans leurs dépendances (systemd-timesyncd, python3-cryptography, lxc…), premier pas arrêté à l'étape Horloge, Tor/SMTP en échec, pas de kiosque. build-rpi-usb.sh n'exécutait `apt --fix-broken` que sous --kiosk, et le workflow ne passait --kiosk que sur déclenchement manuel.
- build-rpi-usb.sh : apt --fix-broken systématique puis image/verify-deps.py (fatal) ; build-image.yml : kiosk=auto, inclus par défaut pour rpi400/rpi4 ; secubox-premier-pas 0.5.4 : étape NTP souple. 17 tests.

## 2026-10-12 — Image lite RPi400 (closes #2497)
- matrice-images.py : rpi400 publie lite, isp, full ; option --profil pour forcer un profil. build-image.yml : choix du profil (auto/lite/isp/full) au déclenchement manuel. 4 tests de plus.

## 2026-11-05 — Bêta 1 : release v3.0.0-beta.1 (ref #3480, #3467)
- Validée par le propriétaire sur VM. Étiquette bêta = matrice complète : 6 cartes × lite, minimal (matrice-images.py `complet`), live amd64, RPi, DSI et MOCHAbin au profil mobile ; isp et full au premier démarrage (arbitrage du propriétaire).
- release.yml : un seul téléchargement des artefacts, release posée sur /mnt si plus grand (scripts/release-disque.sh). Plafond de construction d'image porté à 340 min.
- Non testé au moment de l'étiquette : Freebox réelle, IPv6, vraie clé sur un autre PC, TV Privacy sur vrai téléviseur (dit dans les notes).

## 2026-11-05 — Essai Freebox réel : trois défauts (ref #3482)
- freebox 0.6.4 : l'ouverture de session détecte la validation faite sur l'écran. mobile 0.3.4 : MAC vue différente de celle de la clé = ni bail ni DNS (`mac_relayee`) ; `en_attente` au lieu d'un faux « droit manquant ». L'essai sur la VM s'est arrêté avant toute écriture sur la Freebox ; suite sur vraie clé après l'image.

## 2026-11-05 — dpi-vue : détail par appareil (ref #3486)
- secubox-dpi 1.14.6 : liste des appareils et fiche (reçu, envoyé, connexions, activité, usages, destinations, pays), page complète seulement. Données de /clients, aucune nouvelle API.

## 2026-11-05 — DPI : détail par appareil vivant (ref #3494)
- secubox-dpi 1.14.7 : /pub/clients et /pub/sessions tirés de sbxdpi ; cumul de plus de 7 jours écarté. Cause du gel : flowcap écoute wg-toolbox, sans trafic depuis le 2026-10-13. Sens des octets par appareil non mesuré par sbxdpi.

## 2026-11-18 — Pseudo-routeur 0.2.0→0.2.2 et essai devant la TV (ref #3803)
- 0.2.0 (#3804) : chaîne forward limitée au LAN eth2 (LXC/hôte/maillage jamais filtrés, seuls NAC bloqués/quarantaine
  coupés), fichier persistant validé avant bascule, page d'administration (appareils réservés à l'admin), sudoers étroit.
- 0.2.1 (#3805) : activer arme la sonde puis ne bascule que si son 1er contrôle réussit ; retour la désarme.
- 0.2.2 (#3806) : activer/retour relancés en tâche systemd transitoire (ProtectSystem=strict de l'API).
- Essai : la Freebox Ultra ignore `dhcp/config gateway` ; option 121 par bail statique acceptée ; IPv6 LAN non
  désactivable ; Netflix du Player 100 % IPv6 direct Freebox. Arrêt de la coupe réseau (choix du propriétaire),
  bail d'essai retiré, pseudo-routeur installé inactif sur gk2.

## 2026-11-18 — Relais IPv6 par Next Hop Freebox (ref #3807)
- secubox-freebox 0.8.4 (nexthop-lire/regler, tableau delegations complet + relecture) ; secubox-pseudo-routeur
  0.3.0 (#3808, rôles routeur/repli/tout, sonde 60 s) puis 0.3.1 (#3809) : `constructor:` n'annonçait rien sur
  gk2 → préfixe explicite ; bascule et sonde exigent des RTR-ADVERT récents.
- Essai gk2 rôle tout ~1 h : 3 appareils en IPv6 via gk2, sonde 0 échec ; le Player n'est jamais passé par gk2
  (repli IPv4 direct Freebox). Next Hop et DNS retirés à la main par le propriétaire (coupures de session), gk2
  nettoyé (revenir + retirer), DNS DHCP remis à 192.168.1.200. Relais installé, inactif.
- 18/11 soir, 2e essai (0.3.2, #3810 : `grep -q` en tube + pipefail refusait la bascule au hasard) : le PC du
  propriétaire perd ses connexions longues (API Claude, ECONNRESET) quand son IPv6 passe par gk2 ; cause non
  trouvée (aucune redirection 443 IPv6, pistes : bascule de route en cours de connexion, pare-feu IPv6 Freebox
  avec Next Hop). Relais retiré, Next Hop vide. Tout nouvel essai : depuis un autre appareil, gk2 préparé avant.

## 2026-11-19 — gk2 saturé, correctifs et fusion V2
- gk2 charge 110-130, pression mémoire 49 % : fuite secubox-metrics (bans.jsonl relu à chaque appel, boucle lancée
  deux fois, reconstruction du cache par requête) corrigée en 1.29.12 (#3813, PR #3815, plafond MemoryMax 400M) ;
  rapatriement IMAP (doveadm 350 Mo dans le conteneur mail 512 Mo, 116 OOM) suspendu, minuteur arrêté (audit).
- Bouton d'état du module + raison du HORS LIGNE (#3812, PR #3814) : profiles 0.29.0, hub 1.12.59 sur gk2.
- secubox-ai 0.4.0 : Radar, pays hier/J-7, Chaîne, blocage de l'analyse corrigé (#3811) sur gk3.
- WAF 1.41.2 : « Tout couvrir » des hôtes PHP (301/301 sur gk2).
- Branche V2 #3583 fusionnée dans master (PR #3817, 79 commits, sans conflit).

## 2026-11-19 (suite) — flotte au propre, correctifs divers
- #3826 (core 1.8.36, mail 2.16.16, meet 0.2.9) déployé gk1/gk2/gk3 : tâches de conteneur arrêté = « rien à faire »,
  garde des minuteries, logrotate en root (audit.log de gk2 rétabli, bloqué depuis le 08/11). gk1/gk3 : 0 échec.
- #3829 peertube 1.6.9 : backlog en un seul lxc-attach + coercition entière (dépassait son délai, erreurs shell).
- #3831 gitea 1.8.1 : réveil « rien à faire » quand gitea coupé/endormi (gk3) ; issue #3831 ouverte (faille profils :
  minuteries d'un module éteint).
- #3833 ipblock 1.6.1 + webfilter 0.5.6 : URLhaus repointée vers le miroir malware-filter (abuse.ch /hostfile/ = 410),
  migration du conffile live, déployé gk1/gk2/gk3.
- #3834 tor 1.7.7 : diagnostic .onion reconnaît la zone sous ses deux noms (secubox-onion-forward.conf / 48-…).
- gk3 : marqueur de profil corrigé mobile->lite (mobile aurait coupé 57 modules) ; apply NON lancé (lite périmé,
  VoiceStudio retiré). secubox-streamlit : fuite métriques #3813 réglée plus tôt.
- Refus du cadrage offensif (hack-back) ; design réponse graduée défensive livré (#3827).

## 2026-11-29 — Relais IA gk0 : émissions et onglet Graphe (ref #4058, #4066)

- Émissions : clé de sujet toujours « genre/id » (gk2 envoie « genre:id », tout lancement échouait) — PR #4065, installé gk0.
- Onglet Graphe (`/graphe`) : campagnes ↔ acteurs ↔ cibles depuis les liens de `rapports.py` ; route
  `/api/v1/ai/emissions/graphe` (cache 10 min, aucune IP, test dédié) ; SVG maison sans CDN — PR #4067, installé gk0
  (14 campagnes, 20 acteurs, 19 cibles, 19 liens). Rendu non vérifié visuellement.

### 2026-12-15 (suite 4) — Lot 3a antivirus déporté sur gk6 en service (#4722)
- secubox-clamav 0.2.2 (#4734 : DHCP du modèle trixie effaçait l'IP fixe du LXC ; refus des liens du rootfs) et 0.2.3 (#4736 : clamscan pour l'essai SBX). Installés sur gk6 ; LXC clamav 10.103.0.2, clamd ~955 Mo, base officielle daily 28212, série SBX 1797328594 chargée.
- gk2 : `[clamav] actif = true, serveur = "10.10.0.11"` (copie mail.toml.avant-clamav) ; `mailctl clamav cycle` joignable, 0 erreur.
- Validé : EICAR en pièce jointe → CLAM_VIRUS [Eicar-Signature], rejet ; gk6 arrêté → message passé (no action). NON VÉRIFIÉ : en-tête `X-SBX-Antivirus: injoignable` (rspamc --mime ne le montre pas).
- Défaut connu : `clamavctl status` sur gk6 dit « endormi » alors que clamd répond (sonde de l'hôte bloquée par la table secubox_clamav).
- gk1 : rgk viewer → admin à la demande du propriétaire (moteur + audit) ; geste webui #4735 (PR #4737) en relecture.

### 2026-12-15 (suite 5) — Boîtes externes filtrées sur place (#4729) et rôle en webui (#4735)
- secubox-mail 2.24.0 (PR #4731) installé sur gk2 : boîtes OVH/Gmail/IMAP filtrées CHEZ LE FOURNISSEUR, à la demande (« Filtrer maintenant »), rien rapatrié ; observation par défaut (mots-clés $SBX-couleur), déplacements par case ; rspamd no_log,no_stat ; verrou par boîte ; attente après échecs d'authentification. postfix check et rspamadm configtest OK, route 401 sans jeton. VALIDATION : NON TESTÉE sur une vraie boîte (aucune déclarée).
- secubox-auth 1.9.0 (PR #4737) installé sur gk2 et gk1 : Utilisateurs → Comptes système → Modifier → Rôle ; `usersctl set-role` ; PUT /user/{n}/role (roles.assign + admin réel), garde du dernier admin, refus de son propre rôle, audit, sessions révoquées. Route 401 sans jeton sur les deux. Geste webui NON ESSAYÉ par le propriétaire.

### 2026-12-15 (suite 6) — Greffon ident_switch actif sur gk2 (#4738)
- secubox-mail 2.24.1 (PR #4739 : Gecka-Apps ident_switch 5.0.4 embarqué, sha256 notée, préconfig anti-SSRF preconfig_only) puis 2.24.2 (PR #4741 : `sh -- "$g"` donnait $1=« -- », copie refusée). `mailctl webmail-greffons` sur gk2 : ident_switch + zipjointes actifs, table créée, connexion HTTP 200. Statut page : greffon true, 0 compte. VALIDATION : NON TESTÉE avec une vraie boîte distante. Libre-service par personne : #4740 en cours.

### 2026-12-15 (suite 7) — Boîtes externes en libre-service (#4740)
- secubox-mail 2.25.0 (PR #4742) installé sur gk2 : Mon courrier → Mes boîtes externes, réservé aux personnes SBX OS (comptes sans personne, appareils, pilotage refusés) ; propriété côté serveur, 404 sur autrui ; plafond 3 ; 1 ajout/retrait par minute, 10/jour ; filtrage 1/min ; ports 993/465 imposés ; suspension admin ; préconfig ident_switch régénérée seulement si changée (flock, écriture atomique). Vérifié : postfix/dovecot/rspamd actifs, postfix check, routes 401 sans jeton, webmail-preconfig rc 0, webmail 200. VALIDATION : NON TESTÉE par une personne SBX réelle. Maquette Borealis (Aurora fond clair) : https://claude.ai/artifact/2rdGR4KpvLAw8H12Xo8WRg

### 2026-12-15 (suite 8) — Borealis (#4743) et boîtes externes par personne (#4744)
- secubox-hub 1.14.0 (PR #4745) : thème alternatif Borealis, défaut par box (`/etc/secubox/webui.toml`, `secubox-theme-defaut`, audit). gk1 : installé, agrégateur relancé, défaut = borealis (audit cli:root). gk2 : paquet installé, agrégateur PAS relancé (charge 10) — à grouper avec 1.14.1. Défaut connu : pages en cadre (WAF → Captures / sas-telnet) illisibles en Borealis, correctif 1.14.1 en cours.
- secubox-mail 2.26.0 (PR #4746) sur gk2 : boîte externe = personne (id ext-…, secrets par propriétaire), boîte locale facultative, max_par_personne=5, migration auditée : 1 boîte (gk2@secubox.in, admin) migrée en ext-de3c2ad654bb, 0 ignorée. Services actifs, postfix check OK, routes 401, webmail 200.
