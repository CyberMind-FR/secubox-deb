<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# WIP — chantier en cours + Next Up
*Mis à jour : 2026-12-04 (bêta 2 publiée, parc à niveau) ; 2026-11-11 (MirrorNet 4b déployée) ; 2026-11-09 (bêta 1 complète : installateur validé en VM, images RPi publiées ; Status Live jalons 1-2 ; bouton « Réparer »).* Moins de 200 lignes, par construction : l'historique du
travail fait est dans `HISTORY.md` (mois courant) et `archive/` (le reste, sur demande).
- ⬜ **Next Up (2026-12-16, gk1)** : entrant Internet de gk1 coupé depuis le 12/12 (double NAT Freebox → GL.iNet, DMZ probablement périmée) ; après le passage du propriétaire chez le client : vérifier web, mail, `boutique.gk1`, scans depuis l'extérieur, puis reprendre la redirection DMZ secubox.in + ACME de gk1. Redirection WireGuard Freebox de gk1 à poser à la main. (HISTORY 16/12)
- ⬜ **Next Up (2026-12-15, #4722)** : lots 1 et 2 déployés sur gk2 (secubox-mail 2.20.3, HISTORY suite 2). À tester : usurpation par SMTP externe, geste IMAP Junk ⇄ ham, « Mon courrier » ; puis allumer `[couleurs.auto]`. Lot 3a (ClamAV + signatures SBX) ensuite ; 3b base officielle via maillage.
- ⬜ **Next Up (2026-12-15, #4719)** : listes de diffusion mlmmj VALIDÉES sur gk2 (secubox-mail 2.18.1, HISTORY 15/12). Reste : regard du propriétaire sur `/mail/listes.html`, choix du domaine public (`haproxyctl vhost add listes.<domaine>`), routes publiques hors API root ; puis fermer #4719.
- ⬜ **Next Up (2026-12-14, bêta 4)** : release `v3.0.0-beta.4` PUBLIÉE (28 fichiers) ; live USB rpi400 et rpi4-dsi absents des fichiers de la release, à comprendre. Affiche posée. Pousser les sites devel vers Gitea au prochain réveil (écart à la source).
- ⬜ **Next Up (2026-12-14 soir, #4713)** : gk2 sas-analyse 0.2.2 + gk6 sas-banc 0.40.1 déployés ; botnet ordercatgo reçu dans le registre gk2 (VALIDÉ 13:56 UTC, HISTORY suite 4). Reste : coup d'œil du propriétaire sur `/waf/#botnets`, puis fermer #4713. Relire 0.40.1 (relecteur-securite). Lot suivant : registre gk1, export Actor Intelligence ; textes de-DE/es-ES/it-IT du panneau.
- ⬜ **Next Up (2026-12-14 matin, #4666)** : sas-banc 0.39.2 sur gk6 (DoT 0.38, C2 non TLS sur 443 relayé 0.39). 1er échange réel avec le C2 Mirai `ordercatgo` (passage 20261214071839-825a5b32) : poignée 68/63 o puis battements 49/35 o toutes les 7,2 s, chiffré, aucun ordre en 67 s ; plafond 32 tentatives Tor atteint (110 refus). **Accord du propriétaire « pour plus tard »** : pensionnaire de quelques heures (≈ 6 h) sur 88441e29 en relais transparent pour capter un ordre — à lancer sur sa demande. Paquet CERT local enrichi (ordercatgo), non envoyé. #4707 (marge menu) livré hub 1.13.32 + sas-banc 0.39.1, à fermer après regard.
- ⬜ **Next Up (2026-12-14, #4666)** : sas-banc 0.37.0 sur gk6 (relais transparent + DNS réel par Tor). Collection Mirai actuelle : C2 commun mort → attendre des échantillons frais (gk2) ; options : DNS chiffré (853) répondu par le banc pour 88441e29, liste d'indicateurs pour le CERT-FR. Valider le SMS quotidien 20:00 puis fermer #4696.
- ⬜ **Next Up (2026-12-13 soir, #4666)** : sas-banc 0.32.4 sur gk6 (HISTORY 13/12 suite 3). (1) Regard du propriétaire
  sur la maquette de refonte du Vivarium (https://claude.ai/artifact/6q5BotHo1f64TrJ9yKwA3x), puis la coder. (2) Relance
  d'un échantillon de rejeu : compte de service `sas-analyse` (common/ → secubox-core d'abord), route gk6
  `GET /banc/charge-session/<session>/<sha>.zip`, admission dans `/data/secubox/sas/echantillons/` sur gk2. (3) Valider
  V5 + collecte sur un vrai Mozi vivant. Jamais installer sas-banc pendant un passage actif.
- ⬜ **Next Up (2026-12-13)** : collecteur DHT v1 + device map + modèle MIPS + choix de modèle LIVRÉS gk6 (HISTORY 13/12). RESTE (specs 2026-12-13-collecte-et-adhesion-dht) : (A) collecte systématique des charges, (C) console de détonation device×charge en boucle locale, (B) adhésion DHT UDP directe gk6 (observation + relecture avant activation) ; valider un passage MIPS ; vérif ECDSA (v2 collecteur).
- ⬜ **Next Up (2026-12-12, #4685)** : pont Vivarium→DeviceLab validé gk6 (sas-banc 0.28.3, HISTORY 12/12) ; reste : placer une charge réelle (catalogue du banc gk6 vide pour ces passages), comprendre l'absence de `rapport.json` du passage ; lot C/D non faits.
- ⬜ **Next Up (2026-12-12, #4666)** : Leurres + WAF principal compacts installés (1.76.44) ; regard du propriétaire ; Device maps : page à identifier ; nettoyer CSS/clés i18n mortes de leurres.html.
- ⬜ **Next Up (2026-12-12)** : baux DHCP fixes (netmodes 1.10.0) installés gk2 : poser un premier bail réel et vérifier qu'il est servi ; mineurs relecteur (échappement contrôle `_chaine_toml`, audit des refus 400/409).
- ⬜ **Next Up (2026-12-12)** : échecs de poignée de main TLS gk1→gk2 ; capturer côté gk2.
- ⬜ **Next Up (2026-12-11, #4659)** : ReadWritePaths sur `/var/log/secubox` déployé gk2 (HISTORY 11/12) ; **le 12/12** vérifier après la rotation de minuit que chaque service écrit encore dans audit.log (sas-analyse-api : `/banc/rapport` ≠ 503), puis `closes #4659`. Corriger aussi `delegation.log` de secubox-sensor.
- ⬜ **Next Up (2026-12-11, #4666/#4667)** : Captures du WAF refondue (gk2, waf-ng 1.76.40) et vue Vivarium en direct (gk6, sas-banc 0.22.0) déployées ; **regard du propriétaire** sur les deux pages avec de vraies données (rendu jamais vu en vrai) ; valider les règles de niveau et le rattachement techniques→phases du Vivarium ; tuile bans de Captures sans API dédiée. Relais C2 Tor réparé (0.21.1) et actif sur gk6 : observer le prochain passage du robot de ce C2.
- ⬜ **Next Up (2026-12-11, #4663)** : SBX Vivarium sas-banc **0.21.0** fusionné (PR #4665 → `135cfcadf`), déployé **OFF** sur gk6 (puits actif, pas de pensionnaire ni proposition). Permanence livrée : `proposer()` (C2 vivant = paquets>syn ET octets>0), pensionnaire unique, orchestration passage.py (proposition + relais `alertes-garde` → audit), gestes ctl permanence-armer/retirer. Reste (sans driver réel) : survie effective du clone en pensionnaire (keepalive/cgroup — valider gk6 avec un vrai C2 à retenir), geste `c2-iothunt-servir` (attend capture iothunt réelle), notification garde + entrée Hall. VALIDATION vivarium NON TESTÉE : exercer V1 iothunt via V1b au prochain passage ; armer V-vivant sur accord (vérifier signalement+Tor-only+modules non exécutés) ; observer qu'un passage Mozi vivant émet bien une proposition. UI « en direct » : maquette DeviceLab reçue (chaîne d'attaque, échanges C2, matrice ATT&CK) comme référence de la vue labo/Hall.
- ⬜ **Next Up (2026-12-11, #4661)** : C2 Catcher V1-V3 déployé+validé gk6 (sas-banc 0.19.0 → 0.20.0, Mozi DHT observé, HISTORY 11/12). Deux sessions iothunt remises en file sur gk2 (20261210T091150Z-e8ff27a84069, 20261208T232836Z-b27fcf7cc0ea) à exercer via V1b.
- ⬜ **Next Up (2026-12-11, #4655, #4657)** : devicelab 0.5.12 et sas-banc 0.18.0 validés gk6 sur Mozi (HISTORY 11/12) ; reste à prouver le relais au chemin exact sur une session qui télécharge, puis `closes #4655`/`#4657`. Unités en échec gk2 sans lien : `secubox-relais-joker-pousse` (04:37), vieux `waf-blocs verifier`. Racine gk6 à 96 %.
- ⬜ **Next Up (2026-12-10 d, #4650)** : lot 2 déployé gk6 avec devicelab 0.5.12 / sas-banc 0.18.0 ; armer un passage `canal`, calibrer le seuil d'écart. sas-telnet 0.9.4 (avec 0.9.3) installé gk2 le 11/12.
- ✅ **Fait (2026-12-10 c, #4637)** : rejeu réel RÉUSSI sur victime telnet busybox (0.1.6, passage 20261210120555-f27d96b1) : 11/11 commandes jouées, L1 T1105, persistance évaluée, isolement tenu (0 octet hors pont), page 200. Pas de textes.zip (wget 0 octet, marqueurs vides ; chemin AES en place). Branche en relecture finale, PAS de PR.
- ⬜ **Next Up (2026-12-10 b, #4637)** : DeviceLab 0.1.3 installé gk6, console réparée (l'init du micrologiciel boote et lance ses services). Rejeu réel TOUJOURS bloqué : victime à CapEff=0 (aucun service ne lie un port < 1024 : majestic 80, dropbear 22) ET ce firmware OpenIPC n'a pas de telnetd (port 23 jamais servi), alors que la session captée est un dropper telnet. Arbitrage relecteur : `lxc.cap.keep = net_bind_service` + firmware/modèle qui sert telnet, OU session visant ssh/http + cible du rejeu adaptée. Branche en relecture finale, pas de PR.
- ⬜ **Next Up (2026-12-10, #4637)** : DeviceLab 0.1.2 installé gk6 (HISTORY 10/12), branche en relecture finale. À faire : faire démarrer les services du micrologiciel OpenIPC dans la victime (init BusyBox : console, rcS, telnetd ou httpd), rejouer la même session, vérifier niveaux et textes.zip AES ; puis la PR. Racine de gk6 : ~500 Mo libres, objectif 1 Go (le cache LXC de 103 Mo et les passages du banc de 638 Mo attendent un arbitrage).

- ⬜ **Next Up (2026-12-10, #4651)** : WAF 1.76.38 déployé gk2 **et** gk1 (« Requêtes reçues » par site sur 24 h ; PR #4653 à fusionner). Mécanisme prouvé sur données réelles gk2 (fenêtre couverte → reçus > 0). **Revérifier le 11/12** : `fenetre_sites` 24 h non vide + panneau « Le mur → Requêtes reçues » > 0 sur gk2/gk1 (échauffement ≈ 24 h, comme #4179), puis `closes #4651`.
- ✅ **#4647 fait (2026-12-10)** : binaires et caches Go retirés du dépôt (PR #4649), validé sur gk6 (closes #4647, HISTORY 10/12). Reste : secubox-redsea sans source ; test waf-ng 2354 rouge sur master.
- ✅ **#4646 fait (2026-12-10)** : sas-banc 0.15.1, ctl refuse les valeurs à LF/CR, validé sur gk6 (closes #4646, HISTORY 10/12).
- ⬜ **Next Up (2026-12-10, #4643 fait)** : ban de fin de session du sas validé sur gk2 (HISTORY 10/12) ; surveiller quelques jours le volume de `sas_ban` (`refuse`/`echec`) dans audit.log.
- ✅ **2026-12-10 (closes #4642)** : visiteurs uniques par site, accès L4 dnat, sondes DMZ polies — metrics 1.34.0, dmz 0.5.0 installés et validés gk1 (HISTORY 10/12). Suite possible : bouton « sonder » dans la page DMZ.
- ⬜ **Next Up (2026-12-09, #4574, #4617)** : sas-banc 0.11.3 (argument des relances, sortie collée au write, chaîne affichée au labo) à déployer sur gk6 puis rejouer le duo pkgd (HISTORY 09/12) ; alerte Hall sur gk2 ; suivre la session de 400 étapes en file. Avant (08/12) : comparer le rejeu du chargeur 6d6d0ae6 (robots importés) au rapport de bac à sable (.bot_debug.log, crontab, ipv4update.st/38) ; busybox + émulateur par architecture pour uname ; pièges DNS #4591 : vérifier depuis l'extérieur que TCP/38 est fermé, purger les entrées de test. Avant : Labo gk6 `/sas-banc/` en ligne (0.7.0) : regard du propriétaire, direct pendant un tour ; TFTP IP littérale et uname à vérifier sur un vrai passage ; banc gk6 automatique en service (HISTORY 08/12) : rejeu des sessions et Mozi vivant validés (0.6.1) ; reste à voir le résumé dans /waf/captures.html ; plafonds 500 contacts / 200 flux C2 atteints par Mozi (agréger par port ?), suivre le rattrapage (`GET /api/v1/sas-analyse/banc/auto`) ; ensuite TFTP IP littérale, décor uname ; HoneyEvent v2 pour sceller le résumé ; purger `entrant-manuel/` sur gk6.
- ⬜ **Next Up (2026-12-06, #4495)** : secubox-dmz 0.3.0 (redirections par nom, page traduite) installé gk1/gk2 ; attendre un nom réel du propriétaire (DNS A → IP publique de gk1), l'ajouter par la page (arrive coupé), activer, vérifier certificat + port source, puis la fermeture de #4495.
- ⬜ **Next Up (2026-12-06, #4482)** : page /dmz/ 0.2.1 installée gk1 et gk2 ; le propriétaire regarde admin.gk1 /dmz/ en session (vraies données, mini-séries qui se remplissent en ~1 h), essaie un geste réversible (couper/activer une redirection test, revenir), puis la fermeture de #4482 ; secubox-hub 1.13.25 à installer au prochain redémarrage groupé de l'agrégateur.
- ⬜ **Next Up (2026-12-06, #4489)** : sas multi-sites déployé (gk1 collecte, remontée vers gk2 validée sur une session) : vérifier quelques jours les sessions réelles de gk1 dans la vue Captures de gk2 (pastille 📍 gk1) et la première charge remontée + analysée, puis la fermeture de #4489.
- ⬜ **Next Up (2026-12-11, #4486)** : filtres IA de gk1 passés en **ban** le 11/12 sur décision du propriétaire (`/etc/secubox/cve-triage.toml [filtres_ia] mode = "ban"`, 3 catégories `escalate`, sbxwaf relit à chaud, copie `/root/waf-rules.json.avant-ban-4486`) après 2 touches en 5 jours (scanners externes) ; surveiller 1-2 jours les bans `ia-` de gk1 (attention à `ia-cve-2026-55255` sur `/api/v1/version`), puis `closes #4486` ; porter les cibles dans le paquet secubox-ai ; /boot de gk1.
- ⬜ **Next Up (2026-12-11, #4484)** : gk1 DMZ en `mode = "protection"`, actif ; vérifié depuis Internet le 11/12 : lgm.kerma.eu 80/443 (302), 8080 (200), courrier 25/465 ouverts. LGM2 (FreedomBox, 10.6.2.41) : 587 ajouté à `courrier-lgm2` le 11/12 (geste `editer`, audité), bannière SMTP vue depuis Internet ; 993/995/4190 refusés par LGM2 (rien n'écoute), 143 rejeté par son pare-feu → activer IMAP/ManageSieve côté FreedomBox, puis `closes #4484`. #4540 : clé root de gk2 autorisée sur gk1 (`from="10.10.0.1"`, maillage, audité, copie `authorized_keys.avant-4540`), joker *.gk1.secubox.in recopié et servi (→ 11/03/2027).
- ⬜ **Next Up (2026-12-06, #4427)** : WAF 1.76.13 installé sur gk2 ; le propriétaire vérifie /waf/ › Campaigns en en-US (tuiles, bas de page, cartes, « 🕒 Premières tentatives »), puis la fermeture de #4427.
- ⬜ **Next Up (2026-12-06, i18n lot F)** : tout est installé sur gk2, et sur gk6 pour MetaBlogizer et le hub ; il reste la validation visuelle du propriétaire en de-DE (connexion, pages d'erreur, nœud, boutique, live, BBS, Billets, site vide), puis `closes` #4374-#4378, #4390, #4411-#4415, #4430, #4438 (voir HISTORY 06/12).
- ⬜ **Next Up (2026-12-05, bêta 3 #4332)** : i18n 6 langues installé sur gk2 (lots A-D, barre, profil) ; lot E (Éphéméride, composants restants, vue WAF) en cours ; validation visuelle du propriétaire (« Deutsch » dans la barre, Hall, pages) puis `closes` #4335-#4361 ; relecture native ; textes renvoyés par l'API. Ensuite : charge gk2 (tâches périodiques Python, swap 5 Go).
- ⬜ **Next Up (2026-12-05, #4355)** : WAF 1.76.5 installé sur gk2, archive amorcée (7 jours) ; regarder le second graphique de /waf/#vue en session, vérifier qu'un 8e jour (05/12) s'écrit après minuit, puis la fermeture de #4355.
- ⬜ **Next Up (2026-12-04)** : bêta 2 publiée (installeur VirtualBox validé, lanceur `secubox-vbox.sh/.ps1`, README/wiki à jour) ; profils 0.29.13 + Premier Pas 0.9.22 déployés gk2/gk3/gk6. Reste : `/choix` par le chemin public ; gk1 à mettre à niveau et vérifier (maillage, 8 routes `*.gk1`) une fois branché chez le client ; DMZ client #4214 sur accord seulement ; purger `sbx-4268-streamlit-precopie` en échec sur gk2 ; disque gk6 87 %.
- ⬜ **Next Up (2026-12-03, #4279)** : secubox-soc 1.26.3 installé gk2 (vérifié 11/12, route `/priorites` présente, gardée) ; reste à la regarder avec un jeton sur les vrais relevés ; phase 2 : succès, cible/dates dans campagnes.
- ⬜ **Next Up (2026-11-28, #4058)** : atelier des émissions prêt (branche `feature/4058-…`, vague 4) : après fusion, `installer-emissions.sh` sur gk0, jeton `lecture-gk2` à poser, relance du relais, premier brouillon réel (voix CPU) ; captures Playwright non essayées sous l'unité.
- ⬜ **Next Up (2026-11-23, BÊTA 2 #3878)** : arbitrage du propriétaire, pas de retour en alpha. Bêta 2 = consolidation depuis la
  bêta 1 : clore la série corrective (vérifier puis marqueur), traiter #3516 #3527 #3528 #3489 #3532, image contrôlée + VM x64
  + RPi4 LCD, notes de version. SBX Trust #3468 en parallèle (audit seul ; cahier des charges du 04/11 introuvable dans le dépôt).
  gk2 : ad-guard 1.33.4 + freebox 0.8.5 (agrégateur et groupe g1 redémarrés 23/11). gk7 : system 1.13.2 (#3876).
- ⬜ **Next Up (2026-11-22, Salle)** : secubox-ai 2.2.0 déployé gk3 (onglet Salle, #3867) : regard du propriétaire, puis la fermeture de #3867 ; panneaux suivants de la maquette (graphe d'acteur dans Dossier, chronologie verticale) sur accord.
- ⬜ **Next Up (2026-11-22)** : V2 en service, gk3 seul décideur (HISTORY 22/11). Tour Nuclei allumé sur gk3 (2.1.1, 522 adoptés) : surveiller touches et rejets une journée. File de l'analyste pleine (moteur distant gk0 en délai). À trancher : levée de la suspension `ai-ban`, classe RGPD `ip-indices`. #3861 (`chattr +a`, profils en `a`). `la fermeture de #3722-#3725 #3858 #3862` après une journée sans anomalie. Défaut mineur : `depuis` de `sade-mode.json`.
- ⬜ **Next Up (2026-11-20)** : SADE ACTIVE v1 (1.10.1) : banc gk1, liste blanche foyer posée gk1+gk2 ; ACTIVE sur gk1 par sa page puis relevé 24 h, puis gk2 sur accord ; profil AppArmor #3847 ; SADE #3839 à vérifier par le propriétaire puis `closes` ; #3850 : recompilations et coupures DNS corrigées (déployé gk1+gk2) ; reste tampon nDPIsrvd et drop-ins journald de gk2. **DataScope V0.1 déployé sur gk2** (0.1.1, #3853) : vérification du propriétaire puis `closes` ; V0.2 = Cytoscape/Sigma + connecteur acteurs ; OSINT ensuite (intégration profonde / outils SBX).
- ⬜ **Next Up (2026-11-19)** : rapatriement IMAP gk2 suspendu (limite mémoire du conteneur mail ou lots plus petits) ; bump toolbox-ng (sbx-actord modifié sans bump) ; projet maillage IA (gk0 annonce son moteur) ; V2 phases 4-7.
- ⬜ **Next Up (2026-11-18, soir)** : pseudo-routeur 0.3.1 + relais IPv6 #3807 installés, inactifs sur gk2. Relais IPv6 fonctionne (3 appareils via gk2) mais le Player ne passe ni en IPv6 (repli IPv4) ni en IPv4 (option 121 non demandée, passerelle DHCP ignorée) : coupe réseau Netflix sans issue sur Freebox Ultra, reste le DNS.
- ⬜ **Next Up (2026-11-18, après-midi)** : V2 phases 1-3 en service (gk3 veille 12/12 sources) ; fusionner #3583 ; plan phases 4-7 (#3722-#3725) avec tout automatique ; posture 2.10.7 à livrer au prochain lot gk2.
- ⬜ **Next Up (2026-11-18)** : `secubox-garde` (#3794) en ligne sur gk2 : régler courriel + SMS dans Réglages et « Envoyer un test » ; brancher `isole.html` (route déclarative) ; essai quarantaine/évasion sur un appareil de test puis ban/débannir ; la fermeture de #3794 après une journée sans anomalie ; ensuite IA propositions #3795.
- ⬜ **Next Up (2026-11-17)** : `closes` #3769/#3771/#3774/#3780 après une journée sans anomalie ; bêta 1 en relais seul : annoncer la limite pubs Netflix.
- ⬜ **Next Up (2026-11-16)** : #3741/#3748/#3751/#3745/#3747 déployés sur gk2 ; **23/11 : basculer les catégories PHP** (page Modes) ; lot suivant #3732 : avis sans preuve de concept (CERT-FR) ; gk7 à rejoindre (`sbx-mesh-join`) ; gk6 hors ligne (initrd `MODULES=dep`, reprise sur place par netboot). `wg-quick@wg-mesh` : faux échec du 30/10, wg-mesh monté par secubox-p2p-mesh (vu le 16/11).
- ⬜ **Next Up (2026-11-15, soir)** : #3732 lot 1 déployé sur gk2 (clé `ai-filtres` et automatique du relais à poser sur accord) ; #3742 maillage distant déployé sur gk2 (p2p 1.23.2, freebox 0.7.3) : gk7 à rejoindre par `sbx-mesh-join admin.gk2.secubox.in <jeton>`, puis vérifier la détection TV (adresse maillée multi-identités du 11/11) ; #3741 bascule des modes (adapter la validation `product_absent_probes`) ; gk6 : libérer `/boot` puis finir `initramfs-tools`.
- ⬜ **Next Up (2026-11-15, midi)** : #3734 lot 1 et #3735 fusionnés et déployés sur gk2 ; suite #3734 (règles de ban, /24, groupes, SYN sans état, comparer aux comptes) ; issues à ouvrir : fuite mémoire secubox-metrics, mot de passe IMAP dans la ligne de commande de doveadm (secubox-mail) ; ne plus enchaîner les installations de waf-ng (relance sbx-actord).
- ⬜ **Next Up (2026-11-15)** : leurres de service ouverts + identifiants captés (#3728, PR #3733) déployés sur gk2, `closes` après une journée sans anomalie ; **suite demandée : mémorisation des honeypots (attaquants, couples, rejeux, SYN sans état côté nft) et intervention sur les bans — maquette Aurora d'abord** ; #3732 à concevoir. V2 phase 0 (#3718) livrée (branche #3583), Q2 à trancher avec #3726.
- ⬜ **Next Up (2026-11-14)** : conseils de l'IA applicables (#3716) déployés sur gk2, automatique relancé par le propriétaire ; correctif 1.35.3 du 14/11 (journal fermé au groupe, PR #3731) déployé ; la fermeture de #3716 après une journée sans anomalie (à compter du 14/11 16 h). Console de pilotage (#3702) déployée sur gk2 (0.7.1), `closes` après usage sans anomalie.
- ⬜ **Next Up (2026-11-09)** : bouton « Réparer » livré (#3628) et relance groupée de l'agrégateur par majauto (#3630), pilotage `synchroniser` corrigé (#3632), autojoin par appairage + relais automatique (#3638/#3639) ; **MirrorNet v1 : phases 0-3 + interface web `/mirrornet/` + phases 4a (#3653) et 4b (#3659) déployées ; **4c (#3661) déployée gk2, gk6, gk12 (annuaire 0.21.x, mirrornet 0.5.1), banc à finir au retour de gk12 (hors ligne depuis 09:11 le 11/11) : preuve de possession réussie + transfert depuis la réplique ; puis retirer sur gk12 l'offre « Espace banc 3661 » et la session `banc3661`** (gk6/gk2 déjà nettoyés) ; premier vrai jeu FAIT : indices TV Privacy partagés entre box (#3666, déployé gk2+gk6, livraison vérifiée) — agrégateur de gk2 relancé le 11/11 (page en ligne) ; encart « Pubs bloquées récemment » livré (#3676, 1.25.3, gk2/gk7/gk6 ; agrégateur gk7/gk6 à relancer) ; à voir : relais public admin.gk6 → 404 sur /mirrornet/** ; leurres CERT-FR livrés et fermés (#3584 : étape B 2.6.0 en ligne sur gk2 ; suite : id unique par leurre et verrou partagé, #3682) ; **MirrorNet : adresse maillée revendiquée par plusieurs identités (réinstallation) → gk7 sans indices de gk2, départager par clé WireGuard** ; reste : Status Live jalon 3 (section « Appliances » de live.secubox.in, en attente de l'accord du propriétaire), #3554 (tutoriel). Ensuite : WAF 1.34 (accord donné, confirmation avant gk2) ; `secubox-ai` en paquets pour gk3 (#3583) ; compte de service ZIA (#3579) ; SearXNG (#3581).

## ✅ Fusionné et nettoyé le 2026-10-02 et 03

PR #1856 (Coffre), #1860/#1861 (WAF), #1864 (accès délégués retirés), #1865 (RustDesk), #1866
(Claude Code), puis le 03/10 : pare-feu #1306 (fermée) et base unique livrée par secubox-hardening,
real_ip nginx #1754 (fermée), dossiers photo #1516 (fermée), NAC appliqué à nftables #1766, santé
(veille pondérée, test dynamique du WAF), assistance, Reporter, menu p2p, garde-fou CI #1748, clé
apt protégée au niveau 0 #1366. Détail : `HISTORY.md` (octobre).

## 🔄 Chantier en cours — Hall « vue maître » responsive (#2996, 2026-10-21)

- **Fait (phases 1 + 1bis, secubox-webos 1.15.0, branche `feature/2996-…`)** : jetons `--sbx-*` (`tokens.css`), coque v2
  (`hall-v2.css/js` : topbar, sidebar 220 px, rail à 980, barre d'onglets à 720) derrière le flag `hall_v2` de `webos.toml`
  (prévisualisation `?hall=v2`), route `GET /public/etat`, dé SecuBox `<sbx-dice>` extrait de 3d.gk2 (sans iframe), mêmes
  faces pour le thème Plymouth `secubox-cube`. PR #2997 (ref, pas closes). Dossier : `docs/dossiers/hall-vue-maitre.md`.
- **Fait (phase 2)** : `composants.js/.css` (`window.SbxUI` : Card, Pill, StatRing, Sparkline, Tabs, Tile, ModuleTile, NewsItem,
  DeviceRow, Hero), Hero vivant dans l'accueil v2 (CPU, mémoire, stockage, réseau, E/S disque, radio) sur `GET /public/systeme`.
- **Déployé** (2026-10-21) : webos 1.15.1 + avatar 1.4.0 sur gk2, suite `trixie` du dépôt ; `hall_v2 = false` (prévisualisation `?hall=v2`).
- **Fait (phase 3, webos 1.16.0)** : statut typé {active, idle, offline, stale, nosource} dans `/public/services` (+ `releve`,
  `intervalle_s`), pied « Relevé » / « données périmées », veille sans requête, sondages à recul, dock persistant, sparklines bicolores.
- **Fait (phase 4, 1er pas, webos 1.17.0)** : mosaïque cliquable (`#view-mosaique`, onglets Tous/Récents/Favoris/catégories/Sites,
  tuiles de modules `data-open`, mur metablogizer avec vignettes) derrière « Modules » et les rubriques.
- **Fait (webos 1.18.0)** : menus liés — rubriques dépliables sur leurs modules, module embarqué marqué + sous-navigation
  (`/public/menu/{id}`), sidebar en rail de 64 px pendant l'embarquement.
- **Fait (webos 1.18.1)** : retour des menus Services/Système et accès rapides ⚙/⧉ (régression v2 signalée par le propriétaire).
- **Fait (sbxos 0.6.0~aurora17-3)** : coquille `/sbxos/` régénérée au profil vue maître (jetons, topbar, barre SVG → sidebar), déployée
  sur gk2 par `dpkg -i` (aperçu `~aurora`, jamais publié dans apt).
- **Fait (webos 1.19.1)** : vignettes des modules (minuterie + capture shotter + nginx statique + `vignette` dans le registre) ;
  **`hall_v2 = true` sur gk2** depuis le 2026-10-21 (v2 = Hall par défaut ; retour : `hall_v2 = false` + restart).
- **Fait (webos 1.19.3 → 1.19.8, hub 1.12.20)** : navigation unique = sidebar (onglets de mosaïque retirés, rubriques Récents /
  Services / **Favoris dynamique** sur la bande ★, menu contextuel du service embarqué rétabli, colonne vide des pages admin
  embarquées supprimée) ; vignettes avec sonde HTTP (421/connexion exclus), rattrapage `sbx-vignettes-rattrapage` en cours sur gk2.
- **Fait (webos 1.19.11 → 1.19.12, 2026-10-22)** : phase 4, suite — premier lot de cartes habillées en `Card` sur place
  (`MIGREES` : securite, acteurs, radar, guardian, dpi, ipv6guard, activite ; `SOURCE_STATUT` pour le statut des cartes de
  curation), ancien rendu conservé, déployé gk2, dossier §5.
- **Fait (webos 1.19.13, 2026-10-22)** : second lot — toute la liste du prompt est habillée en `Card` (18 cartes sur gk2, 11
  génériques hors liste) ; icônes SVG ajoutées, `SOURCE_STATUT` étendu.
- **Fait (webos 1.19.14 → 1.19.15, hub 1.12.24, metanews 0.5.1, socialrelay 0.1.20 ; 2026-10-22)** : carte « Accès rapide »
  native (tuiles favoris / récents / curation) ; #3042 modules autonomes au menu et au registre (plus d'« aucune source » sur
  MetaNews et SocialRelay) ; statut emprunté pour les cartes génériques de curation.
- **Fait (webos 1.19.16 → 1.19.17, 2026-10-22)** : carte « Flux d'actualités » fusionnée (MetaNews, YouTube, Billets) avec
  deux relais nginx en lecture seule ; anciennes cartes conservées.
- **Fait (webos 1.19.18, 2026-10-22)** : plus de double en-tête sur les cardlets encartés (message `{sbx:'carte'}`, règle
  dans `sonde.js`).
- **Fait (webos 1.19.19, metanews 0.5.2, bbs 0.37.12, billets 0.13.3 ; 2026-10-22)** : micros d'autres origines encartés
  (marque rangée, message à leur origine exacte).
- **Fait (webos 1.19.20, ephemeride 0.1.1, ipv6guard 0.2.2 ; 2026-10-22)** : fiches `registre.d` des modules API seule.
- **Fait (webos 1.19.21, streamlit 1.6.2 ; 2026-10-22)** : rubrique « Applications » (vignettes Streamlit sous session).
- ✅ mochabinleds déployé gk2/gk1/gk6 (la fermeture de #3361, voir HISTORY 2026-11-01).
- ⬜ **Next Up** : page Planification (secubox-system, lecture seule : minuteries, cron gitea, envois de mails) + secubox-gitea-nuit (miroirs + gc à 3 h) ; gk6 profil léger ; #3364.
- ⬜ **Next Up** : phase 4, reste — **GO du propriétaire** sur la fusion des flux (retirer ou masquer les cartes MetaNews / Flux
  YouTube / Billets de l'accueil v2 — ne se fait pas sur un « next ») ; à trancher : reprise du relevé système dans les courbes
  de `secubox-metrics` ; option `hall.v2.hero-dice` ; mesure du dé sur RPi4.

## ✅ Fusionné et déployé le 2026-10-21 (PR #2997, #2999, #3001, #3004, #3006 fusionnées en squash)

- **Podcaster par podcast** — la fermeture de #2998 (PR #2999, `secubox-podcaster` 1.6.2 sur gk2 + apt trixie ; mosaïque visible en
  cadre dans le Hall) : flux RSS par podcast `/share/feed/{fid}.xml`, liste `podcasts` dans `/public/library`, portail en
  mosaïque ; origine des flux corrigée (root_path doublé).
- **Partages SMB** — la fermeture de #3000 (PR #3001, `secubox-media` 1.9.3 sur gk2 + apt trixie) : panneau `/media/smb.html`,
  routes `/smb/*` en JWT, `smbctl` share-add/share-del/user-del + audit, sudoers, cifs-utils recommandé et installé.
  Idée posée par le propriétaire, non chiffrée : gestionnaire de fichiers dans le navigateur montant temporairement un support
  USB local et des partages SMB distants (cifs) — à cadrer dans une issue si retenu.
- **Mises à jour apt depuis les pages système et admin** — la fermeture de #3002 (PR #3004, `secubox-system` 1.11.2 sur gk2 + apt
  trixie) : spool `/run/secubox/system/maj` + unité root `secubox-maj.path`, `secubox-majctl`, `/maj_status`, `/update/status`.
  À trancher : #3003 (routage `/api/v1/system/` vers `system.sock` pour les actions root polkit).
- **Webfilter / Chaturbate** (#3005 reste ouverte, PR #3006 fusionnée, `secubox-core` 1.7.12 + `secubox-webfilter` 0.4.3 sur
  gk2 + apt trixie) : budget checkconf 600 s, unité 20 min ; 192.168.1.3 de retour dans la vue visiteurs. Reste :
  ré-application sur changement d'adresses d'un appareil assigné (le cœur de #3005) ; fermeture par marqueur à ce moment-là.
- **Services alphabétiques** — la fermeture de #3007 (PR #3009, `secubox-webos` 1.19.9 sur gk2 + apt trixie) : rubrique Services triée par libellé.
- **SSO PeerTube administrateur** — la fermeture de #3008 (PR #3010, `secubox-peertube` 1.6.2 sur gk2 + apt trixie) : `peertubectl
  sso-rattache gk2 --administrateur` fait et audité ; `gk2` entre par la session SecuBox, plus par mot de passe (`root` : mot de passe).
- **Hall vue maître** (#2996 reste ouverte, PR #2997 fusionnée : phases 1 à 4 premier pas, webos 1.19.8 sur gk2) ; la suite
  est dans le chantier ci-dessus. CI : les échecs `gabarit` (4 écarts), `pytest · secubox-core` (sshd), `appstore-catalogue`,
  `build (secubox-appstore|meta)` (arbre des métapaquets) et `secubox-hub` (espaces.json) préexistent sur master.

## ✅ Fusionné et déployé le 2026-10-23

- **Webmail d'office rétabli** — la fermeture de #3059 (PR #3061, `secubox-mail` 2.16.6 sur gk2 + apt trixie) : le cookie d'arrêt
  posé à la déconnexion de Roundcube ne vaut que pour le jeton du Hall fermé (empreinte SHA-256, 12 h) ; l'ancien « 1 »
  restauré par le navigateur est retiré. Vérifié en boîte noire depuis l'hôte (trois scénarios).
- Opérations gk2 sans source : `auditd` relancé (aucune écriture dans `audit.log` depuis le 16 octobre, descripteur perdu) ;
  `secubox-exposure.service` réactivée (retrouvée `disabled`, cause non établie — à surveiller).
- **TURN réparé et activé** — la fermeture de #3060 (PR #3062, `secubox-jitsi` 2.4.1 sur gk2 + apt trixie) : `secubox-turnctl` root
  (verbes exacts, sudoers), configuration SecuBox de coturn générée en double tampon (realm `turn.gk2.secubox.in`, secret
  dans `secrets/turn/`), API déléguée, panneau en lecture seule. Sans certificat du realm : pas de TURNS.
- **Anti-rootkit** — la fermeture de #3058 (PR #3063, `secubox-security-posture` 2.4.2 sur gk2 + apt trixie) : point de contrôle
  réamorcé, conteneurs comptés et non signalés, uid corrigé, pouls du démon, profils AppArmor enforce.
- **DNS : OVH sans bibliothèque, vhosts et domaines gérés/gérables** — la fermeture de #3070 (PR #3071, `secubox-dns` 1.6.0 sur gk2 + apt
  trixie). À faire par le propriétaire : clés d'application OVH (gk2.net), compte Gandi de cybermind.fr. Journal d'audit par
  compte : fait (#3072).
- **Dé du Hall sous mouvement réduit** — la fermeture de #3068 (PR #3069, `secubox-webos` 1.19.23). Cause à confirmer sur le poste du propriétaire.
- **Sauvegardes créées par root** — la fermeture de #3064 (PR #3067, `secubox-backup` 2.4.1 sur gk2 + apt trixie) : `backupctl archiver`,
  sudoers exact, garde d'espace disque.
- **Sauvegardes sur /data, restauration par root, audit DNS par compte** — la fermeture de #3072 (PR #3073, `secubox-backup` 2.5.0 +
  `secubox-dns` 1.6.1, gk2 + apt trixie). Racine gk2 91 % → 74 %. Reste au propriétaire : 16 archives en clair (déplacées).
- **ZIA « Activez la radio »** — la fermeture de #3074 (PR #3075, zia 0.3.1, radio 0.2.3 (#3076), webos 1.19.24). À confirmer dans le navigateur.
- **Agrégateur : six modules root relayés** — la fermeture de #3077 (PR #3078, aggregator 0.4.8). Reste : sockets 0666, vm lxc-create.
- **Netboot live MOCHAbin + flash** — ref #3079 (netboot 0.6.8 sur gk2 + apt). Au banc le 2026-10-24 : live TFTP OK,
  flash isp OK, démarrage eMMC OK (#3091 adresses). Noyau stock + switch dans l'initrd (#3093) : WAN tenu.
  **gk2 sur noyau Debian 6.12.113 par défaut** (entrée 3, initrd fait main : à porter dans un paquet).
  Reste : spi-orion (DKMS) pour fw_printenv ; /boot 256 Mo trop petit pour régénérer l'initrd sur DUT. Reste : squashfs du live à reconstruire (nouveau sbx-netflash, go
  propriétaire), clé live USB par la CI, noyau stock sur gk2 à vérifier avec lan0..3. #3088 ouvert (192.168.1.200 statique).
- **nettweak, traffic, qos relayés à leur service root** — la fermeture de #3065 (PR #3066, `secubox-aggregator` 0.4.7 sur gk2 + apt
  trixie). Examinés : #3077.
- Ouvert : profil de
  services : `secubox-matrix.service` coupé en boucle (34 s, échec `disable`), 737 lignes d'audit en une nuit — à traiter.

## ✅ Fusionné et déployé le 2026-10-22 (PR #3014, #3015, #3016 fusionnées en squash)

- **Double tampon réel des caches** — la fermeture de #3011 (`secubox-metrics` 1.29.4, `secubox-hub` 1.12.21, `secubox-webos`
  1.19.10 sur gk2 + apt trixie) : vues vhost de metrics servies depuis un tampon rebâti par la collecte (verrou
  lectures/collecte, plus de 500 ni de recalcul sur la requête) ; lot de santé et menu du hub jamais remplacés par une passe
  dégradée ; registre du Hall avec sondes « injoignable ≠ vide » ; pages et sidebar n'appliquent qu'un cache rempli.
- **Suppression de certificat HAProxy** — la fermeture de #3012 (`secubox-haproxy` 1.12.3) : `haproxyctl cert delete` sous sudoers.
- **Exposition par vhost** — la fermeture de #3013 (`secubox-aggregator` 0.4.4) : `exposure` à socket dédiée, jamais monté dans
  l'agrégateur (`DEDICATED_MODULES`). Même famille que #3003 (`system`), à trancher.
- **Retrait de `secubox-reality` et du composant `ai-insights`** — la fermeture de #3017 (PR #3018 ; threats 1.6.1, aggregator 0.4.5,
  system 1.11.3, core 1.7.13, profiles 0.23.12, hub 1.12.22, ai-gateway 1.5.1 sur gk2 + apt trixie ; les deux paquets purgés
  de gk2 et retirés du dépôt trixie et bookworm). Façades sans données : décision du propriétaire du 2026-10-22. Non
  redéployés : métapaquets (`secubox-meta` ne se construit pas sur master, `gen-meta` : assist, courbes, zkp hors arbre),
  isp/profils (non installés sur gk2). Reste `hub`/`espaces.json` : `media-smb` à classer (test préexistant).
- **Retrait de `secubox-zkp`** — la fermeture de #3019 (PR #3024 ; aggregator 0.4.6, hub 1.12.23 sur gk2 + apt ; paquet purgé et retiré du dépôt).
- **Coffre en Aurora** — la fermeture de #3020 (PR #3022, `secubox-vault` 2.1.10 sur gk2 + apt) : actions identiques, confirmations dans la page.
- **Annuaire : offres réelles** — la fermeture de #3021 (PR #3023, `secubox-annuaire` 0.14.8 sur gk2 + apt) : curation du Hall + onions +
  dépôt apt, synchronisation quotidienne ; reste l'offre étrangère « Suricata IDS feed » (did:plc:077c48…, à révoquer depuis ce nœud).
- **Mood et Radio en Aurora** — la fermeture de #3026 (PR #3027, `sbxos-audio-mood` 0.10.8), la fermeture de #3029 (PR #3031, `secubox-radio`
  0.2.1) ; coque du menu latéral rétablie sur Mood et le Coffre (PR #3030, vault 2.1.11).
- **Mail : boîtes externes réelles, rapatriement IMAP, relais local** — la fermeture de #3028, la fermeture de #3033 (PR #3032, `secubox-mail`
  2.16.4) : `mailctl imap-sync` (doveadm imapc), minuterie 15 min, volet avec préréglage OVH ; relais local par défaut.
  À faire par le propriétaire : déclarer la boîte OVH (identifiants) dans le volet « Boîtes externes ». Le greffon
  `ident_switch` n'est pas installé dans le LXC `roundcube` (lecture directe depuis le webmail) : à décider.
- **Radio : récupération figée et BBS** — la fermeture de #3036 (PR #3037, `secubox-ytsas` 0.8.5 : yt-dlp tué au délai, reprise au
  démarrage), la fermeture de #3034 (PR #3035, `secubox-bbs` 0.37.11 : `secubox-radio` émetteur de la passerelle). 130/130 pistes en cache.
- Charge de gk2 pendant ces déploiements : load 20-28 sur 4 cœurs, 9 Go de swap ; systemd et dpkg très lents (postinst du hub
  à plusieurs minutes). metrics était le premier consommateur avant 1.29.4.

## 🔄 Chantier en cours — ESPRESSObin lgm-ebin, client `lgm` beta (2026-10-16)

- **Fait** : profil `minimal` (0.5.1, sans WAF ni HAProxy : la carte de 951 Mo a saturé), `ndpid-engine` >= 1.7.2, WireGuard serveur sur la box (`wgctl serveur init`, #2845), panneaux Auto-Load et pairs p2p dans `/fleet/`
  (#2840, #2842), `admin.lgm-ebin.secubox.in` publié par gk2 (hors source, #2844), relais UDP 51840 gk2 → box, SSH LAN seul + support depuis gk2 (hors source, #2854). Détail : `HISTORY.md`, `docs/FAQ-ESPRESSOBIN-1GO.md`.
- **À faire par le propriétaire** : redirection UDP 51840 de la Freebox vers gk2 puis essai WireGuard avec un téléphone ; `passwd` root d'usine de la carte ; valider les issues #2840, #2842, #2845, #2847, #2849, #2851.
- **Images minimales** (ESPRESSObin, RPi400) : en attente de la CI (build des paquets 38905071861 déjà vert, images à lancer) ; `boot-staging` du client prêt sur gk2 (`/root/atelier-lgm`, nom `lgm-ebin`, mode `lan`, jeton 9 non réclamé).

## 🔄 Chantier en cours — release v3.0.0-alpha.11 (tag posé le 2026-10-11, reposé avec l'agent Auto-Load)

- **Contenu depuis alpha.10 (≈ 110 commits)** : admin à six espaces par défaut (#2212) ; Actor Intelligence 2.0 en six phases (#2240) dont l'échelle de réponse réelle
  (délai, défi, tarpit, ban, quarantaine du LAN par le NAC, #2274) ; billets vivants et éphémères, MetaNews qui publie des billets de 5 minutes (#2266, #2268) ; détection d'OS du NAC
  (#2236) ; Auto-Load 1 à 11 sur 11 (infrastructure, agent, WebUI, banc sans matériel, #2182) ; ad-guard TV 1.8.0 ; 60 paquets transitoires retirés (#2050) ; image ESPRESSObin sans pilote DSA.
- **Images** : posées par la CI au tag (`release.yml`, `build-installer-iso.yml`) — dont l'**installateur sans écran** (`secubox-installer-amd64-trixie.iso.gz` et `.img.gz`, entrée
  « SecuBox Install (Headless Auto-Install) » : installe sur le premier disque). **À vérifier après la CI** : assets présents, `SHA256SUMS`, boot de l'installateur en VM, essai ESPRESSObin (#2177).
- **Auto-Load phase A LIVRÉE (#2280)** : `secubox-autoload-agent` 0.6.0 est dans le profil `lite` (donc dans toute image) ; `secubox-autoload-agent.service` démarre au premier boot si `/boot` porte un fichier de réponses
  SIGNÉ ; `autoload-atelier` prépare l'image (valide, signe, vérifie, dépose réponses + jeton) ; clé « SecuBox Provisioning » générée sur gk2 (sans phrase de passe : décision de custody en attente). Guide :
  `docs/AUTOLOAD-ATELIER.md`. Reste : essai matériel (#2177), netboot (#2186), udp/51830 de la Freebox, SMTP du rapport.
- **Dépôt apt gk2** : `reprepro includedeb` n'exporte pas toujours l'index signé (« Pinentry : Inappropriate ioctl ») ; après chaque publication, vérifier la date de `dists/trixie/InRelease`,
  sinon `systemctl restart secubox-depot-deverrouille.service` puis `reprepro export trixie` (jamais de preset à la main). Index réexporté le 2026-10-10.
- **Surveillance** : échelle de réponse en `auto` sur gk2 (adresses partagées/CGNAT ralenties avec leurs voisines ; 587 adresses visées au départ, un seul acteur en ban) ; 3 bans sur des plages
  Cloudflare à trancher ; décisions de sbxwaf non écrites dans le journal central `audit.log` (fermé à `secubox-waf`).

## ⏸️ Suspendu

- **#1851** Coffre P3, secrets au niveau 0 : suspendu le 03/10 (clé d'hôte sur le même disque sur gk2,
  gain limité aux copies partielles ; liaison TPM2 implicite sur gk3). Rien de plus n'est migré.
- **#1902** liaison au TPM2 explicite et optionnelle (défaut identique partout) : mise de côté.

## ⬜ Next Up (dans l'ordre)

000000000000000. **Alpha pré-21 : profils formalisés, Hall optionnel (#3470)**, à articuler avec la bêta 1.

00000000000000. **Bêta 1 = clé USB mobile viable (#3467, #3381), AVANT les Alpha 21 et 22 (arbitrage du propriétaire, 2026-11-04)**. Sans chiffrement. Bêta 2 (#3468) : SBX Trust. Bêta 3 (#3462) : Alpha 21 et 22.

0000000000000. **Alpha 21 puis 22, puis bêta (GO du propriétaire le 2026-11-04 ; conditions : #3462)** : plan `docs/mirrornet/plan-alpha21.md`, issues L1 à L10 = #3450 à #3460. L1 fusionné (PR #3461), NON déployé : banc gk4/gk6 puis gk2, vérifier `protegees.env` avant de redémarrer le WAF de gk2. Suivants, dans l'ordre de fusion : L3 #3452, L5a #3454, L7 #3457.

00000000000. **Avant l'Alpha 20 (arbitrage du propriétaire, 2026-11-01) : finir SBX TV Privacy #3374**, lots 5 → 4 (DPI par
  appareil, contournements, anti faux repli ; rend visibles les pubs servies par le flux) → 5b (assistant en direct) → 6 → 7
  (Freebox, 2 Android TV, Apple TV). Test en cours sur la TV du propriétaire (MAC 38:07:16:93:4e:95) : bloquer
  `audiences.free.fr`, `stats.oqee.net`, `metaproxy.francetvpub.fr`, puis classer selon la lecture. Lots 1 à 6 + corrélation DNS/DPI #3395 déployés (ad-guard 1.24.1) ; lot 7 commencé le 02/11 (TV banc : audiences.free.fr repli après googleads, blocage en essai) ; mode LAN APRÈS l Alpha 20 (arbitrage) ;
  suivant : 7 (essais réels Freebox, 2 Android TV, Apple TV) et essai mode LAN (TV banc), AVEC le propriétaire ; #3391, #3393. Reportés notés dans la
  conception lot 3 (débit non atomique, `.home` ancien, M2, M7) ; pierre tombale p2p à ouvrir en issue.
0000000000. **WAF et vulnérabilités (2026-10-29)** : #3257 et #3273 déployés sur gk2 en mode detect (waf-ng 1.32.0) —
  étalonner les seuils provisoires sur le trafic réel, construire l'amd64, observer C1/HTTP/2. **Conteneurs trixie (#3274,
  PR #3275)** : roundcube fait ; `mail` revenu à bookworm (snap1) — préparer à froid la configuration Dovecot 2.4 sur `snap2`,
  puis repasser `mail` ; mémoire `project_lxc_trixie_migration_3274` avant tout autre LXC. **Pilotage L2 + L5 (#3126)** : FUSIONNÉS
  (PR #3278, PR #3300 le 2026-10-30), NON déployés ni publiés (R33) — **suivant : banc T8, sur accord explicite du
  propriétaire** : gk6 = maître de test, gk5 (ESPRESSObin) réinstallée en profil `distante`, gk4 agent ; vérifier au banc :
  `nginx -t` réel dans l'unité du vhost, capacités/écritures réelles, certbot HTTP-01, `/data/apt` + gpgv, basculement
  locale ⇄ distante réel avec `secubox-relais-maillage`, mémoire du profil `distante` ; plus les points L2 (sudo/AppArmor
  sous charge, `ExecStopPost=+`, polkit du renommage, SSE via sbxwaf). Suites : #3279, #3298, #3288, #3289, #3292.
  Issue p2p #3277 (automesh.json périmé).
  **Veille des vulnérabilités #3269** : design doc à écrire. **Netboot #3271** : relecture, PR, images à régénérer.

000000000. **Sécurité et pilotage distant (2026-10-28)** : #3243 — 1.8.8, nettoyage des images + firstboot
  `--absents`, images alpha.19 à reconstruire, redémarrer gk5 (machine-id). Pilotage distant TR-369 (forme USP, agent
  Go, #3126) : conception approuvée, plans L1/L2/L5 écrits ; **L1 « Voir » en cours** par sous-agents dans le worktree
  3126 (ledger `.superpowers/sdd/2026-10-28-pilotage-l1-voir/progress.md` : tâches 1-10 faites et relues, puis
  11 page Flotte, relecture finale de la branche, 12 déploiement gk2/gk5/lgm-ebin par le contrôleur avec la liste
  « banc T12 » du ledger) ; ensuite L2 Agir (préalable #3253) → L5 headless care-safe (mains liées) ; box clientes
  Auto-Load dans le périmètre. Streamlit #3247 livré et déployé (suites #3252). **PR #3255** (kiosque + `system`
  dédié + socialrelay retiré) : CI puis fusion, publier secubox-lite 1.9.1 / core 1.8.8 / aggregator 0.5.1, un
  redémarrage groupé de l'agrégateur de gk2. **#3256** : gk3 (déclarer `gitea.gk2` dans haproxy.toml puis régénérer),
  gk5 et lgm-ebin à vérifier, purge des données déplacées sur décision du propriétaire. **RPi4** : carte prête, en
  attente du premier démarrage par le propriétaire (écran 7" DSI à vérifier). Profils
  minimal ET lite sans nDPId, DPI, mediaflow, ksm, centres, « box à préparer » ; haproxy hors image minimal (#3218).
  gk1 = visio seule (profil à écrire).
00000000. **Consommation (#3191, ordre arbitré par le propriétaire le 2026-10-27)** : objectif 2 Go (minimal) et 4 Go
  (référence), mesurer avant/après avec le comparateur (#3212, livré). FAITS : metrics (#3217), listes d'Unbound
  (#3205, redémarré le 28 : 367 Mo), agrégateur non bloquant (#3216, 0.5.0 gk1+gk2). **Suite** : (a) **#3229** 36
  modules servis deux fois — 24 à tâche de fond → `DEDICATED_MODULES`, ~12 sans → service propre arrêté + postinst
  qui ne le réactive plus, routes nginx/appels Python repointés (~500 Mo) ; (b) threatmesh 402 Mo (`/decisions`) et
  `MemoryHigh` sur les pics sans plafond (billets, nginx, vault, ytsas) — analyse dans #3191 ; (c) **groupes avec
  veille** (groupd `--veille`/`--veille-modules` non passés). Puis variante 1 Go de `minimal` (#3218).
  **Release alpha.19 (#3208)** : publiée et complétée (images minimal ajoutées). Reste #3225 (clé live MOCHAbin à
  scinder) et #3227 (wiki : une seule source, sync-wiki dangereux). **Pubs Netflix** (#3226) : essai « tri par insistance » sur tv-banc (LAN gk2), à confirmer puis livrer. **Autres** : zones NAC en routé (#2891), maillage inter-LAN
  (#3196), premier démarrage et TR-069 (#3203), Nextcloud/WebDAV, #3195 www, #3192 radio.
0000000. **#3178 NAC (2026-10-26)** : un seul collecteur sur gk2 (aggregator 0.4.9, nac 3.9.4). Reste : constater sur la page
  NAC « Connectés : N maintenant » (≈ 20) avec une session d'administrateur, puis fermer l'issue (marqueur dans HISTORY). **#3181** : glossaire des
  indicateurs, état de protection unique, fraîcheur par panneau — arbitrage du propriétaire avant tout travail.
000000. **#3154 Visio (La Suite Meet) sur gk1 (2026-10-26)** : connexion SecuBox OK (Gandalf), ports média ouverts par le relais
  de gk2 (HISTORY), audio et vidéo publiés. Reste : essai à deux dans la MÊME salle confirmé par le propriétaire (client SBX OS
  + iPhone distant), audit de `meetctl media-expose`, TURN pour les réseaux d'entreprise ; puis fermer l'issue (marqueur dans HISTORY).
00000. **#2940 secubox-pseudo-routeur, essai réel sur gk2 (2026-10-19)** : source fusionnée (PR #2945), pas encore installée. Hors heures d'usage du foyer : installer le paquet (la sonde ne démarre pas seule), `POST /activer` depuis une session administrateur (refuse sans sonde active), vérifier `GET /etat`, observer 10-15 min, puis couper `pseudo-routeur-sonde.service` à la main pour vérifier le retour automatique à la Freebox sous 3 minutes. secubox-freebox monté à 0.6.0 (passerelle DHCP, import des appareils) — à déployer avec.
0000. **ESPRESSObin (2026-10-16)** : #2853 l'agent Auto-Load ne doit plus rejouer ses réponses (priorité : protège la box du client) ; #2854 support SSH posé par l'enrôlement ; #2844 publication WAN automatique + recopie du PEM au renouvellement ; alléger `minimal` (agrégateur 70 Mo, minuteurs fréquents, swap 930/950).
000. **Suites des vues d'ensemble (2026-10-11)** : « Appareils principaux » de Guardian sur 7 jours alors que les tuiles sont du jour (libellé ou période) et ligne à 0 % dans les catégories ; sélecteur de période 1h/6h/24h/7j de SBXWAF (l'API n'expose que le jour et l'historique par jour) ; formulaire de connexion direct au lieu du lien « Se connecter » ; les cinq plus petits écarts de l'audit Actor Intelligence (définitions des compteurs dans l'API, faux positifs par règle, états « proposé » et « annulé » des actions, source de géolocalisation, mode global) ; baseline par appareil (gros chantier, absent).
00. **Après alpha.11** : lire le résultat de la CI et corriger ce qui manque ; Auto-Load phase A (agent dans les images + unité de premier démarrage, avec accord pour l'unité root) ; #2236 (DHCP, User-Agent, mDNS jamais alimentés) ; #2212 étape 9 (décider du retrait de `?nav=categories`) ; cadence de MetaNews (1 à 2 billets par tour au lieu d'une rafale) ; exemption Cloudflare à décider.

0a. **Alpha 9 = Trixie** (parent #1997, technique #1294) : migration en place VALIDÉE sur gk3 et gk2 (2026-10-05) ; noyau MOCHAbin stock Debian 6.12.111-2secubox (DSA/bridge/HSR/WAN intégrés) DÉFAUT et seul noyau de gk2 (secubox-5 retiré). Reste : release v3.0.0-alpha.9 (correctif PR #2016 fusionné ; tag à recréer après purge des runs obsolètes, puis ISO d'installation à la main), cycle systemd secubox-security-posture.socket, voice/freeboxtv/wg-mesh/g2/streamlit-audit/peertube-backlog sur gk2, clone MOCHAbin de répétition (#1998), radio PeerTube + sas ytsas (#2002), CI en double sur tag (#1991).
0b. **#1962** secubox-webfilter : **P1 et P2 livrées et déployées** (0.2.1, gk2 ; essai réel de blocage fait et validé). Reste P3 (apprentissage, parking), P4 (association DPI). Mineurs différés dans le registre de relecture. **#1973** DPI : étiquetage des destinations vues par IP seule. **#1974** export des compteurs du toolbox vers ad-guard. **#1938** : paquetage fait (`secubox-dns-lan` 0.1.0, déployé) ; reste le réglage Freebox (DNS IPv6), le certificat de gk3 et la plage DHCP. Règles RTL9 à l'essai jusqu'au 2026-10-05 matin.
0c. **#2050** simplification des modules avant la beta : vague 0 presque finie (reste : écrivains concurrents de `unbound.conf.d`/`torrc`/`nftables.conf`, surf et mesh en socket Unix), vague 1 commencée (reste : manifeste `component.toml`, gabarit postinst/rules, composant app-lxc, banc de montée de version), vague 2 FAITE (S1, S2, N1, D1, D2, S4, N3, N5, M2, M8 ; M3 et I2 écartés, voir dossier §16) ; vague 3a FAITE et déployée (qos, streamlit, media, mqtt, backup, metrics, ai-gateway) ; vague 3b (ytsas←torrent) FAITE ; vagues 3c/3d FAITES (media←freeboxtv, repo←release, jitsi←turn) ; M1, M4, N4, S5, M7 (sauf surf), R3, R4 (tor←proxypac,macro), S3, R1 (haproxy←vhost,exposure), R5 (annuaire←openpgp, p2p←meshname) FAITES (I5 sans objet)  ; I1 (auth←users,sbxid,oidc) et S6 (security-posture←cve-triage,antirootkit) FAITES et déployées ; N2 (system absorbe system-hub, admin, ksm, system-tuning ; unités root conservées) FAITE en source, NON déployée (à demander avant) ; vague 3r FAITE en source (cdn←mirror, qos←nettweak), NON déployée ; surf et mesh sur socket Unix FAITS (surf 1.0.32 déployé gk2, vérifié 200 avant/après, port 9082 fermé ; mesh 2.0.8 publié, NON installé : il est arrêté sur gk2 et son postinst le démarrerait) ; D3/D4 faits et déployés (bibliothèque adoptée par webfilter, dns-lan, ad-guard) et vortex-dns retiré ; M9 abandonné (décision du propriétaire, gain faible/risque réel) ; S7 (waf-ng←waf, paquets seulement) FAIT et déployé gk2 ; reste : retirer /check (code mort) dans une issue séparée (waf+waf-ng), D3/D4 (à trancher), wireguard/reality, vague 5 (méta-paquets en vues générées). Transitoires : 60 répertoires retirés des sources le 2026-10-09 (PR de la branche feature/2050-retrait-transitoires), publiés un cycle dans alpha.10 ; `gabriel-mood` conservé (source mixte `sbxos-audio-mood`) ; les paquets restent dans l'index apt tant qu'ils n'en sont pas retirés par `reprepro remove` (à faire après fusion).
1. **#1748** audit des autres fusions suspectes (nextcloud c43ffe9b0, metrics/core 7ebe27403, toolbox,
   nac discovery) : lignes de master retirées toujours absentes, à examiner une à une.
2. **#1903** sauvegardes chiffrées par défaut ; **#1904** un groupe par secret (issus de l'évaluation #1851).
3. **#1366** gestes humains : export hors ligne sur clé USB puis effacement du poste ; sort de
   `publish-packages.yml` ; clé de mise en scène 31848880.
4. **#1766** à valider (NAC) ; gk3 : dpi, mediaflow, sentinelle-gsm absents de son jeu de paquets.
5. **#1418 / #1506** paquets en chevauchement (#1743 : fait, à fermer après validation de #1917).
6. Suites identité #1405 : demandes côté utilisateur, certificat client, SSO par rejeu.

## Règles de tenue de ce fichier

- Ce fichier ne porte que le chantier en cours et le Next Up. Une fois fait, l'item part dans
  `HISTORY.md` (entrée datée) ; `HISTORY.md` du mois précédent part dans `archive/HISTORY/`.
- Découpe des archives : `archive/decoupe.py` ; preuve : `archive/reassembler.py`.

## CI Sync 2026-10-05
- Packages: 168
- Endpoints: 2705
- Migration: 71%
- Commits: 6124

## CI Sync 2026-10-06
- Packages: 167
- Endpoints: 2662
- Migration: 70%
- Commits: 6215

## CI Sync 2026-10-07
- Packages: 168
- Endpoints: 2248
- Migration: 54%
- Commits: 6295

## CI Sync 2026-10-08
- Packages: 170
- Endpoints: 1865
- Migration: 42%
- Commits: 6430

## CI Sync 2026-10-09
- Packages: 170
- Endpoints: 1866
- Migration: 42%
- Commits: 6477

## CI Sync 2026-10-10
- Packages: 112
- Endpoints: 1870
- Migration: 66%
- Commits: 6539

## CI Sync 2026-10-11
- Packages: 112
- Endpoints: 1874
- Migration: 66%
- Commits: 6590

## CI Sync 2026-10-12
- Packages: 111
- Endpoints: 1860
- Migration: 65%
- Commits: 6661

## CI Sync 2026-10-13
- Packages: 112
- Endpoints: 1849
- Migration: 65%
- Commits: 6720

## CI Sync 2026-10-14
- Packages: 112
- Endpoints: 1850
- Migration: 65%
- Commits: 6793

## CI Sync 2026-10-15
- Packages: 112
- Endpoints: 1852
- Migration: 65%
- Commits: 6867

## CI Sync 2026-10-16
- Packages: 112
- Endpoints: 1861
- Migration: 65%
- Commits: 6897

## CI Sync 2026-10-17
- Packages: 113
- Endpoints: 1866
- Migration: 64%
- Commits: 6954

## CI Sync 2026-10-18
- Packages: 114
- Endpoints: 1869
- Migration: 64%
- Commits: 6976

## CI Sync 2026-10-19
- Packages: 114
- Endpoints: 1869
- Migration: 64%
- Commits: 6994

## CI Sync 2026-10-20
- Packages: 115
- Endpoints: 1876
- Migration: 65%
- Commits: 7028

## CI Sync 2026-10-21
- Packages: 115
- Endpoints: 1876
- Migration: 65%
- Commits: 7039

## CI Sync 2026-10-22
- Packages: 115
- Endpoints: 1887
- Migration: 65%
- Commits: 7055

## CI Sync 2026-10-23
- Packages: 112
- Endpoints: 1886
- Migration: 66%
- Commits: 7102

## CI Sync 2026-10-24
- Packages: 112
- Endpoints: 1886
- Migration: 66%
- Commits: 7131

## CI Sync 2026-10-25
- Packages: 112
- Endpoints: 1891
- Migration: 66%
- Commits: 7175

## CI Sync 2026-10-26
- Packages: 113
- Endpoints: 1899
- Migration: 66%
- Commits: 7202

## CI Sync 2026-10-27
- Packages: 113
- Endpoints: 1914
- Migration: 66%
- Commits: 7223

## CI Sync 2026-10-28
- Packages: 113
- Endpoints: 1919
- Migration: 66%
- Commits: 7245

## CI Sync 2026-10-29
- Packages: 113
- Endpoints: 1927
- Migration: 66%
- Commits: 7255

## CI Sync 2026-10-30
- Packages: 115
- Endpoints: 1944
- Migration: 66%
- Commits: 7267

## CI Sync 2026-10-31
- Packages: 115
- Endpoints: 1948
- Migration: 66%
- Commits: 7282

## CI Sync 2026-11-01
- Packages: 117
- Endpoints: 1955
- Migration: 64%
- Commits: 7324

## CI Sync 2026-11-02
- Packages: 117
- Endpoints: 1985
- Migration: 64%
- Commits: 7354

## CI Sync 2026-11-03
- Packages: 118
- Endpoints: 1985
- Migration: 64%
- Commits: 7374

## CI Sync 2026-11-04
- Packages: 118
- Endpoints: 1985
- Migration: 64%
- Commits: 7397

## CI Sync 2026-11-05
- Packages: 119
- Endpoints: 1987
- Migration: 64%
- Commits: 7418

## CI Sync 2026-11-06
- Packages: 119
- Endpoints: 1987
- Migration: 64%
- Commits: 7432

## CI Sync 2026-11-07
- Packages: 120
- Endpoints: 1988
- Migration: 64%
- Commits: 7456

## CI Sync 2026-11-08
- Packages: 120
- Endpoints: 1988
- Migration: 64%
- Commits: 7465

## CI Sync 2026-11-09
- Packages: 120
- Endpoints: 1993
- Migration: 64%
- Commits: 7491

## CI Sync 2026-11-10
- Packages: 121
- Endpoints: 2002
- Migration: 64%
- Commits: 7522

## CI Sync 2026-11-11
- Packages: 122
- Endpoints: 2040
- Migration: 64%
- Commits: 7543

## CI Sync 2026-11-12
- Packages: 122
- Endpoints: 2043
- Migration: 64%
- Commits: 7564

## CI Sync 2026-11-13
- Packages: 122
- Endpoints: 2043
- Migration: 64%
- Commits: 7570

## CI Sync 2026-11-14
- Packages: 122
- Endpoints: 2044
- Migration: 64%
- Commits: 7585

## CI Sync 2026-11-15
- Packages: 122
- Endpoints: 2059
- Migration: 64%
- Commits: 7590

## CI Sync 2026-11-16
- Packages: 122
- Endpoints: 2061
- Migration: 64%
- Commits: 7599

## CI Sync 2026-11-17
- Packages: 122
- Endpoints: 2065
- Migration: 64%
- Commits: 7621

## CI Sync 2026-11-18
- Packages: 122
- Endpoints: 2068
- Migration: 64%
- Commits: 7642

## CI Sync 2026-11-19
- Packages: 123
- Endpoints: 2085
- Migration: 65%
- Commits: 7667

## CI Sync 2026-11-20
- Packages: 124
- Endpoints: 2089
- Migration: 65%
- Commits: 7686

## CI Sync 2026-11-21
- Packages: 124
- Endpoints: 2105
- Migration: 65%
- Commits: 7717

## CI Sync 2026-11-22
- Packages: 125
- Endpoints: 2115
- Migration: 65%
- Commits: 7730

## CI Sync 2026-11-23
- Packages: 125
- Endpoints: 2115
- Migration: 65%
- Commits: 7745

## CI Sync 2026-11-24
- Packages: 125
- Endpoints: 2114
- Migration: 65%
- Commits: 7774

## CI Sync 2026-11-25
- Packages: 125
- Endpoints: 2115
- Migration: 65%
- Commits: 7800

## CI Sync 2026-11-26
- Packages: 125
- Endpoints: 2122
- Migration: 65%
- Commits: 7825

## CI Sync 2026-11-27
- Packages: 126
- Endpoints: 2122
- Migration: 65%
- Commits: 7844

## CI Sync 2026-11-28
- Packages: 126
- Endpoints: 2123
- Migration: 65%
- Commits: 7861

## CI Sync 2026-11-29
- Packages: 126
- Endpoints: 2128
- Migration: 65%
- Commits: 7884

## CI Sync 2026-11-30
- Packages: 126
- Endpoints: 2128
- Migration: 65%
- Commits: 7893

## CI Sync 2026-12-01
- Packages: 126
- Endpoints: 2129
- Migration: 65%
- Commits: 7946

## CI Sync 2026-12-02
- Packages: 127
- Endpoints: 2129
- Migration: 64%
- Commits: 7977

## CI Sync 2026-12-03
- Packages: 127
- Endpoints: 2136
- Migration: 64%
- Commits: 8048

## CI Sync 2026-12-04
- Packages: 127
- Endpoints: 2144
- Migration: 64%
- Commits: 8090

## CI Sync 2026-12-05
- Packages: 127
- Endpoints: 2144
- Migration: 64%
- Commits: 8116

## CI Sync 2026-12-06
- Packages: 127
- Endpoints: 2144
- Migration: 64%
- Commits: 8146

## CI Sync 2026-12-07
- Packages: 130
- Endpoints: 2178
- Migration: 65%
- Commits: 8239

## CI Sync 2026-12-08
- Packages: 131
- Endpoints: 2199
- Migration: 65%
- Commits: 8291

## CI Sync 2026-12-09
- Packages: 131
- Endpoints: 2215
- Migration: 65%
- Commits: 8318

## CI Sync 2026-12-10
- Packages: 134
- Endpoints: 2222
- Migration: 64%
- Commits: 8344

## CI Sync 2026-12-11
- Packages: 135
- Endpoints: 2240
- Migration: 65%
- Commits: 8363

## CI Sync 2026-12-12
- Packages: 135
- Endpoints: 2245
- Migration: 65%
- Commits: 8389

## CI Sync 2026-12-13
- Packages: 135
- Endpoints: 2249
- Migration: 65%
- Commits: 8394

## CI Sync 2026-12-14
- Packages: 135
- Endpoints: 2252
- Migration: 65%
- Commits: 8409

## CI Sync 2026-12-15
- Packages: 135
- Endpoints: 2257
- Migration: 65%
- Commits: 8437

## CI Sync 2026-12-16
- Packages: 136
- Endpoints: 2262
- Migration: 64%
- Commits: 8483
