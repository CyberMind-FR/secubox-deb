<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 📧 Mail Server

Postfix/Dovecot mail server

**Category:** Email

## Screenshot

![Mail Server](../../docs/screenshots/vm/mail.png)

## Features

- Domains
- Mailboxes
- DKIM
- SpamAssassin
- ClamAV

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-mail
```

## Configuration

Configuration file: `/etc/secubox/mail.toml`

## API Endpoints

- `GET /api/v1/mail/status` - Module status
- `GET /api/v1/mail/health` - Health check

## Membres d'un alias (#3347)

Une ligne de la carte `/data/volumes/mail/config/virtual` porte un alias et ses destinataires (`contact@secubox.in gk2@secubox.in, cedre83@secubox.in`).

- `mailctl alias membre-add <alias> <adresse>` / `mailctl alias membre-del <alias> <adresse>` : adresse validée (une seule, sans virgule ni espace), pas de doublon, jamais le dernier membre (supprimer l'alias à la place) ; fichier réécrit d'un bloc puis carte recompilée (`alias_recompile`), entrée `alias_membre_ajoute` / `alias_membre_retire` dans `/var/log/secubox/audit.log`.
- API (`require_jwt`) : `POST /alias/{alias}/membres` `{"cible": "…"}`, `DELETE /alias/{alias}/membres/{cible}` ; 422 adresse invalide, 409 refus (doublon, absent, dernier membre, alias inconnu). `GET /aliases` rend `membres` (toutes les cibles) ; `target` garde la liste jointe.
- Page Mail › Alias : chaque membre avec « Retirer » (absent pour le dernier) et un champ « Ajouter un membre ».

## Listes de diffusion (#4719)

mlmmj dans le conteneur `mail`, piloté par `mailctl listes …` (root, `lib/mail/listes.py`, sortie JSON,
codes 0 = fait, 2 = refusé, 1 = échec ; chaque geste écrit une ligne dans `/var/log/secubox/audit.log`).

- `mailctl listes init` : installe mlmmj (apt dans le conteneur), ajoute le service `mlmmj` de `master.cf`,
  `transport_maps`/`virtual_alias_maps` vers `/etc/postfix/mlmmj_transport` et `/etc/postfix/mlmmj_virtual`,
  `mlmmj_destination_recipient_limit=1`, minuterie `mlmmj-maintd`. Copie de sauvegarde, `postfix check`,
  retour arrière si refus (`trap ERR` sous bash, verrou `flock` commun à toute écriture Postfix). Non lancé par le postinst : bouton « Installer mlmmj » de la page ou commande.
- Types : `annonces` (`modonlypost` + `moderated` d'office : tout envoi par e-mail, même avec un From de modérateur
  falsifié, attend dans la file ; l'« Envoyer une annonce » de la page passe par `mailctl listes send`, qui dépose le
  message directement par `mlmmj-send` dans le conteneur, préfixe et pied ajoutés, sans passer par la file) ; `discussion` (`subonlypost` +
  `modnonsubposts`, `moderated` en option). Nom : `^[a-z0-9][a-z0-9-]{1,30}$`. Spool `/var/spool/mlmmj/<nom>` ;
  une liste supprimée part dans `/var/spool/mlmmj-supprimees/`.
- Gestes : `list`, `domaines`, `show`, `create <nom> <domaine> <type> <propriétaire> [--public] [--moderee]`,
  `delete`, `subscribers <nom> list|add|remove`, `moderators <nom> <adresse…>`, `moderation <nom> list|accept|reject`,
  `archives <nom> list|read`, `send <nom>` (JSON stdin : sujet, message, test_a), `set <nom>` (prefixe, pied,
  moderee, public), `public-request`.

API (`/api/v1/mail/listes`) : `GET ""`, `GET /domaines` (require_lecture) ; `GET /{nom}`, `/{nom}/abonnes`,
`/{nom}/confirmations`, `/{nom}/moderation`, `/{nom}/archives[/{n}]`, `/domaines/verifier` (require_jwt) ; `POST /init`, `/creer`, `/{nom}/supprimer`,
`/{nom}/abonnes/ajouter|retirer`, `/{nom}/moderateurs`, `/{nom}/moderation/{id}/accepter|rejeter`, `/{nom}/annonce`,
`/{nom}/reglages` (require_jwt). Publiques (inventoriées dans `tests/publiques-assumees.txt`) : `GET /public/listes`
(listes marquées publiques, jamais d'abonné) et `POST /public/demande` (double confirmation mlmmj `-C`, débit
limité par IP, adresse et global, réponse identique dans tous les cas, champ piège).

Page d'admin : `/mail/listes.html`. Page publique : vhost `listes.*` (`/etc/nginx/sites-available/mail-listes.conf`,
`limit_req` 6/min par IP), route sbxwaf posée par le postinst ; l'exposition HAProxy reste un geste de
l'administrateur (`haproxyctl vhost add listes.<domaine>`). Abonnement aussi par e-mail : `<liste>+subscribe@…`,
`<liste>+unsubscribe@…`.

### Détail d'une liste et alerte de domaine (#4755)

Clic sur une liste de `/mail/listes.html` : panneau de droite avec tuiles (abonnés, confirmations, à modérer, envois
14 j en mini-histogramme et pic), onglets abonnés (ajout, retrait confirmé), confirmations en attente (adresse et
ancienneté, lues dans `subconf/` du spool), modération (expéditeur, objet, date ; accepter par le chemin natif
`+moderate-<id>`, rejeter = suppression du fichier du spool), 10 dernières archives (date, expéditeur, objet),
réglages (type, publique, modération, préfixe, pied, modérateurs), suppression vers la corbeille. Tout texte venu d'un
message est posé par `textContent`.

- `mailctl listes confirmations <nom>` → `GET /{nom}/confirmations` (require_jwt : adresses personnelles).
- `mailctl listes domain-check <domaine>` → `GET /domaines/verifier?domaine=` (require_jwt). Verdict : `ok`,
  `sans_mx`, `mx_ailleurs`, `non_servi` (alerte), `non_verifie` (MX présent, aucun autre domaine servi pour comparer),
  `inconnu` (DNS muet : pas d'alerte). « Vers la box » = une adresse d'un MX du domaine est aussi celle du MX d'un autre
  domaine servi par Postfix. Résolution côté serveur (python3-dnspython, sinon `dig`), délai 3 s, cache
  `/var/cache/secubox/mail/listes-mx.json` 10 min (un échec n'est pas mis en cache). `show` et `create` rendent
  `alerte_domaine` ; la création n'est jamais bloquée par l'alerte.
- `POST /{nom}/reglages` accepte `type` (`annonces|discussion`), appliqué par les mêmes fichiers de contrôle qu'à la
  création.

## Couleurs arc-en-ciel, lot 1 : observation (#4722)

La règle rspamd `sbx_arc_en_ciel` (gabarit `templates/rspamd/sbx_arc_en_ciel.lua`, posée dans le conteneur par
`mailctl couleurs deploy`, aussi lancé par le postinst) colore chaque courriel **entrant** et pose
`X-SBX-Couleur: <couleur>; raison=<raison>` et `X-SBX-Score: <score>`. **Observation seulement** : ses symboles
(`SBX_AFFINITE`, `SBX_COULEUR_*`) pèsent 0, l'action rspamd ne change pas, rien n'est trié ni refusé.

| Couleur | Règle (dans cet ordre) |
|---|---|
| violet | virus ClamAV (`CLAM_VIRUS`), usurpation d'un domaine destinataire (DMARC ou SPF sans DKIM en échec), ou score ≥ `seuil_violet` |
| rouge | score ≥ `seuil_rouge` |
| orange | score ≥ `seuil_orange`, ou DMARC en échec, DKIM rejeté, SPF en échec sans DKIM valide |
| vert | la boîte destinataire a écrit à l'expéditeur (affinité) ET l'expéditeur est authentifié (DMARC aligné, DKIM de son domaine, ou SPF de l'enveloppe) |
| orange (réglable) | raison `publicitaire` : ≥ `pub_liens_min` liens vers régies/traqueurs, part ≥ `pub_part_min` (lot 3c) |
| bleu | DMARC aligné et score < `bleu_score_max` |
| jaune | le reste |

- Seuils **provisoires** dans `/etc/secubox/mail.toml` `[couleurs]` (orange 4, rouge 10, violet 20, bleu < 2,
  affinité 180 j), validés puis rendus en `/etc/rspamd/sbx_arc_en_ciel.json` (rechargé seul par rspamd).
- Affinités : chaque envoi authentifié écrit `sbx:aff:<BLAKE2 à clé(boîte|destinataire)>` (SETEX) dans le redis déjà
  présent du conteneur (celui du bayésien) ; aucune adresse en clair, ni en base ni dans le journal. Clé :
  `/etc/secubox/secrets/mail-couleurs.key` (créée au premier déploiement, 0640), copiée en
  `/etc/rspamd/sbx_arc_en_ciel.key` (root seul, lue au chargement) ; sans clé, affinités inactives.
- En-têtes `X-SBX-*` venus de l'extérieur : retirés par rspamd ET par Postfix (`header_checks` →
  `/etc/postfix/sbx_header_checks`, `/^X-SBX-/ IGNORE`), sauf si `header_checks` est déjà pris (non écrasé).
- Mesure : `sbx:couleurs:AAAAMMJJ` (HINCRBY, 40 j) ; `mailctl couleurs stats [jours] [--json]`,
  `GET /api/v1/mail/couleurs/stats?jours=7` (`require_lecture`), `GET /api/v1/mail/couleurs/derniers`
  (historique rspamd, adresses : `require_jwt`), onglet « Couleurs » de la page mail.
- Déploiement : copies `.avant-couleurs`, `postfix check`, `rspamadm configtest`, `systemctl reload rspamd` et
  `postfix reload` (jamais restart) ; tout échec (écriture, ligne dofile, contrôle, rechargement) = fichiers
  précédents remis, état remis rechargé, restes nettoyés ; audit dans `/var/log/secubox/audit.log`. Le postinst
  journalise la sortie (`journalctl -t secubox-mail`).
- Table de décision de référence : `lib/mail/couleurs.py::decider` (testée), reproduite dans la règle Lua.

## Liens publicitaires et traqueurs : lot 3c (#4722), en observation

- **Cartes** : `lib/mail/pub.py exporter` lit les caches de listes déjà téléchargés par `secubox-ad-guard`
  (`/var/lib/secubox/filterlists/cache/` : easylist, adguard-base, oisd-small → publicité ; easyprivacy → traqueurs).
  Seules les règles de domaine entier (`||d^`) sont reprises ; exceptions `@@||` et liste blanche d'ad-guard retirées ;
  sous-domaine d'un domaine déjà listé retiré ; un domaine des deux catégories reste traqueur ; plafond 2,5 Mo par
  carte (sur gk2 le 15/12 : 75 652 + 47 294 domaines, 2,4 Mo). Listes malveillantes et adultes non reprises.
  Aucun téléchargement : sans cache, rien n'est exporté.
- **Pose** : `mailctl pub rafraichir` (minuterie `secubox-mail-pub.timer`, 05:17, et fin de `mailctl couleurs deploy`)
  ne pousse que si l'empreinte des cartes a changé : `/etc/rspamd/sbx_pub.map` et `sbx_traqueurs.map` écrits en `.new`,
  lignes recomptées dans le conteneur, bascule par `mv` ; tout écart = cartes précédentes remises, audit
  `mail_pub_retour_arriere`. rspamd relit seul une carte modifiée (ni reload ni restart). Audit `mail_pub_cartes_posees`.
- **Règle** `templates/rspamd/sbx_url_pub.lua` (posée par `mailctl couleurs deploy`, mêmes sauvegarde, `configtest` et
  retour arrière) : `SBX_URL_PUB` (options `part=`, `liens=`), `SBX_URL_TRAQUEUR`, `SBX_PIXEL_SUIVI` (image distante
  ≤ 2×2), `SBX_DESABONNEMENT` (`List-Unsubscribe`) ; **tous de poids 0**. Correspondance par suffixe d'hôte.
  Mesure `sbx:pub:AAAAMMJJ` (messages, avec_pub, avec_traqueur, pixel, desabonnement, publicitaire) ;
  `mailctl pub stats [jours] [--json]`, `GET /api/v1/mail/couleurs/pub?jours=7` (`require_lecture`), carte
  « Liens publicitaires » de l'onglet Couleurs.
- **Couleur** : raison `publicitaire` (voir tableau), couleur `pub_couleur` (jaune | orange | rouge), seulement dans
  l'en-tête `X-SBX-Couleur`.
- **Vérifications d'URL standard de rspamd** : déjà actives par défaut dans rspamd 3.4 du conteneur, sans `local.d` :
  module `rbl` (DBL, SURBL, URIBL, `RSPAMD_URIBL`), `phishing`, `url_redirector` (redis). DNS du conteneur vérifié le
  15/12 : `test.dbl.spamhaus.org` → `127.0.1.2` par le résolveur de la box (10.100.0.1). Le second résolveur
  (9.9.9.9) est public : s'il répond, Spamhaus renvoie un code de blocage, vu par rspamd comme `DBL_BLOCKED_OPENRESOLVER`
  (poids 0), sans faux positif. Rien n'est ajouté ici : volumes de gk2 très en dessous des quotas gratuits.
- **Règle d'utilisateur** « Ranger la pub dans Promotions » (lot 2, `promotions`, **décochée par défaut**) :
  `header :contains "X-SBX-Couleur" "raison=publicitaire"` → `Promotions` ; avec « À vérifier » cochée, un message
  publicitaire n'est pas copié aussi dans « À vérifier ». La politique de l'administrateur (orange → À vérifier,
  suivie de `stop`) passe avant : si elle range déjà la couleur publicitaire (`pub_couleur`, orange par défaut),
  la règle « Promotions » ne voit jamais ces messages. Choisir l'un ou l'autre (ou `pub_couleur = "jaune"`).
- Cartes et minuterie : lectures sans lien (`O_NOFOLLOW`), sources de plus de 32 Mo ignorées, sortie dans un dossier
  root non inscriptible par d'autres, fichiers temporaires `mkstemp`. Retour arrière qui échoue : audit
  `mail_pub_retour_arriere_echec`. Unité `secubox-mail-pub.service` en root (lxc-attach) mais `ProtectSystem=full`,
  `ProtectControlGroups`, etc. (vérifié sur gk2 le 15/12 : lxc-attach fonctionne sous ces protections).
- Résolveur du conteneur : `mailctl couleurs deploy` et `mailctl redis` ramènent `/etc/resolv.conf` à la seule
  passerelle de la box (`lxc_gateway`) quand il ne contient que la passerelle ou des résolveurs publics posés par
  SecuBox (9.9.9.9, 8.8.8.8, 1.1.1.1) ; un fichier réglé autrement (ou un lien valide) n'est pas touché.

## Sieve à deux niveaux, apprentissage, calibrage : lot 2 (#4722)

Ordre Sieve à la livraison (Dovecot, conteneur `mail`) :

1. **Politique de l'administrateur** (`sieve_before = /var/vmail/sieve/default.sieve`), générée depuis
   `/etc/secubox/mail.toml` `[couleurs.politique]` par `mailctl arc deploy` (aussi lancé par le postinst) :
   violet → `Quarantaine` puis `stop` (seule valeur permise : jamais en INBOX, jamais supprimé, aucun script après) ;
   rouge → `aucun` (**défaut, observation**) | `indesirables` (Junk) | `quarantaine` ; orange → `aucun` (défaut) |
   `a_verifier` | `indesirables`. Nouvelle protection : seul le violet trie d'office jusqu'à validation sur gk2. La règle `X-Spam-Status: Yes` → Junk (#1181) est conservée. **Aucun `discard` ni `reject`.**
2. **Règles toutes faites de la boîte** (`sieve_before2 = file:%h/sbx-regles.sieve`) : ranger les orange dans
   « À vérifier » ; archiver « facture »/« invoice » des vert/bleu dans « Factures » ; alerte si un jaune/orange
   parle de paiement (paiement, virement, IBAN, RIB) ; renvoi des vert (`redirect :copy`, une seule adresse validée,
   jamais la boîte elle-même). Pas de Sieve libre. Fichier à part : le **script personnel actif** (webmail,
   ManageSieve) n'est ni lu, ni réécrit, ni désactivé, et s'exécute après. Tout décoché = fichier retiré.
   Le fichier est écrit **en vmail** (`runuser -u vmail`), jamais par root dans ce répertoire inscriptible par vmail ;
   tout lien symbolique est refusé. Le drapeau d'alerte porte sur la livraison implicite (aucun `keep` explicite).
   Renvoi : à chaque activation ou changement de cible, un avis part vers la boîte elle-même ; l'audit ne garde que
   des empreintes à clé (boîte, cible). **Reste à faire** : confirmation par la cible (lien ou code) avant activation.
3. Script personnel de l'utilisateur, inchangé.

Déploiement global : le script neuf doit passer `sievec` avant toute bascule (essai dans un `mktemp -d` privé,
jamais un nom fixe dans `/tmp`) ; écritures sous `umask 077` puis mode final (la clé n'est jamais lisible par tous,
même un instant) ; `politique-ecrire` remet `mail.toml` précédent (atomique, audité) si le déploiement échoue ; puis copies `.avant-arc`, écriture de
`/etc/dovecot/sbx-arc.conf` (inclus par `!include_try` en fin de `dovecot.conf`), `doveconf -n`, `sievec` de chaque
script, `doveadm reload` ; tout échec = fichiers précédents remis, rechargés, audit `arc_retour_arriere`. Règles d'une
boîte : `sievec` sur le `.new` avant bascule, retour à l'ancien fichier sinon. Base : `/var/lib/secubox/mail/arc.db`
(SQLite : règles par boîte, alertes).

**Apprentissage par le geste** (imapsieve, plugin `imap_sieve` + `sieve_extprograms` déjà dans le conteneur) :
déplacer un message **vers** Junk → `rspamc learn_spam` et affinité (boîte, expéditeur) retirée ; le **sortir** de Junk
(sauf vers la corbeille) → `learn_ham` et affinité posée (le correspondant devient vert s'il est authentifié). Même
empreinte BLAKE2 à clé que la règle rspamd (copie de clé `/etc/dovecot/sbx_arc_en_ciel.key`, `root:5000 0640`) ;
compteurs `sbx:reclass:AAAAMMJJ` par tranche de score, par couleur et par boîte (empreinte). Aucune adresse en clair.
Débit : au plus 20 gestes appris par boîte et par minute (`sbx:apprendre:*`), le reste est déplacé sans apprentissage.
Exposition assumée : la copie de clé `/etc/dovecot/sbx_arc_en_ciel.key` est lisible par le groupe 5000 (vmail) du
conteneur — un processus Dovecot compromis peut calculer des empreintes d'affinité (il a déjà accès au courrier).

**Calibrage automatique** (`secubox-mail-calibrage.timer`, 03:41 ; **désactivé par défaut**, `[couleurs.auto] actif =
false` jusqu'à validation sur gk2) : histogramme des scores (`sbx:scores:AAAAMMJJ`,
posé par la règle rspamd) et reclassements des `jours` derniers jours → pour chaque seuil, la valeur entière qui
minimise les erreurs (un légitime au-dessus du seuil pèse 1 / 2 / 5 pour orange / rouge / violet). Garde-fous
**durs** de `[couleurs.auto]` : rien sous `min_echantillon` (200) messages ni sous `min_reclassements` (10) gestes ;
reclassements venus d'au moins `min_boites` (3) boîtes distinctes, la part d'une seule boîte plafonnée à
`max_par_boite` (20) gestes sur la période (un compte compromis ne relâche pas les seuils globaux) ;
bornes `*_min`/`*_max` ; au plus `pas_max` (1,0) par jour ; ordre `bleu_score_max ≤ orange < rouge < violet` ;
**violet ne monte jamais**. Seuils écrits dans `/var/lib/secubox/mail/seuils-auto.json` (fusionnés par
`couleurs.py` seulement s'ils restent dans les bornes), puis `mailctl couleurs deploy` (configtest, rollback) ; un
échec remet le fichier précédent. Historique `calibrage-historique.json` (60 entrées), audit
`couleurs_calibrage_auto`. Gel : bouton de l'onglet Couleurs ou `mailctl couleurs gel on|off` ;
`[couleurs.auto] actif = false` l'arrête complètement.

**Alertes « paiement »** : le script de la boîte pose le mot-clé IMAP `$SbxPaiement` ; `secubox-mail-arc-alertes.timer`
(15 min) le relève boîte par boîte (seules celles qui ont la règle, `doveadm fetch -u`, au plus 500 messages par
passage ; ligne corrompue ignorée), le remplace par `$SbxPaiementVu` (une alerte par message), note l'alerte dans
la file locale, plafonnée par boîte et par jour (`[couleurs.alertes] max_par_jour`, 1 à 10, défaut 3 ; au-delà :
« plafonnée »). Audit en comptes seuls. **Pas d'envoi SMS par boîte** : `secubox-alertes-sms` n'envoie qu'un résumé
quotidien au numéro du compte Free de l'administrateur (API Free Mobile), sans destinataire par utilisateur ; les
alertes sont donc affichées sur « Mon courrier » (et l'aperçu administrateur). Brancher un canal par utilisateur
reste à faire.

API (`/api/v1/mail`) :

| Route | Garde | Rôle |
|---|---|---|
| `GET /couleurs/politique`, `POST /couleurs/politique` `{rouge, orange}` | `require_jwt` | politique (violet forcé en quarantaine) |
| `GET /couleurs/calibrage`, `POST /couleurs/calibrage/gel` `{gel}` | `require_jwt` | bornes, historique, gel |
| `GET /couleurs/regles` | `require_jwt` | boîtes (adresses **en clair**, administrateur seulement) et règles actives, alertes du jour ; jamais la cible du renvoi |
| `GET /mon-courrier`, `POST /mon-courrier/regles` | `require_personne` | règles de **sa** boîte : celle liée à la personne (`capacites.compte_lie(…, "email")`, le lien du webmail #1562), jamais un paramètre ; sans boîte liée : 403 |

Pages : onglet « Couleurs » de `/mail/` (politique, calibrage, règles des boîtes) et `/mail/mon-courrier.html`
(carte claire, `?embed=1` pour le webmail).

## Antivirus déporté sur gk6, base SBX signée, collecte labo : lot 3a (#4722)

Couleurs inactives : `action = "reject"` gardé sur `CLAM_VIRUS`. Sur gk2, la table nft `secubox_mail_clamav` ne laisse
que le conteneur mail joindre `10.10.0.11:3310`.

Arbitrage du 15/12 : **clamd ne tourne plus sur la box courrier** (gk2, mémoire juste). Il vit dans le LXC `clamav` de
gk6 (paquet `secubox-clamav` en mode maillage : base officielle freshclam + base SBX). `mailctl clamav cycle`
(minuterie `secubox-mail-clamav.timer`, horaire, et postinst), code dans `lib/mail/clamav.py` :

1. **clamd local** du conteneur mail (et freshclam) : arrêtés et désactivés, audit `clamav_local_arrete`.
2. **rspamd** : `local.d/antivirus.conf` -> `[clamav] serveur:port` (adresse de gk6 dans le maillage), délai 3 s (sous le task_timeout de 8 s de rspamd),
   1 nouvel essai, **aucune action**. gk6 arrêté = **le message passe** avec `CLAM_VIRUS_FAIL` et l'en-tête
   `X-SBX-Antivirus: injoignable` (règle `sbx_arc_en_ciel`, compteur `sbx:antivirus:AAAAMMJJ`) : pas de verdict ≠
   propre, et jamais de courrier bloqué parce que gk6 est arrêté. Le fichier porte une marque ; un `antivirus.conf`
   **sans marque n'est jamais écrasé ni supprimé** (audit `clamav_rspamd_etranger`), sauf celui de l'ancien
   `mailctl antivirus on` (mandataire `10.100.0.1:3310`), **migré** avec copie gardée `antivirus.conf.avant-lot3a`.
   `mailctl antivirus on|off|status` est retiré (renvoie vers `mailctl clamav`). `rspamadm configtest` avant
   rechargement ; copie gardée jusqu'au succès ; retour arrière sinon.
3. **Base SBX** : `sbx.hsb` (sha256:taille:nom) des charges **confirmées** par le labo sas-analyse — famille au statut
   `confirmee` ou élément du registre `banc/botnets/registre.json` ; jamais une empreinte venue du site `mail`
   (pièces collectées ici, `echantillons.json` du site, `site = "mail"`) : pas d'auto-alimentation. Plus
   `Sbx.Test.EICAR` et un **canari** `Sbx.Canari-s<série>`. Règles YARA du sas telnet : jamais par défaut
   (`yara = false`, liste blanche `yara_permises`). Publiée en paquet **signé Ed25519** (clé privée
   `/etc/secubox/secrets/mail-clamav-signature.key`, créée par le postinst, 0600) :
   `/var/lib/secubox/mail-clamav-public/sbx.bundle` (ancien gardé en `.avant`, relu et vérifié avant bascule), servi
   par l'écouteur du **maillage** seulement (`/etc/nginx/secubox-mesh.d/mail-clamav.conf`, :8799,
   `GET /secubox/mail-clamav/sbx.bundle`). gk6 le **tire** (justification : README de secubox-clamav).
4. **Sonde** de gk6 à chaque passage : `PING`, `VERSION` (version de la base officielle), `STATS` (mémoire déclarée par
   clamd), `INSTREAM` du canari (série SBX **réellement** chargée).
5. **Collecte** : messages de `.Quarantaine` (2 jours, les plus récents d'abord, déjà vus filtrés avant la borne)
   portant `X-SBX-Couleur: violet` **et** une raison de `collecte_raisons` (défaut `virus`, `usurpation`) -> pièces
   -> `/data/secubox/sas/sites/mail/echantillons/<sha256>.zip` (zip AES « infected ») + `echantillons.json`, le chemin
   des sites (#4489) que le labo lit déjà : **aucune modification de secubox-sas-analyse**. Lecture dans le conteneur
   par `realpath` (le fichier lu est exactement le chemin listé, dans la Quarantaine). **MIME lu par
   `clamav_mime.py` dans un enfant sans privilège** (nobody, `RLIMIT_AS` 768 Mo, CPU 20 s, aucune écriture), délai
   30 s ; échec -> message noté `illisible`. Écritures du site **par descripteur** (`O_DIRECTORY|O_NOFOLLOW`,
   `dir_fd`, `fchmod`/`fchown`, `root:secubox-sas-telnet` 0750/0640). Plafonds `[clamav]` (message 25 Mio, pièce
   10 Mio, 50 pièces neuves par jour, 200 messages par passage) ; base validée **message par message**. Audit
   `clamav_collecte_labo` en comptes et empreintes : ni adresse, ni chemin de boîte, ni nom de fichier.

Unité `secubox-mail-clamav.service` : root (lxc-attach, labo), `ProtectSystem=full`, `ReadWritePaths` bornés,
`ProtectKernelTunables`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryMax=1G` ; **pas** `ProtectControlGroups`
(lxc-attach rejoint le cgroup du conteneur). `GET /api/v1/mail/couleurs/clamav` (`require_jwt`) lit le cache
`/var/lib/secubox/mail/clamav-etat.json` ; carte « Antivirus ClamAV » (où, joignable, versions officielle et SBX,
mémoire de clamd sur gk6, détections, messages sans verdict) et table « Collecte vers le labo » dans l'onglet Couleurs.

**Déploiement** (ordre) : voir `packages/secubox-clamav/README.md` § Mode maillage. Sur gk2 : `secubox-mail` 2.23.0,
puis `[clamav] actif = true`, `serveur = "10.10.0.11"` dans `/etc/secubox/mail.toml`, puis `mailctl clamav cycle`.
## Statistiques de filtrage (#4752)

Onglet **Filtrage** de la page Messagerie : tuiles par action (analysés, acceptés, greylist, marqués spam, sujet
réécrit, refus temporaire, rejetés, virus) avec 30 mini-barres d'un jour, tendance sur la veille et pic ; un bloc par
boîte externe (couleurs sur 30 j, filtrés, déplacés, dernier passage, mode manuel ou auto). Chaque bloc est rendu isolé
(`sur(…)`, try/catch) : une donnée inattendue n'arrête pas le reste de la page.

- **Jamais calculé à la requête** : la minuterie `secubox-mail-filtrage-stats.timer` (15 min, root) lance
  `mailctl filtrage-stats collecter` (`lib/mail/filtrage_stats.py`) ; `GET /api/v1/mail/filtrage/stats` (`require_jwt` :
  le bloc externe porte des adresses) ne lit que le cache.
- **Local** : `rspamc -j stat` dans le conteneur `mail` (analysés, actions). Ces compteurs sont cumulés ; le relevé
  journalier (UTC) se fait par **différence** entre deux passes. Un compteur qui baisse = remise à zéro (redémarrage de
  rspamd sans statistiques gardées) : la valeur courante entière est comptée, jamais un écart négatif ; un redémarrage
  qui garde les compteurs (constaté sur gk2) n'est pas une remise. Première passe : base posée, rien n'est attribué.
  Relevé gardé 90 jours dans `/var/lib/secubox/mail/filtrage/releve.json`.
- **Antivirus** : compteurs par jour `sbx:antivirus:AAAAMMJJ` (`virus`, `injoignable`) tenus par `sbx_arc_en_ciel` dans
  le redis du conteneur (clamd déporté sur gk6) ; illisibles : tuile « compteurs antivirus illisibles », le reste vaut.
- **Externes** : compteurs déjà tenus par `lib/mail/externes.py` (aucune nouvelle lecture chez les fournisseurs).
- **Double tampon** : `/var/cache/secubox/mail/filtrage-stats.json` écrit en `.new`, relu, validé, l'ancien gardé en
  `.prec`, bascule atomique ; l'API lit le cache, sinon `.prec`. Une passe en échec (conteneur arrêté, rspamc muet) ne
  remplace jamais le relevé local complet : il est repris, marqué `degrade` avec l'erreur, et le relevé n'avance pas.
- Non repris : `rspamc history` (vide sur gk2) ; aucune adresse, aucun sujet n'est lu ni gardé par la collecte.

## Boîtes externes filtrées OVH / Gmail / IMAP (#4729)

Décision du propriétaire (15/12) : filtrage seulement, déclenché à la main, **sans rapatriement** (aucun contenu dédoublé
sur la box). Les rapatriements doveadm #3033 (`/imap-sync`) restent tels quels, à part.

- **Filtrer maintenant** (`POST /externes/{boîte}/filtrer`, geste manuel ; minuterie seulement si l'option #4752 est activée) : `mailctl externes run BOITE` lit les seuls
  messages NOUVEAUX de l'INBOX distante (UIDVALIDITY + dernier UID ; premier passage : seulement les messages arrivés
  après la déclaration de la boîte, INTERNALDATE ; date inconnue : point de départ, rien d'ancien), en `BODY.PEEK[]` borné
  (rien n'est marqué lu), les fait noter par rspamd `/checkv2` (X-SBX-* venus de dehors retirés) :
  couleur, liens publicitaires, usurpation ; l'IP du client n'est envoyée que si le premier `Authentication-Results`
  porte l'authserv-id connu du profil (Gmail : `mx.google.com` ; OVH et IMAP libre : aucun, donc pas d'IP et SPF ignoré
  pour l'usurpation) ; `Flags: no_log,no_stat` : ni historique rspamd ni apprentissage
  Bayes), puis applique **chez le fournisseur** les règles de la boîte. **Observation par défaut** (case « appliquer les
  déplacements » décochée, `POST /externes/{boîte}/deplacer {"actif": bool}`) : seul le mot-clé est posé, le dossier
  prévu est journalisé (`prevu`). Déplacements activés :
  mot-clé `$SBX-<couleur>` (si le serveur accepte les mots-clés), puis `UID MOVE` vers le dossier (créé s'il manque),
  sinon `COPY` + `\Deleted` + `UID EXPUNGE` (UIDPLUS seulement) ; sans l'un ni l'autre, le message reste en place.
  Un message qui porte déjà `$SBX-*` n'est pas refiltré. Plafonds : 25 Mo, 200 messages, 60 s réseau, 600 s par passage.
- **Règles** : traduction (`lib/mail/externes.py::plan_regles`) du Sieve de la box (`lib/mail/arc.py`) : violet →
  `Quarantaine` ; politique rouge/orange ; spam (`X-Spam-Status`/action rspamd) → `Junk` (le dossier `\Junk` annoncé,
  `[Gmail]/Spam` chez Gmail) ; règles de la boîte `promotions`, `a_verifier`, `factures` (dossiers), `alerte_paiement`
  (mot-clé `$SbxPaiement`, sujet seulement). Hors du sous-ensemble : renvoi `renvoi_vert`, mots du corps, script
  personnel (liste affichée dans le panneau). Un message n'est qu'à un endroit chez le fournisseur : le premier dossier retenu l'emporte.
- **Garde-fous** : un seul filtrage à la fois par boîte (verrou `flock` non bloquant, `409` sinon) ; après des échecs
  d'authentification, `429` avec `prochain_essai` tant que l'attente court, sauf `{"forcer": true}` demandé
  explicitement (confirmation dans le panneau) ; profil IMAP libre : jamais d'adresse littérale ni de nom qui
  résout en privé ou bouclage (vérifié à la déclaration, avant la connexion et sur l'adresse jointe).
- **Ce que garde la box** : `/var/lib/secubox/mail/externes/<boîte>.json` (UID atteint, compteurs de couleurs, dernier
  état) et une ligne d'audit `mail_externe_action` par action (UID, dossier, mots-clés ; jamais sujet, expéditeur ni
  contenu). Identifiants : `/etc/secubox/secrets/mail/externes/<boîte>.json` (root 0600), transmis au filtrage
  (`lib/mail/externes_releve.py`, imaplib, DANS le conteneur `mail`) par l'entrée standard seulement. Échec
  d'authentification : attente 15 min doublée (24 h au plus), audit sans mot de passe.
- **Webmail** : Roundcube lit la boîte distante directement (greffon `ident_switch`, #3028) ; la box ajoute l'identité de
  l'adresse externe à la boîte locale (sqlite), retirée avec elle.
- **Greffon `ident_switch`** (#4738) : Debian ne le fournit pas ; le paquet embarque la version épinglée
  `Gecka-Apps/roundcube-ident_switch` 5.0.4 (AGPL-3.0, Roundcube 1.6+, `roundcube/vendor/README.md` : URL, commit,
  sha256). `mailctl webmail-greffons` (manuel, jamais lancé par le postinst) le pose avec `zipjointes` dans le conteneur
  **webmail** (`webmail_container`), ajoute `$config['plugins'][] = '<nom>';` à `config.inc.php.local` s'il manque,
  crée la table `ident_switch` dans la base SQLite si elle manque, `php -l` sinon restauration, puis relance
  `php<version>-fpm` (version détectée). Le panneau affiche « greffon inactif — mailctl webmail-greffons » tant que ce
  n'est pas fait.
  Anti-SSRF : `ident_switch.preconfig` (Gmail + domaines des boîtes externes déclarées, serveurs verrouillés) et
  `ident_switch.preconfig_only = true`, bloc régénéré à chaque passage (`lib/mail/rc_preconfig.py`). Sauvegarde
  horodatée `config.inc.php.local.avant-greffons-*` (`cp -p`, umask 077) ; table créée sous le propriétaire de la base,
  en transaction ; retour arrière si `php -l` échoue ou si la page de connexion ne répond pas 200 après relance.
  **Limite** : aucun pare-feu nft sur les connexions sortantes du conteneur webmail dans ce lot ; une boîte d'un domaine
  OVH non déclaré n'est pas lisible tant qu'elle n'est pas déclarée (#4729) puis `webmail-greffons` relancé.
- **Envoi** : transport Postfix `sbxext` (TLS implicite 465, certificat vérifié), choisi sur submission/submissions
  seulement (`check_sender_access` après `reject_known_sender_login_mismatch`), SASL par expéditeur ; jamais de carte
  de transport globale (pas de relais ouvert par alias, renvoi ou liste) ; port 25 : les clients de `mynetworks`
  soumis au même contrôle du propriétaire. Cartes 0600 root dans `/etc/postfix/sbx-externes/`, `postfix check` puis
  rechargement, retour arrière sinon. **Exception assumée** : la carte SASL (`/etc/postfix/sbx-externes/sasl`, 0600 root,
  `.db` 0600) recopie le mot de passe du fournisseur DANS le conteneur `mail` ; Postfix ne sait pas lire un secret
  ailleurs. Elle n'existe que pour les boîtes dont l'envoi est activé, et disparaît avec la boîte.
- **Gmail par OAuth2** (#4750) : « Connecter avec Google » dans l'ajout Gmail (onglet Externes et « Mon courrier ») et
  sur chaque boîte Gmail. `POST /externes/{id}/oauth` (`require_jwt`) ou `POST /mon-courrier/externes/{id}/oauth`
  (`require_personne`, boîte de la personne) rend l'URL d'autorisation (portée `https://mail.google.com/`,
  `access_type=offline`, `prompt=consent`, `login_hint` = adresse, PKCE S256) ; `mailctl externes oauth-debut` garde le
  state (32 octets) sous son empreinte dans `/var/lib/secubox/mail/externes/oauth/` (0600, 10 min, 5 flux par porteur).
  Google ramène le navigateur sur `GET /api/v1/mail/externes/oauth/callback` (**sans JWT** : un navigateur redirigé ne
  joint pas l'en-tête ; preuve = state à usage unique lié à la boîte, au propriétaire et au porteur, cookie de session
  du même porteur s'il est joint, EXIGÉE en libre-service ; cookie `sbx_oauth_lien` HttpOnly/Secure/SameSite=Lax posé au début et EXIGÉ au retour : une URL transmise à un tiers ne termine rien ; exception inscrite dans `.claude/RULES-CODE.md` § 3). Remplacement d'une boîte vers une autre adresse ou vers le mot de passe : jeton révoqué puis vidé. Le code est échangé (urllib,
  TLS vérifié), le compte autorisé doit être l'adresse déclarée (profil Gmail, sinon accès révoqué), le `refresh_token`
  va dans le fichier secret de la boîte (0600, atomique), puis redirection 303 vers `/mail/` ou
  `/mail/mon-courrier.html` avec `?oauth=ok` ou `?oauth=echec&motif=<code court>`. Couper : `POST …/{id}/oauth/revoquer`
  (révocation chez Google, aussi au retrait de la boîte). Relevé : `AUTHENTICATE XOAUTH2` avec un jeton d'accès
  rafraîchi par l'hôte et gardé en mémoire jusqu'à son échéance ; `invalid_grant` ou jeton refusé par Gmail :
  `reconnexion_google` (« reconnexion Google requise »), **sans** attente exponentielle. Le mot de passe d'application
  reste accepté. **Envoi** : Postfix ne sait pas faire XOAUTH2 sans greffon SASL absent de Debian ; une boîte OAuth sans
  mot de passe d'application n'est pas posée pour l'envoi (`envoi_motif` dans la liste) ; avec un mot de passe
  d'application, l'envoi passe comme avant. Vues : `auth`, `oauth_connecte`, `oauth_reconnexion`, `oauth_depuis` ;
  liste : `oauth.configure`. Jamais un jeton dans l'API ni l'audit (`mail_externe_oauth_debut|connexion|refus|
  reconnexion|revocation|client`).
  **Client OAuth** (administrateur, une fois) : `mailctl externes oauth-client` (questions au terminal, secret sans écho ;
  ou JSON `{client_id, client_secret, redirect_uri}` sur l'entrée standard) écrit
  `/etc/secubox/secrets/mail/google-oauth.toml` (0600) ; `--statut`, `--retirer`. Absent : aucun bouton, l'API répond
  503 « client OAuth Google non configuré ». Côté Google Cloud : projet, API Gmail activée, écran de consentement
  (portée `https://mail.google.com/`, utilisateurs de test tant que l'application n'est pas validée : jetons valables
  7 jours en mode « test »), identifiant OAuth « Application Web », URI de redirection autorisée
  `https://admin.<domaine>/api/v1/mail/externes/oauth/callback`.
- **Usurpation** : `templates/rspamd/sbx_externes.lua` + `/etc/rspamd/sbx_externes.map` : From = adresse externe déclarée,
  hors session de la box, non authentifié (DMARC en échec, ou ni DKIM ni SPF) → violet, raison `usurpation`.
  Désactivable : `mail.toml` `[externes] usurpation = false`.

API : `GET /externes/profils` (lecture), `GET|POST /externes`, `DELETE /externes/{id}`, `POST /externes/{id}/filtrer`,
`POST /externes/{id}/deplacer`, `POST /externes/{id}/suspendre {"actif": bool}`, `POST /externes/{id}/lier
{"local_user": "x@… "|null}` (administrateur, `require_jwt` ; la liste porte `id` et `proprietaire`). Remplacement par
l'administrateur : `POST /externes` avec `id` + `remplacer: true` (propriétaire, suspension, mode et état gardés).

### Filtrer automatiquement (#4752)

Option par boîte `auto`, **désactivée par défaut** (décision du propriétaire : le filtrage reste manuel sauf s'il
l'active) ; jamais posée à la déclaration, gardée au remplacement. Interrupteur dans l'onglet Externes (administrateur,
`POST /externes/{id}/auto {"actif": bool}`, `require_jwt`) et dans « Mon courrier » pour la personne propriétaire
(`POST /mon-courrier/externes/{id}/auto`, `require_personne`, boîte d'autrui = 404, boîte suspendue = refus, frein des
déclarations : 1 geste par minute, 10 par 24 h, 429). Audit `mail_externe_auto`.

`secubox-mail-externes-auto.timer` (toutes les 30 min, aléa 5 min) lance `mailctl externes run-auto` : seules les boîtes
`auto` ; ignorées (motif rendu) : `auto_desactive`, `suspendue`, `reconnexion_google` (OAuth à reconnecter ou jamais
connecté), `attente_authentification` (attente après échecs, jamais forcée) ; un filtrage manuel en cours (verrou par
boîte) n'est pas doublé. Aucune boîte éligible : rien n'est posé dans le conteneur. Audit `mail_externe_auto_passage`.

### Rattachement à la personne, secrets par usager (#4744)

Une boîte externe appartient à la **personne** SBX (`user_uuid`), plus à une boîte locale. Rangement :

| Chemin | Contenu |
|---|---|
| `/etc/secubox/secrets/mail/externes/<propriétaire>/<id>.json` | entrée complète avec mot de passe ; dossier 0700, fichier 0600, root ; `<propriétaire>` = user_uuid, ou `admin` (boîte déclarée par l'administrateur ; `admin` est refusé comme user_uuid) |
| `/var/lib/secubox/mail/externes/<id>.json`, `<id>.lock` | état du filtrage (UID atteint, compteurs), verrou ; aucun secret |
| `/etc/secubox/secrets/mail/externes/.avant-4744/` | anciens fichiers `<boîte locale>.json` après migration (0700/0600) |

- Identifiant `ext-<12 hex>` tiré au hasard, utilisé dans les URL et par `mailctl externes del|deplacer|suspendre|lier|etat|run ID`.
- **Plusieurs boîtes par personne** (OVH + Gmail + autre…), plafond `mail.toml` `[externes] max_par_personne` (défaut 5,
  borné 1..50, lu côté serveur). Aucune contrainte « une par boîte locale » : plusieurs boîtes externes peuvent être liées
  à la même boîte locale (une identité Roundcube et une ligne d'envoi par adresse externe) ou à aucune.
- Une adresse externe n'est déclarée qu'**une fois sur la box** (libre-service : message neutre « adresse externe refusée »).
- **Boîte locale facultative** (`local_user`) : en libre-service, seulement le compte « email » lié à la session, et
  seulement si la personne coche « lier à ma boîte locale » (`lier_boite_locale`, ou `POST /mon-courrier/externes/{id}/lier
  {"actif": bool}`). **Sans boîte locale** : le filtrage marche (règles = politique d'administration + règles par défaut,
  car les règles de « Mon courrier » sont rangées par boîte locale) et l'usurpation est repérée, mais **ni lecture ni
  écriture depuis le webmail de la box** : aucune identité Roundcube, aucun transport d'envoi Postfix.
- **Migration** (`mailctl externes migrer`, appelée par le postinst avant `deploy`, administrateur seulement) : chaque
  ancien `<boîte locale>.json` devient `<propriétaire>/<id>.json` (propriétaire, suspension, mode, date de déclaration,
  boîte locale liée gardés), l'état `<boîte>.json` devient `<id>.json`, l'ancien fichier part dans `.avant-4744/` ; une
  ligne d'audit `mail_externe_migration` par entrée ; idempotente (reprise après interruption : l'adresse déjà convertie
  est reconnue) ; entrée illisible laissée en place et comptée (`ignorees`). Aucun secret n'est affiché.
  La migration prend le verrou de l'ancienne boîte (`<boîte>.lock`) : une boîte en cours de filtrage est sautée
  (`occupees`). Entrée ignorée ou occupée : code 7, audit `mail_externe_migration_bloquee`, et le postinst ne lance
  **pas** `deploy` (message explicite) ; corriger puis relancer `mailctl externes migrer` et `mailctl externes deploy`.
- **Retour arrière** : `mailctl externes migrer --annuler` remet chaque fichier de `.avant-4744/` à sa place (0600),
  retire l'entrée neuve de même adresse, rend l'état à l'ancien nom ; audit `mail_externe_migration_annulee` ; un
  ancien fichier déjà présent n'est jamais écrasé. À utiliser avec le paquet précédent (2.25.x).
- **Défense en profondeur (relecture #4746)** : `mailctl` revérifie qu'une boîte locale liée à une boîte à propriétaire
  est un compte « email » lié à CETTE personne dans `sbx.db` (`sbx_app_links`), pour `add --proprietaire`, `lier
  --proprietaire` et l'administrateur (qui peut toujours délier ; une boîte d'administrateur se lie librement) ;
  `lier` en libre-service passe par le frein par personne ; ajout et liaison sous un verrou unique
  (`externes/declarations.lock`, attente bornée 30 s) autour du plafond, du doublon d'adresse, du frein et de
  l'écriture ; profils `ovh`/`gmail` : hôtes et ports du profil imposés (ceux de la requête ignorés) ; l'hôte est
  contrôlé (adresse publique) pour tout profil.

### Libre-service dans « Mon courrier » (#4740)

Réservé aux **personnes SBX OS** (sbxusers, onglet « Personnes SBX OS » de la page Utilisateurs) : garde
`require_personne`, puis `secubox_core.capacites.personne_du_porteur` doit désigner une personne active. Refusés (403) :
compte système non rattaché à une personne, session d'appareil `sbx-…` sans personne, porteur délégué (pilotage) ou
jeton à portée restreinte. Le propriétaire enregistré est le `user_uuid` de la personne ; la boîte locale est son compte
« email » lié ; ni l'un ni l'autre ne viennent de la requête.

| Route | Effet |
|---|---|
| `GET /mon-courrier/externes` | SES boîtes seulement (`mailctl externes list --proprietaire UUID`) |
| `POST /mon-courrier/externes` | déclarer (profil OVH/Gmail/IMAP, mot de passe dans le corps → stdin de mailctl → secrets 0600) ; observation imposée, jamais « remplacer » ; au plus `max_par_personne` boîtes (défaut 5) ; `lier_boite_locale` facultatif |
| `DELETE /mon-courrier/externes/{id}` | retirer (refusé si suspendue) |
| `POST /mon-courrier/externes/{id}/lier` | lier au compte « email » de la session (`{"actif": true}`) ou délier |
| `POST /mon-courrier/externes/{id}/filtrer` | filtrer maintenant : 423 suspendue, 409 en cours, 429 `trop_tot` (60 s mini entre deux filtrages, revérifié sous le verrou) ou attente d'authentification (jamais « forcer ») |
| `POST /mon-courrier/externes/{id}/deplacer` | appliquer les déplacements (défaut : non) |

Boîte d'autrui ou inexistante : **404** (pas d'énumération) ; mailctl revérifie (`--proprietaire`, code 5). Règles :
celles de « Mon courrier » de la boîte locale liée (aucune si non liée), plus la politique d'administration (violet → Quarantaine, toujours). Après
déclaration ou retrait, `mailctl webmail-preconfig` (même chemin que `webmail-greffons`, préconfiguration ident_switch
seule) tourne en tâche de fond ; son résultat est dans `/var/lib/secubox/mail/externes/preconfig.json` (`preconfig` de
la liste) ; un échec ne défait pas la déclaration. Audit : `acteur` = session, `proprietaire` = UUID.
Freins (revue #4742) : ajout/retrait au plus 1 par minute et 10 par 24 h par personne (code 6 → 429) ; ports imposés
993/465 en libre-service ; adresse déjà déclarée par un autre : message neutre « adresse externe refusée » ; retrait
sous le verrou de la boîte ; Postfix/rspamd/webmail reposés seulement si la configuration générée change (empreinte HMAC
à clé locale, `externes/pose.empreinte` ; `deploy` repose toujours) ; `webmail-preconfig` sous `flock`
(`externes/preconfig.lock`), temporaire `mktemp`, écriture atomique dans le conteneur, pose et relance de php-fpm
seulement si l'empreinte du fichier change ; audit `mail_preconfig` (ok, inchangé, nombre de domaines).
L'hôte IMAP est revérifié (adresse publique) à chaque filtrage (`externes_releve.py::hote_public`).
Limite (#4744) : la liste des comptes locaux proposée à la liaison est le seul compte « email » lié à la session
(`capacites.compte_lie`) ; une personne sans compte local ne peut que filtrer.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).

## Gestes mailctl — socle (#1169)

| Commande | Effet |
|----------|-------|
| `mailctl maildir-reconcile` | Bascule idempotente mbox→Maildir (backup préalable obligatoire, no-op si déjà Maildir) |
| `mailctl sieve enable\|status` | Active Pigeonhole/ManageSieve (:4190) ; sieve par défaut spam→Junk |
| `mailctl antivirus on\|off\|status` | ClamAV dans le LXC dédié `clamav` (paquet `secubox-clamav`, éveillé à la demande, #1912) ; off par défaut |
| `mailctl ssl renew` | Renouvelle le cert LE mail + redéploie + reload (timer hebdo auto) |
| `mailctl backup` / `restore <archive>` | Filet de sûreté (tar horodaté de vmail+config+dovecot.conf) |
| `mailctl services` | Surcharges systemd du conteneur : sans bac à sable (dovecot, clamav-daemon, #3667) ; relance automatique de Postfix (`postfix@`) et Dovecot ; rspamd et clamav-daemon tués en premier par l'OOM (`OOMScoreAdjust=500`, un négatif est refusé dans le LXC sans privilèges) (#3842) |
| `mailctl antispam on\|off\|status` | rspamd désactivable (#3845) : `off` vide les milters de Postfix puis arrête et désactive rspamd ; `on` l'inverse ; audit `antispam_active` / `antispam_desactive`. **`off` coupe aussi la signature DKIM du courrier sortant** (et l'antivirus, porté par rspamd). Page : carte « Antispam (Rspamd) », routes `GET /spam/status`, `POST /spam/enable\|disable` (require_jwt) |
| `mailctl veille` | Lancée toutes les 5 min par `secubox-mail-veille.timer` : relance `postfix@-`, `dovecot` ou `rspamd` en échec dans le conteneur (journal `secubox-mail`) ; sort en erreur s'il ne repart pas, l'unité apparaît alors en échec dans le relevé de flotte (#3842) |
| `mailctl fenetre [--duree MIN] [--motif TXT]` | Fenêtre de relance planifiée (#3925), lancée par `secubox-mail-fenetre.timer` (04:52, lundi 07:07, 18:02) pour une box dont le conteneur reste arrêté (`lxc.start.auto = 0`) : éveille le conteneur, attend le port 25, le tient `duree_min` minutes (90 par défaut, 10 à 240), laisse la file Postfix active se vider (10 min au plus), puis l'arrête. Inerte tant que `[fenetre] actif = false`. N'agit jamais sur un conteneur déjà en marche ou en `lxc.start.auto = 1`. Refuse d'éveiller si `MemAvailable < memoire_min_mo` (1400 Mo), charge > `charge_max` (25) ou mesure illisible (nouvel essai chaque minute, 10 min au plus, puis `mail.warning` et échec) ; contrôles toutes les 15 s, même garde mémoire dans toutes les phases : arrêt immédiat sous 120 Mo, anticipé sous `arret_memoire_mo` (350) sur 4 contrôles (la vidange est alors sautée). **N'arrête jamais qu'une instance démarrée par elle** : état `STOPPED` exact revérifié avant le démarrage, identité (PID init + instant de démarrage) gardée dans le marqueur, `lxc.start.auto` relu avant tout arrêt ; perte de propriété seulement après deux `STOPPED` consécutifs. Arrêt vérifié (lxc-stop, deuxième essai, `-k`) ; si le conteneur ne s'arrête pas, marqueur conservé, `mail.err`, échec. `mailctl fenetre-fermer` (ExecStopPost) ferme de façon idempotente une fenêtre restée ouverte. **Tout `mailctl start`/`restart` pendant une fenêtre cède la propriété** (marqueur retiré), y compris le `stop`/`start` de `backupctl` : le conteneur reste alors en marche, un `mail.warning` le dit, et la fenêtre suivante le signale tant qu'il tourne (trace `/run/secubox-mail-fenetre.cede`) ; il faut l'arrêter à la main (`mailctl stop`). Marqueur `/run/secubox-mail-fenetre.active` : un `mailctl start`/`restart` humain le retire, la fenêtre laisse alors le conteneur en marche. `systemctl stop secubox-mail-fenetre` remet en veille. `mailctl status` montre l'état de la fenêtre |

### Options TOML ajoutées

```toml
[mail.antivirus]
enabled = false   # true → module antivirus Rspamd vers le LXC clamav (secubox-clamav, #1912)

[fenetre]         # fenêtre de relance planifiée (#3925), inerte par défaut ; commentaires sur leurs propres lignes
actif = false
duree_min = 90
memoire_min_mo = 1400
charge_max = 25
arret_memoire_mo = 350
```

Le paquet livre aussi l'autoconfig RFC 6186 (`config-v1.1.xml`) et les
enregistrements SRV Unbound (`_imaps`/`_submission`/`_submissions`/`_pop3s`),
posés idempotemment à l'installation.
