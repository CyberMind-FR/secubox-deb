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
`/{nom}/moderation`, `/{nom}/archives[/{n}]` (require_jwt) ; `POST /init`, `/creer`, `/{nom}/supprimer`,
`/{nom}/abonnes/ajouter|retirer`, `/{nom}/moderateurs`, `/{nom}/moderation/{id}/accepter|rejeter`, `/{nom}/annonce`,
`/{nom}/reglages` (require_jwt). Publiques (inventoriées dans `tests/publiques-assumees.txt`) : `GET /public/listes`
(listes marquées publiques, jamais d'abonné) et `POST /public/demande` (double confirmation mlmmj `-C`, débit
limité par IP, adresse et global, réponse identique dans tous les cas, champ piège).

Page d'admin : `/mail/listes.html`. Page publique : vhost `listes.*` (`/etc/nginx/sites-available/mail-listes.conf`,
`limit_req` 6/min par IP), route sbxwaf posée par le postinst ; l'exposition HAProxy reste un geste de
l'administrateur (`haproxyctl vhost add listes.<domaine>`). Abonnement aussi par e-mail : `<liste>+subscribe@…`,
`<liste>+unsubscribe@…`.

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
