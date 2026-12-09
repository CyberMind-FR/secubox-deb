<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-alertes-sms

Alertes SMS par l'API Free Mobile pour la box maître (gk2), #4626. Démon Python (bibliothèque standard seule),
compte dédié `secubox-alertes-sms`, profil AppArmor `enforce`, `MemoryMax=48M`.

## Déclencheurs

| Alerte | Source lue | Règle |
|---|---|---|
| Alerte ROUGE du banc | ligne d'audit `sas-analyse` / `sas_banc_rapport`, puis le rapport rangé dans `/var/lib/secubox-sas-analyse/banc/rapports/<clé>.json` et `.resume.json` | technique rouge (`T1036.005`, `T1053.003`, `T1037.004`) dans `analyse_resume.techniques`, ou C2 contacté (`resume.c2 > 0`) par une charge exécutée (`donnees.appels > 0`) |
| Ban massif | `/var/lib/secubox/waf/bans.jsonl` (`action = "ban"`) et audit `sas-telnet` `ban_malware` appliqué | au moins `seuil` bans en `fenetre_minutes` (50 en 10 min par défaut), un SMS récapitulatif |
| Module critique tombé | drop-in `OnFailure=secubox-alertes-sms-panne@%n.service` sur chaque unité de `[unites] liste` | unité entrée en état `failed` (après ses propres relances) |

Le banc (gk6) calcule son niveau rouge/ambre mais ne l'envoie pas à gk2 : il est recalculé ici sur ce qui arrive.
La persistance, critère rouge du banc, n'est pas transmise à gk2 et n'est donc pas vue.

## Plafonds

6 SMS par heure, 20 par jour, même alerte au plus une fois en 30 min. Une alerte retenue par le plafond incrémente un
compteur, envoyé plus tard en un seul SMS « N alertes non envoyées ». Chaque SMS envoyé, en échec ou retenu écrit une
ligne `{"module": "alertes-sms", "evenement": "sms_envoye|sms_echec|sms_retenu", …}` dans `audit.log`, sans la clé.

Un SMS ne contient jamais d'adresse IP ni d'empreinte : le texte est assaini et un texte qui en garderait est refusé.
Pour le banc : identifiant du passage et verdict seulement.

## Secret

`/etc/secubox/secrets/free-sms.toml` (clés `utilisateur`, `cle`) reste `root:root 0600` ; le postinst y ajoute une ACL
nommée `u:secubox-alertes-sms:r--` (masque `r`) et une ACL de simple traversée (`--x`) sur `/etc/secubox/secrets`.
Le démon le lit à chaque envoi et refuse un lien symbolique, un fichier qui n'est pas à root, inscriptible par le
groupe ou lisible par tous ; il ne le garde pas et ne le copie pas. L'appel HTTPS se fait sans suivi de redirection ni
proxy, contexte TLS par défaut ; l'URL (qui porte les identifiants) n'est jamais journalisée.

## Droits (ACL nommées seulement, jamais d'ACL par défaut)

- `audit.log` : `rw` (suivi + ajout), recopiée à chaque rotation par le `postrotate` de secubox-core. Le profil
  AppArmor accorde `w` et non `a` : règle du dépôt (`RULES-CODE.md` § 11, `test_droits_reels_3126.py`), une écriture
  sur descripteur `O_APPEND` est refusée sous `a`. L'ajout seul tient au code (`O_WRONLY|O_APPEND`, épinglé par test).
- `/var/lib/secubox/waf` : `--x` ; `bans.jsonl` : `r--`.
- `/var/lib/secubox-sas-analyse` et `banc` : `--x` ; `banc/rapports` : `r-x` ; chaque rapport : `r--`.

Les fichiers recréés par d'autres modules (compactage horaire de `bans.jsonl`, nouveaux rapports du banc) reçoivent
leur ACL de `secubox-alertes-sms-acl.timer` (root, toutes les 5 min, fichiers réguliers seulement, liens refusés). En
attendant, le démon signale une fois `source_illisible` et réessaie un rapport du banc pendant 20 min.

Retrait (`postrm remove`) : toutes ces ACL ôtées, secret rendu à `root:root 0600` s'il porte encore le groupe du module
(0.1.0), drop-ins `OnFailure=` retirés. `purge` : configuration, état et compte supprimés.

## Échecs d'envoi

402, 403, erreur serveur, réseau ou secret : la clé est notée (pas de nouvel essai avant la fenêtre de dédup) et un
recul exponentiel (10 min puis doublé, 24 h au plus) retient les alertes suivantes, comptées et envoyées en un SMS
après. Plafonds bornés : 1-30 par heure, 1-100 par jour.

## Commandes

```
secubox-alertes-sms test               # root : SMS de test (audité)
secubox-alertes-sms appliquer-unites   # root : drop-ins OnFailure= selon [unites], puis systemctl daemon-reload
secubox-alertes-sms acl                # root : reprise des ACL de lecture (lancé par le minuteur)
```

Configuration : `/etc/secubox/alertes-sms.toml` (sans secret), relue au redémarrage du service.
État : `/var/lib/secubox/alertes-sms` (`StateDirectory=`).
