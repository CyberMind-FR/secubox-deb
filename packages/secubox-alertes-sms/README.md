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

`/etc/secubox/secrets/free-sms.toml` (clés `utilisateur`, `cle`) reste la propriété de root ; le postinst le passe en
`root:secubox-alertes-sms 0640` et pose une ACL de simple traversée (`--x`) sur `/etc/secubox/secrets`. Le démon le
lit à chaque envoi (refus d'un lien symbolique ou d'un fichier ouvert à tous), ne le garde pas, ne le copie pas.
L'URL d'appel porte les identifiants : elle n'est jamais journalisée.

## Droits posés par le postinst (ACL nommées)

- `audit.log` : `rw` (suivi + ajout), recopiée à chaque rotation par le `postrotate` de secubox-core ;
- `/var/lib/secubox/waf` : `--x`, ACL par défaut `r--` (le compactage recrée `bans.jsonl`), `r--` sur `bans.jsonl` ;
- `/var/lib/secubox-sas-analyse/banc/rapports` : `r-x`, ACL par défaut `r--` ; parents en `--x`.

## Commandes

```
secubox-alertes-sms test               # root : SMS de test (audité)
secubox-alertes-sms appliquer-unites   # root : drop-ins OnFailure= selon [unites], puis systemctl daemon-reload
```

Configuration : `/etc/secubox/alertes-sms.toml` (sans secret), relue au redémarrage du service.
État : `/var/lib/secubox/alertes-sms` (`StateDirectory=`).
