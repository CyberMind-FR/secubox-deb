<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-alertes-sms

Alertes SMS par l'API Free Mobile pour la box maître (gk2), #4626. **Un seul SMS de résumé par jour** depuis 0.2.0
(#4696, plafond Free atteint le 13/12) : plus aucun envoi immédiat. Python (bibliothèque standard seule), compte dédié
`secubox-alertes-sms`, profils AppArmor `enforce`, unités `oneshot` durcies.

## Fonctionnement

| Unité | Rôle | Réseau |
|---|---|---|
| `secubox-alertes-sms-collecte.timer` (toutes les 5 min) | suit `audit.log` et `bans.jsonl`, juge les pannes en attente, écrit le journal | aucun (`PrivateNetwork=yes`) |
| `secubox-alertes-sms-panne@.service` (`OnFailure=`) | met l'unité en attente dans le journal, rien d'autre | aucun |
| `secubox-alertes-sms-quotidien.timer` (20:00, `Persistent=true`) | dernière collecte, puis UN SMS de résumé | HTTPS Free Mobile |
| `secubox-alertes-sms-acl.timer` (toutes les 5 min, root) | reprise des ACL de lecture | aucun |

L'ancien démon `secubox-alertes-sms.service` n'existe plus : le postinst l'arrête, le désactive et ne le réactive
jamais.

## Sources (comptées, jamais envoyées sur le moment)

| Catégorie | Source lue | Règle |
|---|---|---|
| `banc_rouge` | ligne d'audit `sas-analyse` / `sas_banc_rapport`, puis le rapport rangé dans `/var/lib/secubox-sas-analyse/banc/rapports/<clé>.json` et `.resume.json` | technique rouge (`T1036.005`, `T1053.003`, `T1037.004`) dans `analyse_resume.techniques`, ou C2 contacté (`resume.c2 > 0`) par une charge exécutée (`donnees.appels > 0`) ; un passage compté une fois |
| `ban_waf`, `ban_sas` | `/var/lib/secubox/waf/bans.jsonl` (`action = "ban"`) et audit `sas-telnet` `ban_malware` appliqué | chaque ban compté ; un compactage ne recompte pas les anciens |
| `panne` / `panne_reprise` | drop-in `OnFailure=secubox-alertes-sms-panne@%n.service` sur chaque unité de `[unites] liste` | jugée après 90 s : l'unité tourne de nouveau (recyclage `RuntimeMaxSec=` de waf-ng) → `panne_reprise`, sinon `panne` et unité listée |

Le banc (gk6) calcule son niveau rouge/ambre mais ne l'envoie pas à gk2 : il est recalculé ici sur ce qui arrive.

## Journal du jour

`/var/lib/secubox-alertes-sms/journal.json` (`StateDirectory=`, `0640`), réécrit atomiquement sous verrou `flock`
(`journal.lock`) : `depuis`, `compteurs` par catégorie, `unites` (≤ 32), `evenements` détaillés (≤ 200, le plus ancien
sort et `perdus` s'incrémente ; les bans n'y ont qu'un compteur), `attente` (pannes à juger, ≤ 32). Aucun secret, aucune
adresse IP, aucune empreinte. Curseurs de lecture : `etat.json` ; jour du dernier envoi : `envois.json`.

## Résumé quotidien et plafond

- Journée vide (ni ban, ni banc rouge, ni panne ; une reprise seule ne compte pas) : aucun SMS, aucun audit.
- Sinon UN SMS ASCII de 160 caractères au plus, jamais découpé (un découpage ferait plusieurs SMS) :
  `SecuBox gk2 13/12: bans waf 342 sas 2; banc rouge 1; pannes 2 (nginx, unbound)`. Période `11/12-13/12` si des
  jours précédents n'ont pas été envoyés ; unités tronquées en `+N` au-delà de la place.
- **`par_jour = 1` appliqué en dur** : le jour est noté avant l'appel réseau ; un second passage le même jour
  (rattrapage `Persistent=`, relance à la main) est refusé. La valeur du TOML est ignorée (signalée si différente).
- Le journal n'est vidé qu'après un envoi réussi ; en échec (402, 403, réseau, secret) il est gardé pour le lendemain.
- Audit (`/var/log/secubox/audit.log`, sans la clé) : `sms_envoye` ou `sms_echec` (`type = "quotidien"`, compteurs,
  motif), `sms_refuse` (`raison` : `par_jour`, `inactif`, `texte_refuse`).

Un SMS ne contient jamais d'adresse IP ni d'empreinte : le texte est assaini et un texte qui en garderait est refusé.

## Secret

`/etc/secubox/secrets/free-sms.toml` (clés `utilisateur`, `cle`) reste `root:root 0600` ; le postinst y ajoute une ACL
nommée `u:secubox-alertes-sms:r--` (masque `r`) et une ACL de simple traversée (`--x`) sur `/etc/secubox/secrets`.
Le résumé quotidien le lit à l'envoi et refuse un lien symbolique, un fichier qui n'est pas à root, inscriptible par le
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
attendant, la collecte signale une fois `source_illisible` et réessaie un rapport du banc pendant 20 min.

Retrait (`postrm remove`) : toutes ces ACL ôtées, secret rendu à `root:root 0600` s'il porte encore le groupe du module
(0.1.0), drop-ins `OnFailure=` retirés. `purge` : configuration, état et compte supprimés.

## Commandes

```
secubox-alertes-sms apercu             # texte du SMS qui partirait ce soir (aucun envoi)
secubox-alertes-sms appliquer-unites   # root : drop-ins OnFailure= selon [unites], puis systemctl daemon-reload
secubox-alertes-sms acl                # root : reprise des ACL de lecture (lancé par le minuteur)
secubox-alertes-sms collecte|quotidien # lancés par leurs unités, compte secubox-alertes-sms (refusés en root)
```

Configuration : `/etc/secubox/alertes-sms.toml` (sans secret), relue à chaque passage.
État : `/var/lib/secubox-alertes-sms` (`StateDirectory=`) ; l'ancien `/var/lib/secubox/alertes-sms` est retiré par le
postinst.
