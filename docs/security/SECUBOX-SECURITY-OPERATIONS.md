<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox — exploitation des protections réseau (#4091)

Procédures de relevé, de réglage et de retour arrière. Aucune ne recharge la base du pare-feu ni ne touche à
l'interface WAN.

## Règles permanentes

- Jamais de `nft -f /etc/nftables.conf` à la main sur une box distante : le fichier commence par `flush ruleset`.
- Jamais de `down`/`up` ni de changement de MTU sur l'interface WAN à distance.
- Toute protection nouvelle démarre en observation ; le passage en mode appliqué est une décision du propriétaire.

## Limites ICMP, UDP et connexions IPv6 (`secubox-antiflood`)

| Besoin | Commande |
|---|---|
| Relevé (mode, dépassements comptés, conntrack) | `secubox-antiflood etat` |
| Changer un seuil ou le mode | modifier `/etc/secubox/antiflood.toml`, puis `secubox-antiflood appliquer` |
| Passer en mode appliqué | `mode = "enforce"`, puis `secubox-antiflood appliquer` |
| Revenir à l'observation | `mode = "observe"`, puis `secubox-antiflood appliquer` |
| Retirer la protection | `secubox-antiflood retirer` (ou `mode = "off"`) |

Une configuration invalide est refusée et rien ne change. Le rendu précédent est gardé dans
`/etc/nftables.d/secubox-antiflood.nft.precedent`. Chaque application est écrite dans `/var/log/secubox/audit.log`.

Lecture du relevé : `icmp_exces`, `udp_exces` et `tcp6_exces` comptent les paquets au-delà des seuils ; `jetes` ne bouge
qu'en mode appliqué. Avant de passer en `enforce`, laisser tourner 7 jours et vérifier que les dépassements ne viennent
pas d'un usage légitime (visioconférence, pair WireGuard).

`conntrack.pct` au-delà du seuil d'alerte : la table d'états se remplit. Chercher la source avec
`conntrack -L | awk '{print $4}' | sort | uniq -c | sort -rn | head` avant de relever `nf_conntrack_max`.

## Limite de SYN par source (`secubox-waf-ratelimit`)

| Besoin | Commande |
|---|---|
| Adresses bannies 5 min | `nft list set inet secubox_waf_ratelimit offenders_v4` (ou `offenders_v6`) |
| Lever un ban | `nft delete element inet secubox_waf_ratelimit offenders_v4 { <adresse> }` |
| Reposer la table | `systemctl restart secubox-waf-ratelimit` (les limites posées par l'IA sont perdues, comme avant) |
| Désactiver | `systemctl stop secubox-waf-ratelimit && nft delete table inet secubox_waf_ratelimit` |

Seuil : 30 ouvertures de connexion par seconde et par source vers 80 et 443, rafale 50. En IPv6, une source est un /64.

## Délais HAProxy

`timeout http-request 10s` et `timeout http-keep-alive 15s` sont écrits par `haproxyctl generate`. Retour arrière :
réinstaller la version précédente de `secubox-haproxy`, ou restaurer l'instantané de `secubox-haproxy-regen-safe`.
Symptôme d'un délai trop court : des réponses 408 dans le journal d'HAProxy pour des clients lents.

## Volume HTTP (sbxwaf)

`--volume propose` : dépassements dans `/var/log/secubox/waf/volume.jsonl`, état dans
`/var/lib/secubox/waf/volume-etat.json`. Passage en `auto` : voir
`docs/superpowers/specs/2026-11-30-sbxwaf-anti-abus-design.md`.

## Déploiement d'un lot de durcissement

1. Publier le paquet (`scripts/apt-publier.sh`) seulement après accord. 2. Installer d'abord au banc (gk6).
3. Vérifier l'administration et un service public. 4. Lire `secubox-antiflood etat` et le journal d'audit.
5. Garder la version précédente du paquet dans le dépôt pour revenir en arrière.
