<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox — plan de durcissement V1 (#4091)

Suite de `SECUBOX-SECURITY-AUDIT-V1.md`. Ordre : la résistance aux floods d'abord, les règles applicatives ensuite.
Chemins relatifs à `packages/`.

Règle de livraison : un correctif fusionné n'est **pas** déployé. Les box se mettent à jour seules depuis le dépôt apt :
publier un paquet, c'est le déployer. Chaque lot attend l'accord du propriétaire avant publication.

## Lot 1 — fait dans ce chantier (fusionné, non publié)

| Constat | Fichier | Changement exact | Test de non-régression |
|---|---|---|---|
| B1 limite SYN globale | `secubox-waf-ng/config/secubox-waf-ratelimit.nft` | sets `syn_v4`, `syn_v6` (dynamiques, 1 min, 65 535) ; la règle `limit rate over 30/second burst 50` nue devient `update @syn_v4 { ip saddr limit rate over 30/second burst 50 packets }` ; `tcp flags syn` devient `tcp flags & (syn \| ack) == syn` | `secubox-waf-ng/tests/test_ratelimit_par_source_4091.py::test_flood_reparti_ne_bannit_pas_le_visiteur` (échoue sur l'ancien fichier : 19 échecs sur 20, 26 bannis) ; `::test_source_qui_inonde_est_bannie_seule` |
| B2 IPv6 sans limite | même fichier | règle jumelle `update @syn_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over … }`, ban du /64 ; exemption `ip6 saddr { ::1, fe80::/10, fc00::/7 } accept` | mêmes tests, paramètre `6` |
| A6 table non reposée | `secubox-waf-ng/systemd/secubox-waf-ratelimit.service` | `PartOf=nftables.service`, `ReloadPropagatedFrom=nftables.service`, `ExecReload=` identique à `ExecStart=` | `::test_unite_reposee_avec_nftables` |
| D2 connexions lentes | `secubox-haproxy/sbin/haproxyctl` (section `defaults`) | `timeout http-request 10s`, `timeout http-keep-alive 15s` | `secubox-haproxy/tests/test_generation_cfg.py::test_delais_contre_les_connexions_lentes_4091` |
| A3, A4, B2, A2 | `secubox-hardening/sbin/secubox-antiflood` (nouveau), `conf/antiflood.toml` (nouveau), `debian/rules`, `debian/postinst`, `debian/postrm` | table `inet secubox_antiflood`, priorité `filter - 9` : écho ICMP 20/s, nouveaux flux UDP 50/s par source, 256 connexions TCP par /64 IPv6 ; mode `observe` par défaut ; relevé conntrack | `secubox-hardening/tests/test_antiflood_4091.py` (12 tests, dont trafic réel dans les deux modes) |

Corrigé après la relecture de sécurité (0 bloquant, 3 importants, 13 mineurs) :

- **LAN IPv6 en adresses publiques** (Freebox : un /64 public pour tout le LAN) : il n'était pas exempté et partageait
  un seul seau. Les deux tables exemptent désormais la box elle-même (`fib saddr type local`), la boucle locale et les
  préfixes IPv6 **directement connectés** (`ip -6 route show proto kernel`), remplis au démarrage
  (`secubox-waf-ratelimit-confiance`, et au rendu de `secubox-antiflood`).
- **Un ban ne jette que 80/443.** Il jetait tout : DNS, voisinage, PMTU, réponses aux connexions de la box.
- `secubox-antiflood` : écho ICMP par source, DHCP exempté, écriture atomique avec `fsync` y compris au retour arrière,
  exceptions de `nft` rattrapées, audit en JSON UTC sans suivre de lien, application idempotente (les compteurs ne
  repartent plus à zéro à chaque mise à jour), table retirée du noyau à la désinstallation.
- L'unité de limite est aussi `WantedBy=nftables.service`. Les deux suites entrent dans l'intégration continue.

Restent ouverts (mineurs) : `/etc/secubox/secubox-waf-ratelimit.nft` est un fichier de configuration ; une box qui l'a
modifié garde l'ancienne limite globale à la mise à jour. `antiflood.toml` vit dans `/etc/secubox`, inscriptible par le
compte `secubox`. Un `nft -f /etc/nftables.conf` lancé hors systemd efface la table jusqu'au prochain démarrage de l'unité.

Versions : `secubox-waf-ng` 1.62.0, `secubox-haproxy` 1.12.18, `secubox-hardening` 1.8.0.

Ce que le lot 1 ne change pas : aucune règle de la base `nftables.conf`, aucun ban existant, aucun délai de
téléversement, aucun `flush ruleset` ajouté.

Résiduel assumé du correctif B1 : un SYN n'authentifie pas sa source ; qui forge l'adresse d'un tiers à plus de 30 SYN/s
le fait bannir 5 min. C'était déjà vrai, en pire. Option si le propriétaire le souhaite : jeter l'excès sans bannir.

## Lot 2 — prêt, à valider avant écriture (touche SSH, le WAN ou une politique)

| Constat | Fichier | Changement proposé | Pourquoi une validation |
|---|---|---|---|
| A7 SSH en IPv6 | `secubox-hardening/nft/nftables.conf:36` | set `ssh6_confiance { ::1, fe80::/10, fc00::/7 }` complété par `nft-site.d` ; règle `meta nfproto ipv6 tcp dport 22 ip6 saddr != @ssh6_confiance drop` ; reprise à la postinst du préfixe de `/etc/nftables.d/zz-secubox-ipv6-garde.nft` s'il existe | règle SSH : un préfixe de LAN oublié coupe l'administration IPv6 |
| A5 interface WAN en dur | `secubox-hardening/nft/secubox-wan-guard.nft` | `iifname "eth2"` remplacé par un set d'interfaces `@wan`, déclaré par box | réseau propre à chaque box |
| F2, F3, F4, F8 bans fédérés | `secubox-annuaire/annuaire/threatmesh.py`, `droits.py`, `verbs.py` | à l'application : auteur membre admis seulement ; durée obligatoire, plafonnée à 7 j ; adresses jamais bannies (privées, maillage, passerelle, box, plages protégées) ; IPv6 ; fichier de droits absent = bans de la box seulement | réduit des bans actifs entre box |
| D1 table par source | `secubox-haproxy/sbin/haproxyctl` | `stick-table type ipv6 size 100k expire 10m store conn_cur,conn_rate(10s),http_req_rate(10s)` ; `[protection] mode = "observe"` dans `haproxy.toml` ; en `enforce` : 429 au-delà du seuil, sauf LAN et maillage | nouvelle politique de refus |
| D4 TLS | `haproxyctl` (section `global`) | `ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets` explicite ; `tls_min = "1.3"` réglable | TLS 1.3 seul écarte des clients anciens |
| C6 exclusions compilées | `secubox-toolbox-ng/cmd/sbxwaf/main.go:1551` | défaut de `--waf-skip-hosts` vide ; la liste passe dans l'unité de la box | gk2 dépend du défaut actuel |

Les bans fédérés (F2 à F8) sont le lot suivant recommandé : gravité haute, correction contenue dans un paquet, et la
table `secubox_meshban` de gk2 est vide aujourd'hui (aucun ban en cours à perdre).

## Lot 3 — décisions d'architecture

| Constat | Décision à prendre |
|---|---|
| A1, E6 | `forward` en `policy drop` et liste des flux routés ; cloison entre conteneurs. Touche LXC, le mode routeur et le maillage : à concevoir avec une matrice de flux et un essai au banc. |
| E1, E2, E8 | idmap et profil AppArmor écrits par chaque script de création ; sort de `toolbox-mitm` (`unconfined`) ; retrait de `allow_nesting` du défaut. |
| G1 à G4 | chaîne de démarrage : par plateforme, hors de ce chantier. Aucune modification du chargeur sans validation matérielle. |

## Modèle de livraison de toute nouvelle protection

1. Mode observation par défaut. 2. Compteurs lisibles. 3. Configuration dans `/etc/secubox/`. 4. Test automatisé.
5. Désactivation en une commande. 6. Retour arrière sans redémarrage. `secubox-antiflood` suit ce modèle et sert de
référence aux lots suivants.
