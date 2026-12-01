<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox — audit de sécurité contradictoire V1 (#4091)

Date : 2026-11-30. Périmètre : dépôt `secubox-deb` à `4f3106434`, et mesures en lecture seule sur gk2 (production).

Un audit externe par analyse statique a servi d'hypothèse de départ. Chaque constat a été confronté au code livré par les
paquets, puis, quand c'était possible, à l'état réel de gk2. Les documents `.md` n'ont pas servi de preuve.

## Lecture

| État | Sens |
|---|---|
| CONFIRMED | le manque existe dans le code livré |
| PARTIAL | le manque existe en partie, ou une protection voisine le réduit |
| FALSE POSITIVE | l'audit externe se trompe : déjà en place, ou le composant visé n'existe plus |
| NOT VERIFIED | non vérifiable par lecture ; à tester |

Gravité : **haute** (exploitable depuis Internet ou par un seul pair, effet direct), **moyenne** (demande une condition),
**basse** (durcissement).

Chemins relatifs à `packages/`. « gk2 » = mesure du 2026-11-30, jamais une preuve pour les autres box.

## Synthèse

- 49 constats : 23 confirmés, 20 partiels, 5 faux positifs, 1 non vérifié. Six sont de gravité haute.
- Trois sujets sont **plus graves que ne le dit l'audit externe** : la limite SYN qui bannit des innocents (B1), SSH
  ouvert en IPv6 dans la base livrée (A7) et les bans fédérés acceptés de n'importe quelle clé, sans durée ni adresse
  protégée (F2, F3, F4, F8).
- Cinq points n'appellent aucune correction, dont quatre affirmations **fausses ou périmées** de l'audit externe : pas
  de limitation HTTP par adresse (C8 : elle existe dans sbxwaf depuis 1.59.0), port 8780 sur 0.0.0.0 (F6), IOC échangés
  sans signature (F1), génération HAProxy sans validation (D7). Le cinquième (F10) confirme que les décisions locales ne
  dépendent pas du maillage.
- Corrigés dans ce chantier : B1, B2, A6, D2, A3, A4 et le relevé A2 (voir `SECUBOX-HARDENING-PLAN.md`, lot 1).

## A. Pare-feu et noyau

| ID | État | Gravité | Preuve | Scénario de risque | Correction | Test |
|---|---|---|---|---|---|---|
| A1 | CONFIRMED | moyenne | `secubox-hardening/nft/nftables.conf:57-58` `policy accept` ; `secubox-core/sysctl.d/99-secubox-zz-lxc-forward.conf:15` `ip_forward = 1` ; gk2 : 13 chaînes forward, toutes en accept | la box route tout ce qu'elle reçoit : un conteneur ou un poste du LAN atteint n'importe quel autre réseau ; aucune cloison entre conteneurs | décision d'architecture : `policy drop` + liste des flux routés (LXC sortant, mode routeur, maillage) — **à valider** | matrice de flux en espace de noms |
| A2 | PARTIAL | basse | `secubox-hardening/conf/99-secubox-hardening.conf:141-146` (4 délais TCP) ; aucun `nf_conntrack_max` ; gk2 : 2 627 / 262 144, 7,9 Go | sur une petite carte (1 Go), le défaut du noyau peut être trop bas sous flood | relevé `compte / maximum` et alerte à 80 % ; pas de valeur en dur | `secubox-antiflood etat` |
| A3 | CONFIRMED | basse | `nftables.conf:32-33,55` `ip protocol icmp accept` | flood ICMP traité en entier par la pile | limite sur `echo-request` seulement ; voisinage et PMTU jamais limités | nft en espace de noms |
| A4 | CONFIRMED | moyenne | `nftables.conf:46-48` | flood UDP vers WireGuard, 3483, mDNS : chaque paquet crée un état conntrack | limite des **nouveaux** flux UDP par source | idem |
| A5 | CONFIRMED | moyenne | `secubox-hardening/nft/secubox-wan-guard.nft:40,65` `iifname "eth2"` | sur une carte dont le WAN n'est pas `eth2` (Raspberry Pi, x86), la garde des ports de backend ne s'applique à rien | interfaces WAN déclarées par box — **à valider** | rendu par interface |
| A6 | PARTIAL | moyenne | `nftables.conf:20` `flush ruleset` ; reposes : `secubox-waf-ng.service:39`, `secubox-waf-blocs.service:17`, `secubox-nac-apply.service:5` ; **aucune** pour `secubox-waf-ratelimit.service:12-22` | après un rechargement de nftables, la limite de débit et les adresses limitées par l'IA disparaissent jusqu'au redémarrage | `PartOf` + `ReloadPropagatedFrom=nftables.service` | test d'unité |
| A7 | CONFIRMED | **haute** | `nftables.conf:36` (règle IPv4 seule) puis `:42` `tcp dport 22 accept` | SSH joignable depuis l'Internet IPv6 sur toute box qui a une adresse IPv6 publique. gk2 : `sshd` écoute sur `[::]:22`, adresse publique sur `eth2`, **protégé par un fichier posé à la main hors paquet** (`/etc/nftables.d/zz-secubox-ipv6-garde.nft`) | intégrer la garde IPv6 au paquet, avec les préfixes de confiance de la box — **à valider** (règle SSH) | nft en espace de noms |
| A8 | PARTIAL | basse | `image/firstboot.sh:530-536` ; `secubox-hardening/debian/postinst` (jamais de `nft -f` de la base) | une base modifiée n'entre en vigueur qu'au redémarrage de nftables : écart possible entre paquet installé et règles actives | unité de vérification existante (`secubox-systeme-pare-feu-verif.service`) ; dire l'écart | — |
| B1 | CONFIRMED | **haute** | `secubox-waf-ng/config/secubox-waf-ratelimit.nft:104-107` : `limit rate over 30/second` **global**, puis `add @offenders_v4 { ip saddr timeout 5m }` | dès que la box reçoit plus de 30 SYN/s au total, **chaque** adresse qui ouvre une connexion est bannie 5 min : un flood réparti fait bannir les vrais visiteurs. gk2 : compteur à 0 depuis le dernier chargement | seau **par source** (`update @syn4 { ip saddr limit rate over … }`) | nft en espace de noms |
| B2 | CONFIRMED | moyenne | même fichier `:106` (`ip saddr` : IPv4 seul) ; `secubox-wan-guard.nft:54` (`connexions4`) | aucun plafond de SYN ni de connexions en IPv6 | pendant IPv6 par /64 | idem |
| B3 | PARTIAL | basse | `99-secubox-hardening.conf:81` `tcp_syncookies = 1`, `:67-68` rp_filter, `:59-64,99-100` redirections, `:44` ptrace, `:40` BPF, `:37` userns | `ip_forward = 0` (`:52`) est annulé par secubox-core ; pas de pendant IPv6 de rp_filter | noter ; filtre de chemin inverse IPv6 par nft `fib` — **à valider** | — |

Déjà en place et non cité par l'audit externe : entrée en `policy drop` IPv4 et IPv6 (`nftables.conf:27`) ; plafond de
256 connexions TCP par source publique (`secubox-wan-guard.nft:54`) ; rejet des SYN porteurs de données, IPv4 et IPv6
(`:47,49`) ; chaîne de bans de sbxwaf en priorité -100, IPv4 et IPv6 (`secubox-toolbox-ng/cmd/sbxwaf/nftban.go:215`).

## C. sbxwaf

| ID | État | Gravité | Preuve | Scénario de risque | Correction | Test |
|---|---|---|---|---|---|---|
| C1 | PARTIAL | basse | `secubox-toolbox-ng/cmd/sbxwaf/inspect.go:33-39,163-178` ; unité : `--listen 127.0.0.1:8085` | X-Forwarded-For n'est cru que d'un pair de confiance et lu depuis la droite : pas d'usurpation par HAProxy. Reste : la liste contient `172.17.0.1` et `192.168.255.1`, héritées | retirer les adresses sans usage — **à valider** | tests Go existants |
| C2 | CONFIRMED | moyenne | `main.go:2122-2125` : seul `ReadHeaderTimeout: 10s` | corps envoyé au compte-gouttes : la connexion reste ouverte jusqu'au délai d'HAProxy | porté par HAProxy (D2) ; `IdleTimeout` explicite | test Go |
| C3 | PARTIAL | basse | `replierchemin.go:63,103` (3 décodages, `//` et `/./` repliés) | UTF-8 sur-long (`%c0%ae`) cité en commentaire mais non décodé | à traiter avec le jeu d'essai des règles | corpus |
| C4 | NOT VERIFIED | — | aucun traitement propre ; `net/http` + `httputil.ReverseProxy`, derrière la normalisation d'HAProxy | désynchronisation TE/CL | test de non-régression à écrire | requêtes brutes |
| C5 | PARTIAL | basse | `main.go:65-67,562` | la poignée de main WebSocket est inspectée, pas les trames | assumé ; à documenter | — |
| C6 | CONFIRMED | moyenne | `main.go:1551-1553` : défaut `--waf-skip-hosts git.gk2…,git.secubox.in,admin.gk2…` ; `main.go:675` : `privateCIDR(ip) \|\| ncBypass` | trois hôtes ne sont pas inspectés **par défaut du binaire**, sur toute box ; les exclusions devraient être déclarées, pas compilées | défaut vide, liste dans la configuration de la box — **à valider** (gk2 en dépend) | test Go |
| C6b | CONFIRMED | basse | `inspect.go:91-99` | un chemin contenant `/status` ou `/health` n'est que détecté, sur tous les hôtes | restreindre aux fins de chemin | corpus |
| C7 | PARTIAL | basse | unité : `User=secubox-waf`, `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges=false` | pas de profil AppArmor de sbxwaf dans ce paquet (les règles de projet l'exigent) | vérifier `debian/secubox-waf-ng.apparmor` et son chargement | `aa-status` |
| C8 | FALSE POSITIVE | — | `volume.go` (1.59.0 à 1.61.0) | « pas de limitation HTTP par adresse » : elle existe, en observation sur gk2 | — | tests Go |

## D. HAProxy et TLS

| ID | État | Gravité | Preuve | Scénario de risque | Correction | Test |
|---|---|---|---|---|---|---|
| D1 | CONFIRMED | moyenne | `secubox-haproxy/sbin/haproxyctl:1055-1638` : aucun `stick-table` | aucun plafond de connexions ni de débit par adresse avant sbxwaf | table par source, d'abord en observation | `haproxy -c` + essai |
| D2 | CONFIRMED | moyenne | `haproxyctl:1067-1069` : `connect 5s`, `client 30s`, `server 30s` ; ni `http-request` ni `http-keep-alive` | Slowloris : 30 s par connexion pour envoyer des en-têtes, 4 096 connexions au total | `timeout http-request 10s`, `http-keep-alive 15s` | essai de connexion lente |
| D3 | PARTIAL | basse | `haproxyctl:1061` `maxconn 4096` global | pas de plafond par frontal | suffisant avec D1 | — |
| D4 | CONFIRMED | moyenne | `haproxyctl:1210` : `bind … ssl crt` sans option ; aucun `ssl-default-bind-*` | la version TLS minimale est celle du paquet Debian (1.2), pas le « TLS 1.3 » annoncé ; pas de HSTS | version minimale explicite et réglable ; passage à 1.3 — **à valider** (clients anciens) | `openssl s_client` |
| D5 | PARTIAL | basse | `haproxyctl:1074` `option forwardfor` ; `:1416` (seul le frontal onion efface) | un X-Forwarded-For du client reste à gauche : une application qui lit le premier saut est trompée | effacer à l'entrée, sauf pair de confiance — **à valider** (relais du maillage) | essai |
| D6 | CONFIRMED | basse | pas de `timeout tunnel` | WebSocket coupé après 30 s de silence | `timeout tunnel 1h` | essai |
| D7 | FALSE POSITIVE | — | `haproxyctl:1053,1602,1628` ; `secubox-haproxy-regen-safe:27-53` | génération dans un fichier temporaire, `haproxy -c`, instantané et restauration | — | — |

À noter : sans clé dans `haproxy.toml`, le générateur pointe sbxwaf sur `10.100.0.60:8080` (`haproxyctl:1034-1036`),
alors que le service écoute sur `127.0.0.1:8085`. Une box neuve dépend donc d'un réglage que seul un test pose.

## E. Isolation LXC

| ID | État | Gravité | Preuve | Scénario de risque | Correction | Test |
|---|---|---|---|---|---|---|
| E1 | PARTIAL | moyenne | 11 scripts écrivent une configuration **sans** `lxc.idmap` (gitea `sbin/giteactl:116-135`, haproxy, streamlit, matrix, vm, picobrew, waf, lyrion, grafana, mqtt, zigbee). gk2 : `/etc/lxc/default.conf` du paquet `lxc` porte l'idmap, **les 22 conteneurs sont non privilégiés** | sur une box où ce défaut manque, ces conteneurs naissent privilégiés | idmap écrit par chaque script, ou vérifié par un garde commun | lecture des configurations |
| E2 | PARTIAL | moyenne | gk2 : `toolbox-mitm` en `unconfined` ; 10 conteneurs sans profil explicite | un conteneur sans confinement AppArmor | profil `generated` partout ; cas `toolbox-mitm` — **à valider** | `lxc-info` |
| E3 | CONFIRMED | basse | aucun `lxc.seccomp.profile` | seul le filtre par défaut de `common.conf` s'applique, et gitea ne l'inclut pas | inclure `common.conf` partout | — |
| E4 | PARTIAL | basse | `giteactl:124` seul `lxc.cap.drop` | idem | idem | — |
| E5 | PARTIAL | moyenne | `haproxyctl:263-265` (`/run/haproxy` en écriture), zigbee (`/dev/ttyUSB0`), nextcloud et photoprism (photos en écriture) | un conteneur compromis écrit dans un répertoire de l'hôte | revue par montage | — |
| E6 | CONFIRMED | moyenne | `nftables.conf:41` `ip saddr 10.0.0.0/8 accept` ; `secubox-core/usr/sbin/secubox-lxc-reseau:39` ; A1 | un conteneur compromis joint tous les ports de l'hôte et tous les autres conteneurs | lié à A1 : cloison par conteneur — **à valider** | matrice de flux |
| E7 | PARTIAL | basse | `/run/haproxy` monté ; aucun montage de `/etc/secubox/secrets` | — | — | — |
| E8 | PARTIAL | basse | dépôt : aucun `nesting` ; gk2 : `lxc.apparmor.allow_nesting = 1` dans le défaut | imbrication permise par défaut sur gk2 | à retirer du défaut — **à valider** | — |

## F. Fédération (MirrorNet, annuaire, ThreatMesh)

Le démon `secubox-threatmesh` ne reçoit ni n'applique plus aucun ban : il lit seulement. Le chemin réel est l'annuaire :
`annuairectl bans-apply` reconstruit la table `inet secubox_meshban` toutes les 60 s, en root.

| ID | État | Gravité | Preuve | Scénario de risque | Correction | Test |
|---|---|---|---|---|---|---|
| F1 | FALSE POSITIVE | — | `secubox-annuaire/annuaire/verbs.py:2402-2412` | chaque entrée importée est vérifiée (lien DID↔clé, puis Ed25519) | — | tests existants |
| F2 | CONFIRMED | **haute** | `annuaire/droits.py:172-191` : `except FileNotFoundError: return tout` | un seul ban d'un seul auteur s'applique, sans consensus ; si le fichier de droits manque, **toute** l'union s'applique | garde-fous à l'application (F3, F4, F8) ; mode proposition par défaut — **à valider** | pytest |
| F3 | CONFIRMED | **haute** | `annuaire/model.py:900` (`expires_at` facultatif) ; `verbs.py:2291-2297` (date illisible : `pass`) | un ban sans durée ne s'éteint jamais | durée obligatoire et plafonnée à l'application | pytest |
| F4 | CONFIRMED | **haute** | `annuaire/threatmesh.py:29` : seul filtre, « être une IPv4 » | un pair fait bannir le LAN, la passerelle, le maillage ou la box elle-même : perte de l'administration | liste d'adresses jamais bannies, la même que le WAF | pytest |
| F5 | CONFIRMED | basse | `threatmesh.py:11,34` | un ban IPv6 est accepté puis ignoré en silence | set `ipv6_addr` | pytest + nft |
| F6 | FALSE POSITIVE | — | `secubox-threatmesh/systemd/secubox-threatmesh.service:11-12` (`--uds`) ; `annuaire-mesh.conf.tpl` (`listen <ip du maillage>:8799`, `allow 10.10.0.0/24`) | plus d'écoute TCP ; le port 8780 est retiré à l'installation | — | — |
| F7 | CONFIRMED | basse | `threatmesh/api/main.py:36-37` contre `verbs.py:2319-2331` | deux identités de pairs distinctes ; une seule sert aux bans | à documenter | — |
| F8 | CONFIRMED | **haute** | `verbs.py:2402-2406` ; `_get_bans` (`verbs.py:2267-2299`) ne regarde pas l'appartenance | il suffit qu'une clé corresponde à son DID : un pair relaie un ban signé par une clé créée à la volée | n'appliquer que les bans d'un **membre admis** | pytest |
| F9 | PARTIAL | basse | `verbs.py:2399-2401` | pas d'horodatage vérifié ; doublons écartés par `(auteur, signature)` | lié à F3 | — |
| F10 | FALSE POSITIVE | — | table propre `secubox_meshban` ; bans locaux hors de ce chemin | les décisions locales ne dépendent pas du maillage | — | — |

gk2 : la table `secubox_meshban` est vide (aucun ban fédéré actif le 2026-11-30).

## G. Chaîne de démarrage

| ID | État | Gravité | Preuve | Scénario de risque | Correction |
|---|---|---|---|---|---|
| G1 | PARTIAL | moyenne | `secubox-netboot/boot/boot-fit.its.tmpl:56-59` ; `secubox-netboot/sbin/secubox-netboot-publish:23,63` (`sign=no` par défaut) | l'image principale démarre sans FIT ni signature ; la signature n'existe que pour le démarrage réseau, sur option | par plateforme — **à valider**, hors de ce chantier |
| G2 | PARTIAL | basse | `secubox-netboot/sbin/secubox-netboot-overlay:98-99` | repli seulement pour la surcouche réseau ; pas de double système | idem |
| G3 | CONFIRMED | basse | pas de shim ni de sbsign | pas de Secure Boot UEFI sur x86 | idem |
| G4 | PARTIAL | basse | `secubox-vault/coffre/crypto.py:19` (Argon2id, AES-GCM) ; aucun LUKS ni TPM | secrets au repos protégés par les droits de fichier, hors coffre | idem |

Aucune conformité ANSSI n'est revendiquée par ce document.

## Ce qui n'a pas pu être vérifié

- Le comportement face à une désynchronisation TE/CL (C4).
- Le profil AppArmor effectif de sbxwaf sur une box (C7).
- Les box autres que gk2 : aucune mesure.
