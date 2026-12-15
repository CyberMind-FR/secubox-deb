<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-clamav — antivirus à la demande dans un LXC dédié (#1912)

clamd avec `main.cvd` + `daily.cvd` demande ~1 Go de mémoire. Le conteneur `mail` est limité à
384 Mo (#496) : ClamAV vit donc dans son propre LXC, **endormi tant que personne n'en a besoin**.

```
Rspamd (conteneur mail)
   └─► 10.100.0.1:3310       mandataire de l'hôte, activé par socket (secubox-clamav-proxy.socket)
          ├─ ExecStartPre : clamavctl wake      démarre le LXC, attend PONG (~45 s à froid)
          ├─ systemd-socket-proxyd --exit-idle-time=600s ─► 10.100.0.220:3310 (clamd, LXC clamav)
          └─ ExecStopPost : clamavctl sleep     arrête le LXC : la mémoire est rendue à l'hôte
```

| | |
|---|---|
| Conteneur | `clamav`, Debian (suite de l'hôte, dernière stable — #3285) non privilégié, `10.100.0.220`, `lxc.start.auto = 0` |
| Mémoire | `memory.high` 1,4 Go / `memory.max` 1,8 Go, échange borné à 900 Mo (#3941), **alloués seulement éveillé** (≈ 1 Go mesuré) |
| Écoute | clamd sur `10.100.0.220:3310` seulement (unité `clamav-daemon.socket`) ; l'hôte sur `10.100.0.1:3310` (pont des conteneurs) ; rien sur la LAN |
| Base | `freshclam` quand le LXC est éveillé + minuterie hebdomadaire (`secubox-clamav-update.timer`, dimanche 04:30) |
| Politique de panne | scanner indisponible → le message passe **avec le symbole `CLAM_VIRUS_FAIL`**, jamais une perte silencieuse |

## clamavctl

```
clamavctl install          crée le LXC et télécharge la base (plusieurs minutes)
clamavctl wake | sleep     démarre / arrête le LXC
clamavctl update           réveille, freshclam, rendort (s'il l'a réveillé)
clamavctl status [--json]  état du LXC, de clamd, âge de la base
```

## Activer côté courrier

`mailctl antivirus on` (paquet `secubox-mail` ≥ 2.10.18) dépose le module Rspamd
(`local.d/antivirus.conf`, délai 120 s) et porte `task_timeout` à 150 s. **Rien n'est installé dans le
conteneur mail.** `mailctl antivirus status` montre l'état du LXC et du module.

## Mode maillage (#4722 lot 3a) — box antivirus du maillage (gk6)

Re-revue : le mode se lit par `clamavctl mode` (sortie maillage/local, code 1 si toml invalide ou mode local refusé
sur une box de banc) ; nft est chargé avant de lever `br-clamav`, qui est refusé s'il porte un autre port que
`veth-clamav0`. Fraîcheur : `sbx_age_max_jours = 7`. Le pair de gk2 devrait porter `AllowedIPs = 10.10.0.1/32` ;
gk2 étant le moyeu du maillage il porte aujourd'hui 10.10.0.0/24, signalé par `wg_avertissement` dans
`clamavctl status --json` (l'origine repose alors aussi sur la table `secubox_mail_clamav` de gk2).

`/etc/secubox/clamav.toml` avec `mode = "maillage"` (modèle : `/usr/share/secubox/clamav/clamav.toml.exemple`).
clamd **toujours actif** (base officielle + base SBX), servi à **un seul** pair du maillage (gk2).

```
gk2 (conteneur mail, rspamd) ──NAT gk2──► 10.10.0.1 ══ wg-mesh ══► gk6 10.10.0.11:3310
                                                         └─ DNAT (seule source 10.10.0.1) ─► br-clamav 10.103.0.2:3310 (LXC clamav)
gk6 LXC clamav ──► Internet 53/80/443 seulement (freshclam) ; jamais l'hôte, ni 10/8, 172.16/12, 192.168/16
gk6 LXC clamav ◄── tire http://10.10.0.1:8799/secubox/mail-clamav/sbx.bundle (paquet signé Ed25519 de gk2)
```

**Menace.** gk6 fait exploser des maliciels : clones du banc sur `br-banc` (10.101.0.0/24), émulateurs sur
`br-devlab` (10.102.0.0/24). Un clone qui atteindrait clamd pourrait viser ses analyseurs de formats ou empoisonner sa
base ; un clamd compromis ne doit pas atteindre le reste. Donc :
- **pont dédié** `br-clamav` (jamais br-lxc, br-banc, br-devlab, refusés par la configuration) ;
- table `inet secubox_clamav` (priorité -210, avant les autres) : DNAT de `wg-mesh` `10.10.0.11:3310` vers le LXC
  **seulement depuis `client`** ; **drop explicite** `br-banc`/`br-devlab` -> `br-clamav` ; **tout autre trafic vers le
  pont jeté** (LAN, public, autres pairs, autres LXC) ; entrée de l'hôte depuis le pont jetée ; sortie du LXC limitée à
  53/80/443 hors réseaux privés. Aucun port sur la LAN ni sur l'adresse publique. `nft -c` avant chargement ;
- **base SBX tirée, pas poussée** : pousser exigerait que gk2 détienne un accès d'écriture (clé SSH, jeton) vers la box
  qui exécute des maliciels et que gk6 expose un point d'écriture ; ici gk2 publie un fichier public (des empreintes)
  sur l'écouteur du maillage et gk6 ne croit qu'une **clé publique épinglée à la main**. Série croissante (rejeu
  refusé), noms de fichiers et lignes validés, essai `clamscan -d` (canari détecté), copie, bascule, `RELOAD`, canari
  vérifié auprès de clamd ; échec -> base précédente remise et rechargée, état final audité ; essai toujours nettoyé ;
- **garde mémoire** : RSS de clamd au-delà de `rss_max_mo` (1400) -> clamd arrêté, audit ; `ConcurrentDatabaseReload
  no` (pas de double base pendant un rechargement) ; `MemoryMax=1500M` de clamd dans le conteneur ; cgroup du LXC
  `memory.high` 1400M / `memory.max` 1800M ; freshclam 4 vérifications par jour (miroir par défaut).
- tout vit sur `/data` (LXC `/data/lxc`, cache du modèle `/data/lxc/.cache-lxc`) : racine de gk6 à 96 %.

| Commande | Rôle |
|---|---|
| `clamavctl reseau` | pont + nftables (unité `secubox-clamav-reseau`, avant `lxc.service`) |
| `clamavctl sbx` / `garde` / `cycle` | base SBX tirée, garde mémoire (minuterie `secubox-clamav-sbx`, horaire) |
| `clamavctl status --json` | + `sbx` (série, nombre), `garde` (RSS) |

**Déploiement (quelle box reçoit quoi)** — aucun n'est fait à ce jour :
1. **gk2** : `secubox-mail` 2.23.0 (postinst : clé de signature, paquet SBX publié, clamd local arrêté, route
   maillée). `mailctl clamav cle-publique > sbx-signature.pub`.
2. **gk6** : poser `/etc/secubox/clamav.toml` (modèle) **et** `/etc/secubox/clamav/sbx-signature.pub` (copie de l'étape 1,
   vérifier l'empreinte) **avant** `apt install secubox-clamav` 0.2.0 ; puis `clamavctl install` (LXC trixie sur
   `br-clamav`, freshclam : plusieurs minutes) ; `clamavctl cycle` ; vérifier `nft list table inet secubox_clamav`,
   qu'un clone du banc et la LAN n'atteignent pas 3310, et la RSS.
3. **gk2** : `[clamav] actif = true`, `serveur = "10.10.0.11"` dans `/etc/secubox/mail.toml`, `mailctl clamav cycle`,
   vérifier `X-SBX-Antivirus` sur un message de test avec gk6 arrêté puis relancé.

## Pièges rencontrés (et corrigés)

- **clamd ignore `TCPSocket`** quand il est démarré par activation de socket (Debian) : l'écoute TCP se
  déclare sur `clamav-daemon.socket.d/tcp.conf`.
- **`local.d/antivirus.conf` est déjà dans la section du module** : ne pas l'envelopper dans
  `antivirus { … }` (Rspamd lit `antivirus { antivirus { … } }`, répond « unknown antivirus type » et
  désactive le module en silence).
- **`options.inc` du conteneur mail appartient à l'uid 0 de l'hôte** : `task_timeout` s'écrit côté hôte.
- **Démarrage à froid** : le premier message après un long repos attend ~45–90 s ; sans
  `task_timeout = 150s` Rspamd coupait le scan à 8 s et le message passait sans verdict.

## Fail-closed

Pour refuser plutôt que laisser passer quand le scanner est indisponible, ajouter dans le conteneur
mail un `local.d/force_actions.conf` sur le symbole `CLAM_VIRUS_FAIL` (voir la documentation Rspamd).
Le défaut reste fail-open **visible**.
