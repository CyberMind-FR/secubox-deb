<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-sas-banc

Banc simulateur HG-06 (#4574) : exécute les échantillons capturés par le sas dans des clones LXC éphémères.
Cette première tâche pose le socle d'isolement.

- Modèle LXC `sas-banc-modele` sous `/data/lxc` : rootfs busybox + `qemu-{arm,aarch64,mips,mipsel,i386,x86_64}-static`,
  lecture seule par la propriété (root hôte), tmpfs 64 Mo, 256 Mo de mémoire, 128 processus, AppArmor, seccomp.
- Pont `br-banc` 10.101.0.1/24 ; table nft `inet secubox_sas_banc` : forward DROP, aucun masquerade. La redirection ne
  vise JAMAIS les ports de l'hôte mais des ports DÉDIÉS du puits (Tâche 3 : écouteurs liés à 10.101.0.1 seulement) :

  | Flux du clone | Port du puits (10.101.0.1) |
  |---|---|
  | DNS 53 (udp+tcp) | 15353 |
  | HTTP 80 | 18080 |
  | HTTPS 443 | 18443 |
  | FTP 21/tcp | 12121 |
  | TFTP 69/udp | 16969 |
  | tout autre TCP/UDP | 19999 |

  En entrée depuis br-banc, seuls ces 6 ports de 10.101.0.1 sont acceptés ; tout le reste (autres ports et adresses de
  l'hôte, IPv6, ping) est jeté et compté. Le clone ne démarre pas tant que `/run/secubox-sas-banc/puits-pret` (posé par le
  puits) n'existe pas (AssertPathExists de l'unité).
- Isolement L2 : le port veth de chaque clone est mis en `isolated on` (hook `lxc.net.0.script.up` → `sudo
  secubox-sas-banc-isole`, sudoers limité à `veth*`) ; `prep` pose `arp_ignore=1`, `arp_announce=2` et coupe l'IPv6 sur br-banc.
- Non privilégié : conteneur lancé par `secubox-sas-banc` (`secubox-sas-banc@.service`, `Delegate=yes`), subuid/subgid
  `secubox-sas-banc:1325000:2000`, `/etc/lxc/lxc-usernet`. Tâche 4 : clone par
  `lxc-copy -e -P /data/lxc/sas-banc-clones -n sas-banc-modele -N <nom>`, puis `systemctl start secubox-sas-banc@<nom>`.
- Modèle en lecture seule : droits (root hôte, aucun droit d'écriture pour autrui) + couche basse de l'overlay de
  `lxc-copy -e` + tmpfs 64 Mo ; pas de `lxc.rootfs.options = ro` (refusé en espace de noms utilisateur).

- Config des clones verrouillée : la sécurité (réseau, seccomp, cgroups, mounts, AppArmor, idmap) vit dans
  `/usr/share/secubox-sas-banc/commun.conf` (root), incluse par `lxc.include`. La config d'un clone, inscriptible par
  `secubox-sas-banc`, ne peut contenir que cet include, `lxc.uts.name`, `lxc.rootfs.path` (modèle / overlay du modèle) et
  `lxc.net.0.hwaddr` : `ExecStartPre=+secubox-sas-banc-verifie` (root) refuse sinon et audite `banc_refus`.

## Vérification au déploiement (pare-feu principal)

La table du banc accepte en entrée vers le puits, mais un `accept` ne vaut que dans sa table. Avant le premier passage,
vérifier que le pare-feu principal (nftables DEFAULT DROP de la box) ne jette pas `br-banc` en entrée vers ces ports :
`nft list ruleset | grep -n br-banc`, puis un essai depuis un clone : le port 19999 de 10.101.0.1 doit répondre. Sinon
ouvrir explicitement `iifname br-banc ip daddr 10.101.0.1` pour ces 6 ports (et eux seuls).
- `secubox-sas-banc-prep [--suppression] [--essai RACINE]` : préparation idempotente ; `--essai` écrit sous RACINE
  sans aucun accès système (tests).

## Puits `sbx-banc-puits` (Tâche 3, 0.2.0)

Unité `secubox-sas-banc-puits.service` (User `secubox-sas-banc`, aucune capacité, `IPAddressDeny` des plages privées,
AppArmor `sbx-banc-puits`). Écoute sur **10.101.0.1 seulement** (adresse non spécifiée refusée), pose
`/run/secubox-sas-banc/puits-pret` une fois les 6 écouteurs liés, le retire à l'arrêt.

- Passage courant : `/run/secubox-sas-banc/passage` (identifiant `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, écrit par la
  Tâche 4). Absent ou invalide : passage `hors-passage`, **aucun relais**.
- DNS (15353) : toute question A → 10.101.0.1 ; AAAA et autres : NOERROR vide. Le dernier nom demandé par un clone
  sert de cible FTP/TFTP quand la destination d'origine est le puits lui-même ou inconnue.
- Relayés, et eux seuls : GET HTTP (18080, port d'origine conservé s'il est connu, ex. 8080) et HTTPS (18443, TLS
  terminé par un certificat autosigné généré au démarrage, puis HTTPS réel vers l'hôte SNI/Host, certificat distant
  non vérifié), RETR FTP passif (12121), RRQ TFTP (16969). Résolution par le puits, seules les IPv4 (A) retenues
  (AAAA ignorée) et toutes publiques (jamais privé, boucle locale, lien local, multidiffusion, CGNAT,
  10.101.0.0/24) ; connexion à l'adresse vérifiée, revérifiée au connect et à chaque redirection (5 au plus).
- Quotas par passage : la place est prise AVANT toute résolution (toute tentative compte, même refusée) :
  5 charges, 20 Mo par charge (au-delà : charge refusée, rien remis, connexion fermée sans réponse), 1 Mo/s,
  10 résolutions DNS réelles au plus (toutes causes), un seul relais à la fois (attente ≤ 30 s, sinon refus).
  La charge est écrite en flux dans un temporaire du passage, le zip est construit en flux : jamais en mémoire.
- Sortie vers le tiers normalisée : User-Agent fixe `Wget/1.21`, aucun en-tête du clone, chemin+requête
  ≤ 1024 octets, USER/PASS FTP ≤ 64 octets chacun (sinon puits).
- **Risque résiduel accepté** : un GET relayé porte des données choisies par le malware (nom d'hôte, chemin,
  identifiants FTP, et le nom résolu jusqu'au serveur DNS autoritaire). Ce canal est borné à 5 places × 6 requêtes
  (redirections comprises) par passage, ≤ 1024 octets de chemin chacune, et 10 résolutions.
- HTTP et HTTPS, comme FTP, DNS TCP et 19999 : 256 connexions simultanées au plus par écouteur.
- POST/PUT/… et toute requête à corps : réponse factice `OK`, journalisés `puits`, jamais relayés.
- Tout autre flux (19999 tcp+udp, WRQ TFTP, STOR/PORT FTP) : accepté, compté, journalisé `puits`, jamais relayé.
  Destination d'origine : `SO_ORIGINAL_DST` en TCP ; en UDP elle n'est pas disponible (`dest` = `inconnu`, port 0).
- Journal : `/var/lib/secubox-sas-banc/passages/<id>/flux.jsonl`, une ligne par flux
  `{t, proto, dest, port, octets, verdict}` (verdict `relaye|puits|refuse`, `dest` assaini et borné à 512 octets,
  20 000 lignes au plus par passage). Charges : `passages/<id>/charges/<sha256>.zip` (WinZip AES-256 AE-2, mot de
  passe `infected`, lisible par `sas_analyse/zipae.py`).

Tests : `pytest packages/secubox-sas-banc/tests -q` ; puits : `cd packages/secubox-sas-banc && GOFLAGS=-mod=vendor
go test ./...` (faux résolveur et serveurs httptest, aucun accès Internet). Orchestrateur et rapports : tâches suivantes.
