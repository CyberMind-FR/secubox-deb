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
- Pont `br-banc` 10.101.0.1/24 ; table nft `inet secubox_sas_banc` : forward DROP, aucun masquerade, redirection
  DNS/80/443/21/69 vers le puits 10.101.0.1 (même port), tout autre TCP/UDP vers 10.101.0.1:9999.
- `secubox-sas-banc-prep [--suppression] [--essai RACINE]` : préparation idempotente ; `--essai` écrit sous RACINE
  sans aucun accès système (tests).

Tests : `pytest packages/secubox-sas-banc/tests -q`. Puits, orchestrateur et rapports : tâches suivantes.
