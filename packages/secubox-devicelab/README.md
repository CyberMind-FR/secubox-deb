<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-devicelab

SBX DeviceLab (LOT 1, #4637) : analyse de micrologiciels d'objets connectés. Le paquet réutilise le banc
`secubox-sas-banc` (pont isolé `br-banc`, puits `sbx-banc-puits`, importation de `sas_banc.*`) et n'en copie pas la logique.

- Mode observation : rien ne s'exécute de soi-même ; un passage n'est lancé que par le geste administrateur.
- Service sous l'utilisateur dédié `secubox-devicelab`, socket Unix `/run/secubox/devicelab.sock`.
- État : squelette du paquet (version `0.1.0-1~trixie1`) ; API, victimes LXC et page arrivent avec les tâches suivantes.

## Modèles de victimes

Les modèles sont des fichiers TOML de `modeles.d/` (installés plus tard dans `/etc/secubox/devicelab/modeles.d/`),
chargés et validés par `devicelab/modeles.py` (listes blanches de type, socle et architecture ; image obligatoirement
sous `/data/devicelab/images/`, sans `..` ; ports entiers de 1 à 65535). Aucun binaire de micrologiciel n'est versionné.
Premier modèle : `camera-arm-openipc` (version `nightly-20261209`, à titre de repère : étiquette de publication du dépôt).

### Licence du micrologiciel OpenIPC (vérifiée le 2026-12-10)

- Vérifié : `gh api repos/OpenIPC/firmware/license` (API GitHub) pour le dépôt `OpenIPC/firmware` : identifiant
  SPDX `MIT` (fichier `LICENSE` à la racine, https://github.com/OpenIPC/firmware/blob/master/LICENSE).
  Dernière publication constatée : `nightly-20261209-d6290e3` (2026-12-09).
- Portée : cette licence MIT concerne le dépôt de construction (scripts, recettes). Les images produites embarquent
  des composants tiers (noyau Linux, BusyBox, etc.) sous leurs propres licences, notamment GPLv2 : cela n'a pas été
  vérifié composant par composant. Redistribution des images construites : licence à confirmer.
- Aucun micrologiciel n'a été téléchargé pour cette vérification.
