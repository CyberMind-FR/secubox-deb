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
