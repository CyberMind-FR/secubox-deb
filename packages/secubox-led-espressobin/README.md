<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-led-espressobin

LED utilisateur `led2` de l'ESPRESSObin en pulse : déclencheur `heartbeat` du noyau (le pouls accélère avec la
charge). Une règle udev (`/usr/lib/udev/rules.d/90-secubox-led-espressobin.rules`), aucun démon, appliquée à
l'installation sans redémarrage. Sans effet hors des cartes `globalscale,espressobin` (device-tree). Retrait du
paquet : LED éteinte (`none`).

Banc : gk5 (POC Sensor, #4604).
