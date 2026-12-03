<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-kiosk

Outil d'installation et de réglage du kiosque graphique (Chromium plein écran sur la WebUI SecuBox).

```
apt-get install secubox-kiosk
secubox-kiosk-setup install --x11     # paquets graphiques + utilisateur secubox-kiosk
secubox-kiosk-setup enable --x11      # démarrage automatique ; redémarrer ensuite
secubox-kiosk-setup status
secubox-kiosk-setup disable           # retour à la console
```

`--wayland` (Cage, exige le DRM) est l'alternative au mode X11, recommandé par défaut.
Le lanceur `/usr/sbin/secubox-kiosk-launcher` que l'unité générée appelle vient de `secubox-premier-pas`.

## Veille automatique (#3489, désactivée par défaut)

```
secubox-kiosk-setup veille on --ecran 5 --arret 30   # ou depuis le System Hub, panneau « Mode kiosque »
secubox-kiosk-setup veille statut
secubox-kiosk-setup veille off
```

Réglages : `/etc/secubox/kiosk.toml`, section `[veille]` (`actif`, `ecran_min`, `arret_min`, bornes
`1 <= ecran_min < arret_min <= 1440`) ; absent ou invalide = veille inactive. Service `secubox-kiosk-veille.service`
(actif seulement si `actif = true`) :

- `ecran_min` sans entrée : la page du kiosque (port 9078, `/shared/veille-kiosque.js` de secubox-hub) affiche le dé
  SecuBox plein écran 20 s avant, puis Chromium est gelé (`systemctl freeze`, repli SIGSTOP/SIGCONT si refusé) ;
- `arret_min` : écran éteint (X11 `xset dpms force off`, sinon rétroéclairage, sinon `fb0/blank`) et kiosque arrêté ;
- clavier, souris ou toucher : dégel, ou écran rallumé et kiosque relancé (connexion automatique de la console, comme d'habitude).

L'activité est détectée par `/dev/input/event*` devenu lisible ; les octets sont jetés sans être décodés ni journalisés.
Chaque transition est écrite dans `/var/log/secubox/audit.log` ; l'état courant dans `/run/secubox/kiosk-veille.json`.
API : `POST /api/v1/system/kiosk/veille` (`require_jwt`), `GET /api/v1/system/kiosk/status` → champ `veille`.

## Espace /boot et box sans écran (#4278)

`secubox-plymouth` n'est qu'un `Recommends` (plus un `Depends`), et `secubox-lite` ne fait que suggérer le
kiosque : une box sans écran ne tire plus plymouth (dont le postinst régénère l'initrd). Les images RPi et ISO
installent `secubox-kiosk` et `secubox-plymouth` explicitement.
