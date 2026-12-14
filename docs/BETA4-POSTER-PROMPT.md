<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Affiche SecuBox 3.0 — Bêta 4 : prompt pour générateur d'image (Google Gemini / Imagen)

Suite directe des affiches bêta 1 à 3 (`docs/assets/poster/secubox-beta3.jpg` : fond nuit, grille, néon cyan et or,
trois box en maillage, cube à trois faces, six cartouches). Contenu tiré de `docs/release-notes/v3.0.0-beta.4.md`.
Fichier cible : `docs/assets/poster/secubox-beta4.jpg` (16:9, au moins 2560 × 1440).

**Usage** : coller le bloc « Prompt principal » tel quel dans Gemini (génération d'image) ou Imagen ; si le texte est
mal orthographié, relancer avec la variante courte, puis corriger les lettres à la main.

**Vérifier le texte généré** : accents (« Bêta », « prouvé », « réseau »), aucun nom de produit tiers, aucune adresse
IP, aucun nom de malware, aucun nom de domaine de C2 sur l'affiche.

## Prompt principal (16:9)

```
Create a wide 16:9 promotional tech poster, same visual language as the previous "SecuBox 3.0 — Bêta 1, 2 and 3"
posters: deep night-blue background (#05070d) with a faint perspective grid floor, glowing neon outlines, clean
modern sans-serif typography (Montserrat / Inter style), crisp vector icons, cinematic lighting. Main text in FRENCH,
spelled exactly as given, with correct accents.

PALETTE: cyan neon #00e5ff (main), electric blue #1e6bff, hermetic gold #c9a84c, warm coral #ff6b5e (capture, kept
from beta 3), NEW accent for beta 4: toxic lime #b6ff3b for the "lab" elements, white text #f2f4f8.

CENTER: the same three dark aluminium mini-PC boxes in a mesh triangle linked by cyan-gold tunnels, the glass
wireframe cube with three faces floating above the middle box. NEW: from the left box (the exposed one), a coral
glowing airlock jar holding a tiny robot made of terminal characters sends a thin coral beam to the right box (the
lab), which is enclosed in a transparent glass terrarium / vivarium dome glowing lime green; inside the dome, tiny
emulated device icons (a webcam, a home router, a small IoT chip) under a magnifying glass. From the top of the dome,
a dotted lime line goes out through a small onion-shaped tunnel icon (anonymous relay) towards a distant, faint red
command-server tower on the horizon, with a dim radar wave around it. NEW, upper right: a floating holographic
register panel listing three anonymous rows with status pills: a grey tombstone pill "mort", a green heartbeat pill
"vivant", a red crossed-swords pill "attaquant" (no names, only short hex-like codes such as "b-3f2a…").

LEFT COLUMN, three neon-framed cards (rounded, slightly perspective-tilted):
 1. icon: glass dome with a tiny robot → "Vivarium" / small line "chaque attaque rejouée à l'abri"
 2. icon: onion tunnel + radar → "C2 réel par Tor" / small line "observé, jamais exposé"
 3. icon: chip under a magnifier → "DeviceLab" / small line "objets émulés, ARM et MIPS"

RIGHT COLUMN, three cards:
 4. icon: list with three status pills → "Registre des botnets" / small line "mort, vivant, attaquant — prouvé"
 5. icon: telnet terminal with a padlock clock → "Sas telnet" / small line "ban de 7 jours, audité"
 6. icon: report page with a PDF corner → "Rapports PDF" / small line "par passage et par botnet"

BOTTOM: big title "SecuBox 3.0 — " in white followed by "Bêta 4" in coral-to-lime gradient, underlined by a glowing
progress bar now almost full, with waypoint dots "Bêta 1", "Bêta 2", "Bêta 3" (passed, dim) and "Bêta 4 · analyse"
(bright, current), then a faint dashed dot "Version 3.0". Under it, letter-spaced tagline in French:
"Du robot capturé au botnet identifié." and right below, smaller and dimmer, the same line in English:
"From captured bot to identified botnet."

Small footer, bottom-right, muted: "secubox.in · Debian 13 Trixie · amd64 & ARM64".

STYLE: high-end product launch key visual, sharp, balanced symmetric layout, no people, no photos of real brands,
no extra text beyond what is listed.
```

## Variante bilingue (style claymation)

```
Same content in the colourful claymation/3D-toy style of the bilingual SecuBox poster: big 3D clay title "SecuBox"
with a padlock-shield in the O, yellow brush banner "Bêta 4 : du robot capturé au botnet identifié." and blue
banner "Beta 4: from captured bot to identified botnet.". Three clay SecuBox boxes linked by glowing tubes; one box
under a clay glass dome with tiny clay webcam and router toys inside; a little clay jar trapping a tiny robot; a clay
clipboard with three pills (grey, green, red). Six rounded stone tiles, each bilingual (French bold, English below):
"Vivarium / Vivarium", "C2 réel par Tor / Real C2 over Tor", "DeviceLab / DeviceLab", "Registre des botnets /
Botnet register", "Sas telnet / Telnet trap", "Rapports PDF / PDF reports". Footer buttons: "GitHub",
"Documentation", "Discussions".
```

## Variante courte (si le générateur tronque)

Garder : fond nuit + grille, trois box en maillage, cube, dôme vert du vivarium avec objets émulés, bocal du sas,
panneau des trois états, titre « SecuBox 3.0 — Bêta 4 », barre presque pleine, slogan. Quatre cartouches :
« Vivarium », « C2 réel par Tor », « Registre des botnets », « Rapports PDF ».
