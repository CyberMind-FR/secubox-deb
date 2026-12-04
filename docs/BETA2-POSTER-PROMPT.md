<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Affiche SecuBox 3.0 — Bêta 2 : prompt pour générateur d'image

Inspirée de l'affiche bêta 1 (`docs/assets/poster/secubox-beta1.jpg` : fond nuit, néon cyan, cube à trois faces
au-dessus d'une box, six cartouches) et de l'affiche bilingue (`secubox-affiche-bilingue.jpg`). Contenu tiré des
notes de version `docs/release-notes/v3.0.0-beta.2.md`. Fichier cible : `docs/assets/poster/secubox-beta2.jpg`.

**Vérifier le texte généré** : les générateurs déforment souvent les accents et les mots. Aucun nom de produit tiers
ni d'adresse IP sur l'affiche.

## Prompt principal (16:9, suite directe de la bêta 1)

```
Create a wide 16:9 promotional tech poster, same visual language as a previous "SecuBox 3.0 — Bêta 1" poster:
deep night-blue background (#05070d) with a faint perspective grid floor, glowing neon outlines, clean
modern sans-serif typography (Montserrat / Inter style), crisp vector icons, cinematic lighting. All text in
FRENCH, spelled exactly as given, with correct accents.

PALETTE: cyan neon #00e5ff (main), electric blue #1e6bff, hermetic gold #c9a84c (new accent for beta 2),
matrix green #00ff41 (small touches), white text #f2f4f8.

CENTER: not one box but THREE small dark aluminium mini-PC network boxes on the grid floor, in a triangle,
linked by luminous cyan-gold tunnels forming a mesh, one of them slightly further away on a second "site"
plateau (suggesting two locations). Above the middle box floats the same glass wireframe cube as beta 1,
three visible faces: a red rocket-shield icon, a green terminal prompt ">_", a blue globe-in-gear icon.
A soft cyan light beam goes from the box up into the cube. A small laptop at the side shows a virtual
machine window with the text "VirtualBox — 1 commande".

LEFT COLUMN, three neon-framed cards (rounded, slightly perspective-tilted, same as beta 1):
 1. icon: USB stick + disc → "Installeur en 1 étape" / small line "Install par défaut · entrée UEFI"
 2. icon: radar with pulse line → "Vigie SOC" / small line "priorités P0 à P3 · score sur 100"
 3. icon: brick wall + shield + check → "Administration fermée à Internet" / small line "pare-feu + WAF"

RIGHT COLUMN, three cards:
 4. icon: three linked nodes over two houses → "Plusieurs box, plusieurs sites" / small line "services partagés"
 5. icon: feather + gauge → "Box plus légères" / small line "collecteurs à la demande"
 6. icon: mini UI card with blurred numbers and a clock → "Pages vivantes" / small line "dernier relevé affiché aussitôt"

BOTTOM: big title "SecuBox 3.0 — " in white followed by "Bêta 2" in cyan-to-gold gradient, underlined by
a glowing progress bar that is now filled about two thirds (beta 1's bar was barely started), with two small
waypoint dots labelled "Bêta 1" (passed, dim) and "Bêta 2" (bright, current), and a faint dashed third dot
"Bêta 3 · international". Under it, letter-spaced tagline: "Votre réseau, vos règles."

Small footer, bottom-right, muted: "secubox.in · Debian 13 Trixie · amd64 & ARM64".

STYLE: high-end product launch key visual, sharp, balanced symmetric layout, no people, no photos of real
brands, no extra text beyond what is listed.
```

## Variante bilingue (style de l'affiche « Reprenez le contrôle »)

```
Same content as above but in the colourful claymation/3D-toy style of the bilingual SecuBox poster:
big 3D clay title "SecuBox" with a padlock-shield in the O, yellow brush banner "Bêta 2 : ensemble, plus
solide." and blue banner "Beta 2: stronger, together.". Three clay SecuBox boxes linked by glowing tubes
across a miniature landscape with two villages (two sites). Six rounded stone tiles, each bilingual
(French bold, English below): "Installeur en 1 étape / One-step installer", "Vigie SOC / SOC watch",
"Plusieurs sites / Multi-site", "Box plus légères / Lighter boxes", "Pages vivantes / Live pages",
"Essayer en VM / Try it in a VM". Footer buttons: "GitHub", "Documentation", "Discussions".
```

## Variante courte (si le générateur tronque)

Garder : fond nuit + grille, trois box en maillage, cube à trois faces, titre « SecuBox 3.0 — Bêta 2 », barre de
progression aux deux tiers, slogan. Réduire les cartouches à quatre : « Installeur en 1 étape », « Vigie SOC »,
« Plusieurs sites », « Essayer en VM ».
