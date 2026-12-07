<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Affiche SecuBox 3.0 — Bêta 3 : prompt pour générateur d'image

Suite directe des affiches bêta 1 et bêta 2 (`docs/assets/poster/secubox-beta2.jpg` : fond nuit, néon cyan et or,
trois box en maillage, cube à trois faces, six cartouches). Contenu tiré de `docs/release-notes/v3.0.0-beta.3.md`.
Fichier cible : `docs/assets/poster/secubox-beta3.jpg`.

**Vérifier le texte généré** : accents, « Ü » et « ñ » des mots étrangers ; aucun nom de produit tiers, aucune adresse
IP, aucun nom de malware sur l'affiche.

## Prompt principal (16:9)

```
Create a wide 16:9 promotional tech poster, same visual language as the previous "SecuBox 3.0 — Bêta 1" and
"Bêta 2" posters: deep night-blue background (#05070d) with a faint perspective grid floor, glowing neon outlines,
clean modern sans-serif typography (Montserrat / Inter style), crisp vector icons, cinematic lighting. Main text in
FRENCH, spelled exactly as given, with correct accents.

PALETTE: cyan neon #00e5ff (main), electric blue #1e6bff, hermetic gold #c9a84c, matrix green #00ff41 (small
touches), new accent for beta 3: warm coral #ff6b5e for the "capture" elements, white text #f2f4f8.

CENTER: the same three dark aluminium mini-PC boxes in a mesh triangle linked by cyan-gold tunnels. Above the
middle box floats the glass wireframe cube with three faces (red rocket-shield, green terminal ">_", blue
globe-in-gear). NEW: around the cube, a slowly rotating ring of six floating speech-bubble tags, each with one
word in its language: "Bonjour", "Hello", "Hallo", "Hola", "Ciao", "Hello" (the last with a tiny UK flag-coloured
underline, the others with tiny matching flag-coloured underlines). NEW: on the right of the boxes, a small
glass jar / sealed airlock chamber glowing coral, holding a tiny stylised robot silhouette made of terminal
characters, with a magnifying glass over it (the honeypot "sas" that captures and analyses bots).

LEFT COLUMN, three neon-framed cards (rounded, slightly perspective-tilted):
 1. icon: globe with six small language bubbles → "Six langues" / small line "français, anglais, allemand, espagnol, italien"
 2. icon: sealed airlock + small robot → "Sas des robots" / small line "capturés, analysés, bannis"
 3. icon: magnifier over a binary file → "Labo d'analyse" / small line "signatures, campagnes, preuves"

RIGHT COLUMN, three cards:
 4. icon: router with arrows into a shielded box → "DMZ protégée" / small line "redirections par nom, certificat par site"
 5. icon: four grouped tabs + shield → "WAF plus clair" / small line "quatre familles, un an d'archive"
 6. icon: disk gauge + pressure wave → "Courbes complètes" / small line "disques, pression, processus"

BOTTOM: big title "SecuBox 3.0 — " in white followed by "Bêta 3" in cyan-to-coral gradient, underlined by a
glowing progress bar now filled about five sixths, with waypoint dots "Bêta 1" and "Bêta 2" (passed, dim) and
"Bêta 3 · international" (bright, current), then a faint dashed dot "Version 3.0". Under it, letter-spaced
tagline in French: "Votre réseau, vos règles — dans votre langue." and right below, smaller and dimmer, the
same line in English: "Your network, your rules — in your language."

Small footer, bottom-right, muted: "secubox.in · Debian 13 Trixie · amd64 & ARM64".

STYLE: high-end product launch key visual, sharp, balanced symmetric layout, no people, no photos of real brands,
no extra text beyond what is listed.
```

## Variante bilingue (style claymation)

```
Same content in the colourful claymation/3D-toy style of the bilingual SecuBox poster: big 3D clay title "SecuBox"
with a padlock-shield in the O, yellow brush banner "Bêta 3 : dans votre langue." and blue banner "Beta 3: in your
language.". Three clay SecuBox boxes linked by glowing tubes, a ring of six clay speech bubbles (Bonjour, Hello,
Hallo, Hola, Ciao, Hello) and a little clay glass jar trapping a tiny robot. Six rounded stone tiles, each bilingual
(French bold, English below): "Six langues / Six languages", "Sas des robots / Bot trap", "Labo d'analyse /
Analysis lab", "DMZ protégée / Protected DMZ", "WAF plus clair / Clearer WAF", "Courbes complètes / Full graphs".
Footer buttons: "GitHub", "Documentation", "Discussions".
```

## Variante courte (si le générateur tronque)

Garder : fond nuit + grille, trois box en maillage, cube, anneau des six bulles de langue, bocal du sas, titre
« SecuBox 3.0 — Bêta 3 », barre aux cinq sixièmes, slogan. Quatre cartouches : « Six langues », « Sas des robots »,
« DMZ protégée », « WAF plus clair ».
