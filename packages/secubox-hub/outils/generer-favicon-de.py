#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Génère le favicon du dé de l'admin (#4561) depuis les images Plymouth.

Source : packages/secubox-plymouth/theme/secubox-dice/de-00.png … de-89.png (260x260 RGBA).
Sorties (commitées, pas de génération au build), dans packages/secubox-hub/www/shared/ :
  favicon-de-bande.png  16 images 32x32 côte à côte (512x32), lue par favicon-de.js
  favicon-de.gif        GIF animé 32x32 de secours (Firefox l'anime)
  favicon-de.png        favicon fixe 32x32 (première image)
Usage : python3 packages/secubox-hub/outils/generer-favicon-de.py
"""
from pathlib import Path
from PIL import Image

RACINE = Path(__file__).resolve().parents[3]
SRC = RACINE / "packages/secubox-plymouth/theme/secubox-dice"
DST = RACINE / "packages/secubox-hub/www/shared"
N_SRC, N, T = 90, 16, 32


def image(i: int) -> Image.Image:
    im = Image.open(SRC / f"de-{i:02d}.png").convert("RGBA")
    # Rogner au contenu pour que le dé remplisse la vignette, carré centré.
    box = im.getchannel("A").point(lambda a: 255 if a > 8 else 0).getbbox()
    return im, box


def main() -> None:
    brut = [image(i) for i in range(N_SRC)]
    # Boîte commune à toutes les images : le dé ne « saute » pas d'une image à l'autre.
    x0 = min(b[1][0] for b in brut); y0 = min(b[1][1] for b in brut)
    x1 = max(b[1][2] for b in brut); y1 = max(b[1][3] for b in brut)
    cote = max(x1 - x0, y1 - y0)
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    carre = (round(cx - cote / 2), round(cy - cote / 2), round(cx + cote / 2), round(cy + cote / 2))
    idx = [round(k * N_SRC / N) % N_SRC for k in range(N)]
    vignettes = []
    for i in idx:
        v = brut[i][0].crop(carre).resize((T, T), Image.LANCZOS)  # RGBA : prémultiplié, pas de liseré
        # Bord propre : alpha franc (la GIF n'a qu'un bit, le PNG gagne en poids).
        a = v.getchannel("A").point(lambda p: 0 if p < 96 else 255)
        v.putalpha(a)
        vignettes.append(v)

    bande = Image.new("RGBA", (T * N, T), (0, 0, 0, 0))
    for k, v in enumerate(vignettes):
        bande.paste(v, (k * T, 0))
    bande.quantize(colors=64, method=Image.FASTOCTREE).save(DST / "favicon-de-bande.png", optimize=True)

    vignettes[0].save(DST / "favicon-de.png", optimize=True)

    pal = []
    for v in vignettes:
        p = v.convert("RGB").quantize(colors=63, method=Image.MEDIANCUT)
        m = v.getchannel("A").point(lambda a: 255 if a == 0 else 0)
        p.paste(63, mask=m)  # index 63 = transparent
        pal.append(p)
    pal[0].save(DST / "favicon-de.gif", save_all=True, append_images=pal[1:], duration=83, loop=0,
                transparency=63, disposal=2, optimize=False)
    for f in ("favicon-de-bande.png", "favicon-de.gif", "favicon-de.png"):
        print(f, (DST / f).stat().st_size)


if __name__ == "__main__":
    main()
