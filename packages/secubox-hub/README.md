<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🏠 SecuBox Hub

Central dashboard and control center

**Category:** Dashboard

## Screenshot

![SecuBox Hub](../../docs/screenshots/vm/hub.png)

## Features

- System overview
- Service monitoring
- Quick actions
- Metrics
- Pages d'erreur nginx (mire commune, #3885) : 404, 421, 500, 502, 503, 504 dans
  `/etc/secubox/errorpages/` ; voir `errorpages/README.md`

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-hub
```

## Configuration

Configuration file: `/etc/secubox/hub.toml`

### Thème de la webui (#4743)

`/etc/secubox/webui.toml` (fichier propre au réglage, réécrit en entier) :

```toml
[webui]
theme_defaut = "aurora"   # ou "borealis" ; absent ou inconnu = aurora
```

- Le choix d'un navigateur (sélecteur du pied de la barre latérale, `localStorage.sbx_theme`) prime toujours ; le défaut de la box ne
  s'applique qu'à qui n'a rien choisi (mis en cache dans `sbx_theme_box`, premier passage possible en sombre puis bascule).
- Poser le défaut : `secubox-theme-defaut borealis` (sans argument : affiche le thème courant) ou
  `POST /api/v1/hub/theme_defaut {"theme": "borealis"}` (administrateur). Écriture tampon → validation → swap atomique,
  ancienne version en `webui.toml.prev`, ligne `webui_theme_defaut` dans `/var/log/secubox/audit.log`.

## API Endpoints

- `GET /api/v1/hub/status` - Module status
- `GET /api/v1/hub/health` - Health check
- `GET /api/v1/hub/public/theme` - Thème par défaut de la box, sans session (`{"theme_defaut": "aurora", "themes": [...]}`)
- `POST /api/v1/hub/theme_defaut` - Pose le thème par défaut (`require_jwt`, audité)

## Graphiques vivants : `/shared/pouls.js` (#3945)

Composant partagé, sans bibliothèque, pour les cartes du monde, compteurs et barres : une mesure est **fixe au présent** (elle bat) ;
elle **recule** sur ses dernières mesures réelles (date écrite, orange), rebondit et revient (« maintenant », vert). Rien n'est
inventé : entre deux relevés réels, les valeurs affichées PENDANT le mouvement sont interpolées (ni mesurées ni gardées) et la date écrite est celle du relevé le plus proche ; tout arrêt tombe sur un relevé réel, `null` reste « non mesuré ».
Sous deux mesures, en mouvement réduit, au bouton « ⏸ fixe », hors écran ou onglet caché : rien ne bouge et aucun minuteur ne tourne.
Au survol, arrêt sur un relevé réel (8 s au plus, puis présent) ; au focus clavier, retour au présent. Une seule mesure recule à la fois par page.

Coût : recul à 15 images/s sans halo ; au repos 5,5 images/s, seule l'opacité d'un calque de six halos change, deux mesures battent au plus.
Trop lent (retard moyen > 25 ms sur 24 images, ou 3 des 10 dernières > 50 ms, ou 3 tâches longues en 10 s) : « ⏸ fixe (auto) » pour la
session (`sessionStorage`, le choix retenu n'est pas touché), un appui ranime. Fixe d'office : 2 cœurs ou moins, 2 Go ou moins, `?kiosk=1`.
`SbxPouls.vivant()` et l'événement `sbx-pouls` de la fenêtre disent l'état.

Une page le charge par `createElement('script')` (`/shared/pouls.js`) ; absent, la page reste fixe. Une page publique sous CSP
stricte en porte une copie identique (secubox-live, test). Aucun HTML ni `<style>` injecté (CSSOM seul), couleurs réglables par
`--sbxp-passe`, `--sbxp-direct`, `--sbxp-baisse`.

| Appel | Rôle |
|---|---|
| `SbxPouls.carte(svg, o)` | couche posée sur la carte de la page : `instantanes` `[{t ou genere_le (s), pays:[{code,n}] ou null}]` (13 au plus), `centres` `{CC:[lat,lon]}` (grille 120 × 60) ou fonction code → `[x,y]`, `coul`, `echelle` (unité des rayons), `liste` / `ecarts` `{CC: élément}`, `fond` (points de la page, estompés au passé), `coeur:false` (pas de cœur blanc au présent), `sujet` |
| `SbxPouls.compteur(el, o)` | le chiffre recule : `valeurs`, `libelles` (dates), `format`, `barres` (mini-série de la page) ou `svg` (mini-série à dessiner), `total:true` quand le chiffre n'est pas un point de la série (seule la date porte alors la valeur) |
| `SbxPouls.barres(svg, o)` | `valeurs`, `libelles`, `barres` (celles de la page, sinon dessinées avec trace fantôme) |
| `SbxPouls.orchestre(liste)` | ordre de passage ; rend `{rejoue()}` (sans appel : ordre de création) |
| `SbxPouls.bouton(hôte, classe)` | « 💓 vivant / ⏸ fixe », retenu par le navigateur (`localStorage`, clé `sbx-pouls`) |
| `SbxPouls.memoire(clé, instantané, pas)` | relevés successifs gardés par l'onglet (`sessionStorage`, 12, 3 h) quand le serveur n'a pas d'historique |

Options communes : `cle` (même clé = même mesure : un nouvel appel, ou `mesure.maj(o)`, met à jour sans relancer l'animation, même si
la page a refait ses éléments ; `mesure.fin()` la retire), `zone` (survol et visibilité), `quand` (hôte de la date), `maintenant` (texte
du présent, ex. « au relevé » quand le relevé est ancien).

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).
