<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-sensor — webview légère de la sonde en coupure

Module du POC « SecuBox Sensor » (#4604) sur ESPRESSObin (gk5, Debian trixie arm64, 1 Go). La box est une sonde
passive en coupure : `br-lan` = `wan` + `veth-a` (IP d'administration par DHCP), `br-tap` = `lan0` + `veth-b` ; la paire
veth force le passage du trafic par le processeur, nDPId (secubox-ndpid-engine) capture sur `veth-a`.

La box n'a ni nginx, ni hub, ni agrégateur : sa page est servie **par le maître** (gk2) sous
`https://admin.<box>.secubox.in/sensor/`, et ses appels `/api/v1/sensor/…` sont relayés par le pilotage jusqu'à la
socket de ce module.

## Fonctions

- **Pont et ports** : `wan`, `lan0`, `veth-a`, `veth-b`, `br-lan`, `br-tap` — porteuse, vitesse, appartenance au pont,
  débits entrant/sortant, paquets, pertes ; mini-séries de 3 min (échantillon toutes les 3 s) ; mode du pont
  (`coupure` / `partiel` / `absent`).
- **Système et liens** : adresse d'administration (br-lan, IPv4 et IPv6 globale), passerelle, durée de marche, charge
  (et sa mini-série), mémoire, température, état du moteur nDPId.
- **Maillage** : pairs `wg-mesh` et âge de leur dernière poignée de main ; « lien au maître » vivant si un pair a
  répondu depuis moins de 3 min.
- **Applications** : flux classés par nDPI (application, catégorie), octets, flux actifs et clos, mini-série par
  application ; parts par catégorie.
- **Appareils** : MAC apprises par `br-tap` (port `lan0` = côté appareils, `veth-b` = amont), IPv4 (voisins ARP),
  fabricant (fichier local `ieee-data` s'il est installé), trafic et applications par appareil.

## API

Socket `/run/secubox/sensor.sock` (uvicorn, compte `secubox-sensor`, groupe `secubox`, socket 0660). Lecture seule.

| Route | Garde | Contenu |
|---|---|---|
| `GET /api/v1/sensor/health` | aucune | `{"status":"ok","module":"sensor","version"}` |
| `GET /api/v1/sensor/status` | `require_lecture` | version, dernier échantillon, distributeur relié |
| `GET /api/v1/sensor/etat` | `require_lecture` | pont, interfaces (compteurs, débit, historique `[rx_bps, tx_bps, pertes/s]`), gestion, système, moteur DPI, maillage, lien au maître |
| `GET /api/v1/sensor/flux?n=12` | `require_lecture` | top `n` (1-50) applications, catégories, adresses locales ; compteurs du distributeur |
| `GET /api/v1/sensor/appareils` | `require_lecture` | MAC de `br-tap`, côté, IPv4, fabricant, octets, applications ; adresses locales sans MAC |

`require_lecture` accepte le porteur délégué du pilotage (jeton EdDSA frappé par `sbx-pilotage-relais`, cible
`sensor`) : l'identité du module vient du chemin d'installation `/usr/lib/secubox/sensor/`.

## Sources (aucune commande, aucun privilège)

| Mesure | Source |
|---|---|
| interfaces | `/sys/class/net/<if>/{operstate,carrier,speed,master,brif,statistics/*}` |
| appareils | `/sys/class/net/br-tap/brforward` (lisible par tous), `/proc/net/arp` |
| adresses | `/proc/net/fib_trie`, `/proc/net/route`, `/proc/net/if_inet6` |
| système | `/proc/{uptime,loadavg,meminfo,stat}`, `/sys/class/thermal/thermal_zone0/temp` |
| maillage | `/run/secubox/p2p/wg-mesh-handshakes.json` (déposé par le minuteur root de secubox-p2p ; clés publiques) |
| flux | `/run/secubox/ndpi/distributor.sock` (nDPIsrvd ; trames « 5 chiffres + JSON ») |

Les événements de **paquet** (qui portent le paquet en base64) sont écartés avant toute analyse JSON ; d'un flux ne sont
gardés que l'application, la catégorie, l'adresse locale et les octets. Ni nom d'hôte, ni contenu.

Bornes mémoire : 4096 flux actifs (le plus ancien est clos d'office), 256 applications et 512 adresses locales en cumul
(surplus replié dans « Autres »), 60 points par série d'interface, 40 par application. Service : `MemoryMax=96M`,
`CPUQuota=20%`, `Nice=10`.

## Configuration

Aucune : les noms d'interface sont ceux de la sonde gk5 (`api/mesures.py`, `INTERFACES`). Une interface absente est
affichée « absente ».

## Dépendances

`secubox-core` (gardes), `python3-fastapi`, `python3-uvicorn`. Recommande `secubox-ndpid-engine` (flux), suggère
`ieee-data` (fabricants). Le postinst ajoute `secubox-sensor` aux groupes `secubox-ndpi` / `secubox-toolbox` s'ils
existent (groupe lecteur du distributeur) : installer `secubox-ndpid-engine` **après** ce paquet demande un
`dpkg-reconfigure secubox-sensor` (ou une réinstallation) pour que le compte rejoigne le groupe.

## Installation et accès

    apt install secubox-sensor          # sur la sonde

Sur le maître, rien à faire à la main : l'inventaire de la box déclare le paquet, `secubox-pilotage-vhost` extrait les
pages `www/` de la version publiée dans le dépôt apt du maître et régénère le vhost `admin.<box>.secubox.in`. La page
est alors `https://admin.<box>.secubox.in/sensor/`, aussi listée dans `/pilotage-connexion/modules.html`.

Démonstration (sans API) : `/sensor/?demo=1`.

## Tests

    PYTHONPATH=../../common python3 -m pytest -q tests
