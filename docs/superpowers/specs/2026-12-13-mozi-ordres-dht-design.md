<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Collecteur d'ordres DHT Mozi — conception (go/no-go)

Écrit pour : le propriétaire, pour arbitrage avant construction.

## Intention

Aujourd'hui le Vivarium montre la **propagation** (le clone attaque d'autres victimes sur des
ports de service, exploit à l'appui) mais pas le **tasking** : les ordres réels de Mozi (DDoS,
mise à jour, bascules de rôle) voyagent dans la **config signée** distribuée par la DHT
BitTorrent, que nous n'extrayons pas encore. But : recevoir, décoder, tracer et **journaliser**
ces ordres, les rendre dans le flux d'alertes — **sans jamais les exécuter ni les relayer**.

## L'existant (sur quoi on bâtit)

- `internal/puits/c2_dht.go` (C2 Catcher V2, #4661) : décodeur KRPC/bencode **borné, observe
  seulement**, sans dépendance. Journalise `krpc`/`node_id`.
- `internal/puits/c2_dht_reponse.go` (Vivarium V4, #4663) : répondeur KRPC **quand ARMÉ**, dans
  une DHT **privée** du banc (le clone croit parler à ses pairs, le trafic ne sort pas).
- `sas_banc/agents.py` : agrège déjà les appels DHT par node id.

Ce qui manque : le **payload de config Mozi** porté par `announce_peer`/réponses (le KRPC n'est
que l'enveloppe), et sa **vérification de signature**.

## Comment Mozi porte ses ordres (rappel)

1. Pas de C2 central : config publiée dans la DHT, propagée de pair en pair.
2. **Config signée ECDSA** (clé publique du maître en dur dans l'échantillon) : un bot ignore
   toute config dont la signature ne vérifie pas.
3. Champs étiquetés : `[ss]` rôle, `[ssx]` bascules, `[atk]` **cible + type de DDoS**, URL de
   mise à jour/exécution, `[nd]` nouveaux nœuds, `[hp]` hash de config, `[cpu]`…

## Approches considérées

- **A — Décodeur de config greffé sur le décodeur KRPC existant (RETENUE).** On étend
  `c2_dht.go` : quand un message KRPC transporte un blob de config Mozi, on le décode (champs
  bornés), on **vérifie la signature ECDSA** avec la clé extraite de l'échantillon du passage,
  puis on journalise `ordre_dht`. Observe seulement ; aucune réponse nouvelle. Réutilise tout le
  durcissement déjà en place (tailles/profondeur bornées, entrée hostile).
- **B — Nœud DHT crawler séparé qui rejoint la vraie DHT publique.** Rejette : met du trafic
  botnet sortant permanent sur la box, hors d'un passage, difficile à contenir. Contraire à
  « sortie Tor = geste administrateur par passage ».
- **C — Dépendance externe (bibliothèque BitTorrent/DHT).** Rejette : entrée hostile, on garde
  un décodeur maison sans dépendance (règle déjà suivie en V2).

## Frontière de confinement (non négociable)

- **Observe et décode seulement.** Jamais d'exécution d'un ordre ; jamais de relais de la config
  vers d'autres pairs ; jamais de participation à une attaque. On **n'injecte pas** d'ordre.
- **gk6 uniquement** (marqueur `/etc/secubox/devicelab/banc`), comme la détonation.
- **Sortie Internet = Tor seulement**, et uniquement sous le geste administrateur « Relais C2 »
  déjà existant, par passage. Hors relais : la DHT reste **privée au banc** (V4), rien ne sort.
- **Une ligne d'audit par ordre décodé** (`ordre_dht`), adresses et cibles **masquées**.
- La **signature est vérifiée** avant de qualifier un blob d'« ordre du maître » : une config non
  signée/mal signée est journalisée comme `ordre_dht_non_signe` (bruit, pas un ordre authentique).

## Ce qui se construit

1. **Go, dans le puits :** décodeur de config Mozi + vérif ECDSA (clé publique extraite du passage).
   Émet des enregistrements `ordre_dht` bornés : `{type: atk|maj|role|bascule|noeuds, cible?,
   methode?, url?, signe: bool, t}`.
2. **Python `bandeau.py` :** nouveau type d'alerte `ordre_dht` dans `_alertes`, replié ×N comme le
   reste ; rendu page `📡 Ordre DHT — DDoS <cible> (méthode)` / `mise à jour <url>` (non exécuté).
   Clés i18n dans les 4 catalogues.
3. **Audit + capture du passage :** `ordre_dht` écrit dans le rapport du passage et dans
   `audit.log`.
4. **Tests :** décodeur Go (blob valide signé / non signé / tronqué / bornes), `_alertes`
   (nouveau type + repli), rendu page, complétude i18n.

## Hors périmètre (ces demandes suivront, une fois ceci validé)

- **Carte des appareils ↔ Vivarium :** faire détoner l'ordre reçu dans un clone d'appareil choisi
  sur la carte (conception séparée).
- **Récolte de firmwares** pour élargir les modèles d'émulation (gk6 n'a que `iot-telnet-busybox`
  et `camera-arm-openipc`).

## État de réalisation (v1, #4666, sas-banc 0.29.0)

FAIT : décodeur de config Mozi (Go, borné, sans dépendance) greffé sur le chemin UDP du puits ; journalisation
`ordre_dht`/`ordre_actif`/`ordre_signe` dans flux.jsonl ; type d'alerte `ordre_dht` dans le bandeau (atk/maj/config,
replié ×N, cibles et URL masquées) ; i18n ; tests Go + Python. Observe seulement.

RESTE (v2) : **vérification cryptographique** de la signature ECDSA contre la clé publique extraite de l'échantillon
par l'analyse (câblage analyse → passage → puits). En v1 la signature est seulement DÉTECTÉE (bloc ASN.1), d'où le
libellé « signature non vérifiée » quand `ordre_signe` est absent, et l'absence de tri signé/non-signé strict.

## Décision demandée

Go/no-go sur l'approche A avec la frontière de confinement ci-dessus.
