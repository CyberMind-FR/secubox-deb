<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# DeviceLab (« device map ») ↔ Vivarium + récolte de firmwares — conception (go/no-go)

Écrit pour : le propriétaire, pour arbitrage avant construction.

## Intention

Deux demandes couplées :
1. **Lier l'émulation d'appareils du DeviceLab au Vivarium.** Aujourd'hui le pont Vivarium→DeviceLab
   (lot B) détone TOUJOURS dans le modèle par défaut `iot-telnet-busybox`. On veut, depuis le
   Vivarium, **choisir/voir le modèle d'appareil** où l'échantillon détone, et depuis la page
   DeviceLab (« device map ») **voir les émulations disponibles** et à quel passage Vivarium chacune
   est liée.
2. **Récolter plus de firmwares** pour l'émulation : gk6 n'a que `iot-telnet-busybox` (synthétique)
   et `camera-arm-openipc`. Plus de modèles = plus d'échantillons réellement rejouables.

## L'existant

- Modèles : `/etc/secubox/devicelab/modeles.d/*.toml` (nom, emoji, type, arch, services, image
  rootfs sous `/data/devicelab/images/`, mémoire, durée, priorité). Chargés par `devicelab/modeles.py`.
- API DeviceLab : `GET /modeles` (require_lecture) ; `POST /passer {modele, session}` (require_jwt,
  X-SBX-Geste). Rootfs construit HORS LIGNE : `secubox-devicelab-victime <nom> <ver> <deb|rootfs>`.
- Pont : `secubox-sas-banc-pont-devicelab` écrit la demande `{acteur:"vivarium", modele, session}` ;
  `modele` = défaut `iot-telnet-busybox` (choix non exposé).
- Page DeviceLab : `www/devicelab/index.html` (la « device map »).

## Partie 1 — DeviceLab ↔ Vivarium

### Approches
- **A — Choix du modèle au moment d'armer, proposé par correspondance (RETENUE).** Quand on arme
  un pensionnaire, le Vivarium PROPOSE le modèle le mieux adapté à l'échantillon (arch du rapport,
  port de service vu : 23→routeur telnet, 80/554→caméra…) et laisse le choisir parmi `GET /modeles`.
  Le pont écrit ce `modele`. La « device map » affiche chaque modèle en carte (emoji, type, arch,
  services, versions) avec le passage Vivarium lié (le pensionnaire armé qui l'utilise).
- **B — Modèle déduit automatiquement, sans choix.** Rejeté : l'opérateur doit pouvoir forcer un
  modèle (un échantillon multi-arch, une caméra vue comme routeur…).
- **C — Un modèle par appareil réel du LAN.** Rejeté : hors sujet (le DeviceLab émule des
  familles d'appareils cibles, pas le parc).

### Ce qui se construit (partie 1)
- **sas-banc (Vivarium) :** à l'armement, `permanence.armer` accepte un `modele` optionnel ; sans
  lui, correspondance par arch+service (fonction pure, testée). La page `/sas-banc/` : sélecteur de
  modèle dans le geste « Armer » (liste depuis `GET /modeles` du DeviceLab, via l'agrégateur),
  modèle proposé pré-sélectionné.
- **Pont :** `modele` vient de la permanence au lieu du défaut en dur (défaut gardé en repli).
- **DeviceLab (« device map ») :** `www/devicelab/index.html` — une carte compacte par modèle
  (idiome `.bv` : emoji, type, arch, services, versions, mémoire/durée) ; badge « ⬆ lié au
  pensionnaire Vivarium » quand un passage armé le vise. Lecture seule, aucune action nouvelle.
- Tests : correspondance modèle, armement avec/sans modèle, rendu cartes + liaison, i18n.

## Partie 2 — Récolte de firmwares

### Frontière (le téléchargement est sortant, sensible)
- Les rootfs se construisent **hors ligne**, par `secubox-devicelab-victime`, **sur gk6** (banc),
  jamais sur gk2. Rien de sortant n'est ajouté au produit déployé.
- Sources **légitimes et versionnées** : images **OpenWrt** officielles (par cible/arch), rootfs
  **OpenIPC**, firmwares constructeur publics — **pas** de binaire malveillant. Chaque image est
  rangée sous `/data/devicelab/images/<modele>/<version>/rootfs`, avec un modèle TOML décrivant
  arch/services, et son **SHA-256 enregistré**.
- But : couvrir les familles que les captures visent réellement (routeurs GPON/Dasan, Huawei HG532,
  Realtek, D-Link, caméras) → l'échantillon capté détone dans le bon appareil.

### Approches
- **A — Outil d'aide à la récolte + 2-3 modèles neufs d'abord (RETENUE).** Un petit outil liste
  les cibles manquantes (d'après les exploits vus dans les captures), aide à construire le rootfs
  depuis une source fournie par l'opérateur, pose le TOML et le SHA-256. On ajoute d'abord 2-3
  modèles ARM/MIPS correspondant aux exploits les plus vus (ex. GPON, Huawei), validés par un
  passage réel sur gk6.
- **B — Récolte automatique de masse depuis Internet.** Rejeté : sortant massif, qualité/licence
  incertaines, risque de récupérer un binaire piégé non maîtrisé.

### Ce qui se construit (partie 2)
- Un modèle **MIPS/MIPSel** manquant (beaucoup d'IoT visés sont MIPS ; gk6 n'a que de l'ARM) via
  OpenWrt `malta`/`ramips`, pour prouver le rejeu MIPS sous qemu-user.
- 1-2 modèles ARM constructeur selon les exploits dominants des captures.
- Chaque ajout : TOML + rootfs + SHA-256 + un passage de validation sur gk6.
- (Pas d'automatisation de masse ; chaque source reste fournie/validée par l'opérateur.)

## Hors périmètre
- Vérification ECDSA des ordres DHT (v2 du collecteur, specs 2026-12-13-mozi-ordres-dht).

## Décision demandée

Go/no-go. Et : **une partie à la fois** (1 d'abord : le lien UI, qui ne télécharge rien), ou les
deux ? La partie 2 met du téléchargement de firmware sortant sur gk6 — à confirmer explicitement.
