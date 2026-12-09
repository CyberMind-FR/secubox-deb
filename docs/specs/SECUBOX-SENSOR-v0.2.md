<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox Sensor — conception v0.2 (#4604)

Design UI/UX, architecture logicielle et distribution des paquets. Document du propriétaire, 2026-12-09.

## 1. Vision du produit

SecuBox Sensor est un Network TAP logiciel installé sur un routeur compatible OpenWrt, notamment les GL.iNet Brume.
Il observe les communications accessibles sur les interfaces réseau, distingue les flux entrants et sortants et
transmet ses observations directement à GK1. Le paquet est autonome, évolutif, administrable à distance et découvrable
par SBX Smesh.

**Fonction majeure : SecuBox Package Factory.** L'interface Web SecuBox prépare et distribue automatiquement le paquet
GL.iNet adapté au matériel du client, avec une configuration préétablie et une source de mises à jour persistante.

## 2. Architecture générale

| Composant      | Rôle                                                |
| -------------- | --------------------------------------------------- |
| SecuBox Sensor | Capteur réseau installé sur le GL.iNet              |
| SBX Smesh      | Découverte et inventaire des équipements            |
| GK1            | Collecte et analyse des observations                |
| GK2            | Master de l'infrastructure                          |
| SecuBox Lab    | Préparation, génération et distribution des paquets |
| Dépôt SecuBox  | Source officielle des paquets et mises à jour       |
| Service Cloud  | Services facultatifs                                |

La découverte SBX Smesh ne rend pas le Mesh obligatoire pour le transport : le Sensor communique directement avec GK1
par défaut.

## 3. Référence graphique

Le deuxième mockup clair est la référence officielle : fond blanc et gris très clair, navigation latérale sobre,
cartes simples et lisibles, typographie moderne légèrement futuriste, pictogrammes Linux / OpenWrt / GL.iNet /
SecuBox, couleurs d'état discrètes (vert, bleu, orange), pages indépendantes accessibles par navigation et défilement
vertical, peu de JavaScript et faible consommation de ressources. La planche sombre et dense reste au plus un support
de présentation, jamais la référence de l'interface LuCI principale.

Fichiers : **référence** `secubox-sensor/reference-ui-claire.png` (tableau de bord clair, navigation latérale) ;
présentation seulement : `secubox-sensor/planche-presentation-v0.1.png`, `secubox-sensor/planche-sombre-tableau-de-bord.png`.

![Référence UI claire](secubox-sensor/reference-ui-claire.png)

## 4. Navigation WebUI (capteur)

1. Tableau de bord 2. Découverte SBX Smesh 3. Flux et Capture 4. Réseau et Équipements 5. Connexion GK1
6. Analyse et Cartographie 7. Services et Cloud 8. Configuration 9. Mises à jour 10. Maintenance

## 5. SecuBox Package Factory

Rubrique « Générateur de paquets pour équipements distants » de SecuBox Lab. Fonctions : détection ou sélection du
modèle GL.iNet ; architecture matérielle ; version OpenWrt et compatibilité ABI ; version de SecuBox Sensor ;
génération ou récupération du paquet compatible ; configuration initiale intégrée ; association avec GK1 ; source
officielle de mises à jour ; signature et publication ; historique des versions.

Le générateur ne doit jamais supposer que deux routeurs GL.iNet partagent le même firmware ou la même architecture.

## 6. Parcours d'installation

1. **Sélection du matériel** : GL.iNet, modèle (Brume…), version OpenWrt, compatibilité du paquet.
2. **Préparation** : paquet `secubox-sensor`, dépendances, configuration initiale, identité du capteur, cible GK1,
   source de mises à jour.
3. **Publication** dans le dépôt SecuBox : version, empreinte, signature.
4. **Installation** : lien de téléchargement, commande adaptée au firmware (bouton « copier »), procédure de copie ou
   d'installation depuis le routeur, procédure de vérification.
5. **Enregistrement** : le service démarre, charge sa configuration, s'identifie auprès de SBX Smesh, découvre GK1,
   teste la connexion directe, attend l'autorisation si nécessaire.
6. **Mises à jour** : source SecuBox conservée ; vérifier, télécharger les paquets signés, contrôler l'intégrité,
   installer une mise à jour autorisée, conserver la configuration, signaler l'état. Source configurable et
   indépendante du service Cloud facultatif.

## 7. Écran « Générateur GL.iNet » (SecuBox Lab)

| Zone          | Informations                     |
| ------------- | -------------------------------- |
| Matériel      | Fabricant, modèle, architecture  |
| Firmware      | Version OpenWrt, noyau, ABI      |
| Paquet        | Nom, version, dépendances        |
| Configuration | GK1, capture, découverte         |
| Dépôt         | URL, canal, signature            |
| Publication   | Version, empreinte, date         |
| Installation  | Lien, commande, instructions     |
| Maintenance   | Versions disponibles, historique |

Actions : détecter la compatibilité, préparer le paquet, générer la configuration, publier dans le dépôt, copier la
commande d'installation, vérifier les mises à jour.

## 8. Écrans du WebUI SecuBox Sensor

- **Tableau de bord** : état du capteur, connexion GK1, état SBX Smesh, capture active, débits entrants/sortants,
  équipements détectés, événements récents.
- **Découverte** : équipements découverts, SecuBox disponibles, GK1 et GK2, réseaux et interfaces, sélection et
  validation de la cible.
- **Flux et Capture** : interfaces surveillées, sens entrant/sortant, TCP/UDP, IPv4/IPv6, filtres, compteurs et
  volumes, charge CPU et mémoire.
- **Réseau et Équipements** : topologie, segments LAN/WAN, Wi-Fi, équipements découverts, historique de présence.
- **Connexion GK1** : adresse et port, certificats, état, tests, transmission des observations.
- **Services et Cloud** : services locaux, supervision distante, synchronisation, signatures, services Cloud facultatifs.
- **Configuration et Maintenance** : paramètres UCI, diagnostic, journaux, sauvegarde, redémarrage, mises à jour.

## 9. Architecture logicielle indicative

```
secubox-sensor/
├── Makefile
├── luci-app-secubox-sensor/   (luasrc/controller, luasrc/model, htdocs/view|css|resources, root/)
├── sensor/                    (capture/, discovery/, exporter/, gk1/, health/)
├── rpcd/
├── files/
├── tests/
└── README.md

secubox-package-factory/       (côté SecuBox Lab, composant distinct)
├── targets/glinet/
├── profiles/
├── builder/
├── repository/
├── signing/
├── manifests/
└── deployment/
```

La séparation permet de faire évoluer la fabrique sans alourdir le paquet installé sur le GL.iNet.

## 10. Sécurité et mises à jour

Paquets signés ; vérification de signature avant installation ; identité propre à chaque capteur ; authentification
mutuelle avec GK1 ; transport chiffré ; clés protégées ; configuration conservée lors des mises à jour ; historique des
versions ; retour arrière lorsque le firmware le permet ; aucun téléchargement ni lancement de paquet non vérifié.

## 11. Plan de réalisation

1. **Audit technique** : dépôt SecuBox-DEB, SecuBox Lab et système de paquets existant, composants OpenWrt
   réutilisables, GL.iNet Brume et son firmware.
2. **Package Factory** : cibles, compatibilité, construction ou récupération, signature et publication, commandes
   d'installation.
3. **Paquet Sensor** : service, configuration UCI, enregistrement, connexion GK1, découverte SBX Smesh.
4. **Interface LuCI** : tableau de bord, découverte, capture, réseau, connexion GK1, maintenance.
5. **Capture et intégration** : capture passive, directions, export des métadonnées, tests de charge et de
   non-perturbation.
6. **Cycle de vie** : dépôt de mises à jour, mise à jour distante, versions, diagnostic, documentation.

## 12. Résultat attendu

Depuis l'interface Web SecuBox, l'administrateur prépare un paquet SecuBox Sensor adapté à un GL.iNet, le publie,
récupère son lien et sa commande d'installation, puis installe le capteur avec une configuration déjà prête pour GK1.
Après installation, le GL.iNet connaît sa source officielle de mises à jour et évolue sans intervention manuelle
répétitive.

**Principe produit : SecuBox prépare, distribue et maintient. SecuBox Sensor observe. GK1 collecte et analyse.
SBX Smesh découvre.** La génération des paquets appartient à SecuBox Lab, pas au routeur GL.iNet.

## Points à arbitrer (relevés à l'enregistrement du document)

- `AGENTS.md` interdit `uci`/LuCI pour SecuBox-DEB ; ici la cible est un routeur OpenWrt, où UCI et LuCI sont natifs.
  Exception à inscrire explicitement, limitée au paquet capteur côté OpenWrt.
- Les maquettes montrent un GL.iNet Brume **GL-MV1000W** sous **OpenWrt 19.07.8** : SoC Marvell Armada 3720 (comme
  l'ESPRESSObin), aarch64_cortex-a53, opkg/`.ipk` + usign. À confirmer sur le routeur réel à l'audit.
- Format et signature côté OpenWrt (opkg `.ipk` + usign, ou `apk` selon la version du firmware GL.iNet) : à établir à
  l'audit, par modèle.
