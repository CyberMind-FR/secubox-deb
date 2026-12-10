<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SBX DeviceLab — conception (#4637)

Statut : proposée le 2026-12-10, à valider par le propriétaire. Maquette approuvée :
https://claude.ai/artifact/WwM4s2F2GZdWR3pLzg4MqV

## Intention

Le banc (`secubox-sas-banc`, #4574) montre ce que fait un robot capté : commandes, fichiers déposés, C2. DeviceLab
montre **ce que l'attaque fait à sa victime** : un appareil réaliste et jetable subit la session rejouée, et le
rapport se construit **en direct**, avec la matrice ATT&CK qui s'allume au fil des preuves.

Objectif par défaut (choisi faute d'arbitrage contraire) : prolonger le banc, en faisant subir aux robots et
sessions captés par gk2 une victime réaliste. Tester ses propres appareils derrière SecuBox viendra ensuite, avec le
même outil.

## Objectifs

- **Generate** : créer une victime jetable à partir d'un modèle (firmware réel ou services imités).
- **Attack** : rejouer contre elle une session telnet captée, ou un échantillon, par le mécanisme de rejeu existant.
- **Observe** : processus, fichiers (avant/après), persistance, réseau, C2, vus de l'intérieur de la victime.
- **Compare** : la même attaque sur plusieurs modèles ou versions de firmware, sous forme de matrice d'effets.
- **Replay** : rejouer à l'identique, avec le script C2 enregistré servi par le pseudo-C2 local (#4634).

## Non-objectifs

- Windows, PC x86 complet : émulation trop lente sur gk6 (ARM64).
- Une « vraie » Freebox ou Android TV : leur firmware est fermé, on n'imite que leurs services visibles.
- Attaquer un appareil réel du réseau.

## Anti-objectifs (échec même si ça marche)

- Un seul octet d'attaque qui sort du lab, sauf le flux C2 relayé par Tor (#4634).
- Une adresse d'attaquant affichée en clair dans la page ou le rapport.
- Un rapport qui affirme un effet non prouvé par une trace.
- Saturer gk6 : 8 Go, dont 5 déjà occupés.

## Contraintes

gk6 : MOCHAbin ARM64, 4 cœurs, 8 Go, KVM présent, 851 Go libres sur `/data`. Règles AGENTS.md : LXC uniquement
(jamais Docker), nftables en `DEFAULT DROP`, AppArmor enforce, utilisateur dédié, socket Unix, audit, double tampon
de la configuration. Un nouveau module démarre en observation.

## Approches considérées

1. **Firmwares réels en LXC + qemu-user (retenue, socle principal).** Le système de fichiers d'un firmware IoT est
   extrait et monté en clone LXC jetable ; les binaires ARM ou MIPS tournent sous qemu-user, comme le banc
   aujourd'hui. Léger (plusieurs victimes à la fois) et fidèle côté logiciel. En revanche, le noyau et le matériel
   de l'appareil ne sont pas reproduits.
2. **VM KVM arm64 (retenue, en complément, 1 à 2 au plus).** Pour une victime à noyau réel : NAS, Linux complet.
   Fidèle, mais coûteuse en mémoire.
3. **Services imités (retenue pour les box FAI et Android TV).** Le seul choix possible face à un firmware fermé.
   Peu fidèle : on observe l'intrusion, pas l'effet interne.
4. **QEMU système complet pour tout (écartée).** Trop lent sur ARM pour les architectures étrangères, trop de mémoire.

## Conception

### Module

Nouveau paquet `secubox-devicelab`, sur gk6, à côté de `secubox-sas-banc`. Il réutilise le banc plutôt que de le
dupliquer : puits, pseudo-C2, rejeu de session, traces hôte et qemu (#4631), extraits de fichiers. Arborescence
habituelle : `api/` (FastAPI sur `/run/secubox/devicelab.sock`), `www/devicelab/`, `debian/`, `sbin/` pour le ctl
root.

### Modèles de victimes

Un modèle = un TOML dans `/etc/secubox/devicelab/modeles.d/` : nom, emoji, type (camera, routeur, nas, box, tv),
socle (`lxc-firmware` | `kvm` | `imite`), architecture, services à exposer, image (rootfs extrait, chiffré au
repos comme les échantillons), versions disponibles. Les images sont stockées sous `/data/devicelab/images/`.
L'extraction d'un firmware (binwalk ou équivalent) se fait hors ligne, par un geste admin audité.

### Cycle d'un passage

1. **Generate** : clone LXC éphémère, ou VM, depuis le modèle, sur un pont isolé dédié avec le puits comme seule
   route. Instantané « avant » de l'arborescence.
2. **Attack** : session rejouée par le moteur du banc, vers les services de la victime.
3. **Observe** : trace hôte (strace sur le conteneur, déjà acquise par #4631) et qemu, pcap, diff de couche haute.
   Un redémarrage simulé à T+fin prouve (ou non) la persistance.
4. **Report** : chaque événement est classé (niveau L0 à L4, technique ATT&CK, phase) puis poussé en direct à la
   page par SSE ; à la fin, le rapport est figé (JSON, PDF, zip AES « infected ») comme celui du banc.
5. **Destroy** : victime détruite, toujours, y compris en cas d'échec.

### Niveaux d'alerte

| Niveau | Emoji | Sens |
|---|---|---|
| L4 critique | 🟥 | persistance prouvée, C2 actif, ordre d'attaque reçu |
| L3 élevée | 🟧 | exécution d'une charge, identifiants par défaut acceptés |
| L2 moyenne | 🟨 | fichiers cachés, effacement, tentative latérale |
| L1 info | 🟦 | découverte, téléchargement |
| L0 contenu | 🟩 | attaque déclenchée mais captée par le puits (0 octet sorti) |

### Page (maquette approuvée)

Rapport en direct :
- chronomètre et bandeau d'état ;
- compteurs par niveau et matrice ATT&CK qui s'allume ;
- phases de l'attaque ;
- alertes détaillées, chacune avec sa preuve ;
- échanges C2 orientés (⬆️ / ⬇️) ;
- frise de ce qui se passe dans la victime ;
- fiche de la famille de malware ;
- parc des victimes, chacune avec son emoji de type ;
- comparaison entre firmwares.

Des boutons permettent de mettre en pause et de rejouer. La page suit la charte Aurora, et le maître la sert par le
pilotage (admin.gk6).

### Sécurité

- Le pont des victimes est en `DEFAULT DROP` ; toute sortie va au puits.
- Seul le flux C2, quand il est activé, sort par Tor (#4634).
- Victimes non privilégiées, seccomp du banc, durée et mémoire bornées (cgroup).
- 3 victimes LXC au plus en parallèle, 1 VM au plus.
- Toute création, attaque et destruction est écrite dans audit.log.
- Les adresses sont masquées dans la page.

## Livraison par étapes

1. **Lot 1** : modèle `lxc-firmware`, une caméra ARM ; cycle Generate → Attack → Observe → Destroy ; rapport figé ;
   page en relecture (sans direct).
2. **Lot 2** : direct par SSE, matrice ATT&CK, niveaux, frise, panneau C2.
3. **Lot 3** : Compare (matrice d'effets entre versions) et Replay à l'identique.
4. **Lot 4** : socle `kvm` (NAS arm64) et socle `imite` (box FAI, Android TV).

Chaque lot est validé sur gk6 avec une vraie session captée avant de passer au suivant.

## Laissé au constructeur

- L'outil d'extraction des firmwares.
- Le format interne des événements, tant qu'il porte : niveau, technique, phase, preuve, horodatage.
- Le choix entre SSE et sondage court pour le direct.
- La forme du redémarrage simulé.
- La source des premières images de firmware : publiques et légales, licence à vérifier, à choisir au lot 1.
