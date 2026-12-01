<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# sbxwaf anti-abus : volume par fenêtres glissantes, défi adaptatif, profils (#4082)

## Intention

Une proposition externe (« SBX AEGIS », tirée d'un module « DDoS Aegis » expérimental) suggère un nouveau moteur anti-bot
en C++ à côté de sbxwaf. La lecture du code existant montre que l'essentiel est déjà dans sbxwaf ; ce document retient
seulement ce qui manque et l'ajoute à sbxwaf. Aucun code tiers n'est repris.

## Ce qui existe déjà (ne pas refaire)

| Besoin AEGIS | Déjà dans sbxwaf / SecuBox |
|---|---|
| Point de contrôle HTTP | sbxwaf (Go) derrière HAProxy, devant nginx |
| Échelle de mitigation | `mesures.go` (#2274) : DELAY, CHALLENGE, TARPIT, DENY gradué ; décidé par actord |
| Défi | `defi_calcul.go` (#4021) : preuve de travail SHA-256, cookie `sbx_calcul` HMAC lié à une empreinte (UA + /24 ou /48 condensés), sur chemins coûteux **déclarés** par vhost |
| Campagnes distribuées | `rotation.go` (#3919) : campagnes à rotation, mémoire des navigateurs ; `campagneban.go` (#2238) ; familles et campagnes de gk2 (`rapports.py`) |
| Empreinte comportementale | `comportement.go` (#1290), `toolprint.go`, JA4 |
| Limite réseau | `secubox-waf-ratelimit.nft` : débit par adresse en paquets, et geste `limiter` d'ai-ban (#3723) |
| Télémétrie | journal des menaces, Radar, Menaces, Graphe |

## Ce qui manque

Aucun compteur de **volume de requêtes HTTP** dans le temps. Un aspirateur qui reste sous les seuils de nftables (paquets) et
hors des chemins déclarés n'est freiné que lorsqu'une règle ou actord le reconnaît. La campagne Gitea de novembre (28 808
requêtes, 3,1 fois la médiane quotidienne en un jour) a été bannie adresse par adresse, sans ralentissement préalable.

## Objectifs

1. **Compteurs de volume à fenêtres glissantes** (1 s, 10 s, 60 s) dans sbxwaf.
2. **Défi adaptatif** : le défi de #4021 s'enclenche aussi quand un vhost ou une route est en surcharge, pas seulement sur
   des chemins déclarés.
3. **Profils Maison / Pro / FAI** : préréglages de seuils, rien d'autre.

## Non-objectifs

- Aucun nouveau moteur, langage (C++) ni service ; aucun Redis : compteurs en mémoire de sbxwaf.
- Pas de protection volumétrique (saturation du lien) : elle relève de l'amont. Le dire dans la doc.
- Pas de nouvelle décision de ban : le ban reste à la pose existante (gradation, plafonds, épargnes).

## Anti-objectifs (échec même si « ça marche »)

- Ralentir ou défier le LAN, le maillage, une plage protégée, un robot vérifié ou l'auto-test de santé.
- Casser un client d'API (WebDAV Nextcloud, git en HTTP, CalDAV, apt) : un client qui ne lit pas de page n'est jamais défié,
  seulement ralenti, comme dans `mesures.go`.
- Garder une adresse en clair en mémoire ou sur disque : clés condensées et salées, comme `rotation_memoire.go`.
- Une mémoire non bornée : tout est borné, la saturation se déclare et épargne (doute au client).

## Conception

### 1. Compteurs (`volume.go`)

- Clés comptées, toutes condensées (64 bits salés) :
  `source` (IPv4, /64 IPv6) · `bloc` (/24, /48) · `empreinte+route` (UA condensé + vhost + premier segment de chemin) ·
  `vhost`.
- Structure : anneau de 60 cases d'une seconde par clé (sommes 1 s, 10 s, 60 s en O(1)) ; table bornée (défaut
  65 536 clés par famille), éviction de la plus ancienne ; saturation déclarée → aucune décision tant qu'elle dure.
- Comptées : requêtes publiques seulement (après le classement LAN / maillage / protégées / robots vérifiés, avant les
  règles).
- Coût : chemin chaud sans allocation, verrou par fragment (16 fragments).

### 2. Décision locale graduée

Seuils par famille de clé et par fenêtre (TOML, section `[volume]` de la configuration de sbxwaf). Dépassement :

| Niveau | Effet | Durée |
|---|---|---|
| 1 | DELAY (réutilise l'attente de `mesures.go`) | tant que la fenêtre dépasse |
| 2 | CHALLENGE pour un navigateur (défi #4021), DELAY pour un client d'API | laissez-passer habituel |
| 3 | signal versé à actord (`volume_excessif`) ; le ban éventuel reste sa décision | — |

Une source titulaire d'un laissez-passer `sbx_calcul` valide n'est pas défiée de nouveau ; elle reste ralentie au niveau 1
si elle dépasse encore. Mode `propose` (défaut au premier déploiement) : tout est journalisé, rien n'est appliqué.

### 3. Défi adaptatif

Quand le compteur `vhost` (ou `empreinte+route`) dépasse son seuil, la route concernée devient « défiée » pour les nouvelles
sources pendant 10 min (prolongées tant que la surcharge dure), exactement comme un chemin déclaré de #4021. Les
exemptions de #4021 s'appliquent telles quelles.

### 4. Profils

`profil = "maison" | "pro" | "fai"` dans la section `[volume]` : préréglage des seuils, chaque seuil restant modifiable.
Valeurs initiales proposées (à confirmer sur le relevé de gk2, cf. vérification) :

| Profil | source 10 s | bloc 60 s | empreinte+route 60 s | vhost 10 s |
|---|---|---|---|---|
| maison | 50 | 600 | 300 | 400 |
| pro | 100 | 1 200 | 600 | 1 000 |
| fai | 200 | 3 000 | 1 500 | 5 000 |

### 5. Télémétrie

Chaque passage de niveau est une ligne du journal des menaces (catégorie `volume`, sans adresse en clair dans les champs
publics) ; compteurs agrégés exposés à l'API WAF pour le Radar. Aucune ligne par requête.

## Garde-fous CSPN

Configuration TOML en double tampon (fichier fantôme → validation → échange atomique) ; chaque passage en mode appliqué
écrit dans `/var/log/secubox/audit.log` ; AppArmor et utilisateur de sbxwaf inchangés.

## Vérification

1. Tests Go : anneau (sommes exactes aux bords), éviction et saturation, exemptions (LAN, protégées, robots vérifiés,
   santé), client d'API jamais défié, mode `propose` sans effet.
2. Rejeu du journal des 14 derniers jours de gk2 en mode `propose` : compter les déclenchements par profil, confronter aux
   réponses 2xx légitimes (leçon des filtres Nuclei du 22/11) ; aucun seuil retenu qui aurait touché un vrai visiteur.
3. gk2 en `propose` 7 jours, puis passage en appliqué sur décision du propriétaire.

## Découpage

| Issue | Contenu |
|---|---|
| A | compteurs + journal en mode `propose` (§ 1, § 5) |
| B | décision graduée DELAY / CHALLENGE / signal actord (§ 2) |
| C | défi adaptatif des routes en surcharge (§ 3) |
| D | profils + configuration TOML + double tampon + audit (§ 4) |

## Laissé au constructeur

Noms Go exacts, taille des fragments, format des champs du journal (dans le style de `threatlog.go`), emplacement exact de
l'appel dans `main.go` (après le classement des sources, avant les règles).
