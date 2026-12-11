<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# SBX C2 Catcher : adaptateurs du puits (#4661)

## Intention

Garder les robots vivants dans leur clone (banc sas, DeviceLab), leur offrir un C2 **local et inerte** compatible avec
leur protocole, et observer ce qu'ils demandent : « vivarium de botnets ». Ils communiquent, leur monde extérieur
n'existe plus. Constat de départ : iothunt (install.sh/agent.sh, 09-10/12) et Mozi (`i`/`Mozi.m`, 10-11/12).

## Approches

1. Paquet indépendant `secubox-c2-catcher` (FastAPI + systemd) : proposé, **écarté** par le propriétaire (11/12) :
   il faudrait aiguiller le trafic des clones vers un second service et doubler la confinement réseau.
2. **Adaptateurs dans le puits Go existant** (`secubox-sas-banc/internal/puits`, utilisé aussi par DeviceLab) : **retenu**.
   Le puits reçoit déjà tout ce qui sort d'un clone, ne relaie rien hors liste de session, est relu en sécurité.

## Invariants (non négociables)

- Aucune route nouvelle : pas de règle nft ajoutée, aucun appel à `composer`/relais depuis un adaptateur.
- Un adaptateur ne renvoie **jamais** une commande exécutable (iothunt : jamais `#TASK`).
- Tout ce qu'un adaptateur reçoit est borné (taille, nombre) et journalisé dans `flux.jsonl` du passage.
- Désactivable par passage ; actif par défaut sur le banc (il n'expose rien, il remplace un 404 par une réponse inerte).

## V1 — adaptateur HTTP iothunt

Reconnaissance : requête HTTP non autorisée par la session (aujourd'hui `hors_session` → 404) dont le chemin est
`/agent/checkin`, `/agent/poll`, `/agent/result` (requête `token`, `agent_id` hex). Réponses :
- `checkin` → 200 `OK 60` ; `poll` → 200 corps vide ; `result` (POST) → 200 vide, corps gardé (≤ 64 Kio) dans le passage.
- `install` / `agent.sh` → inchangé (catalogue si connu, sinon 404) : le puits ne sert pas de malware nouveau.
Journal : `verdict: "emule"`, `raison: "c2_iothunt_<verbe>"`, champs `agent_id`, `arch`, `ver`, `task`, `rc` extraits
et validés (hex, `[a-z0-9_]`, entiers bornés). Le jeton n'est jamais journalisé en clair (empreinte courte).

## V2 — Mozi : UDP observé et DHT décodée

- L'acceptant UDP perd aujourd'hui la destination (`dest = inconnu`) : la récupérer comme pour TFTP (marque).
- Décoder le KRPC/bencode DHT (ping, find_node, get_peers, announce_peer) de façon bornée et sûre ; journaliser
  type, node id, info_hash, destination. Aucune réponse en V2 (observation). Le réseau de pairs privé (réponses
  `find_node` ne désignant que des adresses du pont) est une étape suivante, après mesure.

## V3 — chronologie par agent

Agrégat dans `rapport.json` : par agent (agent_id iothunt, node id Mozi) : premier/dernier contact, période observée,
nombre d'appels par verbe, destinations. Affiché par la vue labo. Ensuite : signatures défensives (IDS/sbxwaf).

## Hors périmètre / à décider plus tard

Durée de vie « vivarium » au-delà des 240 s d'un passage ; répondre à la DHT ; envoyer des tâches de leurre.
