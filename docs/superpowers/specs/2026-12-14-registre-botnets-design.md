<!-- SPDX-License-Identifier: LicenseRef-CMSD-1.0 -->
<!-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr> -->

# Registre des botnets : états prouvés, corrélation, campagnes (#4713)

Suite de #4666. Arbitré avec le propriétaire le 2026-12-14.

## Pourquoi

Le banc gk6 a tenu le 14/12 son premier échange réel avec un C2 Mirai vivant (`ordercatgo`, battements toutes les 7,2 s),
pendant que l'ancien C2 commun (`:25565`) est mort et que Mozi n'a plus de maître. Aujourd'hui chaque attaque capturée
repart au banc, morte ou vive. On veut :

- **savoir ce qu'on reçoit** : botnet mort, vivant, ou vivant et attaquant, chaque état **prouvé** ;
- **dépenser le banc sur le vivant** : un botnet mort, une fois analysé, garde sa signature et n'a plus que le leurre
  telnet ; un vivant est surveillé, et peut recevoir un pensionnaire ;
- **confirmer l'analyse** : un ordre capté sur le banc, suivi d'une attaque reçue chez nous, prouve que la lecture est bonne ;
- **associer les acteurs** : un botnet réunit les acteurs (sources, C2, droppers) d'une même **campagne**.

## Buts / non-buts / anti-buts

- Buts : registre sur gk6 (preuves du banc, fait foi pour l'état) **et** sur gk2/gk1 (détection propre, corrélation) ;
  trois états prouvés ; écart des morts de la file du banc ; interrupteur manuel (état forcé, surveillance on/off,
  pensionnaire permis/interdit) ; corrélation (1) telnet et (2) attaque dirigée ; vue dans les rapports et sur sas-banc.
- Non-buts : déchiffrer le protocole des C2 ; un SIEM ; toute action vers un C2 autre que l'observation existante.
- Anti-buts : un état affirmé sans preuve ; un botnet vivant écarté du banc par erreur (l'écart démarre **en
  observation**) ; toute sortie hors Tor ; détonation ailleurs que sur gk6.

## États

| État | Condition (calculée après chaque passage) | Preuves gardées |
|---|---|---|
| `inconnu` | aucun C2 essayé encore | — |
| `mort` | tous ses C2 muets par Tor depuis **7 jours** (≥ 2 essais à ≥ 24 h d'écart) | dates, ports, verdicts, passages, échantillons, dernière réponse vue |
| `vivant` | au moins une poignée de main captée (réponse du C2 dans un échange relayé) | échange (tailles, rythme), nom résolu, date |
| `attaquant` | un message du C2 **hors rythme** des battements (taille ou intervalle hors de la série) | ordre brut (base64), horodatage, cible si lisible |
| `orphelin` | pairs P2P actifs sans maître (Mozi) | contacts DHT, absence d'ordre signé |

Un état forcé à la main (`force`) prime et s'affiche comme tel, avec qui et quand (audit).

## Unité

Un botnet = une **signature** (commandes du dropper côté gk2, et/ou signature du trafic C2 côté banc). Ses C2 sont
rattachés par observation ; un échantillon qui révèle un nouveau C2 l'ajoute et peut ramener `mort` → `vivant`.
**Campagne** : le botnet rassemble ses acteurs — C2, droppers/URL de distribution, sources qui ont déposé ses
échantillons — exportés vers Actor Intelligence (`sbx-actord`, `internal/actor`) comme un groupe d'acteurs liés.

## Architecture

1. **gk6 (sas-banc)** : `sas_banc/botnets.py` tient `<ETAT>/botnets.json` (borné, écriture atomique). Mis à jour à la
   fin de chaque passage à partir du rapport (C2 contactés, verdicts, échanges). Détection « hors rythme » sur les
   segments `envoye` du relais. API lecture `GET /api/v1/sas-banc/botnets`, action `POST …/botnets/<id>/reglage`
   (`require_jwt`, audit).
2. **Transport** : un résumé par botnet (état, signatures, C2 masqués côté affichage, horodatages des ordres) part
   avec les rapports déjà remontés à gk2 — même chemin, aucun nouveau canal.
3. **gk2 (sas-analyse)** : registre local fusionnant l'état reçu de gk6 et ses propres observations. Usages :
   - `banc_auto` : une signature `mort` n'est plus mise en file (leurre telnet seul) — **en observation d'abord** :
     on journalise « aurait été écartée » sans écarter, bascule par réglage après validation sur gk6 ;
   - corrélation (1) : sessions telnet reçues par signature → compteur et dernière vue par botnet ;
   - corrélation (2) : pour chaque ordre `attaquant` à T, recherche de rafales WAF/nftables sur [T, T+5 min] ;
     notée avec un niveau de confiance (`temporelle` ; `forte` si la cible lue = notre adresse) ;
   - export campagne vers Actor Intelligence.
4. **gk1** : même registre local que gk2 pour **ses propres** attaques (leurre, WAF), alimenté par le résumé gk6 via le
   maillage ; jamais de banc sur gk1.
5. **Vue** : page sas-banc, panneau « Botnets » (Aurora, § 4 bis) ; colonne d'état dans les rapports et le PDF.

## Hors périmètre de ce lot

Pensionnaire de 6 h sur `ordercatgo` : outil existant, lancé à la demande du propriétaire (déjà noté dans WIP).

## Laissé au constructeur

Format exact de la signature C2, seuil « hors rythme » (proposé : taille hors des tailles vues ≥ 3 fois, ou intervalle
< 0,5× la médiane), bornes des fichiers, découpage en paquets/versions.
