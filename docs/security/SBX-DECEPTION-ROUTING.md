<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SAD — routage vers les décors, phase B (#4096)

Suite de `SBX-ADAPTIVE-DECEPTION-SPEC.md`. Ce document décrit le POC livré et ses mesures, sans les enjoliver.

## Ce que fait le POC

Une adresse détournée par le geste `leurre` (`wafctl leurre <ip> <durée>`, `leurresip.go`) recevait le théâtre
générique, quel que soit l'hôte demandé. Désormais, si l'hôte a un **décor** déclaré, elle reçoit une imitation statique
du service visé, sous le même nom d'hôte, le même certificat et le même chemin réseau :

```
visiteur ──► HAProxy (TLS) ──► sbxwaf ──┬─ adresse non détournée ───────────────► vrai service (inchangé)
                                        └─ adresse détournée ─┬─ hôte avec décor ─► décor (faux Nextcloud, faux Gitea)
                                                              └─ hôte sans décor ─► théâtre (comme avant)
```

Déclaration : `/etc/secubox/waf/decors.json`, par exemple `{"hotes": {"cloud.exemple": "nextcloud"}}`. Décors connus :
`nextcloud` (connexion, `status.php`, `ocs` et `remote.php/dav` refusés), `gitea` (connexion, `api/v1/version`,
`explore/repos` vide). Fichier absent ou invalide : aucun décor, le théâtre reste.

## Invariants, et le test qui les tient

| Invariant | Test |
|---|---|
| Une adresse détournée n'atteint jamais le vrai service, IPv4 et IPv6 | `decor_test.go::TestDecorServiAuDetourneJamaisLeVraiService` (compteur d'appels du service amont à 0) |
| Un mot de passe saisi dans le décor n'est ni gardé ni journalisé | même test : le secret posté est absent du journal des menaces |
| Un visiteur non détourné, même hôte, avec sa session, atteint le vrai service | `TestDecorLegitimeVaAuVraiServiceMemeHoteMemeSession` |
| Hôte sans décor : le théâtre, comme avant | `TestDecorServiAuDetourneJamaisLeVraiService` (`x.exemple`) |
| Fichier absent ou invalide : aucun décor, aucune erreur | `TestDecorsFichierAbsentOuInvalide` |
| Le décor ne lit rien sur disque, n'exécute rien, ne relaie rien | lecture du code : pages compilées (`decor.go`) |

Le journal des menaces nomme ce qui a été servi (`leurre: decor:nextcloud:connexion`) : on sait ce que l'attaquant a
tenté, sans rien garder de ce qu'il a saisi.

## Mesures

Banc Go (`go test -bench`, 5 passes de 2 s), sur gk0 (amd64, 20 fils), à travers le gestionnaire HTTP complet de sbxwaf
et un service amont local (`httptest`). Médianes :

| Critère | Mesure | Résultat |
|---|---|---|
| Surcoût pour un visiteur légitime | `BenchmarkLegitimeAvecDecors` contre `BenchmarkLegitimeSansDecors` | 165,6 µs contre 166,8 µs : **aucune différence mesurable** (dans le bruit). La recherche de décor n'a lieu que pour une adresse déjà détournée. |
| Temps de décision | `BenchmarkDecisionDecor` | **50 ns**, 0 allocation |
| Coût d'une réponse de décor | `BenchmarkDetourneVersDecor` | **19,7 µs**, 37 allocations, 8 Kio : environ 50 000 réponses par seconde et par fil |

Comparaison utile : servir un décor coûte huit fois moins que relayer une requête au vrai service ; détourner un
attaquant **soulage** la box.

### Sur arm64 (MOCHAbin), sous charge réelle

Même banc, compilé pour arm64 et lancé sur gk2 le 2026-11-30 à 09:28, **un seul cœur** (`GOMAXPROCS=1`), priorité
minimale (`nice 19`), 3 passes d'une seconde, pendant que la box servait la production sous une charge de 17 à 23 pour
4 cœurs (actord rejouait sa semaine d'événements). gk6, la MOCHAbin du banc, n'était pas joignable. Médianes :

| Critère | Résultat |
|---|---|
| Visiteur légitime, avec décors contre sans décor | 912 µs contre 971 µs : **aucune différence mesurable** (dans le bruit d'une box chargée) |
| Temps de décision | **348 ns**, 0 allocation |
| Réponse d'un décor | **186 µs** : environ 5 000 réponses par seconde sur un seul cœur chargé |

Sur la carte de production, un détourné coûte cinq fois moins qu'un visiteur relayé au vrai service.

Validation terrain du routage sur gk2 (même jour) : adresse détournée → faux Nextcloud (connexion, `status.php`) et faux
Gitea ; visiteur légitime → vrai Gitea (200), Nextcloud en veille (503, attendu) ; pages `decor:` écrites au journal.

## Ce qui n'est pas encore mesuré, et pourquoi

| Critère de la spec | État |
|---|---|
| Débit maximal de bout en bout, avec HAProxy devant | le banc mesure le gestionnaire sur la carte (ci-dessus), pas le chemin réseau complet ; à faire au banc quand gk6 sera de nouveau joignable |
| Faux positifs et faux négatifs | sans objet tant que le détournement reste un geste explicite (`wafctl leurre`, SecuBox AI) : personne n'est détourné par un score. Ils deviendront mesurables avec le cran automatique `DECEIVE` d'actord. |
| Tenue à la déconnexion du leurre | sans objet pour un décor compilé (il ne peut pas tomber) ; à mesurer pour les leurres L3 |
| Qualité des événements | une ligne par requête servie, bornée par adresse (`journalLeurres`), avec le nom de la page |

## Suite

1. Cran `DECEIVE` dans actord, en mode `propose` : la décision est écrite, personne n'est détourné. Puis mesure des faux
   positifs sur 7 jours de journal réel.
2. Banc de charge arm64.
3. Phase C : filigranes dans les décors (faux identifiants de session reconnaissables s'ils reviennent), page « Deception
   Center ».
