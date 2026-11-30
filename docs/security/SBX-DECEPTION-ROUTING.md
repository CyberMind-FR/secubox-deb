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

## Ce qui n'est pas encore mesuré, et pourquoi

| Critère de la spec | État |
|---|---|
| Débit maximal, processeur et mémoire sous charge réelle | à faire au banc arm64 (MOCHAbin), avec HAProxy devant ; le banc Go mesure le code, pas la carte |
| Faux positifs et faux négatifs | sans objet tant que le détournement reste un geste explicite (`wafctl leurre`, SecuBox AI) : personne n'est détourné par un score. Ils deviendront mesurables avec le cran automatique `DECEIVE` d'actord. |
| Tenue à la déconnexion du leurre | sans objet pour un décor compilé (il ne peut pas tomber) ; à mesurer pour les leurres L3 |
| Qualité des événements | une ligne par requête servie, bornée par adresse (`journalLeurres`), avec le nom de la page |

## Suite

1. Cran `DECEIVE` dans actord, en mode `propose` : la décision est écrite, personne n'est détourné. Puis mesure des faux
   positifs sur 7 jours de journal réel.
2. Banc de charge arm64.
3. Phase C : filigranes dans les décors (faux identifiants de session reconnaissables s'ils reviennent), page « Deception
   Center ».
