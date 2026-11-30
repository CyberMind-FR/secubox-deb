<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox — développement guidé par le terrain

Méthode commune à tous les agents (Claude Code, Codex…) et aux humains. `AGENTS.md` en donne le résumé ; ce document le
détail. Elle complète les règles du projet (`AGENTS.md`, `.claude/RULES-CODE.md`), elle ne les remplace pas.

## Principe

Une évolution part d'un constat réel : incident, mesure, besoin d'exploitation, retour d'une box déployée. Elle est
comprise avant d'être codée, testée avant d'être déployée, déployée d'abord sur **gk2**, mesurée, puis étendue.

- Simple d'abord : réutiliser avant de créer, simplifier avant d'ajouter.
- Mesurer avant d'optimiser, observer avant d'automatiser.
- Garder la disponibilité et le retour arrière.
- Documenter ce qui marche réellement, pas ce qui est prévu.

## Comprendre avant de coder

1. Le résultat attendu, et le constat d'origine (issue, incident, mesure).
2. Les issues, PR et commits liés (`gh issue list --search`, `git log -S`).
3. L'existant : ce qui fait déjà le travail, en partie ou en entier. Ne jamais conclure qu'une chose manque sans l'avoir
   cherchée ; ne jamais réécrire un sous-système avant de savoir pourquoi il existe.
4. Les critères d'acceptation et les tests.

## Cycle de vie

```
CONSTATÉ → ISSUE → CONÇU → CODÉ → RELU → FUSIONNÉ → EMPAQUETÉ → PUBLIÉ → DÉPLOYÉ (gk2) → VALIDÉ SUR LE TERRAIN → ÉTENDU → DOCUMENTÉ
```

Chaque état se prouve séparément :

| Ce qui est fait | Ne prouve pas |
|---|---|
| fusion | qu'un paquet existe |
| paquet construit | qu'il est publié |
| publié dans `apt.secubox.in` | qu'il est installé (les box se mettent à jour seules : **publier, c'est déployer sur le parc**) |
| installé, service actif | que la fonction marche |
| fonction vue sur gk2 | qu'elle marche ailleurs |

Toujours dire le **dernier état prouvé**, avec sa preuve.

## Validation terrain

Statuts : `VALIDÉ`, `VALIDÉ AVEC RÉSERVES`, `ÉCHEC`, `NON TESTÉ`, `EN OBSERVATION`.

Une validation note : la box, le paquet et sa version, la date, les services touchés, le comportement attendu, le
comportement observé, les relevés (journaux, compteurs, mesures). Modèle : `FIELD-VALIDATION-TEMPLATE.md`.

Un échec ouvre (ou met à jour) une issue liée. Une issue ne se ferme qu'une fois déployée **et** validée
(`closes #N` dans `.claude/HISTORY.md`, puis `scripts/sync-issues.sh`) ; une PR fusionnée ne suffit pas.

## Production

gk2 est en production. Sans accord explicite du propriétaire, aucun changement susceptible de couper : pare-feu, WAN,
LAN, routage, SSH, WireGuard, démarrage, disques, services critiques. Une nouvelle protection démarre en mode
observation ; le passage en mode appliqué est une décision du propriétaire. Un test local réussi n'autorise pas un
déploiement.

## Tests

Adaptés au risque : unitaires, intégration, configuration, sécurité, performance, non-régression, retour arrière. Dire
exactement ce qui a tourné, et distinguer un échec préexistant (constaté sur `master`) d'une régression. Ne jamais
annoncer un test qui n'a pas tourné.

## Compte rendu de fin de tâche

1. Objectif et résultat. 2. Issues et PR. 3. Commits et fichiers. 4. Tests exécutés et résultats. 5. Paquet et version.
6. Déploiement (où, quelle version) — ou `DÉPLOIEMENT : NON FAIT`. 7. Validation terrain — ou `VALIDATION : NON TESTÉE`.
8. Documentation mise à jour. 9. Limites et suite. Dire aussi ce qui n'a pas été fait.

## Règle finale

Constater sur le terrain. Comprendre avant de coder. Simplifier avant d'ajouter. Tester avant de déployer. Mesurer
après. Documenter ce qui marche.
