<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# `.claude/reference/` — lu sur demande, jamais au démarrage

Détail extrait **à l'identique** de l'ancien `CLAUDE.md` racine et de l'ancien `.claude/CLAUDE.md`
(#1863). `AGENTS.md` en garde l'essentiel et renvoie ici. Preuve de zéro perte :
`python3 .claude/reference/recompose.py` recompose l'ancien `CLAUDE.md` à l'octet.

| Fichier | Contenu |
|---|---|
| `WORKFLOW-ISSUES.md` | Démarrage de session, workflow « continue », synchronisation GitHub Issues, labels |
| `WORKTREES.md` | Cycle `agent-worktree.sh`, quand créer ou non un worktree |
| `REGLES-IMPERATIVES.md` | Réseau, FastAPI, packaging, frontend, suivi (texte d'origine) |
| `SECURITE-WAF.md` | Politique WAF, bypass déclaratif, routes `sbxwaf` |
| `CSPN.md` | Double-buffer, journal immuable, séparation de privilèges |
| `EXPOSITION-PUNK.md` | Peek / Poke / Emancipate : Tor, DNS/SSL, mesh |
| `PERF-CACHE.md` | Double cache FastAPI + fichier |
| `SHELL-DEBIAN.md` | Différences OpenWrt → Debian, bonnes pratiques Bash |
| `DOC-UPDATE.md` | Mise à jour du suivi après chaque modification |
| `API-EYE-REMOTE.md` | API boot media, services systemd |
| `COMMANDES.md` | Commandes usuelles (build, déploiement) |
| `PROJET-STRUCTURE.md` | Ce qu'est le projet, arborescence, priorités de migration |
| `PROJET-CONNAISSANCES.md` | Ancien `.claude/CLAUDE.md` : stack, conventions, ANSSI, palette, ZKP |
| `DIVERGENCES-CLAUDE-AGENTS.md` | Contradictions entre les deux anciens fichiers racine, arbitrées le 2026-10-02 |
| `REGLES-INGENIERIE-GENERIQUES.md` | Règles génériques proposées pour Codex (2026-12-01), gardées en référence ; `AGENTS.md` prime |
