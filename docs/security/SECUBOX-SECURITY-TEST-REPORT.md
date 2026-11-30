<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# SecuBox — rapport de tests de sécurité V1 (#4091)

Date : 2026-11-30. Poste de test : gk0 (amd64, nftables 1.0.9). Seuls les tests **réellement exécutés** figurent ici.

Les essais de trafic tournent dans un espace de noms réseau jetable (`unshare -rn`) : aucun pare-feu réel n'est touché,
ni sur le poste de test ni sur une box. Rien n'a été exécuté sur gk2, hormis des lectures.

## Tests passés

| Test | Ce qu'il prouve | Résultat |
|---|---|---|
| `secubox-waf-ng/tests/test_ratelimit_par_source_4091.py::test_flood_reparti_ne_bannit_pas_le_visiteur[4]` | 300 adresses, une connexion chacune : le visiteur ordinaire n'échoue jamais, personne n'est banni | passé |
| idem `[6]` | même scénario en IPv6, 200 préfixes /64 | passé |
| `::test_source_qui_inonde_est_bannie_seule[4]`, `[6]` | une source qui inonde est bannie, elle seule ; le visiteur passe | passé |
| `::test_syntaxe_valide` | le fichier est accepté par `nft -c` | passé |
| `::test_aucune_limite_globale_ni_adresse_dans_le_fichier` | toute limite est tenue par un set ; aucune adresse en clair | passé |
| `::test_unite_reposee_avec_nftables` | l'unité suit le redémarrage et le rechargement de nftables | passé |
| `secubox-hardening/tests/test_antiflood_4091.py` (12 tests) | défauts en observation ; configuration invalide refusée sans effet ; rendu accepté par nft ; trafic UDP réel : `observe` compte sans jeter (400 reçus sur 400), `enforce` jette l'excès et le compteur `jetes` est exact ; mode `off` retire la table | passé |
| `secubox-hardening/tests` (ensemble) | non-régression du paquet | 60 passés avec le test ci-dessus |
| `secubox-haproxy/tests/test_generation_cfg.py` (14 tests) | délais `http-request 10s` et `http-keep-alive 15s` présents ; délais généraux et exceptions de téléversement intacts | passé, dans un espace de noms où `/run/haproxy` est inscriptible |

Après la relecture de sécurité : 65 tests passés pour `secubox-hardening` et la limite SYN (dont : le LAN IPv6 public
inonde sans être banni ; retour arrière d'antiflood quand `nft -f` échoue après un `nft -c` réussi ; application
idempotente ; désinstallation propre), 14 pour la génération HAProxy.

## Preuve du défaut B1 (avant correction)

Même sonde, ancien fichier `secubox-waf-ratelimit.nft`, flood réparti de 300 adresses :
`echecs_reparti=25 echecs_b=19`, 26 adresses bannies dont le visiteur ordinaire. Après correction : `0`, `0`, aucun ban.

## Échecs préexistants, sans rapport avec ce chantier

| Test | Constat |
|---|---|
| `secubox-haproxy/tests/test_acme_wiring.py` (2 tests), `test_entetes_verdict_3258.py` (1 test) | échouent à l'identique sur `master` |
| `secubox-waf-ng/tests/test_page_attaquants_2354.py::test_aucune_ressource_externe` | échoue sur `master` |
| `secubox-haproxy/tests` hors espace de noms | 11 échecs et 11 erreurs sur `master` : `/run/haproxy` non inscriptible sans droits |

## Tests impossibles à réaliser ici

| Test | Raison |
|---|---|
| `haproxy -c` sur la configuration générée | HAProxy absent du poste de test ; la validation se fait à la génération sur la box (`haproxyctl`, `regen-safe`) |
| Connexion lente réelle contre HAProxy (Slowloris) | idem ; à faire au banc (gk6) après publication |
| Rechargement de nftables suivi de la repose de la table | demande systemd et root ; à faire au banc |
| arm64 | les tests nft et Python sont indépendants de l'architecture ; aucun essai sur carte |
| Bans fédérés, isolation LXC, chaîne de démarrage | non corrigés dans ce lot |
