<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
-->
# Greffons Roundcube tiers embarqués (#4738)

Code tiers copié **sans modification**. Ne jamais l'éditer : remplacer le dossier entier par une nouvelle version
épinglée et mettre à jour ce fichier (URL, version, empreinte).

## ident_switch

| | |
|---|---|
| Rôle | lire des boîtes IMAP distantes depuis le webmail local (#3028, #4729) |
| Amont retenu | <https://github.com/Gecka-Apps/roundcube-ident_switch> (suite maintenue de `boressoft/ident_switch`) |
| Version | `5.0.4` (étiquette git, commit `c7ad1be16fafb9a52e8373e42a9e17a27514631b`) |
| Archive | <https://github.com/Gecka-Apps/roundcube-ident_switch/archive/refs/tags/5.0.4.tar.gz> |
| sha256 de l'archive | `b223412ecfa47666d4985f7d7651c7f38d6bac4c31167c605c8e08e3254df1ca` |
| Licence | AGPL-3.0-or-later (code d'origine de Boris Gulay : GPL-3.0-or-later) ; texte dans `ident_switch/LICENSE` |
| Compatibilité | Roundcube 1.6+, PHP 8.2+ (gk2 : roundcube-core 1.6.20, trixie) |

Pourquoi pas `boressoft/ident_switch` : sa dernière version (4.4.2, 2022, Bitbucket `BoresExpress/ident_switch`,
archive sha256 `9e3035928dccb729468b923ef97a2ec47e37c712527ade1f0352f2d9d90b79ec`) n'est annoncée que pour
Roundcube 1.3 à 1.5 et PHP ≤ 8.1, sans fichier de licence. La suite Gecka est la réécriture maintenue pour 1.6.

Fichiers retenus : le greffon et ses ressources d'exécution (`ident_switch.php`, `lib/`, `SQL/`, `localization/`,
`*.js`, `ident_switch.css`, `config.inc.php.dist`), plus `LICENSE`, `README.md`, `composer.json`. Écartés : outillage
de développement (`.github/`, `.phpcs.xml`, `composer.lock`, `.git*`).

Empreintes de chaque fichier embarqué : `SHA256SUMS` (vérifié par `tests/test_webmail_greffons_4738.bats`).

Schéma : `SQL/sqlite.initial.sql`, appliqué par `mailctl webmail-greffons` si la table `ident_switch` manque dans la
base SQLite de Roundcube (Debian : `roundcube-sqlite3`).

Relecture (2026-12-15) : ni `eval`, ni `exec`/`system`/`proc_open`, ni `curl`/`file_get_contents` distant, ni
`unserialize`. Les seules connexions sortantes sont IMAP/SMTP/Sieve vers les hôtes que l'usager déclare, par les classes de
Roundcube (`rcube_imap_generic`, `rcube_smtp`), mots de passe chiffrés par `rcmail::encrypt` (clé `des_key`).
Risque : sans réglage, un usager authentifié peut viser n'importe quel hôte:port joignable depuis le conteneur webmail.
Parade posée par `mailctl webmail-greffons` : `ident_switch.preconfig` + `ident_switch.preconfig_only = true` (domaines
connus seulement, serveurs verrouillés). Pas de pare-feu nft sortant dans ce lot.
