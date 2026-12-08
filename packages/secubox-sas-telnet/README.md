<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->
# secubox-sas-telnet

Leurre telnet/SSH (sas) en conteneur LXC isolé, collecteur et API. Ce fichier couvre le contrat HoneyEvent et la collecte par rebond.

## HoneyEvent v1 (#4570, #4574)

Bibliothèque Go `honeyevent/` (validation, forme canonique, empreinte chaînée, adaptateurs de lecture), jumelle de
`secubox-sas-analyse/sas_analyse/honeyevent.py` : mêmes règles, mêmes octets. Contrat : `docs/sas/HONEYEVENT.md`.

Type `banc_rapport` (0.8.4, banc simulateur HG-06) : `donnees` = `arch`, `duree_s` (0-120), `issue` (fin, echeance,
erreur), `appels`, `fichiers` `[{chemin, sha256, taille}]`, `flux` `[{proto, dest, port, octets, verdict}]`, `charges`
`[{sha256, evid, url_assainie}]` ; listes de 256 éléments au plus, chaînes de 512 octets au plus, tous les champs
requis, aucune clé en plus. Exemple et cas invalides partagés avec le jumeau Python :
`secubox-sas-analyse/schema/banc_rapport.{exemple,invalides}.json` (lus par `go test`, sautés hors du dépôt ; le build
Debian n'en dépend pas). Bibliothèque seulement : aucun binaire ni format écrit ne change.

## Collecte par rebond (0.9.0, #4574)

`sbx-sas-collecte` collecte les URL notées en session (http, https, tftp, et ftp anonyme depuis 0.9.0). Quand
l'échantillon obtenu est un script (`#!`), son texte est lu, **jamais exécuté**, pour en tirer les robots qu'il
télécharge (`internal/collecte/rebond.go`) :

- URL littérales `http`, `https`, `ftp`, `tftp` ; gabarits `$VAR` / `${VAR}` développés par toutes les valeurs
  littérales affectées dans le script (`VAR=x`, `[ "$VAR" = a ] && VAR=b` remplace `a` par `b`, `for VAR in a b c`) ;
  une variable sans valeur littérale écarte le gabarit ;
- `tftp HOTE -c get F`, `tftp -r F -g HOTE`, `busybox tftp -g -l L -r F HOTE`, `ftpget [-u U -p P] [-P port] HOTE
  LOCAL DISTANT` (les identifiants ne sont jamais rejoués : connexion anonyme).

Bornes : 32 cibles par script, URL de 512 octets, collectes séquentielles dans 2 min par parent, profondeur 1 (un
script trouvé au second niveau est rangé, pas suivi), une URL tentée il y a moins de 24 h n'est pas retentée. Mêmes
gardes que le premier niveau (adresse publique résolue et vérifiée au connect, ports admis, 20 Mo, 30 s, quota).
Chaque tentative ajoute une ligne à `historique.jsonl` avec `session`, `evid`, `campagne` du parent, `rebond_de`
(sha256 du script) et `arch` (en-tête ELF de la charge), et une entrée `sas_collecte` à `audit.log`.
