<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->
# secubox-sas-telnet

Leurre telnet/SSH (sas) en conteneur LXC isolé, collecteur et API. Ce fichier ne couvre que le contrat HoneyEvent.

## HoneyEvent v1 (#4570, #4574)

Bibliothèque Go `honeyevent/` (validation, forme canonique, empreinte chaînée, adaptateurs de lecture), jumelle de
`secubox-sas-analyse/sas_analyse/honeyevent.py` : mêmes règles, mêmes octets. Contrat : `docs/sas/HONEYEVENT.md`.

Type `banc_rapport` (0.8.4, banc simulateur HG-06) : `donnees` = `arch`, `duree_s` (0-120), `issue` (fin, echeance,
erreur), `appels`, `fichiers` `[{chemin, sha256, taille}]`, `flux` `[{proto, dest, port, octets, verdict}]`, `charges`
`[{sha256, evid, url_assainie}]` ; listes de 256 éléments au plus, chaînes de 512 octets au plus, tous les champs
requis, aucune clé en plus. Exemple et cas invalides partagés avec le jumeau Python :
`secubox-sas-analyse/schema/banc_rapport.{exemple,invalides}.json` (lus par `go test`, sautés hors du dépôt ; le build
Debian n'en dépend pas). Bibliothèque seulement : aucun binaire ni format écrit ne change.
