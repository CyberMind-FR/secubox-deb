<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HoneyEvent v1 — contrat d'événement commun des leurres

Lot HG-01 (#4570) de l'épopée SBX HoneyGate (#4569). Ce document fixe la forme d'un événement de leurre, quel que soit
le capteur (sas telnet, faux SSH, leurre d'identifiants, futurs simulateurs Go). Il est normatif avec :

| Pièce | Emplacement |
|---|---|
| Schéma JSON versionné | `packages/secubox-sas-analyse/schema/honeyevent-1.schema.json` (installé : `/usr/share/secubox/sas-analyse/`) |
| Bibliothèque Python (analyse, vue) | `packages/secubox-sas-analyse/sas_analyse/honeyevent.py` |
| Bibliothèque Go (simulateurs) | `packages/secubox-sas-telnet/honeyevent/` |
| Vecteurs partagés | `packages/secubox-sas-analyse/tests/honeyevent/` (entrées + sorties attendues, lues par les deux tests) |

**État au 2026-12-07** : PR ouverte, non fusionnée. Ce lot ne change **rien** à ce qu'écrivent les capteurs ni aux API : il
fournit le contrat, la validation et des adaptateurs de **lecture**. L'émission native est le lot HG-02.
DÉPLOIEMENT : NON FAIT. VALIDATION SUR gk2 : NON TESTÉE.

## 1. Inventaire des formats existants (relevé dans le code, 2026-12-07)

| Producteur | Fichier | Forme |
|---|---|---|
| Sas telnet / faux SSH (`internal/journal`, Go) | `/var/lib/secubox-sas-telnet/capture/sessions/<session>.jsonl`, une ligne par événement | `{t, session, type ∈ debut·login·commande·refus·fin·tronque, src, src_port, sonde, utilisateur, mot_de_passe, accepte, commande, reponse, ioc[{genre,valeur,outil,port}], motif, decor, evid, protocole, client, methode, cle}` ; `t` RFC 3339 nano UTC ; `protocole` et `src` seulement sur `debut` ; `refus` met le motif dans `motif` et le détail dans `commande` |
| Hôte du sas (`internal/analyse`) | `rapport.json` | résumé par session (`id, debut, fin, src, essais[], commandes[], ioc[], evid, evid_empreinte, protocole, campagne…`) — dérivé, pas un événement |
| Preuve d'isolement (`secubox-sas-telnetctl`) | `/var/lib/secubox-sas-telnet/preuve.json` | `{t, essais, fuites, prouve, motif?}` |
| Collecteur (`internal/collecte`) | `index.json` + historique | échantillons par empreinte, `{evid, precedent}` = maillon 2 de la chaîne EVID |
| `sbx-authwatch` (leurre d'identifiants, `secubox-toolbox-ng`) | journal de menaces du WAF `/var/log/secubox/waf/waf-threats.log` | format `logEntry` de sbxwaf : `{timestamp (heure locale avec décalage), client_ip (« local » si privée), host = service, path = compte, category = leurre:<service>, rule_id = « <agent> sur un service inexistant (port N)… /total », action, user_agent, tool = authwatch, agent, essais[{compte, mot_de_passe}], asn…}` ; pas de session, pas de port en champ propre |
| Analyse (`secubox-sas-analyse`) | `campagnes`, `preuves`, `regroupements`, `scripts` | EVID `EVID-[TEST-]AAAAMMJJ-<12 hex>` ; chaîne h1 (ligne brute du sas) → h2 (ligne du collecteur) → h3 (JSON canonique de la preuve) |
| Vue Captures (`secubox-waf-ng`, `captures.html`) | lit `GET /api/v1/sas-telnet/sessions[/<id>]` | événements bruts du JSONL : `type`, `t`, `utilisateur`, `mot_de_passe`, `commande`, `motif` |

Communs : horodatage, session (sas), source IP, EVID optionnel. Divergents : noms (`t`/`timestamp`, `src`/`client_ip`),
fuseau (UTC / local), protocole implicite (absent = telnet), port du capteur absent partout, IP masquée en `local` côté
authwatch, aucun identifiant d'événement ni intégrité par ligne (seule la ligne qui porte l'EVID est empreinte).

## 2. Enveloppe

Une ligne JSON par événement (JSONL), UTF-8, objet fermé (aucune autre clé) :

| Clé | Requis | Forme |
|---|---|---|
| `version` | oui | entier `1` |
| `id` | oui | 24 hex minuscules ; aléatoire à l'émission, **déterministe** à l'adaptation (sha256 du format, de la ligne brute et du rang) |
| `t` | oui | RFC 3339 **UTC en `Z`**, fraction 0 à 9 chiffres ; une heure locale est convertie (précision à la seconde) |
| `capteur` | oui | `{nom, protocole, port, site}` : `nom` `^[a-z0-9][a-z0-9-]{0,31}$` (`sas-telnet`, `sas-ssh`, `authwatch`…), `protocole` `^[a-z0-9][a-z0-9-]{0,15}$`, `port` 0–65535 = port **public** imité (0 = inconnu), `site` = nœud (`gk2`…, `inconnu` si illisible) |
| `source` | pour `connexion` et `authentification` | `{ip, port?}` ; `ip` adresse IPv4/IPv6 sans zone, ou `local` (adresse privée masquée par le producteur) |
| `session` | oui | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (session du sas, `aw-<12 hex>` pour authwatch, `preuve-<12 hex>`) |
| `type` | oui | vocabulaire fermé, § 3 |
| `donnees` | oui | objet propre au type, clés fermées, § 3 |
| `evid` | non | `EVID-(TEST-)?AAAAMMJJ-<12 hex>`, repris tel quel |
| `origine` | non | `{format, empreinte}` : format relu (`sas-jsonl/0`, `authwatch-menace/0`, `sas-preuve/0`) et sha256 de la ligne brute |
| `precedent` | non | empreinte de l'événement précédent **de la même session** |
| `empreinte` | non (posée par `sceller`) | § 5 |

## 3. Types et données

| Type | Données permises (bornes en octets UTF-8) | Requis |
|---|---|---|
| `connexion` | `decor` 64, `client` 256, `agent` 32, `sonde` booléen, `octets` entier, `action` 32, `detail` 512 | — |
| `authentification` | `utilisateur` 128, `mot_de_passe` 128, `accepte` booléen, `methode` 32, `cle` 128, `client` 256 | — |
| `commande` | `commande` 4096, `reponse` 2048, `ioc` ≤ 32 × `{genre ∈ url·hote·fichier, valeur 512, outil 32, port}` | `commande` |
| `telechargement_annonce` | `url` 512, `outil` 32, `port` | `url` |
| `charge_recue` | `sha256` (64 hex), `taille`, `arch` 32, `url` 512 | `sha256` |
| `fin` | `motif` 128 | — |
| `refus` | `quoi` 64, `detail` 512 | `quoi` |
| `preuve_isolement` | `prouve` booléen, `essais`, `fuites` entiers | `prouve`, `essais`, `fuites` |
| `troncature` | — | — |
| `banc_rapport` (#4574) | `arch` ∈ arm·aarch64·mips·mipsel·i386·x86_64·sh, `duree_s` 0-120, `issue` ∈ fin·echeance·erreur, `appels` entier ≥ 0, `fichiers` ≤ 256 × `{chemin 512, sha256 64 hex, taille}`, `flux` ≤ 256 × `{proto ∈ tcp·udp·dns·http·https·ftp·tftp, dest 512, port, octets, verdict ∈ relaye·puits·refuse}`, `charges` ≤ 256 × `{sha256 64 hex, evid, url_assainie 512}` | tous |

`telechargement_annonce` et `charge_recue` sont définis pour HG-02 (émission native, collecteur) ; les adaptateurs v1
laissent les URL annoncées dans `commande.donnees.ioc`, comme l'ancien format. Ajouter un type reste en v1 si les validateurs anciens le rejettent sans casser la chaîne (ajout tolérant) ; changer la forme d'un type existant, ou ajouter une clé à un type existant, = **v2**. Exemple : `banc_rapport` (#4574) est un ajout tolérant.

## 4. Taille et échappement

- Un événement canonique fait au plus **16 384 octets** ; l'adaptateur retire les derniers indicateurs tant qu'il
  déborde (commande et réponse bornées tiennent toujours seules).
- Toute chaîne venue du robot passe par `assainir` (Python) / `Assainir` (Go), même règle que `journal.Assainir` :
  caractères de contrôle hors `\n` et `\t`, DEL, C1 et U+2028/U+2029 écrits `\xNN` ; UTF-8 invalide et demi-codet
  isolé remplacés par U+FFFD ; au-delà de la borne, coupe à borne − 3 octets et suffixe `…`.
- Le validateur **refuse** (ne corrige pas) : clé inconnue, type hors vocabulaire, chaîne trop longue ou contenant
  un caractère interdit, nombre non entier (`1.0` compris), IP zonée, heure non UTC.

## 5. Intégrité — réemploi de la chaîne EVID, aucune crypto nouvelle

- **Forme canonique** : celle de `campagnes.canonique` (#4463) — clés triées, séparateurs compacts, UTF-8 non échappé.
  Go rend les mêmes octets (`SetEscapeHTML(false)`), vérifié sur les vecteurs partagés.
- `empreinte` = sha256 du canonique de l'événement **sans** `empreinte` ; `precedent` (inclus dans l'empreinte) relie
  chaque événement au précédent de sa session. `verifier_chaine` / `VerifierChaine` signalent un maillon rompu, sans
  jamais le réparer (même règle que l'Observatory).
- `origine.empreinte` = sha256 de la ligne brute relue. Pour la ligne qui porte l'EVID, c'est exactement
  `evid_empreinte`, le **maillon 1** de la chaîne existante : la chaîne Honeypot → Collector → Observatory reste valable.
- Pas de signature à clé en v1 : aucun mécanisme de signature n'existe dans le sas aujourd'hui, et ce lot n'en
  invente pas. Si une signature est ajoutée plus tard, elle portera sur `empreinte`.

## 6. Confidentialité

`source.ip`, `mot_de_passe`, `commande`, `reponse` et les indicateurs sont **internes**. Tout export public (rapport
SOC, partage, page) retire `source`, remplace l'IP par un jeton comme `rapport.py`, et ne publie ni adresse d'attaquant
ni nom d'échantillon. Les vecteurs de test n'utilisent que des adresses de documentation.

## 7. Compatibilité ascendante

| Ancien | Adaptateur | Correspondance |
|---|---|---|
| JSONL du sas (`sas-jsonl/0`) | `depuis_sas_jsonl` / `DepuisSasJSONL` | `debut→connexion`, `login→authentification`, `commande→commande`, `refus→refus` (`motif→quoi`, `commande→detail`), `fin→fin`, `tronque→troncature` ; protocole et source de `debut` reportés sur toute la session ; ligne illisible ou de type inconnu ignorée ; `capteur.port` 23 (telnet) ou 22 (ssh) |
| Ligne authwatch (`authwatch-menace/0`) | `depuis_authwatch` / `DepuisAuthwatch` | seulement `tool=authwatch` et `category=leurre:<service>` ; une `connexion` (`agent`, `action`, `client`) puis une `authentification` par essai (`compte→utilisateur`, `accepte` faux) ; port tiré de « (port N) » ; session `aw-<12 premiers hex de l'empreinte brute>` ; les lignes sshd/mail réelles et le WAF web sont ignorées |
| `preuve.json` (`sas-preuve/0`) | `depuis_preuve` / `DepuisPreuve` | un `preuve_isolement` |

Ligne de commande (lecture seule) : `python3 -I -m sas_analyse.honeyevent {sas|authwatch|preuve|valider} <fichier> [site]`.

Limites connues : l'adaptation authwatch ne voit que ce que le journal de menaces garde (≤ 5 essais, 64 caractères) ;
une IP déjà masquée en `local` le reste ; les vues (Captures, analyse) ne consomment pas encore HoneyEvent (HG-02/HG-08).
