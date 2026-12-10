<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-devicelab

SBX DeviceLab (LOT 1, #4637) : analyse de micrologiciels d'objets connectés. Le paquet réutilise le banc
`secubox-sas-banc` (binaire du puits `sbx-banc-puits`, importation de `sas_banc.*`) et n'en copie pas la logique ; il a
son propre pont isolé `br-devlab` (10.102.0.1/24) et sa table nft `inet secubox_devicelab`.

- Mode observation : rien ne s'exécute de soi-même ; un passage n'est lancé que par le geste administrateur.
- Service sous l'utilisateur dédié `secubox-devicelab`, socket Unix `/run/secubox/devicelab.sock`.
- Version `0.1.5-1~trixie1`. Dépend de `secubox-sas-banc (>= 0.15~)`.

## Cycle d'un passage

1. L'administrateur dépose la session à rejouer (JSONL de `sas-telnet`) dans
   `/var/lib/secubox-devicelab-sessions/<session>.jsonl` (root:secubox-devicelab, 0640).
2. Geste : `POST /api/v1/devicelab/passer` `{modele, session}` avec JWT et en-tête `X-SBX-Geste: 1`. L'API (non root)
   ne lance rien : elle dépose `/run/secubox-devicelab/demande-file`.
3. `secubox-devicelab-demande.path` → `.service` (root) : revalide le JSON (aucun lien suivi, propriétaire
   `secubox-devicelab`, 4 Kio au plus, clés exactes, acteur et modèle par motif, modèle présent dans `modeles.d`,
   session dans le seul répertoire fixe, à root, jamais un lien), retire la demande, écrit `devicelab_demande`
   (avec l'acteur) dans `/var/log/secubox/audit.log`, puis seulement lance `secubox-devicelab-passer` sous
   `secubox-devicelab` (runuser). Refus : `devicelab_refus` avec une raison fermée.
4. Le passage (`devicelab.passage`) prouve l'isolement (`secubox-devicelabctl preuve`), clone la victime
   (`lxc-copy -s -B overlay` depuis le modèle LXC `/data/lxc/devicelab-modeles/<modele>`, non privilégiée par idmap 1327000:2000), rejoue la session, redémarre, relève, détruit le
   clone, fige `/data/devicelab/passages/<id>/rapport.json` (0640) et `textes.zip` (AES). Victime bornée à 300 s (`RuntimeMaxSec`).

## API (socket `/run/secubox/devicelab.sock`, nginx `/api/v1/devicelab/`)

| Route | Garde | Rôle |
|---|---|---|
| `GET /health` | — | état |
| `GET /modeles` | `require_lecture` | modèles de victimes |
| `GET /passages`, `GET /passages/{id}` | `require_lecture` | résumés et champs non textuels (aucun texte d'attaquant) |
| `GET /passages/{id}/complet` | `require_jwt` | rapport figé entier, non masqué |
| `GET /passages/{id}.zip` | `require_jwt` | textes du passage, zip AES |
| `POST /passer` | `require_jwt` + `X-SBX-Geste: 1` | dépose une demande (aucun lancement direct) ; 409 si une demande attend ou si un passage tourne |
| `GET /c2` | `require_lecture` | état du bouton « Relais C2 » (`eteint`, `arme`, `en_cours`, `termine`), **masqué** : destination `masquer_destination`, codes fermés, compteurs |
| `GET /c2/vivant` | `require_jwt` | dialogue C2 orienté en clair (`haut`/`bas`, `t_ms`, texte ≤ 512 o) et réaction de la victime ; anonyme : 401 |
| `GET /c2/scenarios` | `require_jwt` | scénarios capturés (destination en clair) et catalogues de commandes (`lignes_ignorees`) |
| `POST /c2/capture` | `require_jwt` + `X-SBX-Geste: 1` | `{modele, session, destination, confirmation}` : IPv4 publique `ip:port` contactée en TCP par ce robot dans un passage de cette session ; `autorise.poser` + demande `mode: capture` |
| `POST /c2/rejeu` | `require_jwt` + `X-SBX-Geste: 1` | `{modele, session, scenario?, catalogue?}` (`session` obligatoire : le passage la rejoue ; absente ⇒ 404) : demande `mode: rejeu` (ou `emule` si `catalogue` = `famille/empreinte`) |
| `POST /c2/couper` | `require_jwt` + `X-SBX-Geste: 1` | coupe le passage C2 armé ou en cours (`c2-coupe.json`) : le passage désarme, audit root, jamais de réarmement |
| `POST /c2/emuler` | `require_jwt` + `X-SBX-Geste: 1` | `{commande, arguments: {ip?, port?, duree? ≤ 60}}` : UN geste à la fois pour le passage émulé en cours (`c2-geste.json`, 60 s) |
| `DELETE /c2/scenarios/{modele}/{empreinte}` | `require_jwt` + `X-SBX-Geste: 1` | demande `mode: scenario_retirer` → verbe root `scenario-retirer`, audité |

Modèles Pydantic (lot 2) : `Capture`, `Rejeu`, `Emulation` / `Arguments` (`extra="forbid"`, entiers stricts, jamais de
texte libre). Le rapport sert en lecture `mode` (code fermé) et `c2_destination_masquee` ; `c2_destination`,
`c2_scenario`, `rejeu_source` et `session` ne sont servis qu'à l'administrateur (`/complet`).

Demande (`/run/secubox-devicelab/demande-file`) : `{acteur, modele, session}` (lot 1), plus `mode` ∈ `capture`,
`rejeu`, `emule` avec `passage` (le même identifiant que la demande d'autorisation), `scenario?`, `catalogue`
(émulé) ; ou `{acteur, mode: scenario_retirer, modele, empreinte}`. Le consommateur root revalide tout, audite
`devicelab_demande` puis lance `secubox-devicelab-passer MODELE SESSION [MODE ID SCENARIO|- CATALOGUE|-]`.

Page : `/devicelab/` (relecture, plus le bouton « Relais C2 » à quatre états et la vue « rejeu vivant » de
l'administrateur, sondage de 3 s), menu `480-devicelab.json`.

## Configuration

`/etc/secubox/devicelab/devicelab.toml` (0640) :

```toml
[reseau]
pont = "br-devlab"
adresse = "10.102.0.1/24"

[execution]
duree = 300
memoire = "256M"
```

## Image d'un modèle

`secubox-devicelab-image extraire FIRMWARE MODELE VERSION` : geste HORS LIGNE de root (jamais par sudoers ni par
l'API). Le micrologiciel n'est jamais exécuté sur l'hôte : seulement dans la victime LXC.

## Front multi-service du sas (lot 2, #4650)

Un port attaqué sur le WAN de la box du sas peut être servi par l'émulateur du bon appareil. Le modèle est choisi par
`modeles.modele_pour_port(modeles, port)` : le modèle qui déclare le port dans `services`. Si plusieurs modèles le
déclarent, le plus grand `priorite` (0 à 100, 0 par défaut) gagne, et l'ordre des noms départage une égalité. Si aucun
modèle ne le déclare, la fonction rend `None` et le sas garde son comportement de leurre.

`/etc/secubox/devicelab/exposition.toml` déclare les ports de capture (`[ports.<n>]` : `service`, `modele`, `direct`).
Seuls les ports de la liste blanche IoT sont acceptés : 554 (RTSP) et 7547 (TR-069/CWMP). C'est `PORTS_FRONT_IOT`, miroir
exact de la constante `PORTS_IOT` du sas, et un test épingle l'égalité. Le noyau exige aussi le port dans `$PORTS_IOT` :
443, 25, 53, 22, 23 ne peuvent jamais être armés.

**OBSERVATION** (`direct = false`, valeur livrée pour tout port, valeur par défaut si absente), c'est-à-dire :
- aucune connexion vivante n'est transmise à un émulateur : la map `ports_devlab` du sas et le jeu
  `entree_emulateurs` de DeviceLab restent vides ;
- le sas enregistre la session comme aujourd'hui ;
- une fois la session terminée, elle est rejouée hors ligne sur le modèle (chaîne capture → scénario existante).

**Direct** : l'administrateur arme un port par un geste audité, port par port. Le geste pose un élément
`port : ip . port` dans `ports_devlab` (table `inet secubox_sas_telnet`) et `ip . port` dans `entree_emulateurs`
(table `inet secubox_devicelab`). Ce geste n'est **pas livré** dans cette version. Règle pour ce geste futur : avant d'écrire dans l'un
ou l'autre jeu, il appelle `modeles.garde_front_meme_boite()`. Si `br-devlab` ou la table `inet secubox_devicelab`
manque sur cette box, il refuse (ligne d'audit `devicelab_refus front_hors_boite`). Aucun code de cette version ne
remplit ces jeux : la garde est livrée avec ses tests. Recharger l'une des tables vide les
jeux, si bien qu'aucun armement ne survit à un rechargement.

Passerelle d'entrée (`secubox-devicelab-entree.nft`, chargée par `secubox-devicelab-prep` après la table) : elle
admet vers `br-devlab` la seule session redirigée (`ct status dnat`, sens original), et depuis le pont les seules
réponses de cette session. Il n'y a aucune règle pour une connexion ouverte par l'émulateur : la politique `DROP` du
pont est inchangée.

Exposition : le front est du NAT nft pur, sans HAProxy. Le TCP brut d'un port de capture ne passe pas par HAProxy :
en le terminant, HAProxy masquerait l'adresse de l'attaquant (`vus4`, bannis), et il n'y a rien à filtrer par sbxwaf
(ce n'est pas du HTTP). Aucun contournement du WAF n'est déclaré. Limite : la redirection DNAT du sas ne joint
`br-devlab` que si DeviceLab tourne sur la même box que le sas.

## Charges servies par le catalogue (#4655)

DeviceLab ne télécharge JAMAIS une charge sur Internet : un chargeur qui se propage (Mozi, gk6 10/12) envoyait par
ce relais ses requêtes d'exploitation vers des tiers réels (retiré en 0.5.6 ; 4 tentatives, aucune connexion
établie, aucune donnée envoyée). Avant le clone, le verbe root `catalogue-tirer ID HOTE PORT NOM` copie dans
`passages/<id>/catalogue/` la charge que le banc sas a DÉJÀ relayée depuis ce même hôte, port et nom, de la même
taille (audit `devicelab_catalogue` + sha256) ; le puits la sert à la place du serveur de distribution. Toute
autre sortie de `secubox-devicelab` reste jetée (`devlab_hors_pont`). La session telnet est tenue pendant
l'observation (60 s), et `execution_charge` dit si la charge s'est exécutée : `executee` (processus sous
l'interpréteur qemu ou au nom de la charge, vus de l'hôte par `processus NOM`), `non_vue` ou `non_evaluee`. Une charge exécutée qui annonce son propre serveur dans ses exploits (Mozi :
`wget http://%s:%d/Mozi.m`) est suivie vers le clone SEULEMENT (adresse annoncée ignorée, ports réellement ouverts) : `secondes_charges` ;
puis elle est exécutée dans le clone comme le ver l'aurait fait (`seconde-executer`, `/tmp/<nom>`) et évaluée à
part : `execution_seconde`. Observation après le rejeu : 150 s.

## SOCKS Tor 9059 du relais C2 (mode 1, lot 2, #4650)

La capture vivante ne relaie le canal C2 que par un SOCKS Tor dédié, `127.0.0.1:9059`. Sans lui, chaque capture
est refusée (`preuve_tor`) : rien ne sort, mais le mode 1 est inutilisable. Activation, une fois, en root :

```sh
cp /usr/share/secubox-devicelab/tor/10-secubox-devicelab.conf /etc/tor/torrc.d/10-secubox-devicelab.conf
systemctl reload tor
ss -ltn | grep 9059      # attendu : LISTEN 127.0.0.1:9059
```

Pourquoi ce n'est pas automatique : le mode 1 contacte un vrai C2 (par Tor). C'est un choix de l'administrateur, pas
un effet de l'installation. Le paquet ne modifie pas non plus la configuration de `tor`, partagée avec le banc
(9058) et `secubox-tor`. Le rejeu (mode 2) et le C2 émulé (mode 3) n'en ont pas besoin. Retrait : supprimer le
fichier puis `systemctl reload tor`.

Autorisations root (`/run/secubox-devicelab-c2`, écrites par `secubox-devicelabctl c2-armer ID DEST MODE`) :
- `relais` (capture seulement, après la demande consommée) écrit `c2-autorise-ID.json` avec `"mode":"relais"`. C'est
  la seule permission de relais que le puits accepte.
- `canal` (rejeu, émulé) écrit `c2-canal-ID.json`. Ce fichier tient le canal mais n'autorise jamais un relais.

## Limites (LOT 1)

- Une seule victime à la fois ; pas de flux direct (SSE) ni de bouton « Rejouer » dans la page.
- `octets_sortis`, `ordre_attaque`, `identifiants_defaut` valent `null` (aucun effet affirmé sans trace) : L0, L3
  par identifiants et L4 par ordre sont inatteignables avant le lot 2.
- La session est déposée à la main par root : aucune récupération automatique depuis gk2.
- Le consommateur root n'a ni `ProtectSystem` ni `NoNewPrivileges` (le passage appelle `sudo`) ; ses gardes sont
  la revalidation, le ctl à verbes fixes et les unités des victimes.

## Modèles de victimes

Les modèles sont des fichiers TOML de `modeles.d/` (installés plus tard dans `/etc/secubox/devicelab/modeles.d/`),
chargés et validés par `devicelab/modeles.py` (listes blanches de type, socle et architecture ; image obligatoirement
sous `/data/devicelab/images/`, sans `..` ; ports entiers de 1 à 65535). Aucun binaire de micrologiciel n'est versionné.
Premier modèle : `camera-arm-openipc` (version `nightly-20261209`, à titre de repère : étiquette de publication du dépôt).

### Licence du micrologiciel OpenIPC (vérifiée le 2026-12-10)

- Vérifié : `gh api repos/OpenIPC/firmware/license` (API GitHub) pour le dépôt `OpenIPC/firmware` : identifiant
  SPDX `MIT` (fichier `LICENSE` à la racine, https://github.com/OpenIPC/firmware/blob/master/LICENSE).
  Dernière publication constatée : `nightly-20261209-d6290e3` (2026-12-09).
- Portée : cette licence MIT concerne le dépôt de construction (scripts, recettes). Les images produites embarquent
  des composants tiers (noyau Linux, BusyBox, etc.) sous leurs propres licences, notamment GPLv2 : cela n'a pas été
  vérifié composant par composant. Redistribution des images construites : licence à confirmer.
- Aucun micrologiciel n'a été téléchargé pour cette vérification.
