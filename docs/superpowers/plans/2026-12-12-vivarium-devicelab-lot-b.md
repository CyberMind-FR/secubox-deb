<!-- SPDX-License-Identifier: LicenseRef-CMSD-1.0 -->
<!-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr> -->
<!-- Source-Disclosed License — All rights reserved except as expressly granted. -->
<!-- See LICENCE-CMSD-1.0.md for terms. -->

# Lot B — Vivarium → DeviceLab : détonation vivante (gk6)

**Spec :** `docs/superpowers/specs/2026-12-12-vivarium-devicelab-detonation-design.md`

**Objectif :** armer un pensionnaire dans le Vivarium (sas-banc) déclenche, **sur gk6 seulement**, un passage
DeviceLab qui détone la charge tirée *par le clone* du modèle adapté à l'exploit, C2 réel sortant *uniquement par
le relais Tor*. Rien sur gk2.

**Architecture :** la plomberie existe des deux côtés — Lot A a posé la table `exploit→modèle` (`devices.py`),
le masquage du loader (`bandeau._loaders`), et la garde gk6 (`banc_ok` dans le ctl DeviceLab). Le ctl DeviceLab
sait déjà `creer / c2-armer … relais / catalogue-tirer / seconde-executer / capture-* / detruire` ; l'orchestrateur
root `secubox-devicelab-demande` lit une `demande-file` JSON et lance `secubox-devicelab-passer`. Lot B n'ajoute
**que le pont** : du côté sas-banc, construire la demande DeviceLab à partir du passage armé, et l'écrire sur le
chemin gk6.

## Contraintes globales (reprises de la spec, valeurs exactes)

- **gk6 UNIQUEMENT.** Le pont n'écrit la demande DeviceLab que si le marqueur de banc est présent
  (`/etc/secubox/devicelab/banc`, fichier régulier root — même marqueur que `banc_ok`). Sur gk2 : rien, la page
  reste en lecture.
- **Le loader est tiré par le clone, jamais par l'hôte.** Le pont transmet l'URL/charge ; le fetch se fait dans le
  clone contenu (nft DROP par défaut, egress = relais/Tor).
- **URL loader jamais persistée en clair** dans un fichier lisible par tous : la `demande-file` est sous
  `/run/secubox-devicelab/` (umask 0027, root/secubox-devicelab) ; le bandeau/rapport garde la forme masquée
  (`schéma://<ip>:port/chemin`, Lot A).
- **Vie du clone bornée à 300 s** (`RuntimeMaxSec` actuel). Pas de détonation permanente (décision 2026-12-12).
- **Générique par défaut** : `modele_pour` rend le modèle fidèle si présent, sinon `"generique"` → modèle
  générique ARM Linux contenu.
- **Un seul pensionnaire armé à la fois** (invariant #4663 déjà tenu par `permanence.py`).
- Chaque geste écrit une ligne `audit.log` (`banc_pont_devicelab …`).
- Version montée, SPDX sur tout fichier, `scripts/avant-commit.sh` avant commit.

## Review Focus

- **Passage sans exploit reconnu** (famille inconnue) : le pont doit choisir `generique` sans échouer, et ne jamais
  détoner si aucune charge n'est disponible → test.
- **Marqueur de banc absent** (gk2) : le pont n'écrit AUCUNE demande et l'audite → test.
- **URL loader absente ou malformée** dans le `.bin` du passage : refus propre, pas de demande, pas de fuite → test.
- **Modèle générique absent des `modeles.d`** : la demande est écrite mais DeviceLab la refuse proprement
  (`modele_inconnu`, déjà audité côté orchestrateur) → test d'intégration léger.
- **Double armement rapide** : une seule demande en vol ; la demande précédente non consommée est remplacée
  atomiquement (écriture tmp + rename) → test.

---

## Tâche 1 : pont pur-Python — construire la demande DeviceLab depuis un passage armé

**Files :**
- Create : `packages/secubox-sas-banc/sas_banc/pont_devicelab.py`
- Test : `packages/secubox-sas-banc/tests/test_pont_devicelab_lot_b.py`

**Interfaces :**
- Consomme : `devices.modele_pour(exploit_id, modeles_presents, table)` (Lot A), le rapport du passage
  (`rapport.json` du passage : `exploit`, `c2`, loader via `bandeau`).
- Produit : `demande_pour(rapport: dict, modeles_presents: list[str], table: dict, session: str) -> dict | None`
  → dict `{acteur:"vivarium", modele, session, mode:"emule", passage, catalogue}` prêt à sérialiser, ou `None`
  si rien à détoner (pas de charge). `loader_reel(rapport) -> str | None` : URL non masquée lue du rapport,
  pour le seul chemin gk6 (jamais journalisée).

- [ ] Step 1 : test `test_demande_generique_sans_famille` — rapport famille inconnue avec une charge → demande
  `modele == "generique"`, `mode == "emule"`, `acteur == "vivarium"`, `passage` = l'ident du rapport.
- [ ] Step 2 : test `test_demande_fidele_si_modele_present` — exploit WANIPConn1 + modèle fidèle présent → ce modèle.
- [ ] Step 3 : test `test_pas_de_charge_rend_none` — rapport sans charge collectée → `demande_pour` rend `None`.
- [ ] Step 4 : test `test_loader_reel_jamais_masque_mais_absent_si_malforme` — URL correcte rendue telle quelle ;
  URL malformée → `None`.
- [ ] Step 5 : implémenter `pont_devicelab.py` (pur, sans effet de bord).
- [ ] Step 6 : run tests → PASS. Commit.

## Tâche 2 : écriture de la demande sur le chemin gk6, gardée par le marqueur de banc

**Files :**
- Modify : `packages/secubox-sas-banc/sas_banc/permanence.py` (après armement réussi, appeler le pont)
- Modify : `packages/secubox-sas-banc/sbin/secubox-sas-bancctl` (le root `permanence-appliquer`/`-armer` écrit la
  `demande-file` DeviceLab via un écrivain dédié, umask 0027, tmp+rename, propriétaire secubox-devicelab)
- Create : `packages/secubox-sas-banc/sbin/secubox-sas-banc-pont-devicelab` (écrivain root minimal : lit le rapport
  du passage, appelle `pont_devicelab.demande_pour`, écrit `/run/secubox-devicelab/demande-file`, audite)
- Test : `packages/secubox-sas-banc/tests/test_pont_ecriture_lot_b.py` (mode essai, racine préfixée)

**Interfaces :**
- Consomme : Tâche 1.
- Produit : effet de bord — `demande-file` écrite seulement si `banc_ok` ; sinon ligne `audit.log`
  `banc_pont_devicelab raison=hors_banc` et rien d'écrit.

- [ ] Step 1 : test `test_hors_banc_n_ecrit_rien` — marqueur absent → pas de fichier, audit `hors_banc`.
- [ ] Step 2 : test `test_sur_banc_ecrit_demande` — marqueur présent + charge → `demande-file` JSON valide,
  propriétaire attendu, 0640.
- [ ] Step 3 : test `test_remplacement_atomique` — deux armements → une seule `demande-file`, dernière gagne.
- [ ] Step 4 : implémenter l'écrivain + brancher dans le ctl après armement.
- [ ] Step 5 : run tests → PASS. Commit.

## Tâche 3 : chaînage armer → détonation (intégration légère, gk6)

**Files :**
- Modify : `packages/secubox-devicelab/sbin/secubox-devicelab-demande` — accepter `acteur == "vivarium"` dans
  `ACTEUR` (déjà permis par le motif), s'assurer que `mode == "emule"` honore une `session` exportée du vivarium.
- Create (si besoin) : export de la session vivarium → `/var/lib/secubox-devicelab-sessions/<session>.jsonl`
  (fichier root, borné) au moment de l'armement, par l'écrivain de la Tâche 2.
- Test : `packages/secubox-devicelab/tests/test_demande_vivarium_lot_b.py`

- [ ] Step 1 : test `test_demande_vivarium_acceptee` — demande `acteur=vivarium, mode=emule` valide → `devicelab_demande` audité, passage lancé (passer bouchonné en mode essai).
- [ ] Step 2 : test `test_session_vivarium_absente_refus` — session non exportée → `session_absente`, pas de passage.
- [ ] Step 3 : implémenter l'export de session + ajuster l'orchestrateur si nécessaire.
- [ ] Step 4 : run tests → PASS. Commit.

## Tâche 4 : versions, suivi, revue, déploiement gk6

- [ ] Monter `secubox-sas-banc` (0.27.0 → 0.28.0) et `secubox-devicelab` (0.6.0 → 0.7.0) ; changelog `~trixie1`.
- [ ] `scripts/avant-commit.sh` ; revue `relecteur-securite` du diff complet (API/systemd/shell/confinement).
- [ ] Build arm64 ; publier ; installer sur **gk6 uniquement** ; vérifier `banc_ok` présent sur gk6, absent gk2.
- [ ] Validation gk6 : armer un pensionnaire réel → `demande-file` écrite → passage DeviceLab joué → clone tire la
  charge, C2 par le relais, `detruire` → rapport lie charge↔C2. Aucune sortie hors relais (vérifier nft/flux.pcap).
- [ ] `HISTORY.md` / `WIP.md` ; README des deux paquets.
