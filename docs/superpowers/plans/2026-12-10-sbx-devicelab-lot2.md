<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Plan d'implémentation — SBX DeviceLab lot 2 : chaînage C2 (#4650)

> **Pour les agents exécutants :** SOUS-COMPÉTENCE REQUISE : utiliser `superpowers:subagent-driven-development`
> (recommandé) ou `superpowers:executing-plans` pour implémenter ce plan tâche par tâche. Les étapes sont des cases à
> cocher (`- [ ]`).

**But :** rendre mesurables `ordre_attaque` et `octets_sortis`, et donner à DeviceLab trois modes C2 (capture vivante
par Tor, rejeu simulé hors ligne, C2 émulé) plus un front multi-service du sas qui route le vrai attaquant vers
l'émulateur du bon appareil — tout en gardant l'attaque enfermée dans `br-devlab`.

**Architecture :** on étend le puits Go déjà partagé (`sbx-banc-puits`, paquet `secubox-sas-banc`) d'un écouteur de
canal C2 (`-canal-c2 19998`) et d'un mode `script` ; DeviceLab (paquet `secubox-devicelab`, Python + nft + ctl shell
+ systemd) pilote les passages, sépare le canal de l'attaque dans nftables (`c2_canal`), mesure par compteurs nft +
strace, fige les dialogues en scénarios et apprend une grammaire de commandes. Approche recommandée A de la
conception. Rien du robot ne s'exécute hors de la victime LXC ; le puits est confiné sur l'hôte.

**Tech Stack :** Go 1.x (`internal/puits`), Python 3.11 + FastAPI sur socket Unix (`api/main.py`), pytest, nftables,
systemd, AppArmor, Tor (SOCKS boucle locale), LXC non privilégié, config TOML sous `/etc/secubox/devicelab/`.

**Spec :** `docs/superpowers/specs/2026-12-10-sbx-devicelab-lot2-c2-design.md` (approuvée par le propriétaire le
10/12). Lire la spec **et** ce plan ; le plan argumente depuis la spec.

**Socle lot 1 :** lot 2 **prolonge le lot 1** (paquet `packages/secubox-devicelab`, spec
`docs/superpowers/specs/2026-12-10-sbx-devicelab-design.md`, #4637). Il **doit démarrer depuis la branche du lot 1
une fois fusionnée dans `master`** ; **ne pas implémenter tant que le lot 1 n'est pas fusionné**. Toute référence à
`clone.py`, `passage.py`, `niveaux.py`, `rapport.py`, `rejeu_reseau.py`, au ctl `sbin/secubox-devicelabctl`, au
`conversation.go`/`relais_tor.go` du puits et au `nft/secubox-devicelab.nft` désigne le code livré au lot 1.

## Global Constraints

Toute tâche hérite implicitement de ces règles (valeurs copiées de la spec et d'AGENTS.md) :

- **LXC uniquement**, non privilégié ; jamais Docker/Podman. Rien du robot ne tourne hors de la victime LXC.
- **nftables `DEFAULT DROP`** ; ouvrir le strict nécessaire ; jamais iptables.
- **Isolement de `br-devlab` prouvé à chaque passage** (avant démarrage et après destruction), pas supposé ; un échec
  refuse le passage (`audit devicelab_refus`).
- **Une ligne d'audit par action** dans `/var/log/secubox/audit.log` (append-only), via le ctl root : armement,
  consommation, coupure, émulation, refus. Événements préfixés `devicelab_c2_`.
- **Un nouveau port de capture démarre en OBSERVATION** ; passage au direct par geste audité, port par port.
- **API sur socket Unix** `/run/secubox/devicelab.sock` ; `require_jwt` sur **toute action** ; les actions portent
  l'en-tête `X-SBX-Geste: 1`. Lecture : `require_lecture`.
- **Texte libre / adresse d'attaquant jamais servi à une lecture anonyme ou de lecture seule** ; l'administrateur voit
  en clair (rapport figé, scénarios, grammaire : mode **0640**) — arbitrage du 10/12.
- **Jamais l'adresse de la maison vers un C2** : sortie uniquement par le SOCKS Tor local prouvé (`estTor`), aucun
  repli en clair.
- **Réutiliser le puits/relais de `secubox-sas-banc` plutôt que réinventer** ; réutiliser le motif du panneau relais
  du banc (PR #4640) pour le bouton de page ; réutiliser le motif de redirection par port du sas telnet.
- Toutes les données (passages, échanges, captures, scénarios, grammaires) sous **`/data`** (gk6 : racine presque
  pleine). En-tête SPDX CMSD-1.0 sur tout fichier créé. Version montée `X.Y.Z-N~trixie1`. Modifier `common/` impose de
  publier `secubox-core` d'abord — non concerné ici sauf si un modèle Pydantic partagé change.
- **Relais C2 : TCP, destination `ip:port` littérale publique uniquement** ; jamais UDP ni nom de domaine (non-objectif).

**Commandes de test (depuis la racine du dépôt) :**
- Python : `.venv/bin/pytest packages/secubox-devicelab/tests/<fichier>::<test> -v`
- Go (puits) : `cd packages/secubox-sas-banc && go test ./internal/puits/ -run <Test> -v`
- nft : `nft -c -f <fichier.nft>` (gabarit `@WAN@`/variables substitués comme au lot 1).

## Review Focus

Cinq classes d'entrée que la spec implique mais qu'aucune tâche n'exerce « naturellement » ; chacune est épinglée à la
tâche propriétaire, test ajouté dans son style. Ordre : la plus susceptible de blesser d'abord.

1. **Destination ou session avec saut de ligne / métacaractères shell** passée au ctl ou à l'audit : doit être
   refusée et jamais injectée dans une commande. → Tâche 4 (ctl), test `test_ctl_refuse_argument_multiligne`.
2. **`c2.json`, scénario ou `canal.txt` = lien symbolique** : lecture `O_NOFOLLOW`, jamais suivie. → Tâche 2 (mode
   script, `test_script_lien_symbolique_refuse`) et Tâche 7 (scénario, `test_scenario_source_lien_refuse`).
3. **Autorisation expirée, rejouée, ou second armement pendant qu'un passage tourne** : refus, un seul passage à la
   fois. → Tâche 12 (API), test `test_armer_refuse_expire_rejoue_et_concurrent`.
4. **Destination IPv6, nom de domaine, ou adresse privée à l'armement** : refus (relais TCP `ip:port` public
   seulement). → Tâche 12 (API), test `test_armer_refuse_ipv6_domaine_prive`.
5. **Lecture anonyme de `/c2/vivant` ou `/c2`** : 401 pour `/c2/vivant`, aucun texte/adresse d'attaquant pour `/c2`.
   → Tâche 12 (API), test `test_c2_vivant_anonyme_401_et_c2_masque`.

---

## Task 1 : puits — écouteur de canal C2 `-canal-c2` + enregistrement texte non tronqué

**Files :**
- Modify : `packages/secubox-sas-banc/cmd/sbx-banc-puits/main.go` (ajout du drapeau `-canal-c2`)
- Modify : `packages/secubox-sas-banc/internal/puits/puits.go` (champ `CanalC2 int`, port d'écoute dédié)
- Create : `packages/secubox-sas-banc/internal/puits/canal.go` (écouteur 19998, enregistrement `canal.txt`, détection TLS)
- Modify : `packages/secubox-sas-banc/internal/puits/accepte.go` (refus explicite du relais hors 19998)
- Test : `packages/secubox-sas-banc/internal/puits/canal_test.go`

**Interfaces :**
- Consomme : `conversation` (segments orientés), `ReglageC2`/`ReglageRelais` (`conversation.go`), `prendreRelaisTor`
  (`relais_tor.go`).
- Produit : drapeau `-canal-c2 <port>` (0 = écouteur désactivé, défaut) ; écrit `passages/<id>/c2/<base>.canal.txt`
  (octets des deux sens, orientés, horodatés, bornés par `octets_max`, non tronqué) à côté de l'`echange.json` ;
  seul l'écouteur canal relaie vers Tor ; constante `EnteteTLS = "\x16\x03"` ; champ d'échange `Canal string`
  (`clair|chiffre`).

- [ ] **Étape 1 : écrire les tests qui échouent** dans `canal_test.go`

```go
func TestCanalEnregistreTexteNonTronque(t *testing.T) {
    // un dialogue > 64×512 est écrit intégralement dans canal.txt (contrairement à l'echange.json borné)
}
func TestCanalDetecteHandshakeTLS(t *testing.T) {
    // un flux commençant par 0x16 0x03 ⇒ conversation.Canal == "chiffre"
}
func TestRelaisSeulementSurCanalC2(t *testing.T) {
    // servirAutreTCP (19999) ne prend JAMAIS prendreRelaisTor, même relais.actif ; seul l'écouteur 19998 relaie
}
```

- [ ] **Étape 2 : lancer les tests, vérifier l'échec** — `go test ./internal/puits/ -run 'TestCanal|TestRelaisSeulement' -v` → FAIL (symboles absents).
- [ ] **Étape 3 : implémenter l'écouteur** `func (p *Puits) servirCanalC2(ln net.Listener)` dans `canal.go` : même
  motif que `servirAutreTCP`, mais enregistre le canal non tronqué (`canal.txt`, création exclusive, `O_NOFOLLOW`),
  détecte l'entête TLS sur les premiers octets, et, si `reglageC2().Relais != nil`, tente `prendreRelaisTor` ;
  retirer toute possibilité de relais de `servirAutreTCP`. Câbler le drapeau et le port dans `main.go`/`puits.go`.
- [ ] **Étape 4 : lancer les tests, vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(puits): écouteur de canal C2 et enregistrement texte non tronqué (ref #4650)`

## Task 2 : puits — mode de réponse `script` (rejeu des segments)

**Files :**
- Modify : `packages/secubox-sas-banc/internal/puits/conversation.go` (`ReponseScript`, lecture du script, `reponseA`)
- Create : `packages/secubox-sas-banc/internal/puits/script.go` (lecture bornée du scénario, moteur de rejeu)
- Test : `packages/secubox-sas-banc/internal/puits/script_test.go`

**Interfaces :**
- Consomme : `ReglageC2{Reponse, Script}` ; `conversation.noter`.
- Produit : constante `ReponseScript = "script"` ; champ `Script string` sur `ReglageC2` (chemin **relatif** sous
  `-etat`, lu `O_NOFOLLOW`, borné) ; `func rejouerScript(sc *scenario, recu []byte, n int) []byte` renvoie le segment
  ⬇️ suivant quand le repère ⬆️ correspond (préfixe/longueur) ou au délai ; divergence ⇒ note `divergence`, poursuite.

- [ ] **Étape 1 : écrire les tests qui échouent** dans `script_test.go`

```go
func TestScriptRejoueSegmentsDansLOrdre(t *testing.T) { /* ⬆️ repère ⇒ ⬇️ suivant, ordre respecté */ }
func TestScriptDivergenceContinueAuDelai(t *testing.T) { /* ⬆️ inattendu ⇒ note divergence, poursuit au délai */ }
func TestScriptFichierAbsentRepondRien(t *testing.T) { /* script introuvable ⇒ comportement ReponseRien */ }
func TestScriptLienSymboliqueRefuse(t *testing.T) { /* scénario = lien symbolique ⇒ refus (O_NOFOLLOW), rien */ }
```

- [ ] **Étape 2 : vérifier l'échec** — `go test ./internal/puits/ -run TestScript -v` → FAIL.
- [ ] **Étape 3 : implémenter** `ReponseScript` dans `reglageC2()`/`reponseA`, et `rejouerScript` dans `script.go` ;
  lecture du scénario (format `secubox-devicelab/c2-scenario/1`) bornée et sans suivre de lien ; `Script` absent ou
  illisible ⇒ repli `ReponseRien`.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(puits): mode de réponse script, rejeu d'un dialogue capturé (ref #4650)`

## Task 3 : nft — séparation `c2_canal`, compteurs nommés, quota Tor ; drop-in Tor 9059

**Files :**
- Modify : `packages/secubox-devicelab/nft/secubox-devicelab.nft` (jeu `c2_canal`, règle canal avant la redirection
  générique, compteurs nommés, quota sortie 9059)
- Create : `packages/secubox-devicelab/tor/10-secubox-devicelab.conf` (`SocksPort 127.0.0.1:9059 IsolateDestAddr`)
- Modify : `packages/secubox-devicelab/sbin/secubox-devicelab-prep` (charge/vide le jeu, remet à zéro les compteurs)
- Test : `packages/secubox-devicelab/tests/test_prep_nft.py` (ajouts)

**Interfaces :**
- Produit : jeu `c2_canal` de type `ipv4_addr . inet_service` (une entrée au plus, **vide livré**) ; la redirection
  du canal vers `10.102.0.1:19998` est placée **avant** la redirection générique vers `19999` ; compteurs nommés
  `devlab_forward_sortant`, `devlab_hors_pont`, `devlab_tor_c2` ; `quota over <octets_max*2> drop` sur la sortie
  `meta skuid secubox-devicelab ip daddr 127.0.0.1 tcp dport 9059`.

- [ ] **Étape 1 : écrire les tests qui échouent** (pytest, pattern `test_prep_nft.py`)

```python
def test_nft_valide_et_jeu_c2_canal_vide_livre():
    # nft -c -f sur le fichier substitué réussit ; set c2_canal présent et vide
def test_regle_canal_avant_redirection_generique():
    # dans redirection, la ligne c2_canal→19998 précède la ligne meta l4proto tcp →19999
def test_compteurs_nommes_presents():
    assert {"devlab_forward_sortant", "devlab_hors_pont", "devlab_tor_c2"} <= compteurs_du_fichier()
def test_quota_sur_sortie_tor_9059():
    # une ligne quota over … drop couvre skuid secubox-devicelab daddr 127.0.0.1 dport 9059
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_prep_nft.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** les règles nft et le drop-in Tor ; `secubox-devicelab-prep` charge le fichier
  (`nft -c` puis `nft -f`), garde `c2_canal` vide au démarrage, et remet les compteurs à zéro.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS ; plus `nft -c -f` manuel sur le fichier substitué.
- [ ] **Étape 5 : commit** `feat(devicelab): nft c2_canal, compteurs et quota Tor 9059 (ref #4650)`

## Task 4 : ctl — verbes `compteurs`, `c2-armer`, `c2-desarmer`, `c2-emuler` ; audit étendu

**Files :**
- Modify : `packages/secubox-devicelab/sbin/secubox-devicelabctl` (nouveaux verbes, liste blanche d'audit)
- Test : `packages/secubox-devicelab/tests/test_ctl_c2.py` (via `faux_ctl.py`/harnais shell du lot 1)

**Interfaces :**
- Produit : `compteurs` → JSON des compteurs nommés (`nft -j list counters table inet secubox_devicelab`) ;
  `c2-armer ID DEST` / `c2-desarmer ID RAISON` / `c2-emuler ID` écrivent le jeu `c2_canal` / l'autorisation
  `/run/secubox-devicelab/c2-autorise-<ID>.json` et **auditent** ; liste blanche d'événements étendue :
  `devicelab_c2_capture_armee|devicelab_c2_desarme|devicelab_c2_emule` (en plus de `devicelab_refus|_passage|_alerte`).
  Chaque argument est validé une seule ligne (réutiliser `une_ligne`/`id_ok`), destination validée `ip:port`.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_ctl_compteurs_json():            # 'compteurs' renvoie un objet avec les trois compteurs
def test_ctl_armer_ecrit_jeu_et_audite(): # c2-armer pose c2_canal + ligne audit devicelab_c2_capture_armee
def test_ctl_desarmer_vide_jeu_et_audite():
def test_ctl_refuse_argument_multiligne():  # Review Focus 1 : DEST avec \n ⇒ rc≠0, aucun appel nft, aucun audit
def test_ctl_audit_rejette_evenement_inconnu():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_ctl_c2.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** les verbes (shell POSIX, `set -eu`, pas de backtick en heredoc) ; validation stricte
  des arguments avant tout appel `nft`/audit ; audit par le chemin root existant.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS ; `sh -n` et `shellcheck` propres.
- [ ] **Étape 5 : commit** `feat(devicelab): verbes ctl c2 (armer/désarmer/émuler/compteurs) et audit (ref #4650)`

## Task 5 : `c2.py` — réglage `c2.json` et mesure `octets_sortis`

**Files :**
- Create : `packages/secubox-devicelab/devicelab/c2.py` (réglage + lecture compteurs)
- Test : `packages/secubox-devicelab/tests/test_c2_reglage.py`

**Interfaces :**
- Consomme : verbe ctl `compteurs` (Tâche 4) ; format `c2.json` du puits (Tâches 1–2).
- Produit :
  - `def ecrire_reglage(run: Path, reponse: str, script: str | None = None, relais: dict | None = None) -> None`
    (écrit `<run>/c2.json`, 0640, atomique) ;
  - `def mesurer_octets(ctl) -> dict` → `{"octets_sortis": int|None, "octets_tor_c2": int|None, "ecart": bool}` ;
    `octets_sortis = devlab_forward_sortant + devlab_hors_pont` ; `None` si un compteur est illisible (**jamais 0**) ;
    `ecart=True` si l'écart puits/nft > 10 %.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_ecrire_reglage_script_et_relais():      # c2.json contient reponse/script ou relais.actif selon le mode
def test_octets_sortis_somme_des_compteurs():
def test_octets_sortis_null_si_compteur_illisible():  # compteur manquant ⇒ None, jamais 0
def test_octets_tor_c2_separe_et_jamais_fuite():      # octets_tor_c2 distinct, non additionné à octets_sortis
def test_ecart_signale_au_dela_de_10pct():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_c2_reglage.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `ecrire_reglage` et `mesurer_octets` (compteurs via un `ctl` injectable, comme
  `faux_ctl.py`).
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): réglage c2.json et mesure octets_sortis (ref #4650)`

## Task 6 : `c2.py` — corrélation `ordre_attaque`, classement, niveaux L0/L4

**Files :**
- Modify : `packages/secubox-devicelab/devicelab/c2.py` (corrélation)
- Modify : `packages/secubox-devicelab/devicelab/niveaux.py` (L4 « ordre reçu », L0)
- Test : `packages/secubox-devicelab/tests/test_c2_ordre.py` ; ajouts à `tests/test_niveaux.py`

**Interfaces :**
- Consomme : `strace-hote.txt` (format lot 1), `flux.jsonl` du puits, `echange.json`/`canal.txt`.
- Produit :
  - `def ordre_attaque(echanges, strace, flux, fenetre=60, seuil_balayage=8) -> list | None` — chaque élément :
    `{"segment", "ts", "comportement", "preuves"}` avec `comportement ∈
    {balayage, propagation, attaque, telechargement}` ; exige les **trois** preuves dans l'ordre (segment ⬇️ →
    `connect/sendto` tracé d'un pid **descendant** du processus tenant la socket C2, vers destination/port nouveaux →
    flux correspondant) ; `None` sans strace exploitable (**jamais deviné**).
  - `niveaux.classer` : `ordre_attaque` non vide ⇒ L4 ; attaque observée et `octets_sortis == 0` lu ⇒ L0.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_ordre_vrai_positif_les_trois_preuves():
def test_ordre_sans_effet_rien():          # segment ⬇️ mais aucun connect ⇒ []
def test_effet_sans_ordre_rien():          # connect mais aucun segment préalable ⇒ []
def test_effet_hors_fenetre_rien():        # connect > 60 s après le segment ⇒ []
def test_pid_non_descendant_rien():        # connect d'un pid étranger à la socket C2 ⇒ []
def test_ordre_null_sans_strace():         # strace absent ⇒ None, jamais []
def test_classement_balayage_propagation_attaque_telechargement():
def test_niveau_l4_si_ordre_et_l0_si_zero_octet():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_c2_ordre.py tests/test_niveaux.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `ordre_attaque` (arbre de pid depuis strace, fenêtre temporelle, classement) et les
  deux règles de `niveaux.classer` ; garder les règles de prudence du lot 1.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): corrélation ordre_attaque et niveaux L0/L4 (ref #4650)`

## Task 7 : `scenario.py` — du dialogue capturé au scénario rejouable

**Files :**
- Create : `packages/secubox-devicelab/devicelab/scenario.py`
- Test : `packages/secubox-devicelab/tests/test_scenario.py`

**Interfaces :**
- Consomme : `passages/<id>/c2/*.echange.json` et `*.canal.txt` (Tâche 1).
- Produit :
  - `def construire(passage: Path, modele: str, empreinte: str, dest: str) -> Path` — écrit
    `scenarios/<modele>/<empreinte>.json` (format `secubox-devicelab/c2-scenario/1`, **0640**, création exclusive,
    immuable) : segments orientés avec délai relatif, repères ⬆️ (préfixe/longueur, pas d'égalité stricte), un segment
    par connexion C2 (avant/après redémarrage), `destination` en clair ; dialogue tronqué ⇒ `incomplet: true` ;
    lecture des sources `O_NOFOLLOW`.
  - `def charger(chemin: Path) -> dict` — relit un scénario borné, revalide le format.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_construire_segments_ordonnes_avec_delais():
def test_reperes_amont_par_prefixe_pas_egalite():
def test_dialogue_tronque_marque_incomplet():
def test_scenario_immuable_creation_exclusive():   # réécrire un scénario existant ⇒ refus
def test_scenario_source_lien_refuse():            # Review Focus 2 : echange/canal = lien ⇒ refus
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_scenario.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `construire`/`charger`.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): dialogue capturé → scénario rejouable (ref #4650)`

## Task 8 : `grammaire.py` — catalogue de commandes (statique + dynamique)

**Files :**
- Create : `packages/secubox-devicelab/devicelab/grammaire.py`
- Test : `packages/secubox-devicelab/tests/test_grammaire.py`

**Interfaces :**
- Consomme : extraits de l'échantillon (`sas_banc` : `zipae`, `extraits`), sortie de `ordre_attaque` (Tâche 6).
- Produit : `grammaires/<famille>/<empreinte-echantillon>.json` (format `secubox-devicelab/c2-grammaire/1`, **0640**) ;
  - `def ajouter(catalogue: Path, entree: dict) -> None` — **ajout seul**, jamais de réécriture ; une entrée :
    `{commande, effet, reponse_attendue, source, etat, preuves}`, `source ∈ {statique, dynamique, emulee}`,
    `etat ∈ {hypothese, observee}` ;
  - `def deriver_statique(extraits) -> list[dict]` (entrées `source=statique`, `etat=hypothese`) — l'analyse tourne
    dans un LXC d'analyse **sans réseau**, jamais sur l'hôte (le module prépare l'entrée, le ctl/clone exécute) ;
  - `def confirmer(catalogue, commande, preuve) -> None` — `hypothese → observee` **seulement avec preuve**.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_ajouter_est_append_only():
def test_hypothese_devient_observee_seulement_avec_preuve():
def test_observation_contraire_ajoute_une_entree():   # ne réécrit pas l'existante
def test_deriver_statique_marque_hypothese():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_grammaire.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `ajouter`/`deriver_statique`/`confirmer`.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): catalogue de grammaire C2 (ref #4650)`

## Task 9 : orchestration mode 1 — capture vivante (autorisation, isolement, Tor, persistance)

**Files :**
- Modify : `packages/secubox-devicelab/devicelab/passage.py` (branche capture vivante)
- Create : `packages/secubox-devicelab/devicelab/autorise.py` (autorisation usage-unique)
- Test : `packages/secubox-devicelab/tests/test_passage_capture.py`

**Interfaces :**
- Consomme : `c2.ecrire_reglage`/`mesurer_octets`/`ordre_attaque` (5,6), `scenario.construire` (7), ctl `c2-armer`/
  `c2-desarmer`/`preuve` (4, lot 1), `clone.redemarrer`/`OBSERVATION_REDEMARRAGE` (lot 1), `estTor` (puits/relais).
- Produit :
  - `autorise.poser(run, ident, dest) -> None` / `autorise.consommer(run, ident) -> dict` / `autorise.expiree(a) -> bool`
    (usage unique, liée à l'ident du passage, **expire en 15 min** si le passage ne démarre pas) ;
  - dans `passage.py`, `_passer_capture(...)` : preuve d'isolement **puis** preuve Tor (`estTor` 9059, refus sinon),
    remise à zéro des compteurs, `c2_canal`=dest, `c2.json` `relais.actif=true`, consommation de l'autorisation
    (audit), rejeu de la session, redémarrage avec **une** reconnexion C2 autorisée (preuve forte d'infection
    persistante : `persistance_prouvee` **et** rappel C2 après redémarrage), `c2-desarmer` **systématique dans le
    `finally`** et `c2_canal` vidé ; C2 muet ⇒ aucun scénario, passage le dit.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_capture_refuse_sans_preuve_tor():          # estTor faux ⇒ refus, audit, pas de relais
def test_autorisation_usage_unique_et_expiration():
def test_desarmement_dans_finally_meme_sur_erreur(): # exception pendant le passage ⇒ c2-desarmer appelé, c2_canal vidé
def test_infection_persistante_exige_rappel_c2():    # persistance sans rappel ⇒ L4 lot1, pas "infection persistante"
def test_c2_muet_aucun_scenario():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_passage_capture.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `autorise.py` et `_passer_capture` (ctl et estTor injectables comme au lot 1).
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): orchestration de la capture vivante mode 1 (ref #4650)`

## Task 10 : orchestration mode 2 — rejeu simulé

**Files :**
- Modify : `packages/secubox-devicelab/devicelab/passage.py` (branche rejeu)
- Test : `packages/secubox-devicelab/tests/test_passage_rejeu.py`

**Interfaces :**
- Consomme : `scenario.charger` (7), `c2.ecrire_reglage` (5), puits mode `script` (2).
- Produit : `_passer_rejeu(...)` : refuse s'il n'existe aucun scénario pour le modèle ; `c2.json`
  `{"reponse":"script","script":"scenarios/…"}` ; `c2_canal` = destination du scénario ; **aucun relais, 9059 refusé
  et compté** ; compare au passage source (ordres/comportements/persistance) ; `octets_tor_c2` doit valoir 0.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_rejeu_refuse_sans_scenario():
def test_rejeu_regle_script_et_pas_de_relais():
def test_rejeu_octets_tor_c2_doit_etre_zero():
def test_rejeu_compare_au_passage_source():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_passage_rejeu.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `_passer_rejeu`.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): orchestration du rejeu simulé mode 2 (ref #4650)`

## Task 11 : orchestration mode 3 — C2 émulé (commande par geste)

**Files :**
- Modify : `packages/secubox-devicelab/devicelab/passage.py` (branche émulée)
- Modify : `packages/secubox-devicelab/devicelab/c2.py` (injection d'une commande, garde de cible)
- Test : `packages/secubox-devicelab/tests/test_passage_emule.py`

**Interfaces :**
- Consomme : `grammaire` (8), mode 2 pour amener la victime à l'état « enregistrée », ctl `c2-emuler` (4).
- Produit :
  - `def cible_autorisee(arg: str) -> bool` — **seules** les adresses de documentation (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) ou du pont `10.102.0.0/24` ; toute adresse publique réelle refusée ;
  - `_passer_emule(...)` : exige au moins une entrée `observee` pour la famille (refus sinon) ; **une commande par
    geste**, audit `devicelab_c2_emule` ; injection sur le canal ; `octets_sortis` doit rester 0 (sinon interruption +
    alerte) ; aucun chemin vers le vrai C2 ni un bot réel.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_emule_refuse_sans_entree_observee():
def test_emule_une_commande_par_geste():
def test_emule_cible_publique_refusee():          # 8.8.8.8 ⇒ refus ; 192.0.2.5 ⇒ accepté
def test_emule_interrompt_si_octets_sortis_non_nul():
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_passage_emule.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `cible_autorisee` et `_passer_emule`.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): orchestration du C2 émulé mode 3 (ref #4650)`

## Task 12 : API + page — routes `/c2…`, bouton « Relais C2 » (4 états), vue rejeu vivant

**Files :**
- Modify : `packages/secubox-devicelab/api/main.py` (routes C2)
- Modify : `packages/secubox-devicelab/www/devicelab/index.html` + JS (bouton, panneau, vue)
- Test : `packages/secubox-devicelab/tests/test_api_c2.py` ; ajouts à `tests/test_page.py`

**Interfaces :**
- Consomme : dépôt de demande du lot 1 (l'API ne lance rien elle-même ; elle dépose une demande, le consommateur root
  agit) ; `require_jwt`/`require_lecture` (`secubox_core.auth`) ; `autorise.poser` (9).
- Produit :
  - `GET /api/v1/devicelab/c2` — `require_lecture`, **masqué** (destinations `masquer_destination`, aucun texte
    d'attaquant), expose l'état du bouton (`eteint|arme|en_cours|termine`) ;
  - `GET /api/v1/devicelab/c2/vivant` — `require_jwt`, **clair**, dialogue orienté + réaction victime ; **401 anonyme** ;
  - `POST /api/v1/devicelab/c2/capture {modele, session, destination, confirmation}` — `require_jwt` + `X-SBX-Geste: 1` ;
    destination publique (`valider_destination`), TCP `ip:port`, figurant parmi les C2 du robot ; pose l'autorisation ;
  - `POST /api/v1/devicelab/c2/couper` et `POST /api/v1/devicelab/c2/emuler {commande, arguments}` — idem gardes ;
  - bouton « Relais C2 » : 4 états `éteint→armé→en cours→terminé` (couleur + texte en clair), motif du panneau relais
    du banc (PR #4640) ; désarment : fin de passage, échéance dure, borne, geste « couper », expiration, `finally`.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_capture_sans_jwt_ou_sans_geste_refuse():
def test_armer_refuse_ipv6_domaine_prive():           # Review Focus 4
def test_armer_refuse_destination_non_contactee():
def test_armer_refuse_expire_rejoue_et_concurrent():  # Review Focus 3 : 2e armement pendant un passage ⇒ refus
def test_c2_vivant_anonyme_401_et_c2_masque():        # Review Focus 5
def test_bouton_quatre_etats_transitions():           # test_page.py : éteint→armé→en cours→terminé
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_api_c2.py tests/test_page.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** les routes (modèles Pydantic, gardes, dépôt de demande) et le bouton/panneau/vue.
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS.
- [ ] **Étape 5 : commit** `feat(devicelab): API C2 et bouton Relais C2 à quatre états (ref #4650)`

## Task 13 : front multi-service du sas — routage port → modèle, observation par port

**Files :**
- Modify : `packages/secubox-devicelab/modeles.d/camera-arm-openipc.toml` (+ mappage port → service)
- Modify : `packages/secubox-devicelab/devicelab/modeles.py` (lecture du mappage, choix du modèle par port)
- Modify : `packages/secubox-sas-telnet/nft/*.nft` (redirection généralisée par port de destination)
- Create : `packages/secubox-devicelab/nft/secubox-devicelab-entree.nft` (passerelle d'entrée vers l'émulateur)
- Create : `packages/secubox-devicelab/conf/exposition.toml` (drop-ins HAProxy + nft par port, OBSERVATION d'abord)
- Test : `packages/secubox-devicelab/tests/test_front_multiservice.py`

**Interfaces :**
- Consomme : jeu `actif` du sas telnet (éléments expirants, `flags timeout`), `vus4`, motif de redirection par port.
- Produit :
  - `def modele_pour_port(modeles: dict, port: int) -> Modele | None` — un service attaqué choisit le modèle qui le
    déclare (champ `services`) ; port réclamé par plusieurs ⇒ règle déclarative (priorité/choix) ; **pas d'entrée ⇒
    None** (le sas garde son comportement de leurre) ;
  - nft : redirection par port de destination vers l'émulateur de `br-devlab` ; la passerelle d'entrée n'admet que la
    **session entrante** ; aucune sortie d'émulateur (politique `br-devlab` inchangée) ;
  - chaque port de capture **démarre en OBSERVATION** (session terminée rejouée hors ligne) ; passage au direct par
    geste audité, port par port ; un drop-in HAProxy + nft par port.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_modele_pour_port_choisit_par_service():
def test_port_sans_entree_rend_none():
def test_port_multi_modele_tranche_par_priorite():
def test_nft_entree_admet_seule_session_entrante():   # nft -c ; aucune règle de sortie d'émulateur
def test_nouveau_port_demarre_en_observation():       # exposition.toml : direct=false par défaut, audité à l'armement
```

- [ ] **Étape 2 : vérifier l'échec** — `.venv/bin/pytest packages/secubox-devicelab/tests/test_front_multiservice.py -v` → FAIL.
- [ ] **Étape 3 : implémenter** `modele_pour_port`, la redirection nft par port, la passerelle d'entrée et les
  drop-ins d'exposition (observation d'abord).
- [ ] **Étape 4 : vérifier le succès** — même commande → PASS ; `nft -c -f` sur les deux fichiers substitués.
- [ ] **Étape 5 : commit** `feat(devicelab): front multi-service du sas, routage port→modèle en observation (ref #4650)`

---

## Auto-revue (writing-plans)

**1. Couverture de la spec.** Capture vivante (T1, T9) ; scénario rejouable (T7) ; rejeu simulé (T2, T10) ; C2 émulé
(T8, T11) ; grammaire (T8) ; mesures `ordre_attaque`/`octets_sortis` (T5, T6) ; séparation nft `c2_canal` (T3) ;
bouton 4 états + vue vivante (T12) ; front multi-service (T13) ; Tor 9059 (T3) ; persistance avec rappel (T9) ;
audit/isolement/observation portés par les Global Constraints et exercés dans T4/T9/T13. Modèle de menace du relais :
chaque parade a un test (estTor T9, quota/borne T3+T1, refus relais hors canal T1, autorisation usage-unique T9,
gardes API T12). Aucune lacune relevée.

**2. Balayage des étapes.** Chaque étape de code donne une signature exacte ; les corps sont laissés à l'exécutant
(idiomes du dépôt). Aucun corps transcrit. Les blocs de code sont des noms de tests et des assertions, pas des
implémentations.

**3. Cohérence des types.** `c2.py` : `ecrire_reglage`, `mesurer_octets`, `ordre_attaque`, `cible_autorisee` nommés
identiquement entre T5/T6/T11. `scenario.construire`/`charger`, `grammaire.ajouter`/`deriver_statique`/`confirmer`,
`autorise.poser`/`consommer`/`expiree`, `modeles.modele_pour_port` cohérents entre définition et usage. Côté Go :
`ReponseScript`, `-canal-c2`, `Canal`, `rejouerScript`, `servirCanalC2` cohérents T1/T2.

**4. Review Focus.** Les cinq classes sont épinglées à une tâche avec un test nommé (T4, T2+T7, T12×2). Section
remplie après relecture de la spec.

**5. Proportion.** 13 tâches pour une spec riche (~520 lignes, 3 modes + front + mesures + grammaire). Les tâches sont
compactes (signatures + noms de tests), pas de corps transcrits ; le plan reste du même ordre de grandeur que la spec.
