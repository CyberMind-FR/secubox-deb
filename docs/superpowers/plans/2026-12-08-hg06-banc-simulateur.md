<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HG-06 — Banc simulateur éphémère (plan d'implémentation)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** un échantillon capturé passe dans un LXC éphémère en mémoire sous qemu-user, et en ressort un rapport
HoneyEvent avec trace des appels système, fichiers produits et échanges réseau, sans qu'aucun tiers soit atteint.

**Architecture:** nouveau paquet `secubox-sas-banc`. Un orchestrateur Python (`sbx-banc-passer`) clone un modèle LXC
en lecture seule (`lxc-copy -e`, overlay tmpfs), y lance l'échantillon sous `qemu-<arch>-static -strace`, puis détruit
le clone. Un démon Go (`sbx-banc-puits`) est la seule chose joignable depuis le pont du banc : DNS menteur, téléchargements
relayés et rangés en zip `infected`, tout le reste accepté et journalisé.

**Tech Stack:** Python 3.13 (pytest), Go 1.22 (module séparé, `honeyevent` copié depuis sas-telnet), LXC, nftables,
qemu-user-static, tcpdump.

**Spec:** `docs/superpowers/specs/2026-12-08-hg06-banc-simulateur-design.md` — issue #4574, épopée #4569.

## Global Constraints

- Le banc **est** le simulateur : aucun échantillon n'est lancé ailleurs que dans un clone éphémère du banc.
- Aucune route directe vers Internet depuis le pont `br-banc` (10.101.0.0/24, puits = 10.101.0.1) ; nftables DEFAULT DROP.
- Téléchargements (HTTP, HTTPS, FTP, TFTP) faits par le puits seulement : 1 Mo/s, 5 par passage, 20 Mo au plus par
  charge ; chaque charge en zip `infected` (SHA-256, EVID) avant remise au banc.
- Tout autre flux (balayage, courriel, IRC, telnet, inondation) : accepté par le puits et journalisé, jamais relayé.
- Durée d'un passage : 90 s par défaut (bornes 60-120 s) ; tmpfs du clone : 64 Mo ; mémoire du clone : 256 Mo.
- Preuve d'isolement avant chaque passage ; échec = pas de passage (audit `banc_refus`).
- Utilisateur dédié `secubox-sas-banc` (jamais root sauf `secubox-sas-bancctl` par sudoers étroit), AppArmor enforce.
- Aucune IP d'attaquant ni nom d'échantillon en public ; chaque passage écrit `/var/log/secubox/audit.log`.
- LXC seulement ; version `0.1.0-1~trixie1` ; SPDX CMSD sur tout fichier créé ; issue → worktree → PR `(ref #4574)`.
- Hôte de validation : gk6 ; gk2 envoie les échantillons et reçoit les rapports.

## Review Focus

- Échantillon d'une architecture inconnue (ni ELF, ni script) : refus clair `arch_inconnue`, aucun clone créé (Tâche 4).
- Échantillon qui dépasse la durée ou boucle en fork : clone tué à l'échéance, rapport quand même écrit (Tâche 4).
- Puits saturé (quota atteint, charge > 20 Mo) : la requête reste sans réponse, jamais relayée hors quota (Tâche 3).
- Un clone qui survit à une erreur de l'orchestrateur : nettoyage au démarrage suivant (Tâche 4).
- Rapport sur un passage sans aucun réseau ni fichier : rapport valide, listes vides, pas d'erreur (Tâche 5).

---

### Tâche 1 : paquet, modèle LXC et pont isolé

**Files:**
- Create: `packages/secubox-sas-banc/{debian/*,lxc/config.in,lxc/seccomp,nft/secubox-sas-banc.nft,sbin/secubox-sas-banc-prep,README.md}`
- Test: `packages/secubox-sas-banc/tests/test_modele_isolement.py`

**Interfaces:**
- Produces: modèle LXC `sas-banc-modele` (rootfs busybox + `qemu-{arm,aarch64,mips,mipsel,i386,x86_64}-static`,
  lecture seule) sous `/data/lxc` ; pont `br-banc` 10.101.0.1/24 ; table nft `inet secubox_sas_banc`.

- [ ] **Étape 1 : tests qui échouent** —
  `test_config_reseau_seul_br_banc` (une seule interface veth sur `br-banc`, pas de `lxc.net` autre),
  `test_config_rootfs_lecture_seule`, `test_config_limites` (`memory.max = 256M`, `pids.max = 128`),
  `test_nft_drop_par_defaut_et_seul_le_puits` (politique `drop` en forward ; seul 10.101.0.1 accepté ; aucun `masquerade`),
  `test_prep_idempotent` (deux passes de `secubox-sas-banc-prep --essai <racine>` → même arbre).
- [ ] **Étape 2 :** `pytest packages/secubox-sas-banc/tests -q` → échecs.
- [ ] **Étape 3 :** implémenter (s'inspirer de `packages/secubox-sas-telnet/lxc/` et `secubox-sas-telnet-prep`).
- [ ] **Étape 4 :** tests verts. **Étape 5 :** commit `feat(sas-banc): modèle LXC et pont isolé (ref #4574)`.

### Tâche 2 : type HoneyEvent `banc_rapport`

**Files:**
- Modify: `packages/secubox-sas-telnet/honeyevent/honeyevent.go`, `packages/secubox-sas-analyse/sas_analyse/honeyevent.py`
  (ajout de `banc_rapport` aux TYPES et à la validation de `donnees`), versions montées (0.8.4 / 0.1.13).
- Test: tests HoneyEvent existants des deux paquets + `test_banc_rapport_valide` / `TestBancRapport` dans chacun.

**Interfaces:**
- Produces: `donnees` de `banc_rapport` = `{"arch": str, "duree_s": int, "issue": "fin"|"echeance"|"erreur",
  "appels": int, "fichiers": [{"chemin","sha256","taille"}], "flux": [{"proto","dest","port","octets","verdict"}],
  "charges": [{"sha256","evid","url_assainie"}]}`. Les deux validateurs acceptent et refusent la même chose.

- [ ] **Étapes 1-4 :** test croisé Go/Python sur un même exemple JSON (fichier commun `schema/banc_rapport.exemple.json`),
  échec, implémentation, vert. **Étape 5 :** commit `feat(sas): HoneyEvent banc_rapport (ref #4574)`.

### Tâche 3 : puits Go `sbx-banc-puits`

**Files:**
- Create: `packages/secubox-sas-banc/{go.mod,cmd/sbx-banc-puits/main.go,internal/puits/{dns,relais,accepte,quota,zip}.go}`,
  `systemd/secubox-sas-banc-puits.service`, `apparmor/sbx-banc-puits`
- Test: `internal/puits/*_test.go`

**Interfaces:**
- Produces: écoute sur 10.101.0.1 (DNS 53/udp → toute question A répond 10.101.0.1 ; 80, 443, 21, 69/udp relayés ;
  tout autre port TCP/UDP redirigé par nft vers l'acceptant 10.101.0.1:9999). Journal par passage
  `/var/lib/secubox-sas-banc/passages/<id>/flux.jsonl` (une ligne par flux), charges en `charges/<sha256>.zip`
  (mot de passe `infected`, AES comme `sas_analyse/zipae.py`).
- Consumes: identifiant de passage courant lu dans `/run/secubox/sas-banc/passage` (écrit par la Tâche 4).

- [ ] **Étape 1 : tests qui échouent** — `TestDNSMentToujours`, `TestRelaisQuotaCinqCharges`,
  `TestRelaisRefuseAuDelaDe20Mo`, `TestRelaisDebitUnMoParSeconde`, `TestAcceptantJournaliseSansRelayer`
  (aucune connexion sortante ouverte pour un flux non téléchargement), `TestZipInfectedRelisible`.
- [ ] **Étapes 2-4 :** échec, implémentation (relais par un `http.Client` à délai 30 s, sans suivi de redirection hors
  quota), vert (`go test ./...`). **Étape 5 :** commit `feat(sas-banc): puits et relais de téléchargement (ref #4574)`.

### Tâche 4 : orchestrateur `sbx-banc-passer`

**Files:**
- Create: `packages/secubox-sas-banc/{sas_banc/{arch,clone,passage,diff}.py,sbin/sbx-banc-passer,sbin/secubox-sas-bancctl}`,
  `debian/secubox-sas-banc.sudoers`
- Test: `tests/test_arch.py`, `tests/test_passage.py` (faux `lxc-*`, faux qemu dans un `PATH` temporaire)

**Interfaces:**
- Produces: `sbx-banc-passer <chemin-echantillon> [--duree 90]` → code 0 et chemin du rapport sur la sortie ;
  `detecter_arch(octets: bytes) -> str | None` (ELF e_machine/EI_CLASS/EI_DATA → `arm`, `aarch64`, `mips`, `mipsel`,
  `i386`, `x86_64` ; `#!` → `sh`) ; `passer(echantillon: Path, duree: int) -> Path` (répertoire du passage).
- Consumes: modèle de la Tâche 1, puits de la Tâche 3, preuve d'isolement `secubox-sas-telnetctl preuve` (même verbe
  que le minuteur existant).

- [ ] **Étape 1 : tests qui échouent** — `test_arch_elf_connues`, `test_arch_inconnue_refus_sans_clone`,
  `test_duree_bornee_60_120`, `test_echeance_tue_le_clone_et_ecrit_rapport`, `test_clone_orphelin_nettoye_au_demarrage`,
  `test_preuve_echouee_pas_de_passage`, `test_diff_tmpfs_liste_fichiers_sha256`.
- [ ] **Étapes 2-4 :** échec ; implémentation : `lxc-copy -e -n sas-banc-modele -N banc-<id>` (tmpfs 64 Mo),
  échantillon copié en `/banc/x`, `qemu-<arch>-static -strace /banc/x` sous `timeout`, tcpdump sur la veth du clone →
  `flux.pcap`, diff de l'upper tmpfs avant `lxc-stop -k` ; vert. **Étape 5 :** commit
  `feat(sas-banc): orchestrateur de passage éphémère (ref #4574)`.

### Tâche 5 : rapport, file d'attente et liaison gk2 → gk6

**Files:**
- Create: `packages/secubox-sas-banc/sas_banc/rapport.py`, `systemd/secubox-sas-banc-file.{path,service}`,
  `api/main.py` (lecture seule : `GET /api/v1/sas-banc/passages`, `GET /api/v1/sas-banc/passages/{id}`, `require_lecture` ;
  `POST /api/v1/sas-banc/passer` `require_jwt`)
- Modify: `packages/secubox-sas-analyse` : envoi d'un échantillon vers la file de gk6 par le maillage (zip `infected`)
  et rapatriement des rapports dans la vue Captures (lien par EVID).
- Test: `tests/test_rapport.py`, `tests/test_file.py`, test API, test d'envoi dans sas-analyse.

**Interfaces:**
- Consumes: `banc_rapport` (Tâche 2), répertoire de passage (Tâche 4), `flux.jsonl` et charges (Tâche 3).
- Produces: `rapport.jsonl` (HoneyEvent scellé) + `passage-<id>.zip` (`infected` : trace strace, pcap, fichiers, charges).

- [ ] **Étapes 1-4 :** tests `test_rapport_sans_reseau_ni_fichier_valide`, `test_rapport_compte_appels_et_flux`,
  `test_file_traite_un_a_la_fois`, `test_api_gardes` ; échec, implémentation, vert.
- [ ] **Étape 5 :** commit `feat(sas-banc): rapport, file et liaison gk2 (ref #4574)`.

### Tâche 6 : déploiement et validation sur gk6 (exploitation)

- [ ] **Étape 1 :** paquets construits, `scripts/apt-publier.sh`, installés sur gk6 (banc) puis sas-analyse sur gk2.
- [ ] **Étape 2 : preuve d'isolement du banc** — depuis un clone : `ping 1.1.1.1` et `nc 1.1.1.1 443` échouent ; une
  requête DNS rend 10.101.0.1 ; `nft list table inet secubox_sas_banc` sans `masquerade`.
- [ ] **Étape 3 : passage témoin** — busybox `wget http://example.org/` compilé arm : rapport `issue = fin`, 1 charge
  zippée, flux `verdict = relaye`.
- [ ] **Étape 4 : premier vrai échantillon** de la file gk2 (en observation, avec le propriétaire) : rapport lu dans la
  vue Captures, aucun flux `verdict = relaye` hors téléchargements.
- [ ] **Étape 5 :** suivi (`HISTORY.md`, `WIP.md`, README), commentaire sur #4574.
