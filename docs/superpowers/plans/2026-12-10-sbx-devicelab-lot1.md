<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# SBX DeviceLab — plan d'implémentation du LOT 1

> **Pour les agents d'exécution :** SOUS-COMPÉTENCE REQUISE : utiliser superpowers:subagent-driven-development (recommandé) ou superpowers:executing-plans pour réaliser ce plan tâche par tâche. Les étapes sont des cases à cocher (`- [ ]`).

**But :** livrer le paquet `secubox-devicelab` sur gk6 avec le socle `lxc-firmware`, une seule victime caméra ARM, le cycle Generate → Attack → Observe → Destroy, un rapport figé (JSON) et une page Aurora en relecture (sans direct).

**Architecture :** DeviceLab est un module à part (`packages/secubox-devicelab/`) qui **réutilise** le banc `secubox-sas-banc` sans le dupliquer. Il dépend du paquet `secubox-sas-banc` et lui emprunte : le binaire du puits (`/usr/sbin/sbx-banc-puits`, lancé en seconde instance sur un pont dédié), et le paquet Python `sas_banc` (lecture de session, diff de couche overlay, chiffrement zip AES, analyse pcap/C2, extraits, parsing strace, niveaux). DeviceLab possède en propre : ses modèles de victimes (TOML), son pont isolé `br-devlab`, sa table nft, son ctl root, son orchestrateur de passage, son API et sa page. La victime est un clone LXC overlay éphémère d'un modèle de firmware ; l'attaque est une session telnet captée **rejouée sur le réseau** vers les services de la victime ; l'observation vient de la couche overlay (avant = couche basse, après = delta), du pcap et d'un strace hôte ; la persistance est prouvée par un redémarrage du même clone (delta conservé).

**Tech Stack :** Debian 13 trixie, LXC non privilégié + `lxc-copy -s -B overlay`, qemu-user-static, nftables, FastAPI + Uvicorn sur socket Unix, Python 3.11, `sas_banc` (réutilisé), `binwalk`/`unsquashfs` (extraction hors ligne), AppArmor enforce.

**Spec :** `docs/superpowers/specs/2026-12-10-sbx-devicelab-design.md` (PR #4638, issue #4637). Maquette approuvée : https://claude.ai/artifact/WwM4s2F2GZdWR3pLzg4MqV

## Contraintes globales

Chaque tâche hérite implicitement de ces règles (valeurs reprises de la spec et de `AGENTS.md`/`.claude/RULES-CODE.md`) :

- **LXC uniquement** (jamais Docker ni Podman). Clones non privilégiés par `lxc.idmap` (racine du clone mappée hors uid 0 de l'hôte, comme le banc).
- **nftables `DEFAULT DROP`** sur le pont des victimes : forward en `policy drop`, aucun `masquerade`/`snat`, toute sortie redirigée vers le puits. Objectif prouvé : **0 octet dehors**. (Le flux C2 par Tor est hors LOT 1 — non activé ici.)
- **AppArmor enforce** et **utilisateur dédié `secubox-devicelab`** (jamais root) pour chaque service ; actions root seulement par verbe FIXE de `sudo -n secubox-devicelabctl` (sudoers étroit).
- **Socket Unix** `/run/secubox/devicelab.sock` (jamais de port TCP direct) ; mode `0660`, propriétaire le service, groupe `secubox` ; `ExecStartPre=+/bin/rm -f` de la socket ; jamais `RuntimeDirectory=secubox`.
- **Toute route mutante** porte `Depends(require_jwt)` ; lecture `require_lecture` ; `POST /passer` exige l'en-tête `X-SBX-Geste: 1` (modèle : `packages/secubox-sas-banc/api/main.py`).
- **Aucune adresse en clair** dans la page ni le rapport servis en lecture (masquage `masquer()` du banc) ; **aucun effet affirmé sans trace**.
- **Audit** : chaque création, attaque, redémarrage et destruction écrite dans `/var/log/secubox/audit.log` (append-only, par le ctl root ; jamais d'ouverture en `a` par un profil AppArmor applicatif).
- **Bornes gk6** : 8 Go dont 5 occupés → au plus **3 victimes LXC** en parallèle (LOT 1 : une seule à la fois) ; mémoire et durée du clone bornées par cgroup et `RuntimeMaxSec`.
- **Versions** `X.Y.Z-1~trixie1`, `debian/compat` 13, `Standards-Version: 4.6.2` ; `postinst` `systemctl enable --now`, `prerm` `systemctl stop`. Première version : `0.1.0-1~trixie1`.
- **En-tête SPDX `LicenseRef-CMSD-1.0`** sur **tout** fichier créé (y compris `.md`) : `python3 scripts/license-headers.py --fix <fichier>`.
- **Mode observation** : DeviceLab démarre sans jamais attaquer de lui-même ; un passage n'est lancé que par le geste admin `POST /passer`.
- **Réutilisation sans duplication** : importer `sas_banc.*` et lancer le binaire `sbx-banc-puits` existant ; ne pas réécrire ces logiques. Toute copie d'un fichier d'infrastructure (nft, config LXC) est justifiée par l'indépendance du pont, non par un fork de logique.

## Points de revue (couverts par les tests des tâches citées)

- **Services de la victime absents** (le firmware ne lie pas de telnet / port fermé) : l'attaque n'a pas de cible → le rapport doit l'écrire (`attaque: cible_injoignable`) et le passage se terminer proprement, jamais pendre. → Tâche 6.
- **Décor/arch de la session ≠ arch du modèle** (session MIPS rejouée sur une caméra ARM) : refus clair `arch_incompatible` avant toute création de clone, audité. → Tâche 7.
- **Delta overlay qui gonfle** (le robot remplit le disque) : relevé borné (entrées, octets, durée — `diff.couche_haute`) et cgroup `memory.max` ; le passage reste fini et destructeur. → Tâche 5, Tâche 7.
- **Collision de port du puits** (instance DeviceLab et puits du banc tournent ensemble sur gk6) : le puits DeviceLab lie une IP distincte (10.102.0.1) ; un échec de `bind` refuse le passage (`preuve_isolement`) et s'audite, jamais de démarrage de clone sans puits. → Tâche 3.
- **Fuite d'adresse dans les réponses de la victime** (bannière telnet, IP affichée) : tout texte de scénario/rapport servi en lecture passe par `masquer()` ; test d'une réponse contenant une IPv4/IPv6. → Tâche 9, Tâche 10.

---

## Décisions d'architecture (tranchées ici)

Reprises dans les tâches ; listées une fois pour la revue du propriétaire.

1. **Réutilisation du puits** : seconde instance du **même binaire** `/usr/sbin/sbx-banc-puits` (livré par `secubox-sas-banc`, dépendance), lancée par `secubox-devicelab-puits.service` avec `-adresse 10.102.0.1 -etat /var/lib/secubox-devicelab -run /run/secubox-devicelab`. Le binaire est déjà paramétrable (`cmd/sbx-banc-puits/main.go`, flags `-adresse/-etat/-run`). Aucun code Go dupliqué.
2. **Pont et nft propres** : `br-devlab` 10.102.0.0/24, puits = 10.102.0.1 ; table `inet secubox_devicelab`, même structure prouvée que `packages/secubox-sas-banc/nft/secubox-sas-banc.nft` (forward DROP, redirection DNS 53→15353, 80→18080, 443→18443, 21→12121, 69→16969, autre→19999), adaptée au sous-réseau. Pont indépendant pour ne jamais interférer avec un passage du banc qui tourne en même temps sur gk6.
3. **Instantané avant/après** (question ouverte tranchée) : la couche **basse** de l'overlay (rootfs du modèle, jamais écrite) EST l'« avant » ; la couche **delta** (`<clone>/overlay/delta`) EST l'« après ». Le diff = énumération du delta par `sas_banc.diff.couche_haute`. Aucun double snapshot coûteux.
4. **Redémarrage simulé** (question ouverte tranchée) : `arreter` puis `demarrer` le **même clone**, overlay delta **conservé sur disque**. Ce qui réapparaît après relance (processus relancé par l'init/cron du firmware, fichier recréé) = persistance prouvée ; le delta est confronté à `sas_banc.diff.persistant()`.
5. **Attaque = rejeu réseau** : la session captée (JSONL de sas-telnet) est lue par `sas_banc.rejeu.lire_session`, puis ses commandes sont **rejouées sur le réseau** vers le service telnet de la victime par un client `rejeu_reseau` propre à DeviceLab (la victime est la cible ; on n'exécute pas l'échantillon dans le clone comme le banc). Le scénario produit garde le format relisible du banc (`scenario.json`).
6. **Outil d'extraction** (question ouverte tranchée) : `binwalk` + `unsquashfs` (paquets Debian), dans un **geste admin hors ligne audité** `secubox-devicelab-image extraire`, HORS du ctl appelable par sudoers. Le rootfs produit est root, en lecture seule, sous `/data/devicelab/images/<modele>/<version>/rootfs/`. Les octets du firmware ne sont **pas** versionnés ; le dépôt ne porte que le TOML du modèle et le geste d'extraction.
7. **Première image caméra ARM** (question ouverte tranchée, licence à confirmer en Tâche 2) : **OpenIPC** (https://openipc.org, dépôt `OpenIPC/firmware`), firmware libre de caméras IP (GPLv2 + composants permissifs), cible ARM (SoC HiSilicon hi35xx). Repli nommé si la redistribution binaire d'OpenIPC ne convient pas : une archive de **sources GPL** publiée par un fabricant, reconstruite. La licence exacte de la version choisie est **vérifiée et notée** avant de figer le modèle.
8. **Niveaux L0–L4** : définis et calculés **dans le rapport figé** dès le LOT 1 (module `niveaux.py`), chaque événement classé L0–L4 + technique ATT&CK + phase. La matrice qui s'allume en direct (SSE) reste au LOT 2 ; ici la donnée est juste figée dans `rapport.json`. (Écart assumé au découpage de la spec, qui plaçait « niveaux » au LOT 2 : la tâche demande de trancher les niveaux maintenant. À confirmer par le propriétaire.)
9. **Destruction** : réutilise `sas_banc.detruire.detruire(nom, clones=…, proprietaire=…)` (déjà paramétrable) avec les chemins DeviceLab ; jamais `lxc-destroy`.

---

## Structure des fichiers du paquet

```
packages/secubox-devicelab/
  debian/            control, changelog, compat(13), rules, postinst, prerm, postrm, source/format
  devicelab/         __init__.py, modeles.py, clone.py, rejeu_reseau.py, passage.py, niveaux.py, rapport.py
  api/               __init__.py, main.py
  sbin/              secubox-devicelabctl, secubox-devicelab-verifie, secubox-devicelab-prep,
                     secubox-devicelab-detruire, secubox-devicelab-image
  nft/               secubox-devicelab.nft
  lxc/               commun.conf, modele.conf.in
  systemd/           secubox-devicelab-prep.service, secubox-devicelab-puits.service,
                     secubox-devicelab@.service, secubox-devicelab-api.service
  apparmor/          secubox-devicelab-api, secubox-devicelab-puits
  nginx/             devicelab.conf
  menu.d/            480-devicelab.json
  conf/              devicelab.toml
  modeles.d/         camera-arm-openipc.toml        (modèle exemple, pointe vers l'image hors dépôt)
  www/devicelab/     index.html, i18n/{fr-FR,en-US,en-GB,de-DE,es-ES,it-IT}.json
  README.md
  tests/             conftest.py, faux_ctl.py, test_modeles.py, test_prep_nft.py, test_verifie.py,
                     test_clone.py, test_rejeu_reseau.py, test_passage.py, test_niveaux.py,
                     test_rapport.py, test_api.py, test_page.py
```

Chaque fichier créé reçoit l'en-tête SPDX dès sa création.

---

### Tâche 1 : squelette du paquet et enregistrement

**Files:**
- Create: `packages/secubox-devicelab/debian/{control,changelog,compat,rules,postinst,prerm,postrm}`, `packages/secubox-devicelab/debian/source/format`, `packages/secubox-devicelab/devicelab/__init__.py`, `packages/secubox-devicelab/README.md`
- Modify: `packages/secubox-meta/arbre.yaml` (une ligne, puis `gen-meta.py`), `.github/workflows/backend-tests.yml` (entrée de matrice)
- Test: `packages/secubox-devicelab/tests/test_import.py`

**Interfaces:**
- Produces: paquet `secubox-devicelab` constructible (`Depends:` au moins `secubox-sas-banc (>= 0.14~)`, `secubox-core (>= 1.8.61)`, `lxc`, `nftables`, `iproute2`, `qemu-user-static`, `binwalk`, `squashfs-tools`, `strace`, `tcpdump`, `apparmor`, `adduser`, `sudo`, `uidmap`, `python3 (>= 3.11)`, `python3-fastapi`, `python3-uvicorn`) ; version `0.1.0-1~trixie1`. Modèle : `packages/secubox-sas-banc/debian/control`.

- [ ] **Étape 1 : écrire le test d'import qui échoue**

```python
# test_import.py
def test_paquet_enregistre():
    arbre = Path("packages/secubox-meta/arbre.yaml").read_text()
    assert "secubox-devicelab" in arbre

def test_version_trixie():
    cl = Path("packages/secubox-devicelab/debian/changelog").read_text()
    assert cl.splitlines()[0].startswith("secubox-devicelab (0.1.0-1~trixie1) trixie")
```

- [ ] **Étape 2 : lancer les tests, vérifier l'échec** — `pytest packages/secubox-devicelab/tests/test_import.py -v` → FAIL (fichiers absents).
- [ ] **Étape 3 : créer `debian/control` (champs ci-dessus), `changelog` (`0.1.0-1~trixie1`, `urgency=medium`), `compat` (`13`), `source/format` (`3.0 (native)` comme le banc), `rules` (`dh $@`, pas de build Go : DeviceLab n'a pas de binaire propre), `postinst`/`prerm`/`postrm` (sh POSIX, `systemctl enable --now`/`stop` des unités ; créer l'utilisateur `secubox-devicelab` par `adduser --system --group`), `devicelab/__init__.py`, `README.md`.** Appliquer l'en-tête SPDX à chacun. Ajouter la ligne dans `arbre.yaml` puis exécuter `packages/secubox-meta/gen-meta.py`. Ajouter l'entrée de matrice `- suite: secubox-devicelab / chemin: packages/secubox-devicelab/tests` dans `backend-tests.yml`.
- [ ] **Étape 4 : lancer les tests** — `pytest packages/secubox-devicelab/tests/test_import.py -v` → PASS.
- [ ] **Étape 5 : commit** — `docs/feat(devicelab): squelette du paquet (ref #4637)`.

---

### Tâche 2 : modèles de victimes (TOML) et chargeur

**Files:**
- Create: `packages/secubox-devicelab/devicelab/modeles.py`, `packages/secubox-devicelab/modeles.d/camera-arm-openipc.toml`, `packages/secubox-devicelab/conf/devicelab.toml`
- Test: `packages/secubox-devicelab/tests/test_modeles.py`

**Interfaces:**
- Produces :
  - `charger(repertoire: Path) -> dict[str, Modele]` — lit tous les `*.toml` de `modeles.d/`.
  - `Modele` (dataclass) : `nom: str`, `emoji: str`, `type: Literal["camera","routeur","nas","box","tv"]`, `socle: Literal["lxc-firmware","kvm","imite"]`, `arch: Literal["arm","aarch64","mips","mipsel"]`, `services: list[int]` (ports exposés), `image: str` (chemin racine du rootfs sous `/data/devicelab/images/<nom>/<version>/rootfs`), `versions: list[str]`, `memoire_max: str`, `duree: int`.
  - `verifier_modele(d: dict) -> Modele` — valide type/socle/arch par liste blanche, refuse un chemin d'image hors `/data/devicelab/images/` ou contenant `..`.
- Consumes : rien.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_charge_le_modele_camera():
    m = modeles.charger(Path("packages/secubox-devicelab/modeles.d"))
    c = m["camera-arm-openipc"]
    assert c.type == "camera" and c.socle == "lxc-firmware" and c.arch in ("arm", "aarch64")
    assert 23 in c.services  # telnet exposé

def test_refuse_socle_inconnu():
    with pytest.raises(ValueError):
        modeles.verifier_modele({"nom": "x", "type": "camera", "socle": "docker", "arch": "arm",
                                 "image": "/data/devicelab/images/x/1/rootfs", "services": [23]})

def test_refuse_image_hors_zone():
    with pytest.raises(ValueError):
        modeles.verifier_modele({"nom": "x", "type": "camera", "socle": "lxc-firmware", "arch": "arm",
                                 "image": "/etc/passwd", "services": [23]})
```

- [ ] **Étape 2 : vérifier l'échec** — `pytest …/test_modeles.py -v` → FAIL.
- [ ] **Étape 3 : implémenter `modeles.py` (signatures ci-dessus), `camera-arm-openipc.toml` (type camera, socle lxc-firmware, arch, services `[23, 80, 554]`, image `/data/devicelab/images/camera-arm-openipc/<version>/rootfs`, un seul `versions`), `conf/devicelab.toml` ([reseau] pont/adresse, [execution] durée/mémoire).** Lecture TOML par `tomllib`.
- [ ] **Étape 4 : vérifier la licence du firmware** — noter dans `README.md` la version OpenIPC retenue, sa licence (GPLv2 + composants permissifs), la preuve de redistribution légale ; si elle ne convient pas, basculer sur le repli sources-GPL et le noter. (Pas de test automatique ; case cochée après vérification manuelle écrite.)
- [ ] **Étape 5 : lancer les tests** → PASS.
- [ ] **Étape 6 : commit** — `feat(devicelab): modèles de victimes TOML (ref #4637)`.

---

### Tâche 3 : réseau isolé — prep, nft, pont, instance du puits

**Files:**
- Create: `packages/secubox-devicelab/nft/secubox-devicelab.nft`, `packages/secubox-devicelab/sbin/secubox-devicelab-prep` (sh), `packages/secubox-devicelab/systemd/secubox-devicelab-prep.service`, `packages/secubox-devicelab/systemd/secubox-devicelab-puits.service`, `packages/secubox-devicelab/apparmor/secubox-devicelab-puits`
- Test: `packages/secubox-devicelab/tests/test_prep_nft.py`

**Interfaces:**
- Produces : table `inet secubox_devicelab` (forward `policy drop`, pas de masquerade/snat, redirections vers 10.102.0.1), pont `br-devlab` 10.102.0.1/24 sans IPv6 ; `/run/secubox-devicelab/puits-pret` posé par le puits. Modèles : `nft/secubox-sas-banc.nft`, `sbin/secubox-sas-banc-prep`, `systemd/secubox-sas-banc-puits.service`.
- Consumes : binaire `/usr/sbin/sbx-banc-puits` (paquet `secubox-sas-banc`).

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_nft_forward_drop_sans_masquerade():
    t = Path("packages/secubox-devicelab/nft/secubox-devicelab.nft").read_text()
    assert "hook forward" in t and "policy drop" in t
    assert "masquerade" not in t and "snat" not in t

def test_puits_service_adresse_dediee():
    s = Path("packages/secubox-devicelab/systemd/secubox-devicelab-puits.service").read_text()
    assert "sbx-banc-puits" in s and "-adresse 10.102.0.1" in s
    assert "-run /run/secubox-devicelab" in s and "-etat /var/lib/secubox-devicelab" in s

def test_prep_essai_pose_larbre(tmp_path):
    subprocess.run(["packages/secubox-devicelab/sbin/secubox-devicelab-prep", "--essai", str(tmp_path)], check=True)
    # mode essai : aucun nft/ip réel, écrit seulement l'arbre de test
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : écrire le `.nft` (table/pont 10.102.0.0/24, mêmes ports de redirection que le banc), `secubox-devicelab-prep` (sh POSIX `set -eu`, `nft -c` avant `nft -f`, pont + sysctls arp/ipv6 ; options `--reseau`, `--suppression`, `--essai RACINE` ; refus de suppression si un clone tourne), les unités `prep.service` (oneshot, `PartOf`/`ReloadPropagatedFrom` de `nftables.service`) et `puits.service` (lance `sbx-banc-puits` sur 10.102.0.1, durcissement + `IPAddressAllow=10.102.0.0/24 127.0.0.1/32` repris du banc), le profil AppArmor du puits.** `sh -n` doit passer sur les scripts.
- [ ] **Étape 4 : lancer les tests + `nft -c -f …` localement si disponible** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): réseau isolé br-devlab + instance du puits (ref #4637)`.

---

### Tâche 4 : ctl root, vérificateur de config LXC, modèle LXC

**Files:**
- Create: `packages/secubox-devicelab/sbin/secubox-devicelabctl` (sh), `packages/secubox-devicelab/sbin/secubox-devicelab-verifie` (python3 -I), `packages/secubox-devicelab/sbin/secubox-devicelab-image` (sh), `packages/secubox-devicelab/lxc/commun.conf`, `packages/secubox-devicelab/lxc/modele.conf.in`, `packages/secubox-devicelab/debian/secubox-devicelab.sudoers`
- Test: `packages/secubox-devicelab/tests/test_verifie.py`, extension de `tests/faux_ctl.py`

**Interfaces:**
- Produces :
  - `secubox-devicelabctl VERBE [ARG...]` — verbes FIXES, arguments validés par motif strict : `preuve`, `creer NOM MODELE`, `demarrer NOM`, `arreter NOM`, `etat NOM`, `veth NOM`, `tracer NOM` (strace -f -o /dev/stderr sur l'init du clone), `relever NOM`, `couche-haute NOM`, `capture-debut ID VETH`, `capture-fin ID`, `redemarrer NOM`, `detruire NOM`, `audit EVENEMENT ID RAISON`. `NOM = devlab-<ID>`, `ID = AAAAMMJJhhmmss-<8 hex>`. Mode essai `SECUBOX_DEVICELAB_ESSAI=<racine>` (refusé sous root). Modèle : `packages/secubox-sas-banc/sbin/secubox-sas-bancctl`.
  - `secubox-devicelab-verifie CONFIG [--copie DEST]` — n'autorise que `lxc.include` de `commun.conf` (une fois), `lxc.uts.name`, `lxc.net.0.hwaddr`, `lxc.rootfs.path` en `overlay:<modele-rootfs>:/data/lxc/devicelab-clones/<nom>/...` où `<modele-rootfs>` est sous `/data/devicelab/images/`. Modèle : `packages/secubox-sas-banc/sbin/secubox-sas-banc-verifie`.
  - `secubox-devicelab-image extraire FIRMWARE MODELE VERSION` — geste HORS ligne (binwalk + unsquashfs), produit un rootfs root en lecture seule ; injecte `qemu-<arch>-static` ; audité. HORS sudoers.
- Consumes : `secubox-devicelab-prep` (Tâche 3) pour `preuve`.

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_verifie_refuse_cle_non_autorisee(tmp_path):
    cfg = tmp_path / "devlab-20261210000000-deadbeef" / "config"; cfg.parent.mkdir(parents=True)
    cfg.write_text("lxc.include = /usr/share/secubox-devicelab/commun.conf\nlxc.cap.keep = sys_admin\n")
    r = subprocess.run(["packages/secubox-devicelab/sbin/secubox-devicelab-verifie", str(cfg)])
    assert r.returncode == 1

def test_verifie_accepte_overlay_dimage(tmp_path):
    cfg = _config(tmp_path, "lxc.rootfs.path = overlay:/data/devicelab/images/camera-arm-openipc/1/rootfs:"
                            "/data/lxc/devicelab-clones/devlab-…/overlay/delta")
    assert subprocess.run([VERIFIE, str(cfg)]).returncode == 0

def test_ctl_refuse_nom_hors_motif():
    r = subprocess.run([CTL, "creer", "pas-un-nom", "camera-arm-openipc"],
                       env={"SECUBOX_DEVICELAB_ESSAI": "/tmp/x"}, capture_output=True)
    assert r.returncode == 2
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : écrire `secubox-devicelab-verifie` (copie adaptée du vérificateur du banc, clés autorisées ci-dessus), `secubox-devicelabctl` (verbes + validation `nom_ok`/`id_ok`/`veth_ok`, mode essai, `creer` par `lxc-copy -s -B overlay` du modèle LXC `devicelab-modele-<modele>`, `tracer`/`redemarrer`, audit journal), `secubox-devicelab-image` (binwalk+unsquashfs, assemblage SANS extractall nu — chaque entrée résolue), `lxc/commun.conf` (idmap non privilégié propre à DeviceLab, tmpfs, veth sur `br-devlab` 10.102.0.2/24 gw 10.102.0.1, seccomp, cgroups `memory.max`/`pids.max`/`cpu.max`, deny inet6/raw/packet), `lxc/modele.conf.in`, `debian/secubox-devicelab.sudoers` (secubox-devicelab → verbes FIXES du ctl).** `sh -n`/`shellcheck` propres.
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): ctl root, vérificateur LXC, extraction d'image (ref #4637)`.

---

### Tâche 5 : cycle de vie du clone (Generate / Destroy)

**Files:**
- Create: `packages/secubox-devicelab/devicelab/clone.py`, `packages/secubox-devicelab/sbin/secubox-devicelab-detruire` (python3 -I), `packages/secubox-devicelab/systemd/secubox-devicelab@.service`
- Test: `packages/secubox-devicelab/tests/test_clone.py`, `packages/secubox-devicelab/tests/faux_ctl.py`

**Interfaces:**
- Produces :
  - `Chemins(racine: Path|None)` : `.clones` = `data/lxc/devicelab-clones`, `.run` = `run/secubox-devicelab`, `.passages` = `var/lib/secubox-devicelab/passages`, `.puits_pret`, `.passage_courant`, `.verrou`. Modèle : `sas_banc.clone.Chemins`.
  - `Clone(chemins, nom)` avec `.creer(modele)`, `.demarrer(attente)`, `.veth()`, `.arreter()`, `.redemarrer()`, `.couche_haute()`, `.detruire()` — chacun via `ctl(verbe, …)` (sous-processus `sudo -n secubox-devicelabctl`). `MOTIF_NOM = devlab-<id>`.
  - `ctl(verbe, *args, delai=60)` / `ctl_flux(...)` — repris à l'identique dans leur forme de `sas_banc.clone` (sous-processus validés). `ErreurDevicelab(raison)`.
  - `secubox-devicelab-detruire NOM` — appelle `sas_banc.detruire.detruire(nom, clones="/data/lxc/devicelab-clones", proprietaire=<uid racine du clone>)`.
- Consumes : ctl de la Tâche 4 ; `sas_banc.detruire.detruire` (réutilisé).

- [ ] **Étape 1 : écrire les tests qui échouent** (doubles de ctl dans `faux_ctl.py`, patron `packages/secubox-sas-banc/tests/faux_banc.py`)

```python
def test_creer_puis_detruire(faux_ctl, chemins):
    c = clone.Clone(chemins, "devlab-20261210000000-deadbeef")
    c.creer("camera-arm-openipc"); assert faux_ctl.verbes[0][:2] == ["creer", "devlab-20261210000000-deadbeef"]
    assert c.detruire() is True

def test_nom_invalide_refuse(chemins):
    with pytest.raises(clone.ErreurDevicelab):
        clone.Clone(chemins, "pas-un-nom")

def test_redemarrer_conserve_le_delta(faux_ctl, chemins):
    c = clone.Clone(chemins, "devlab-20261210000000-deadbeef"); c.redemarrer()
    assert ["arreter", "devlab-20261210000000-deadbeef"] in faux_ctl.verbes
    assert ["demarrer", "devlab-20261210000000-deadbeef"] in faux_ctl.verbes
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `clone.py` (signatures ci-dessus, en réutilisant la forme de `sas_banc.clone`), `secubox-devicelab-detruire` (délègue à `sas_banc.detruire.detruire`), l'unité `secubox-devicelab@.service` (patron du banc : `ExecStartPre=+secubox-devicelab-verifie … --copie …`, `ExecStart=lxc-start -F …`, `RuntimeMaxSec=300`, `BindsTo`/`Requisite` du puits, `AssertPathExists=/run/secubox-devicelab/puits-pret`).**
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): cycle de vie du clone victime (ref #4637)`.

---

### Tâche 6 : attaque — rejeu réseau de la session vers la victime

**Files:**
- Create: `packages/secubox-devicelab/devicelab/rejeu_reseau.py`
- Test: `packages/secubox-devicelab/tests/test_rejeu_reseau.py`

**Interfaces:**
- Produces :
  - `rejouer(cible: tuple[str, int], info: dict, duree: int, repere: tuple[float, float]) -> dict` — ouvre une connexion telnet (socket brute) vers `cible` (ex. `("10.102.0.2", 23)`), joue chaque commande de `info["commandes"]` (de `sas_banc.rejeu.lire_session`), lit la réponse bornée après chaque commande, renvoie un scénario au format `secubox-sas-banc/scenario/1` : `{format, session, decor, etapes: [{n, commande, t_session, jouee, debut, fin, sortie, flux: []}], interrompu_a}`.
  - En cas d'injoignabilité : renvoie `{"erreur": "cible_injoignable", "etapes": []}` sans pendre (délai de connexion borné).
- Consumes : `sas_banc.rejeu.lire_session` / `lire_bruts` (lecture de session, réutilisé), `sas_banc.rejeu.separer_strace` (si la réponse porte des lignes de trace), format `scenario` de `sas_banc.rejeu.scenario`.

- [ ] **Étape 1 : écrire les tests qui échouent** (serveur telnet factice local en fixture : accepte, répond un prompt, renvoie l'écho)

```python
def test_rejoue_les_commandes(faux_telnet, session_jsonl):
    info = rejeu.lire_bruts(session_jsonl)
    sc = rejeu_reseau.rejouer(faux_telnet.adresse, info, duree=10, repere=(0.0, 0.0))
    assert sc["format"] == "secubox-sas-banc/scenario/1"
    assert [e["commande"] for e in sc["etapes"]] == [c["commande"] for c in info["commandes"]]
    assert all(e["jouee"] for e in sc["etapes"])

def test_cible_injoignable_ne_pend_pas():
    sc = rejeu_reseau.rejouer(("10.102.0.2", 23), {"commandes": [{"n": 1, "commande": "ls"}]}, duree=2, repere=(0.0, 0.0))
    assert sc["erreur"] == "cible_injoignable"

def test_reponse_avec_ip_est_conservee_brute(faux_telnet_ip):
    # le masquage est fait à la LECTURE par l'API, pas ici ; le scénario garde le brut
    sc = rejeu_reseau.rejouer(faux_telnet_ip.adresse, _info_une_commande(), duree=5, repere=(0.0, 0.0))
    assert "192.168.1.1" in sc["etapes"][0]["sortie"]
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `rejeu_reseau.py` (socket avec délai de connexion et de lecture bornés, réponse plafonnée par commande, horodatage via `repere` comme `sas_banc.rejeu._horodater`).** Aucune commande n'est interprétée côté hôte : elles sont envoyées telles quelles sur la socket.
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): rejeu réseau de session vers la victime (ref #4637)`.

---

### Tâche 7 : orchestrateur du passage (Generate → Attack → Observe → Destroy)

**Files:**
- Create: `packages/secubox-devicelab/devicelab/passage.py`
- Test: `packages/secubox-devicelab/tests/test_passage.py`

**Interfaces:**
- Produces :
  - `passer(modele_nom: str, session: Path, duree: int|None=None, chemins: Chemins|None=None) -> Path` — enchaîne : vérifier durée → charger le modèle (`modeles.charger`) → **refus `arch_incompatible`** si le décor/arch de la session ne correspond pas à `modele.arch` (audité, avant tout clone) → verrou (un seul passage) → nettoyage des restes → `preuve` d'isolement (refus `preuve_isolement` sinon) → écrire l'identifiant courant → `clone.creer(modele)` → `preuve` refaite → `clone.demarrer()` → attendre que les services lient (sondage borné des ports `modele.services`) → `capture-debut` (pcap) → `tracer` (strace hôte) → `rejeu_reseau.rejouer((ip_victime, port), info, …)` → `capture-fin` → **redémarrage simulé** (`clone.redemarrer()`) + nouvelle attente → relevé de la couche haute (`clone.couche_haute()` → `sas_banc.diff`) → classer la persistance (`sas_banc.diff.persistant`, survie au redémarrage) → `clone.arreter()` → `clone.detruire()` (TOUJOURS, même en erreur) → `rapport.ecrire(...)`. Renvoie le dossier du passage.
  - `nettoyer(chemins)`, `audit(evenement, ident, raison)` — forme reprise de `sas_banc.passage`.
- Consumes : Tâches 2, 5, 6 ; `sas_banc.contacts.analyser_pcap` + `lire_c2_groupes` (pcap/C2), `sas_banc.traces.sections` + `sas_banc.rejeu.separer_strace` (strace hôte), `sas_banc.diff.couche_haute`/`persistant`, `sas_banc.extraits` (contexte), `sas_banc.zipae.ecrire` (via Tâche 9).

- [ ] **Étape 1 : écrire les tests qui échouent** (doubles de ctl + puits + modèle, patron `packages/secubox-sas-banc/tests/test_passage.py` et `tests/test_modele_isolement.py`)

```python
def test_refuse_arch_incompatible(env_essai):
    # session de décor mips, modèle arch arm
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer("camera-arm-openipc", session_mips, chemins=env_essai.chemins)
    assert e.value.raison == "arch_incompatible"

def test_passage_detruit_le_clone_meme_en_echec(env_essai_qui_echoue):
    d = passage.passer("camera-arm-openipc", session_ok, chemins=env_essai_qui_echoue.chemins)
    r = json.loads((d / "rapport.json").read_text())
    assert r["clone_detruit"] is True

def test_persistance_prouvee_si_survit_au_redemarrage(env_essai):
    d = passage.passer("camera-arm-openipc", session_ok, chemins=env_essai.chemins)
    r = json.loads((d / "rapport.json").read_text())
    assert any(p["persistance_prouvee"] for p in r["persistance"])  # fichier /etc présent après relance
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `passage.py` (ordre ci-dessus, verrou `flock` comme le banc, `try/finally` qui détruit toujours le clone).** Réutiliser les helpers publics de `sas_banc` ; pour le drainage de la sortie strace hôte, réutiliser la séparation par ligne de `sas_banc.rejeu.separer_strace` et le découpage en sections de `sas_banc.traces.sections`.
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): orchestrateur du passage (ref #4637)`.

---

### Tâche 8 : niveaux d'alerte L0–L4

**Files:**
- Create: `packages/secubox-devicelab/devicelab/niveaux.py`
- Test: `packages/secubox-devicelab/tests/test_niveaux.py`

**Interfaces:**
- Produces :
  - `classer(rapport: dict) -> list[dict]` — pour chaque effet observé, un événement `{niveau: "L0".."L4", emoji, technique: "T…"|None, phase: str, preuve: str}`. Règles de la spec : **L4** persistance prouvée / C2 actif / ordre d'attaque reçu ; **L3** exécution d'une charge / identifiants par défaut acceptés ; **L2** fichiers cachés / effacement / tentative latérale ; **L1** découverte / téléchargement ; **L0** attaque déclenchée mais captée par le puits (0 octet sorti).
  - `compteurs(evenements: list[dict]) -> dict[str, int]` — nombre par niveau.
  - Table `EMOJIS = {"L4":"🟥","L3":"🟧","L2":"🟨","L1":"🟦","L0":"🟩"}`.
- Consumes : le `rapport` de la Tâche 7 (persistance, scénario, contacts/c2, executions). Réutilise `sas_banc.alerte.TECHNIQUES_ROUGES` et la logique de `sas_banc.alerte.niveau` comme source d'inspiration, sans la dupliquer (mapping propre aux cinq niveaux).

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_persistance_prouvee_est_L4():
    ev = niveaux.classer({"persistance": [{"chemin": "/etc/init.d/rcS", "persistance_prouvee": True}]})
    assert any(e["niveau"] == "L4" for e in ev)

def test_attaque_captee_par_le_puits_est_L0():
    ev = niveaux.classer({"c2": [], "contacts_total": 3, "octets_sortis": 0, "scenario": {"etapes": [{"jouee": True}]}})
    assert any(e["niveau"] == "L0" for e in ev)

def test_compteurs():
    c = niveaux.compteurs([{"niveau": "L4"}, {"niveau": "L4"}, {"niveau": "L1"}])
    assert c["L4"] == 2 and c["L1"] == 1
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `niveaux.py` (signatures et table ci-dessus).**
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): niveaux d'alerte L0–L4 (ref #4637)`.

---

### Tâche 9 : rapport figé (JSON) et zip AES « infected »

**Files:**
- Create: `packages/secubox-devicelab/devicelab/rapport.py`
- Test: `packages/secubox-devicelab/tests/test_rapport.py`

**Interfaces:**
- Produces :
  - `ecrire(dossier: Path, rapport: dict) -> None` — écrit `rapport.json` **atomiquement** (patron `sas_banc.passage._ecrire_atomique`), avec les clés : `id`, `modele`, `version`, `arch`, `debut`, `fin`, `duree`, `erreur`, `clone_detruit`, `scenario`, `fichiers`, `persistance` (chacune avec `persistance_prouvee`), `contacts_groupes`, `c2`, `c2_groupes`, `executions`, `extraits`, `niveaux` (`niveaux.classer`), `compteurs`, `octets_sortis` (doit valoir 0), `textes` (listés), format `secubox-devicelab/rapport/1`.
  - `textes_chiffres(dossier: Path, textes: list[tuple[str, bytes]]) -> list[dict]` — petits fichiers texte chiffrés dans `textes.zip` via `sas_banc.zipae.ecrire` (mot de passe « infected »), jamais de clair sur disque (patron `sas_banc.passage._garder_textes`).
- Consumes : Tâches 7, 8 ; `sas_banc.zipae.ecrire` (chiffrement réutilisé).

- [ ] **Étape 1 : écrire les tests qui échouent**

```python
def test_rapport_fige_porte_le_format_et_les_niveaux(tmp_path):
    rapport.ecrire(tmp_path, {"id": "…", "modele": "camera-arm-openipc", "persistance": [], "scenario": {"etapes": []}})
    r = json.loads((tmp_path / "rapport.json").read_text())
    assert r["format"] == "secubox-devicelab/rapport/1" and "niveaux" in r and r["octets_sortis"] == 0

def test_textes_chiffres_jamais_en_clair(tmp_path):
    liste = rapport.textes_chiffres(tmp_path, [("rootfs", {"chemin": "/etc/x", "contenu": b"secret"})])
    assert (tmp_path / "textes.zip").exists()
    assert b"secret" not in (tmp_path / "textes.zip").read_bytes()
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `rapport.py` (signatures ci-dessus, `niveaux.classer`/`compteurs` appelés ici).**
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): rapport figé JSON + zip AES (ref #4637)`.

---

### Tâche 10 : API FastAPI, socket, nginx, systemd, AppArmor

**Files:**
- Create: `packages/secubox-devicelab/api/__init__.py`, `packages/secubox-devicelab/api/main.py`, `packages/secubox-devicelab/systemd/secubox-devicelab-api.service`, `packages/secubox-devicelab/apparmor/secubox-devicelab-api`, `packages/secubox-devicelab/nginx/devicelab.conf`, `packages/secubox-devicelab/menu.d/480-devicelab.json`
- Test: `packages/secubox-devicelab/tests/test_api.py`

**Interfaces:**
- Produces (gardes explicites ; masquage des adresses à la lecture) :
  - `GET /health` → `{"status":"ok"}`.
  - `GET /modeles` (`require_lecture`) → liste des modèles (nom, emoji, type, arch, services).
  - `GET /passages` (`require_lecture`) → résumés (sans adresse).
  - `GET /passages/{id}` (`require_lecture`) → rapport masqué (`masquer()` repris de `sas_banc` / `api/main.py`), niveaux + compteurs, scénario (sorties masquées), persistance.
  - `GET /passages/{id}.zip` (`require_jwt`) → archive AES « infected ».
  - `POST /passer` (`require_jwt`, en-tête `X-SBX-Geste: 1`) → dépose `/run/secubox-devicelab/demande-file` (l'API ne lance rien elle-même ; corps `{modele, session}`).
  - **Pas de route `/direct`/SSE** (LOT 1 = relecture sans direct).
  - Socket `/run/secubox/devicelab.sock`.
- Consumes : Tâches 7, 9 ; `secubox_core.auth.require_jwt`/`require_lecture`.

- [ ] **Étape 1 : écrire les tests qui échouent** (TestClient, patron `packages/secubox-sas-banc/tests/test_api.py`)

```python
def test_passer_exige_le_geste(client_admin):
    assert client_admin.post("/passer", json={"modele": "camera-arm-openipc", "session": "s1"}).status_code == 400

def test_passage_masque_les_adresses(client_lecture, passage_avec_ip):
    r = client_lecture.get(f"/passages/{passage_avec_ip}")
    assert "<ip>" in r.text and "192.168.1.1" not in r.text

def test_zip_exige_jwt(client_lecture):
    assert client_lecture.get("/passages/20261210000000-deadbeef.zip").status_code in (401, 403)

def test_pas_de_route_direct(client_lecture):
    assert client_lecture.get("/passages/20261210000000-deadbeef/direct").status_code == 404
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : implémenter `api/main.py` (routes/gardes ci-dessus, `masquer()` repris, identifiant validé par motif, aucune donnée du client ne devient un chemin), l'unité `secubox-devicelab-api.service` (durcissement complet du modèle `secubox-sas-banc-api.service` : `User=secubox-devicelab`, `ProtectSystem=strict`, `ReadWritePaths=/run/secubox -/run/secubox-devicelab`, `RestrictAddressFamilies=AF_UNIX`, `UMask=0027`, `ExecStartPre=+/bin/rm -f` de la socket, `chmod 660` après bind), le profil AppArmor enforce de l'API (lecture des passages, dépôt de la demande, deny des secrets, socket Unix seulement), la route nginx (`/api/v1/devicelab/` → socket), le `menu.d/480-devicelab.json` (catégorie de la charte, id classé dans `packages/secubox-hub/espaces.json`).**
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): API locale, socket, nginx, systemd, AppArmor (ref #4637)`.

---

### Tâche 11 : page Aurora (relecture, sans direct) + i18n

**Files:**
- Create: `packages/secubox-devicelab/www/devicelab/index.html`, `packages/secubox-devicelab/www/devicelab/i18n/{fr-FR,en-US,en-GB,de-DE,es-ES,it-IT}.json`
- Test: `packages/secubox-devicelab/tests/test_page.py`

**Interfaces:**
- Produces : page conforme à la charte Aurora (`.claude/AURORA-REFERENCE.md`), servie par le pilotage (admin.gk6) depuis `/usr/share/secubox/www/devicelab/` ; lit `GET /api/v1/devicelab/{modeles,passages,passages/<id>}` ; **données réelles uniquement**, texte venu d'un passage posé en `textContent` (jamais HTML), mesure absente = « — » ; niveaux L0–L4 affichés avec leur emoji, parc des victimes par emoji de type, persistance et preuves. **Pas de panneau direct/SSE.** Modèle : `packages/secubox-sas-banc/www/sas-banc/index.html`.
- Consumes : Tâche 10.

- [ ] **Étape 1 : écrire les tests qui échouent** (patron `packages/secubox-sas-banc/tests/test_page_labo.py`)

```python
def test_page_lit_lapi_devicelab():
    h = Path(".../www/devicelab/index.html").read_text()
    assert "/api/v1/devicelab/passages" in h

def test_page_sans_direct_sse():
    h = Path(".../www/devicelab/index.html").read_text()
    assert "EventSource" not in h and "/direct" not in h

def test_niveaux_emojis_presents():
    h = Path(".../www/devicelab/index.html").read_text()
    assert all(e in h for e in ("🟥", "🟧", "🟨", "🟦", "🟩"))

def test_i18n_complet():
    fr = json.loads(Path(".../i18n/fr-FR.json").read_text())
    for lang in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
        assert set(json.loads(Path(f".../i18n/{lang}.json").read_text())) == set(fr)
```

- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : écrire `index.html` (charte Aurora, lecture bornée, niveaux + parc + persistance, sans SSE) et les six catalogues i18n (fr-FR source, clés identiques partout, jamais traduire un identifiant technique).**
- [ ] **Étape 4 : lancer les tests** → PASS.
- [ ] **Étape 5 : commit** — `feat(devicelab): page Aurora en relecture (ref #4637)`.

---

### Tâche 12 : empaquetage complet, suivi, validation gk6

**Files:**
- Modify: `packages/secubox-devicelab/debian/rules` (install de toutes les ressources), `packages/secubox-devicelab/README.md`, `.claude/MIGRATION-MAP.md`, `.claude/WIP.md`, `.claude/HISTORY.md`
- Test: `packages/secubox-devicelab/tests/test_paquet_complet.py`

**Interfaces:**
- Produces : paquet `.deb` installable (toutes unités, profils, nft, lxc, www, menu.d, ctl, sudoers posés aux bons chemins), `postinst`/`prerm` enable/stop des unités. Modèle d'install : `packages/secubox-sas-banc/debian/rules`.

- [ ] **Étape 1 : écrire le test qui échoue** — `test_paquet_complet.py` : vérifie que `debian/rules` installe chaque fichier attendu (ctl, verifie, prep, image, detruire, api, www, i18n, nft, commun.conf, les 4 unités, les 2 profils AppArmor, nginx, menu.d, sudoers) et que la version du changelog est répercutée partout (`grep` d'une version figée).
- [ ] **Étape 2 : vérifier l'échec** → FAIL.
- [ ] **Étape 3 : compléter `debian/rules` (override_dh_auto_install), les scripts de maintenance, le README (API, modèle TOML, cycle, limites, source du firmware et sa licence).** Lancer `scripts/avant-commit.sh`.
- [ ] **Étape 4 : construire et vérifier** — `dpkg-buildpackage -b` (ou équivalent du dépôt) ; `pytest packages/secubox-devicelab/tests -v` → PASS.
- [ ] **Étape 5 : valider sur gk6** (guidé par le terrain, hors CI) — publier sur `apt.secubox.in`, installer sur gk6, extraire une image OpenIPC par `secubox-devicelab-image`, lancer UN passage avec une vraie session captée par gk2, vérifier : clone créé et détruit, 0 octet dehors (`preuve` + compteurs nft du drop), rapport figé lisible, page en relecture. Écrire l'état réellement atteint (fusionné / empaqueté / publié / installé / validé) dans `HISTORY.md` et `WIP.md`. Ne pas cocher tant que la validation gk6 n'est pas faite ; sinon écrire `VALIDATION : NON TESTÉE`.
- [ ] **Étape 6 : commit** — `feat(devicelab): empaquetage complet et suivi (ref #4637)`.

---

## Auto-revue

1. **Couverture de la spec** — Generate (T5/T7), Attack (T6/T7), Observe (T7 : pcap, diff overlay avant/après, strace hôte, redémarrage simulé), Destroy (T5/T7, toujours), rapport figé JSON (T9), page en relecture sans direct (T11), socle `lxc-firmware` + une caméra ARM (T2/T4), modèle TOML `/etc/secubox/devicelab/modeles.d/` (T2), API + socket (T10), ctl root (T4), niveaux L0–L4 (T8), systemd/AppArmor/compte dédié/audit (T3/T4/T5/T10), nft DEFAULT DROP + puits (T3), réutilisation du banc sans duplication (puits binaire T3 ; `sas_banc.*` dans T5/T6/T7/T9). Questions ouvertes de la spec tranchées : outil d'extraction (T4, binwalk/unsquashfs), format de l'instantané avant/après (overlay bas/delta, T7), forme du redémarrage simulé (relance du même clone, T7), source de la première image (OpenIPC, licence vérifiée T2). Aucun trou identifié.
2. **Granularité** — chaque étape porte un test nommé avec assertions ou une signature précise ; aucune étape « gérer les cas limites » vague.
3. **Cohérence des types** — `Chemins`/`Clone`/`ctl`/`ErreurDevicelab` (T5) réutilisés tels quels par T7 ; `rejeu_reseau.rejouer(...)->scenario` (T6) consommé par T7 ; `niveaux.classer`/`compteurs` (T8) appelés dans `rapport.ecrire` (T9) ; `rapport` (T9) servi masqué par l'API (T10) puis lu par la page (T11). Noms stables (`devlab-<id>`, `secubox_devicelab`, 10.102.0.1).
4. **Points de revue** — les cinq classes listées ont chacune leur test dans la tâche propriétaire (T6 cible injoignable + fuite d'IP brute, T7 arch incompatible + destruction en échec, T3 adresse dédiée du puits, T5/T7 delta borné, T9/T10 masquage).
5. **Proportion** — le plan encode surtout des interfaces et des chemins de réutilisation ; les blocs de code se limitent aux noms de tests, aux assertions et aux signatures, jamais aux corps.
