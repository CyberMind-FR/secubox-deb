<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HISPER phase 1 — gk1 en direct, gk2 en secours (plan d'implémentation)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `gk1.secubox.in` et `*.gk1.secubox.in` publiés avec deux A (gk1 82.65.224.119, gk2 82.67.100.75), gk1
servant ses noms en direct avec son propre certificat joker, gk2 continuant à les relayer par le maillage.

**Architecture:** on réutilise l'existant : `secubox-dns-joker` (Gandi LiveDNS) gagne un verbe `publier` multi-A ;
`secubox-relais-maillage` gagne un verbe `joker-local` (le `joker_assure` acme.sh DNS-01 actuel, pour le domaine de
la box elle-même) ; `secubox-dmzctl` ajoute les noms propres de la box à sa garde publique. Les étapes sur les box
(nettoyage, clé, bascule DNS) sont des tâches d'exploitation vérifiées par commande.

**Tech Stack:** Python 3.13 (asyncio, pytest), bash, acme.sh `dns_gandi_livedns`, HAProxy, sbxwaf.

**Spec:** `docs/superpowers/specs/2026-12-07-hisper-multi-wan-design.md` (§6 étapes 1 à 3, §9 décisions).

## Global Constraints

- Gandi seulement ; clés jamais lues par un agent ni écrites en sortie/audit (`providers.json` 0600, `/etc/secubox/secrets/`).
- Jamais écraser un enregistrement que SecuBox n'a pas posé ; une IP publiée est une IPv4 globale.
- TTL des A gérés : 300 s.
- Zone autorisée : `secubox.in` seulement.
- Aucun nom nouveau exposé : la garde publique de gk1 n'ajoute que les noms `*.gk1` déjà routés localement
  (clés de `/etc/secubox/waf/haproxy-routes.json` sous `.gk1.secubox.in`).
- Chaque écriture DNS, émission de certificat et changement de garde écrit une ligne dans `/var/log/secubox/audit.log`.
- Version montée de chaque paquet touché (`X.Y.Z-N~trixie1`, changelog à la main : `dch` absent) ; SPDX CMSD sur tout
  fichier créé ; issue → worktree → PR (`scripts/agent-worktree.sh`).
- Jamais de down/up ni de MTU sur eth2 ; validation de bascule par coupure côté Freebox seulement, avec le propriétaire.

## Review Focus

- Un `*.gk1` déjà présent vers l'IP de gk2 (posé par SecuBox) doit être **adopté** par `publier`, pas refusé (Tâche 2).
- Un A vers une IP **inconnue** du parc reste refusé « jamais écrasé » (Tâche 2).
- `publier` avec une liste vide ou une seule IP invalide ne doit rien écrire (Tâche 2).
- `joker-local` sans clé Gandi sur la box : sortie claire, code ≠ 0, aucune modification (Tâche 3).
- La garde de gk1 ne doit pas gagner `ssh.*`, `admin.*` d'un autre nœud, ni un nom non routé (Tâche 4).

---

### Tâche 1 : nettoyage des relais `*.gk1` périmés sur gk2 (exploitation)

> **Constat d'exécution (2026-12-07) : rien à retirer.** 10.10.0.11 = gk6 (endpoint 192.168.1.199), qui sert
> `livekit`, `peertube`, `visio.gk1` depuis le transfert des services gk1 → gk6 (plan du 02/12) ; les trois
> répondent 200. Conséquence pour la Tâche 4 et la Tâche 5 : ces trois noms ne sont PAS servis par gk1 ; en direct
> sur l'IP de gk1 ils n'existent pas (garde : refusés) — ils restent servis par gk2 → gk6. Le refus horaire
> « domaine déjà relayé vers un autre pair » est attendu (deux pairs portent des noms `*.gk1`).

- [ ] **Étape 1 : relever** — `ssh root@192.168.1.200 'secubox-relais-maillage etat'` : noter chaque nom `*.gk1` dont la
  cible n'est pas `10.10.0.8` (constaté : `livekit.gk1`, `peertube.gk1` → `10.10.0.11`).
- [ ] **Étape 2 : retirer** — pour chacun : `secubox-relais-maillage retirer <nom>`.
- [ ] **Étape 3 : vérifier** — `etat` ne liste plus aucune cible `10.10.0.11` ; après le prochain `synchroniser`
  (minuteur horaire, ou lancé à la main), plus de ligne `relais_domaine_refuse … gk1.secubox.in` dans audit.log.

### Tâche 2 : `secubox-dns-joker publier` (multi-A, adoption)

**Files:**
- Modify: `packages/secubox-dns/composants/dns-provider/api/joker.py` (nouvelle fonction)
- Modify: `packages/secubox-dns/composants/dns-provider/sbin/secubox-dns-joker` (verbe `publier`)
- Modify (si l'adaptateur Gandi ne sait écrire qu'une valeur) : adaptateur Gandi du module, méthode d'écriture d'un rrset
- Test: `packages/secubox-dns/composants/dns-provider/tests/test_publier_hisper.py`
- Modify: `packages/secubox-dns/debian/changelog`, `packages/secubox-dns/README.md`

**Interfaces:**
- Produces: `async def publier(fournisseurs, domaine: str, ips: list[str], connues: set[str], ecrire, zones_autorisees) -> dict`
  écrit les rrsets A `<libellé>` et `*.<libellé>` = `ips` (TTL 300). `connues` = IP WAN du parc (seules valeurs
  adoptables). Rend `{"etat": "cree"|"modifie"|"inchange", "zone", "noms": [...], "ips": [...], "fournisseur"}`.
  Lève `Refus` / `Echec` (classes existantes).
- Produces (CLI) : `secubox-dns-joker publier <domaine-du-noeud> <ip1,ip2,…> <zone-autorisée> --connues <ip,…>` ;
  une ligne JSON ; codes 0 / 2 / 3 / 1 comme `assurer`.

- [ ] **Étape 1 : tests qui échouent** (adaptateur factice comme dans `test_joker_3206.py`) :

```python
async def test_adopte_l_existant_connu():      # *.gk1 = {82.67.100.75}, connues ⊇ lui → rrset = 2 IP, etat "modifie"
async def test_refuse_valeur_inconnue():       # *.gk1 = {203.0.113.9} non connue → Refus, aucune écriture
async def test_inchange_si_deja_juste():       # rrset déjà {gk1, gk2} → "inchange", aucune écriture
async def test_refuse_liste_vide_ou_ip_privee():  # [] ou ["192.168.1.200"] → Refus, aucune écriture
async def test_zone_non_autorisee():           # domaine gk1.exemple.org → Refus
async def test_ttl_300_et_deux_noms():          # écriture de "gk1" et "*.gk1", ttl == 300
```

- [ ] **Étape 2 :** `pytest packages/secubox-dns/composants/dns-provider/tests/test_publier_hisper.py -q` → échecs.
- [ ] **Étape 3 : implémenter** `publier` (même choix de zone et mêmes refus de libellé que `assurer` ; adoption =
  toutes les valeurs actuelles ∈ `connues`) et le verbe CLI ; audit `dns_publier` sans clé.
- [ ] **Étape 4 :** tests du composant verts (`pytest packages/secubox-dns/composants/dns-provider/tests -q`).
- [ ] **Étape 5 :** commit `feat(dns): publier multi-A pour HISPER (ref #N)`.

### Tâche 3 : `secubox-relais-maillage joker-local` (certificat joker de la box elle-même)

**Files:**
- Modify: `packages/secubox-p2p/sbin/secubox-relais-maillage` (verbe + en-tête d'usage)
- Test: `packages/secubox-p2p/tests/test_joker_local_hisper.py` (style des tests bash existants : faux `acme.sh`
  dans un `PATH`/`ACME` temporaire)
- Modify: `packages/secubox-p2p/debian/changelog`, `packages/secubox-p2p/README.md`

**Interfaces:**
- Consumes: `joker_assure <domaine>` existant (acme.sh `--dns dns_gandi_livedns`, pem dans `$CERTS_DIR`).
- Produces: `secubox-relais-maillage joker-local [<domaine>]` (défaut : domaine de la box, celui que `synchroniser`
  utilise) ; 0 si `*.<domaine>.pem` est en place ; 4 si aucune clé Gandi n'est enregistrée pour acme.sh ; puis
  `haproxyctl reload` ; audit `joker_local`.

- [ ] **Étape 1 : tests qui échouent** : `test_sans_cle_code_4_rien_ecrit`, `test_emet_et_installe_pem_0640`,
  `test_deja_present_ne_reemet_pas`, `test_refuse_domaine_hors_secubox_in`.
- [ ] **Étape 2 :** lancer → échecs. **Étape 3 :** implémenter. **Étape 4 :** `pytest packages/secubox-p2p/tests -q` vert.
- [ ] **Étape 5 :** commit `feat(p2p): joker-local, certificat joker de la box elle-même (ref #N)`.

### Tâche 4 : garde publique de gk1 — noms propres servis en direct

**Files:**
- Modify: `packages/secubox-dmz/sbin/secubox-dmzctl` (réglage `[general] noms_propres` défaut `false` ; génération
  de `hotes-dmz.lst`)
- Test: `packages/secubox-dmz/tests/test_noms_propres_hisper.py`
- Modify: `packages/secubox-dmz/debian/changelog`, README, exemple TOML

**Interfaces:**
- Produces: avec `noms_propres = true`, `hotes-dmz.lst` contient en plus chaque clé de `haproxy-routes.json` qui se
  termine par `.<domaine-de-la-box>` et dont la cible est locale (loopback ou nginx local) ; rien d'autre.

- [ ] **Étape 1 : tests qui échouent** : `test_desactive_par_defaut_rien_ajoute`,
  `test_ajoute_les_seuls_noms_routes_localement`, `test_n_ajoute_pas_un_nom_d_un_autre_noeud`,
  `test_n_ajoute_pas_une_route_vers_le_maillage`.
- [ ] **Étapes 2-4 :** échec, implémentation, `pytest packages/secubox-dmz/tests -q` vert.
- [ ] **Étape 5 :** commit `feat(dmz): noms propres de la box dans la garde publique (ref #N)`.

### Tâche 5 : déploiement gk1 en direct, puis deux A (exploitation, avec le propriétaire)

- [ ] **Étape 1 :** paquets construits (arborescence du dépôt), `scripts/apt-publier.sh`, installés sur gk2 et gk1.
- [ ] **Étape 2 : clé Gandi de gk1** — le propriétaire l'enregistre dans le module DNS de gk1 (webui) et pour acme.sh ;
  l'agent vérifie seulement `secubox-relais-maillage joker-local` (code 0) sans lire la clé.
- [ ] **Étape 3 :** `noms_propres = true` sur gk1, `secubox-dmzctl appliquer`.
- [ ] **Étape 4 : preuve directe avant DNS** — depuis l'extérieur :
  `curl -sS -o /dev/null -w '%{http_code} %{ssl_verify_result}' --resolve admin.gk1.secubox.in:443:82.65.224.119 https://admin.gk1.secubox.in/`
  → code HTTP attendu du vhost et `0` ; idem `hall`, `fbx`, `domo`.
- [ ] **Étape 5 : publier** — sur gk2 :
  `secubox-dns-joker publier gk1.secubox.in 82.65.224.119,82.67.100.75 secubox.in --connues 82.65.224.119,82.67.100.75`.
- [ ] **Étape 6 : vérifier** — `dig +short A admin.gk1.secubox.in @ns1.gandi.net` rend les deux IP ; `curl --resolve`
  sur chacune rend 200/302 et `ssl_verify_result` 0 ; `fbx.gk1` et `domo.gk1` servis.
- [ ] **Étape 7 :** suivi (`HISTORY.md`, `WIP.md`), coupure volontaire planifiée avec le propriétaire (spec §8).
