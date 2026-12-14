<!-- SPDX-License-Identifier: LicenseRef-CMSD-1.0 -->
<!-- Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr> -->

# Registre des botnets — plan de mise en œuvre

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal :** registre des botnets aux états prouvés (mort / vivant / attaquant / orphelin) sur gk6, transmis à gk2 qui
l'utilise en observation (écart des morts) et pour la corrélation telnet + attaques dirigées.

**Architecture :** gk6 calcule l'état à la fin de chaque passage depuis ses fichiers (`flux.jsonl`, `c2/*.echange.json`)
et tient `<ETAT>/botnets.json` ; un résumé borné part dans l'événement `banc_rapport` déjà transporté vers gk2 ;
gk2 (sas-analyse) fusionne dans son registre, journalise « aurait été écartée » dans `banc_auto`, et corrèle.

**Tech Stack :** Python 3.13 (sas_banc, sas_analyse), FastAPI, page Aurora statique, pytest.

**Spec :** `docs/superpowers/specs/2026-12-14-registre-botnets-design.md`

## Global Constraints

- Versions `X.Y.Z-N~trixie1` ; sas-banc 0.40.0, sas-analyse : version mineure suivante.
- Lecture `require_lecture`, action `require_jwt` + en-tête `X-SBX-Geste: 1`, chaque action auditée.
- Adresses masquées dans l'API et la page (fonction de masquage existante du module) ; noms DNS de C2 affichés.
- Écart des morts **en observation** par défaut (`ecart_morts = false`) : journaliser, ne rien retirer.
- Mort = tous les C2 muets, ≥ 2 essais à ≥ 24 h d'écart, dernier essai ≥ 7 j après la dernière réponse (ou sans réponse).
- Hors rythme : taille d'un message du C2 vue < 3 fois dans l'échange alors que ≥ 3 battements de même taille existent,
  ou intervalle < 0,5 × médiane des intervalles.
- Bornes : 500 botnets, 32 C2 par botnet, 50 preuves par botnet, 100 ordres par botnet ; fichier ≤ 2 Mio.
- Aucune détonation hors gk6 ; aucun nouveau canal réseau ; aucune sortie hors Tor.

## Review Focus

- `botnets.json` absent, tronqué ou corrompu → registre vide reconstruit, jamais d'exception qui casse la fin de passage.
- Passage sans C2 (dropper seul) → aucun botnet créé.
- Échange chiffré à tailles constantes (battements seuls) → `vivant`, jamais `attaquant`.
- État forcé à la main → prime sur le calcul et survit aux passages suivants.
- `banc_rapport` d'une ancienne version sans champ `botnet` → accepté par gk2, aucun effet sur le registre.

---

### Task 1 : calcul de l'état d'un passage (gk6)

**Files :** Create `packages/secubox-sas-banc/sas_banc/botnets.py` ; Test `packages/secubox-sas-banc/tests/test_botnets_4713.py`

**Interfaces — Produces :**
- `constats_passage(dossier: Path) -> dict` → `{"c2": {cle: {"essais": int, "reponse": bool, "t": iso}}, "ordres": [{"t": iso, "c2": cle, "octets": int, "donnees": b64}], "orphelin": bool}` ;
  clé C2 = nom résolu par `dns_tor` s'il pointe vers l'adresse, sinon `ip:port`.
- `hors_rythme(segments: list[dict]) -> list[dict]` (segments `sens == "envoye"` venant du C2).

- [ ] Tests : battements 49 o × 8 → `[]` ; un 120 o au milieu → 1 ordre ; échange vide → `[]` ; passage sans ligne tcp → `c2 == {}` ;
      lignes `relaye` avec `envoyes > 0` → `reponse True` ; `c2_transparent_plafond_*` compté en essai sans réponse ;
      lignes KRPC DHT sans ordre → `orphelin True`.
- [ ] Implémenter (lecture bornée, sans suivre de lien, comme `_lire_sans_lien` de `file.py`), tests verts, commit.

### Task 2 : registre gk6 et état calculé

**Files :** Modify `sas_banc/botnets.py` ; Test idem.

**Interfaces — Produces :**
- `charger(chemin: Path) -> dict`, `enregistrer(chemin: Path, reg: dict) -> None` (atomique, 0640).
- `integrer(reg: dict, ident: str, sha: str, constats: dict, maintenant: datetime) -> str | None` → clé du botnet
  (`"b-" + 12 hex du sha256 de la plus petite clé C2`), fusion si un C2 est déjà connu d'un botnet.
- `etat(b: dict, maintenant: datetime) -> str` ∈ `inconnu|mort|vivant|attaquant|orphelin`, `force` prime.
- `regler(reg, cle, force: str | None, surveillance: bool | None, pensionnaire: bool | None, acteur: str) -> dict`.

- [ ] Tests : deux passages partageant un C2 → un seul botnet ; C2 muet essayé à J0 et J+8 sans réponse → `mort` ;
      même chose à J0 et J+0,5 → pas `mort` ; réponse puis ordre → `attaquant` ; `force="mort"` survit à `integrer` ;
      fichier corrompu → `charger` rend un registre vide ; bornes (501ᵉ botnet → le plus ancien sorti).
- [ ] Brancher dans `passage.py` après l'écriture de `rapport.json` (bloc `try/except Exception` comme `pm.proposer`) :
      `rapport["botnet"] = {"cle", "etat", "c2": [...masqués...], "ordres": [t...]}` puis réécriture du rapport.
- [ ] Tests verts (`pytest tests -q`), commit.

### Task 3 : API et panneau « Botnets » (gk6)

**Files :** Modify `api/main.py`, `www/sas-banc/index.html` ; Test `tests/test_api_botnets_4713.py`

- [ ] `GET /botnets` (`require_lecture`) : liste triée attaquant > vivant > orphelin > inconnu > mort, adresses masquées,
      compteurs par état. `POST /botnets/{cle}/reglage` (`require_jwt`, `X-SBX-Geste: 1`, corps `{force?, surveillance?, pensionnaire?}`)
      → écrit via un ctl/fichier de demande comme `/rejouer` (l'API n'écrit pas l'état elle-même), audit `sas_banc_botnet_reglage`.
- [ ] Panneau d'après la maquette (https://claude.ai/artifact/3ykLkaFkZCrz6DzRHpL1df) : tuiles, lignes dépliables, mini-rythme,
      interrupteurs ; textes via `textContent` ; Aurora § 4 bis respecté.
- [ ] Tests API (clé inconnue 404, valeur invalide 422, sans geste 403), commit ; changelog 0.40.0.

### Task 3 bis : détail et rapport par botnet (demande du propriétaire, 14/12)

**Files :** Modify `api/main.py`, `www/sas-banc/index.html` ; Create `sas_banc/rapport_botnet.py` ; Test `tests/test_rapport_botnet_4713.py`

- [ ] `GET /botnets/{cle}` (`require_lecture`) : détail complet masqué (C2 et leurs essais, noms, preuves par passage, ordres,
      échantillons, réglage). Bouton « Détail » du panneau → vue dédiée (`#botnet-<cle>`).
- [ ] Statistiques du détail (demande du propriétaire, 14/12), agrégées À LA DEMANDE depuis les passages liés (preuves),
      jamais stockées dans le registre : nombre de pairs (contacts DHT / KRPC distincts), charges utilisées (sha, nom, arch,
      nombre de passages), aperçu des scripts du dropper (mêmes aperçus masqués que `/passages/{id}/analyse`), échanges C2
      (nombre, tailles, rythme, dernière conversation), particularités propres à la famille (agents iothunt, DHT, DoT,
      noms résolus par Tor). Bornes : 50 passages lus au plus, lecture sans suivre de lien.
- [ ] `GET /botnets/{cle}/rapport.pdf` (`require_jwt`, comme le PDF de passage) : rapport du botnet sur le modèle de
      `rapport_pdf.py` (état et preuves, C2, chronologie des essais et réponses, rythme, ordres, échantillons, campagne).
      Tests : PDF non vide commençant par `%PDF`, clé inconnue 404.

### Task 4 : transport et registre gk2 (observation)

**Files :** Modify `sas_banc/honeyevent.py` et `secubox-sas-analyse/sas_analyse/honeyevent.py` (champ `botnet` borné dans
`banc_rapport`) ; Create `secubox-sas-analyse/sas_analyse/botnets.py` ; Modify `banc_auto.py` ; Tests `tests/test_botnets_4713.py`.

- [ ] Schéma : `botnet` facultatif (`cle` motif `b-[0-9a-f]{12}`, `etat` dans l'énumération, ≤ 32 C2, ≤ 100 ordres) ; ancien événement sans champ accepté.
- [ ] Registre gk2 `<ETAT>/botnets.json` : dernier état reçu par clé, échantillons (sha) et signatures de commandes rattachés.
- [ ] `banc_auto` : élément dont le botnet est `mort` → audit `sas_banc_ecart_observation` ; retiré de la file **seulement**
      si réglage `ecart_morts = true` (défaut faux).
- [ ] Corrélation (1) : sessions telnet de signature rattachée → compteur et dernière vue par botnet.
- [ ] Corrélation (2) : pour chaque ordre, rafales dans `waf-threats.log` et journal nft `SBX-` sur [T, T+5 min] →
      `{"t", "sources", "confiance": "temporelle"}` ; `forte` réservé à une cible lue égale à notre adresse.
- [ ] `GET /api/v1/sas-analyse/botnets` (`require_lecture`). Tests verts, commit.

### Task 5 : livraison

- [ ] `relecteur-securite` sur le diff ; corrections.
- [ ] PR, fusion, build (sas-banc, sas-analyse), `apt-publier`, installation gk6 (banc au repos) puis gk2 (`df -h /` d'abord).
- [ ] Validation : `GET /botnets` sur gk6 montre `ordercatgo` vivant et `:25565` non mort avant J+7 ; gk2 reçoit le champ au
      prochain rapport. HISTORY/WIP à jour.

**Hors de ce plan (lot suivant) :** gk1 (même sas-analyse, via maillage) et export campagne vers `sbx-actord`.
