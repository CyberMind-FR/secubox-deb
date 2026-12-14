<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-sas-analyse — analyse des échantillons du sas telnet (#4460)

Composant de l'épopée #4393. Analyse les charges rangées par `sbx-sas-collecte` (zips AES-256 « infected »
dans `/data/secubox/sas/echantillons/`). **Aucun échantillon n'est jamais exécuté.**

## Passage `sbx-sas-analyse` (minuteur, toutes les 15 min)

1. **Local, rien ne sort.** Le zip est déchiffré **en mémoire** (empreinte du contenu revérifiée), puis :
   - en-tête ELF lu en Python (architecture, bits, boutisme, statique, strippé, UPX) ;
   - `file -` par l'entrée standard ;
   - ClamAV `clamscan -` par l'entrée standard **si `clamav` est installé** (paquet suggéré : ses bases prennent
     ~1 Go de mémoire par passage, à réserver aux box qui en ont la place ; sinon « non installé ») ;
   - YARA par `python3-yara` sur les données, règles `/etc/secubox/sas-telnet/yara/*.yar` (jeu maison
     `sbx-mirai.yar`, `sbx-gafgyt.yar` : chaînes en clair ; indice, pas attribution).
   Rien n'est écrit sur disque : clamscan recopie seulement stdin dans le tmpfs privé de l'unité (mémoire, noexec,
   effacé à la fin du passage).
2. **Réputation par empreinte seulement.** Le sha256 part, jamais le fichier :
   - VirusTotal API v3 `GET /api/v3/files/{sha256}` (détections x/y, libellé suggéré, lien) ;
   - MalwareBazaar `get_info` (signature, tags, première soumission) ;
   - URLhaus : recherche de l'URL du chargeur (venue de `index.json`).
   Cache 24 h (1 h après une erreur), quotas VirusTotal publics respectés : 4 requêtes/minute, 500/jour, 20 par
   passage. `reputation = false` coupe toute sortie.
3. **Partage (envoi du fichier) : jamais automatique.** `partage_echantillons = false` par défaut. Activé par
   l'administrateur seulement, un bouton de la vue Captures dépose une demande (double confirmation, audit) ;
   le passage suivant relit le réglage et envoie à MalwareBazaar. **L'échantillon devient public.**

Résultats : `/data/secubox/sas/analyse/<sha256>.json`, état `/data/secubox/sas/analyse/etat.json`.
Une information absente reste absente (« inconnu »), jamais devinée.

## Clés (à fournir par le propriétaire)

| Fichier | Service |
|---|---|
| `/etc/secubox/secrets/sas-virustotal.key` | VirusTotal (clé API d'un compte VirusTotal) |
| `/etc/secubox/secrets/abuse-ch.key` | Auth-Key abuse.ch (MalwareBazaar et URLhaus, compte sur auth.abuse.ch) |

Fichiers `0600 root:root`. Remises par systemd au seul passage (`LoadCredential`) ; créés vides par le postinst s'ils manquent ; l'API et la vue ne
les lisent jamais. Sans clé : service « non configuré ». Prise en compte au passage suivant.

## Conditions d'utilisation (relevées le 2026-12-06)

- **VirusTotal, API publique** (docs.virustotal.com, « Public vs Premium API ») : limitée à 500 requêtes/jour et
  4 requêtes/minute ; « The Public API must not be used in commercial products or services » et « must not be used
  in business workflows that do not contribute new files ». Un usage commercial (box vendue, service à un client)
  demande une licence Premium. Les recherches par empreinte seule ne contribuent aucun fichier.
- **abuse.ch** : l'API exige une Auth-Key gratuite ; vérifier les conditions en vigueur sur abuse.ch avant usage
  commercial.

## API (socket `/run/secubox/sas-analyse.sock`, `/api/v1/sas-analyse/`)

| Route | Garde | Rôle |
|---|---|---|
| `GET /etat` | `require_lecture` | services configurés, quotas, réglage de partage |
| `GET /resultats` | `require_jwt` | résultats par empreinte |
| `GET /campagnes` | `require_jwt` | suivi des campagnes (#4463) ; `regroupement` par campagne et `regroupements_chargeur` (#4481) |
| `GET /rapport/<sha256>` | `require_jwt` | rapport SOC Markdown sans adresse IP (#4468) |
| `GET /regroupements/<nom>.zip` | `require_jwt` | zip AES « infected » multi-architectures : `<arch>/<sha256>` + `MANIFESTE.json` (#4481) |
| `GET /regroupements/<nom>.json` | `require_jwt` | dossier : toutes les architectures proposées (collectées / non collectées), scripts (#4519) |
| `GET /scripts` | `require_jwt` | index des scripts reçus par les leurres (sans contenu ni adresse) (#4519) |
| `GET /scripts/<sha256>.zip` | `require_jwt` | script + `RAPPORT.md`, zip AES « infected » (#4519) |
| `GET /archives/<sha256>.zip` | `require_jwt` | binaire + `RAPPORT.md` (fiche de suivi), zip AES « infected » (#4519) |
| `POST /partage` | `require_jwt` | demande d'envoi : `{sha256, confirmation}` (12 premiers caractères), en-tête `X-SBX-Geste: 1`, 403 si `partage_echantillons = false` |
| `POST /banc/mettre-en-file` | `require_jwt` | met en file du banc un échantillon connu `{sha256}`, en-tête `X-SBX-Geste: 1`, audité (#4574) |
| `GET /banc/file` | compte de service `sas-banc` | éléments en attente `[{type: echantillon\|session, id}]`, le plus ancien d'abord (#4574) |
| `GET /banc/echantillon/<sha256>.zip` | compte de service `sas-banc` | zip AES « infected » d'un échantillon EN FILE, ou d'une charge du catalogue tant qu'une session est en file (404 sinon) (#4574) |
| `GET /banc/session/<id>` | compte de service `sas-banc` | session RÉDUITE (début + commandes ; ni adresse, ni identifiants, ni réponses) d'une session EN FILE (#4574) |
| `GET /banc/catalogue` | compte de service `sas-banc` | charges collectées : nom de fichier (fin de l'URL) → sha256 (#4574) |
| `POST /banc/rapport` | compte de service `sas-banc` | `{echantillon\|session, evenement[, resume]}` : `banc_rapport` scellé, `origine` `banc-zip/1` ; `resume` = décomptes entiers `contacts`, `c2`, `catalogue`, `sortie_octets`, `etapes` (hors sceau), `attaques` facultatif, `analyse_resume` facultatif (couche analyste du banc, 0.1.19 : `verdict` imprimable ≤ 160 car. sans IPv4/IPv6 ni URL ni chevrons, `score` 0-100, `techniques` ≤ 20 `T####(.###)`, `categories` ≤ 10 nom → flux, `cves` ≤ 20 `CVE-AAAA-N…`, `kev` 0-20, `passage`, `premier`, `dernier` ; aucune URL reçue : liens NVD et ATT&CK bâtis par `banc_auto.lien_cve`/`lien_technique`) ; validé (422 sinon), rangé avec le site d'origine, retiré de la file, audité (#4574) |
| `GET /banc/rapports/<sha256\|s-<id>>` | `require_jwt` | rapport reçu du banc ; `/resultats` porte `banc` (`en_file` ou `rapport` + résumé + lien) par empreinte (#4574) |
| `GET /banc/auto` | `require_jwt` | analyseur automatique : file, curseur, rattrapage, derniers rapports de sessions rejouées (#4574) |
| `GET /rapports` | `require_jwt` | fiches rangées (`jour`, `semaine`), rapports d'acteur en cache (`acteurs`) et `acteurs_eligibles` (#4574) |
| `GET /rapports/fiche?periode=jour\|semaine&date=AAAA-MM-JJ` | `require_jwt` | PDF à jour, sinon demande déposée et `202 {etat: en_preparation}` ; date ni future ni de plus de 400 jours (#4574) |
| `GET /rapports/acteur/<sha256\|campagne>.pdf` | `require_jwt` | rapport d'acteur ; 404 sans assez de matière, 202 pendant la génération (#4574) |

## Configuration `/etc/secubox/sas-analyse.toml`

`reputation`, `partage_echantillons`, `cache_h`, `vt_par_minute`, `vt_par_jour`, `vt_par_passage`,
`abuse_par_passage`, `urls_par_echantillon`.

## Confinement

Utilisateur `secubox-sas-analyse` (groupe `secubox-sas-telnet` en lecture), AppArmor enforce
(`secubox-sas-analyse`, `secubox-sas-analyse-api`), `NoExecPaths=/data`, `ProtectSystem=strict`, secrets d'origine
refusés par le profil, `Nice=19`, `CPUQuota=50%`.

## Plan de ban sur malware livré (#4466)

À chaque passage, `<ANALYSE>/bans.json` liste les adresses à bannir : la source de la session et l'hôte du chargeur
d'une sortie tentée qui a livré un fichier malveillant (YARA ou ClamAV « detecte », famille « confirmee », ou
empreinte déjà en quarantaine). Sessions d'essai, `EVID-TEST-…` et adresses non publiques sont écartées. Le plan est
appliqué par root (`sbx-sas-bannir-malware`, paquet secubox-sas-telnet) : `wafctl ban` 30 j pour la source,
`threat_intel` (source `sas-malware`, poids 90, donc `secubox-blacklist-sync`) pour les deux ; le chargeur n'entre
pas dans `waf_ban` pour que le collecteur puisse y revenir une fois par 24 h.

## Zip de regroupement multi-architectures (#4481)

Dans `/data/secubox/sas/analyse/regroupements/`, un zip par campagne (`campagne-<id>.zip`), ou par chargeur tant
qu'aucune campagne n'est liée (`chargeur-<empreinte>.zip`, jamais l'adresse dans le nom). Chaque variante sous
`<arch>/<sha256>`, plus `MANIFESTE.json` (architecture, sha256, taille, URL masquée, date de collecte, EVID, verdict).
Reconstruit seulement quand l'ensemble des empreintes change, par écriture atomique ; aucun zip sous deux
architectures. Les zip unitaires `<sha256>.zip` restent la référence (EVID, quarantaine) et ne sont relus qu'en
mémoire.

## Scripts, dossiers et fiches de suivi (#4519)

- `analyse/scripts/<sha256>.zip` : script reçu (commandes d'une session, contenu écrit par echo/printf/heredoc, script
  de campagne), zip AES « infected » 0640 avec `RAPPORT.md` ; `index.json` : genre, taille, dates, nombre, origines
  (site, session, protocole, campagne). Jamais exécuté ; borné à 256 Kio et 5000 scripts.
- `analyse/regroupements/<nom>.json` : par campagne (et chargeur), toutes les architectures proposées — binaires
  collectés (lien vers l'échantillon et son rapport) et URL non collectées (`non_collecte`, texte masqué) — et les
  scripts. Écrit dès une architecture ; le zip, lui, en exige deux. L'architecture d'un binaire vient de son type ELF,
  jamais du décor servi au robot.
- `analyse/archives/<sha256>.zip` : l'échantillon + `RAPPORT.md` (rapport SOC complété : origine, campagnes, EVID,
  scripts liés, ban, versions). Le zip du collecteur n'est jamais réécrit. Tout `RAPPORT.md` est regénéré quand le
  rapport change.

## HoneyEvent v1 (#4570, HG-01)

Contrat d'événement commun à tous les leurres : `docs/sas/HONEYEVENT.md`. Bibliothèque `sas_analyse/honeyevent.py`
(validation, forme canonique, empreinte chaînée sur le modèle de la chaîne EVID, adaptateurs en lecture de l'ancien
JSONL du sas, des lignes `sbx-authwatch` et de `preuve.json`) ; schéma `/usr/share/secubox/sas-analyse/honeyevent-1.schema.json`.
Jumeau Go : `secubox-sas-telnet/honeyevent`. Aucune API ni aucun fichier écrit ne change dans ce lot.
`python3 -I -m sas_analyse.honeyevent {sas|authwatch|preuve|valider} <fichier> [site]` (lecture seule).

**`banc_rapport` (#4574)** : rapport d'un passage au banc simulateur. `donnees` = `arch` (arm, aarch64, mips, mipsel,
i386, x86_64, sh), `duree_s` (0-120), `issue` (fin, echeance, erreur), `appels` (entier >= 0), `fichiers`
`[{chemin, sha256, taille}]`, `flux` `[{proto, dest, port, octets, verdict}]` (proto tcp, udp, dns, http, https, ftp, tftp ;
verdict relaye, puits, refuse), `charges` `[{sha256, evid, url_assainie}]`. Listes de 256 éléments au plus, chaînes de
512 octets au plus, tous les champs requis, aucune clé en plus ; l'événement entier reste borné à 16 Kio. Exemple commun
`schema/banc_rapport.exemple.json` et cas invalides `schema/banc_rapport.invalides.json`, lus par les tests Go et Python.

## Banc simulateur : file tirée par le banc (#4574)

Modèle TIRÉ : le banc (gk6) initie tout, cette box ne lui écrit jamais. Mise en file par geste d'administrateur
ET par l'analyseur automatique (ci-dessous). Les trois routes du compte de service Ed25519 `sas-banc` (méthode +
chemin exact, trois routes fermées par `secubox_core.compte_service.ROUTES_PERMISES`, jeton à usage unique, audience =
cette box) sont publiées sur l'écouteur maillé :8799 de l'annuaire (`/etc/nginx/secubox-mesh.d/sas-analyse.conf`,
10.10.0.0/24). Corps du rapport ≤ 16 Kio (garde commune, non assouplie) : l'événement seul ; le zip complet du passage
reste sur le banc (son SHA-256 est dans `origine.empreinte`). La réponse (zip d'échantillon) n'est bornée ni par la
garde ni par nginx (`proxy_buffering off`).

Stockage : `/var/lib/secubox-sas-analyse/banc/file/<sha256>` ou `s-<id>` (vide = manuel, `auto` = automatique), `banc/sessions/<id>.jsonl`, `banc/rapports/<clé>.json` et `<clé>.resume.json`, `banc/auto.json`.

### Analyseur automatique (`sas_analyse/banc_auto.py`, actif par défaut)

À chaque passage de `sbx-sas-analyse` (utilisateur dédié), la file est rechargée sans geste avec :
- chaque échantillon collecté de type ELF ou script (local ou remonté d'un site, #4489), le plus ancien d'abord ;
- chaque session du sas avec commandes : locales (`/var/lib/secubox-sas-telnet/capture/sessions`, curseur) et
  remontées des sites (`/data/secubox/sas/sites/<site>/sessions`, ensemble des sessions examinées par site). Copie
  RÉDUITE dans `banc/sessions/<id>.jsonl` : début (+ site) et commandes seulement.

Bornes : `banc_auto_en_file` (20) éléments automatiques en file, rechargée à mesure que le banc consomme ; élément
automatique non traité retiré après `banc_auto_expiration_h` (48 h, audité). Dédoublonnage : rapport déjà reçu jamais
redemandé ; scripts de commandes identiques (même robot) passés une seule fois. Audit de chaque mise en file
(`sas_banc_mise_en_file_auto`, avec le site) ; audit impossible = rien en file. `banc_auto = false` : seule la mise
en file manuelle reste. Le site d'origine est gardé par CETTE box (`banc/auto.json`, `origines`) et rangé avec le
rapport (`<clé>.resume.json`), jamais pris du banc. Résumé rattaché à `<sha256>.json` (`banc`) et aux campagnes
(`campagnes.json`, `banc` : passages, issues, contacts, c2, catalogue) ; affiché dans la vue Captures.

Rattrapage de TOUTES les attaques archivées : `secubox-sas-analysectl banc-rattrapage` (root, audité
`banc-rattrapage`) ; fait une fois automatiquement par le postinst à la montée de version (tant que `banc/auto.json`
n'existe pas). Exécuté par le passage d'analyse, de la plus ancienne à la plus récente, au rythme de la file bornée ;
fin auditée (`sas_banc_rattrapage_fin`).

Autoriser la clé publique du banc (root, sur cette box ; clé imprimée par `secubox-sas-bancctl cle-file` sur gk6) :
`secubox-sas-analysectl banc-autoriser banc.pub` (ou `-` pour l'entrée standard). Le ctl lit 4 Kio au plus, refuse
toute clé qui n'est pas une clé PUBLIQUE Ed25519, la recode, puis l'écrit atomiquement (temporaire `O_EXCL|O_NOFOLLOW`
puis renommage par descripteurs) en `/etc/secubox-comptes-service/sas-banc/<kid>.pub`, l'emplacement que lit
`secubox_core.compte_service` (kid = SHA-256 du DER SubjectPublicKeyInfo ; dossiers 0755 et fichier 0644 à root,
ouverts sans suivre de lien ; 4 clés au plus). Chaque décision est écrite dans `audit.log` (`banc-autoriser`,
`applique` | `deja` | `refuse`, le kid ou le motif, jamais la clé). Pas de redémarrage de l'API : la garde relit le
dossier à la requête suivante. Retrait : supprimer le fichier `<kid>.pub` (geste root, non outillé).

**Limite (rapport non lié à l'échantillon).** Le rapport reçu du banc n'est PAS lié cryptographiquement à l'échantillon
envoyé : le jeton du compte `sas-banc` signe le corps de la requête, pas l'association « ce zip a donné ce rapport », et
l'empreinte portée par `origine` est celle du zip du PASSAGE, resté sur le banc. Un gk6 compromis (clé privée du compte
de service) PEUT donc : attribuer un rapport fabriqué à n'importe quel échantillon EN FILE (le rapport est validé
contre le schéma `banc_rapport`, borné à 16 Kio, mais son contenu est celui que le banc déclare) et, ce faisant, le
RETIRER de la file ; lire (télécharger en zip AES) les échantillons en file. Il NE PEUT PAS : mettre un échantillon en
file (geste d'administrateur, `require_jwt`) ; viser un échantillon hors file (404) ; atteindre une autre route que les
trois de `ROUTES_PERMISES` (méthode et chemin exacts) ; rejouer un jeton (usage unique, une minute) ; dépasser 16 Kio
par rapport ; écrire ailleurs que dans `banc/rapports/` ; agir sur une autre box (audience). Un rapport de banc est
donc une indication, jamais une preuve : les verdicts de cette box (YARA, règles) n'en dépendent pas.

## Rapports PDF (#4574)

`sas_analyse/rapports_pdf.py` (rendu fpdf2, aspect Aurora sombre de secubox-metrics) et `rapports_depot.py` (dépôt) :

- **Fiche du jour** et **fiche de la semaine** (7 jours finissant à la date donnée) : connexions, sessions shell, charges
  captées, passages au banc, CVE KEV, comparés à la période précédente ; « En bref » ; cibles (catégories d'équipements
  mesurées au banc) ; rythme par heure ou par jour ; acteurs (campagnes et charges) ; exploits les plus envoyés ;
  techniques ATT&CK. La semaine ajoute les tendances et les campagnes apparues ou arrêtées (dernière session plus de
  72 h avant la fin).
- **Rapport d'acteur** (échantillon sha256 ou campagne) seulement s'il y a assez de matière : analyse du banc avec
  techniques ou CVE, exploits reconnus par la base, ou agrégat de campagne avec analyse ou attaques. Verdict, score,
  « ce qu'il attaque », techniques, conseils de protection dérivés des ports et équipements mesurés, références.
- **Règles** : chaque phrase vient d'un gabarit et d'une mesure ; CVE → NVD et cve.org, techniques → attack.mitre.org ;
  une signature absente de la base reste « à identifier » ; KEV seulement s'il est mesuré par le banc ; toute adresse
  IPv4/IPv6 est masquée au point unique d'écriture (`normalize_text` de fpdf).
- **Base d'exploits** : `sas_analyse/exploits.json`, copie de `secubox-sas-banc/sas_banc/exploits.json`, tenue
  identique par test (comme les noms de techniques d'`analyste.py`).
- **Polices** : DejaVu Sans (texte), Noto Color Emoji en repli pour les emoji en couleur (sans elle, emoji retirés).
- **Génération hors de l'API** : `sbx-sas-rapports` (`secubox-sas-rapports.path` sur les demandes de l'API,
  `secubox-sas-rapports-planifie.timer` à 23:55 : fiche du jour, et de la semaine le dimanche). Unité bornée à 400 Mo,
  sans réseau, profil AppArmor `secubox-sas-rapports`. Rangement `/var/lib/secubox-sas-analyse/rapports/` :
  `jour/` (30 gardés), `semaine/` (12), `acteurs/` (64 Mo, 200 fichiers au plus), `demandes/`.
- À la main : `sbx-sas-rapports fiche jour 2026-12-08`, `sbx-sas-rapports acteur <clé>` (en `secubox-sas-analyse`).

## Registre des botnets reçu du banc (0.2.0, #4713)

Le rapport du banc peut porter `resume.botnet` (`cle`, `etat`, `c2`, `noms`, `ordres`), validé (422 si malformé) puis
rangé dans `banc/botnets/registre.json` avec l'élément reçu (sha256 ou `s-<session>`).

- **Sessions telnet** : à chaque passe, `banc_auto` relie une session du leurre au botnet dont un C2 ou un nom
  apparaît dans ses commandes (`telnet.sessions`). Une session d'un botnet **mort** est auditée
  (`sas_banc_ecart_observation`) et écartée du banc seulement si `ecart_morts = true` (défaut `false`).
- **Rafales WAF** : en fin de passe, `banc_auto` compte en UNE lecture de `/var/log/secubox/waf/waf-threats.log`
  les événements et sources distinctes dans [T, T + 5 min] après chaque ordre (corrélation temporelle, pas une
  preuve d'origine) et les range au registre.
- `GET /botnets` (`require_lecture`) : liste en lecture seule, adresses IPv4/IPv6 masquées, `correle` = date de la
  dernière corrélation. Page « Botnets » du WAF : `/waf/#botnets` (secubox-waf-ng 1.76.45).
