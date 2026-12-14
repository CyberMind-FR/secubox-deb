<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-sas-banc

Banc simulateur HG-06 (#4574) : exécute les échantillons capturés par le sas dans des clones LXC éphémères.
Cette première tâche pose le socle d'isolement.

- Modèle LXC `sas-banc-modele` sous `/data/lxc` : rootfs busybox + `qemu-{arm,aarch64,mips,mipsel,i386,x86_64}-static`,
  lecture seule par la propriété (root hôte), tmpfs 64 Mo, 256 Mo de mémoire, 128 processus, AppArmor, seccomp.
- Pont `br-banc` 10.101.0.1/24 ; table nft `inet secubox_sas_banc` : forward DROP, aucun masquerade. La redirection ne
  vise JAMAIS les ports de l'hôte mais des ports DÉDIÉS du puits (Tâche 3 : écouteurs liés à 10.101.0.1 seulement) :

  | Flux du clone | Port du puits (10.101.0.1) |
  |---|---|
  | DNS 53 (udp+tcp) | 15353 |
  | HTTP 80 | 18080 |
  | HTTPS 443 | 18443 |
  | FTP 21/tcp | 12121 |
  | TFTP 69/udp | 16969 |
  | tout autre TCP/UDP | 19999 |

  En entrée depuis br-banc, seuls ces 6 ports de 10.101.0.1 sont acceptés ; tout le reste (autres ports et adresses de
  l'hôte, IPv6, ping) est jeté et compté. Le clone ne démarre pas tant que `/run/secubox-sas-banc/puits-pret` (posé par le
  puits) n'existe pas (AssertPathExists de l'unité).
- Isolement L2 : le port veth de chaque clone est mis en `isolated on` (hook `lxc.net.0.script.up` → `sudo
  secubox-sas-banc-isole`, sudoers limité à `veth*`) ; `prep` pose `arp_ignore=1`, `arp_announce=2` et coupe l'IPv6 sur br-banc.
- Non privilégié par `lxc.idmap` (root du clone = uid 1325000 de l'hôte, plage `secubox-sas-banc:1325000:2000`).
  Depuis 0.4.2 (premier passage sur gk6) : le durcissement SecuBox pose `kernel.unprivileged_userns_clone = 0`, donc
  aucun outil LXC ne tourne sous `secubox-sas-banc` ; le clone est créé, lancé et attaché par ROOT, par les seuls
  verbes fixes de `secubox-sas-bancctl` (comme le conteneur de sas-telnet), sans relâcher le durcissement.
  `/data/lxc/sas-banc-clones` : `root:secubox-sas-banc 0751` (o+x : le root du clone traverse). Clone SANS démarrage par `secubox-sas-bancctl creer` :
  `lxc-copy -P /data/lxc -n sas-banc-modele -p /data/lxc/sas-banc-clones -N <nom> -s -B overlay`, puis démarrage par
  l'unité vérifiée (`secubox-sas-bancctl demarrer <nom>`). **Jamais `lxc-copy -e`** : il démarre le clone lui-même,
  sans la garde root.
- Modèle en lecture seule : droits (root hôte, aucun droit d'écriture pour autrui) + couche basse de l'overlay de
  l'instantané (`-s -B overlay`) + tmpfs 64 Mo ; pas de `lxc.rootfs.options = ro` (refusé en espace de noms utilisateur).

- Config des clones verrouillée : la sécurité (réseau, seccomp, cgroups, mounts, AppArmor, idmap) vit dans
  `/usr/share/secubox-sas-banc/commun.conf` (root), incluse par `lxc.include`. La config d'un clone, inscriptible par
  `secubox-sas-banc`, ne peut contenir que cet include, `lxc.uts.name`, `lxc.rootfs.path` (modèle / overlay du modèle) et
  `lxc.net.0.hwaddr` : `ExecStartPre=+secubox-sas-banc-verifie … --copie /run/secubox-sas-banc-verifie/<nom>.conf`
  (root) refuse sinon et audite `banc_refus`. La config est d'abord COPIÉE dans ce répertoire root, c'est la copie qui
  est vérifiée puis publiée (0644), et `lxc-start -f` ne lit qu'elle : modifier la config du clone après vérification
  reste sans effet (fenêtre fermée). La copie est retirée en `ExecStopPost`.

## Vérification au déploiement (pare-feu principal)

La table du banc accepte en entrée vers le puits, mais un `accept` ne vaut que dans sa table. Avant le premier passage,
vérifier que le pare-feu principal (nftables DEFAULT DROP de la box) ne jette pas `br-banc` en entrée vers ces ports :
`nft list ruleset | grep -n br-banc`, puis un essai depuis un clone : le port 19999 de 10.101.0.1 doit répondre. Sinon
ouvrir explicitement `iifname br-banc ip daddr 10.101.0.1` pour ces 6 ports (et eux seuls).
- `secubox-sas-banc-prep [--reseau|--suppression] [--essai RACINE]` : préparation idempotente ; `--essai` écrit sous
  RACINE sans aucun accès système (tests). Sans argument : réseau + modèle LXC (geste d'installation) ; `--reseau` :
  table nft, br-banc, sysctls et répertoires root `/run/secubox-sas-bancctl`, `/run/secubox-sas-banc-verifie`
  seulement. Root n'écrit rien dans `/run/secubox-sas-banc` (répertoire de `secubox-sas-banc`).
- `secubox-sas-banc-prep.service` (oneshot, `RemainAfterExit`, activée) lance `prep --reseau` à chaque démarrage, après
  `nftables.service` ; `PartOf=nftables.service` (un redémarrage de nftables, qui vide le jeu de règles, la relance) et
  `ReloadPropagatedFrom=nftables.service`. Ordre explicite : prep → puits (`Requires` + `BindsTo` : prep tombe ⇒ puits
  arrêté ; `StartLimitBurst=5` en 10 min) → clone (`Requisite` + `BindsTo` sur le puits). Un br-banc qui porte déjà
  des ports fait échouer prep (refus voulu) : un redémarrage de nftables pendant un passage arrête donc le clone.
- prerm : minuteur et demande de file, tour de file, clones `secubox-sas-banc@*`, captures (`bancctl
  captures-orphelines`), API, puits, prep ; postrm (remove) retire ensuite table et pont.

## Puits `sbx-banc-puits` (Tâche 3, 0.2.0)

Unité `secubox-sas-banc-puits.service` (User `secubox-sas-banc`, aucune capacité, `IPAddressDeny` des plages privées,
AppArmor `sbx-banc-puits`). Écoute sur **10.101.0.1 seulement** (adresse non spécifiée refusée), pose
`/run/secubox-sas-banc/puits-pret` une fois les 6 écouteurs liés, le retire à l'arrêt. Au démarrage, purge les
`passages/*/charges/.tmp-clair-*` et `.tmp-zip-*` d'un puits tué (fichiers réguliers seulement, aucun lien suivi).

- Passage courant : `/run/secubox-sas-banc/passage` (identifiant `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, écrit par la
  Tâche 4). Absent ou invalide : passage `hors-passage`, **aucun relais**.
- DNS (15353) : toute question A → 10.101.0.1 ; AAAA et autres : NOERROR vide. Le dernier nom demandé par un clone
  sert de cible FTP/TFTP quand la destination d'origine est le puits lui-même ou inconnue. TFTP (0.6.2) : UDP ne rend
  pas sa destination d'origine après redirection ; la table nft la copie dans la marque du paquet (chaîne
  `marque_udp`, `meta mark set ip daddr`, tout l'UDP du pont sauf 53 depuis 0.19.0) et le puits la lit (`SO_RCVMARK`, Linux ≥ 5.19) :
  une adresse littérale est relayée si elle est publique, refusée sinon (`adresse_non_publique`).
- Relayés, et eux seuls : GET HTTP (18080, port d'origine conservé s'il est connu, ex. 8080) et HTTPS (18443, TLS
  terminé par un certificat autosigné généré au démarrage, puis HTTPS réel vers l'hôte SNI/Host, certificat distant
  non vérifié), RETR FTP passif (12121), RRQ TFTP (16969). Résolution par le puits, seules les IPv4 (A) retenues
  (AAAA ignorée) et toutes publiques (jamais privé, boucle locale, lien local, multidiffusion, CGNAT,
  10.101.0.0/24) ; connexion à l'adresse vérifiée, revérifiée au connect et à chaque redirection (5 au plus).
- Quotas par passage : la place est prise AVANT toute résolution (toute tentative compte, même refusée) :
  5 charges, 20 Mo par charge (au-delà : charge refusée, rien remis, connexion fermée sans réponse), 1 Mo/s,
  10 résolutions DNS réelles au plus (toutes causes), un seul relais à la fois (attente ≤ 30 s, sinon refus).
  La charge est écrite en flux dans un temporaire du passage, le zip est construit en flux : jamais en mémoire.
- Sortie vers le tiers normalisée : User-Agent fixe `Wget/1.21`, aucun en-tête du clone, chemin+requête
  ≤ 1024 octets, USER/PASS FTP ≤ 64 octets chacun (sinon puits).
- **Relais restreint à la session (0.18.0, #4657)** : sur gk6, le puits relayait en clair, depuis l'adresse de la
  box, toute requête GET vers tout hôte public (12 requêtes de commande : `fq?t=…`, `agent/install`,
  `agent/agent.sh`, `agent/poll?token=…`). Désormais l'orchestrateur écrit, AVANT le démarrage du clone,
  `passages/<id>/relais-autorise.json` (`{"format":"secubox-sas-banc/relais-autorise/1","urls":[{schema,hote,port,
  nom,chemin}]}`, 64 entrées au plus) : les téléchargements nommés par les commandes de la session (URL `http(s)://`,
  `ftp://`, `tftp://` de wget/curl, `tftp -r`/`-c get`, `ftpget`). HTTP, HTTPS, FTP et TFTP ne relaient que si
  (schéma, hôte, port d'origine, **chemin complet**) y figure et que la requête n'a **ni chaîne de requête ni
  fragment** ; seul ce chemin normalisé part à l'amont ; sinon charge du catalogue de même
  nom si présente, sinon réponse locale du puits (verdict `puits`, raison `hors_session` ; HTTP 404, FTP 550, erreur
  TFTP), jamais relayé, aucune place de quota prise. Liste absente, lien, non régulière, > 64 Kio, malformée ou
  d'un autre format : **rien n'est relayé** (échec fermé). Un échantillon seul (sans session) ne relaie rien.
- **Collecte hors session par Tor (0.36.0, #4666)** : constat gk6 du 13/12 (pensionnaire Mozi c5e3dfdd, collecte
  armée) : 0 charge collectée, 21 non collectées, 3 437 GET du clone en `puits`/`hors_session` (téléchargements vers
  d'autres nœuds Mozi infectés). Quand la collecte est **armée pour ce passage** (`collecte-armer`, ou
  `[c2.relais_tor]` en mode `transparent` : relais actif `mode = "transparent"` dans `c2.json`), **sur le banc
  seulement** (marqueur `/etc/secubox/devicelab/banc`) et avec l'autorisation root du passage si DeviceLab la pose, un
  GET HTTP hors session (sans requête ni fragment, nom de charge valide) vers l'**IPv4 publique** que le robot a visée
  (SO_ORIGINAL_DST), port admis (`PortAmontAdmis`, sinon `hors_session_tor_port`) et Host valide (nom DNS ou IPv4,
  253 caractères au plus, sinon `hors_session_tor_hote`), part **par le SOCKS de Tor du relais**, circuit isolé par destination, sans redirection suivie.
  Tor en échec : connexion coupée, **jamais de repli en clair**. Bornes (constantes de `hors_session_tor.go`,
  testées) : 8 tentatives par passage, 2 à la fois, 16 Mio par charge, 60 s par charge, 4 destinations distinctes ;
  au-delà, refus journalisé (`refuse` / `hors_session_tor_borne_*`). Charge rangée comme les autres
  (`charges/<sha256>.zip` AES, jamais en clair), **non remise au clone** (404) ; ligne `relaye`,
  raison `hors_session_tor;<nom>` (`hors_session_tor_deja_connue;<nom>` si déjà rangée). L'orchestrateur la verse
  dans `secondes_charges` (`origine = "hors_session_tor"`, dédoublonnée par sha256, `deja_connue` si identique à
  l'échantillon), audite chaque charge collectée (`banc_collecte_hors_session <ID> <a>.x.x.x:<port>:<sha256>`) ; le
  bandeau vivant relit `flux.jsonl` et compte ces charges (« N charge(s) collectée(s) »). Le pont DeviceLab ne les
  prend pas pour une charge de session. **HTTP seulement** : TFTP est en UDP (Tor ne le porte pas), FTP exigerait un
  second circuit pour la voie de données (non fait). nftables inchangé.
- **Risque résiduel accepté** : seule l'URL exacte nommée par la session part à l'amont (aucun répertoire ni
  requête choisis par le malware) ; chaque redirection (5 au plus) est revérifiée contre la liste et vers une
  adresse publique ; le nom résolu va jusqu'au serveur DNS autoritaire. Borné à 5 places × 6 requêtes par passage
  et 10 résolutions.
- HTTP et HTTPS, comme FTP, DNS TCP et 19999 : 256 connexions simultanées au plus par écouteur.
- POST/PUT/… et toute requête à corps : réponse factice `OK`, journalisés `puits`, jamais relayés.
- Tout autre flux (19999 tcp+udp, WRQ TFTP, STOR/PORT FTP) : accepté, compté, journalisé `puits`, jamais relayé.
  Destination d'origine : `SO_ORIGINAL_DST` en TCP ; en UDP l'adresse vient de la marque nft (`marque_udp`,
  0.19.0), le port d'origine reste perdu (port 0) ; sans marque (noyau < 5.19, DeviceLab) `dest` = `inconnu`.
  Un datagramme DHT (KRPC bencode, Mozi) est décodé de façon bornée (2 Kio, profondeur 4, 128 éléments) et journalisé
  (`krpc`, `node_id`, `info_hash`, raison `dht_<type>`) ; aucune réponse (observation, #4661 V2).
  Le TASKING de Mozi (DDoS, mise à jour, rôle) voyage dans sa CONFIG étiquetée (`[atk]`, `[idp]`/`[dip]`, `[ver]`,
  `[ss]`…), pas dans l'enveloppe KRPC : elle est décodée (bornée, 8 Kio) et journalisée (`ordre_dht` = sections
  `[tag]valeur`, `ordre_actif` si un tag d'ordre actif, `ordre_signe` si un bloc de signature ASN.1 est détecté —
  détecté, PAS vérifié en v1). OBSERVE seulement : jamais exécuté, jamais relayé (#4666).
- Journal : `/var/lib/secubox-sas-banc/passages/<id>/flux.jsonl`, une ligne par flux
  `{t, proto, dest, port, octets, verdict}` (verdict `relaye|puits|refuse`, `dest` assaini et borné à 512 octets,
  20 000 lignes au plus par passage). Charges : `passages/<id>/charges/<sha256>.zip` (WinZip AES-256 AE-2, mot de
  passe `infected`, lisible par `sas_analyse/zipae.py`).

Tests : `pytest packages/secubox-sas-banc/tests -q` ; puits : `cd packages/secubox-sas-banc && GOFLAGS=-mod=vendor
go test ./...` (faux résolveur et serveurs httptest, aucun accès Internet). Rapports : tâche suivante.

## Orchestrateur `sbx-banc-passer` (Tâche 4, 0.3.0)

`sudo -u secubox-sas-banc sbx-banc-passer <echantillon> [--duree 90]` (refusé sous root) : affiche le chemin de
`/var/lib/secubox-sas-banc/passages/<id>/rapport.json`. Codes : 0 passage complet, 1 erreur/refus, 2 durée hors
bornes, 3 `arch_inconnue`.

1. Durée 60-240 s (240 depuis 0.18.0, #4657 ; 90 par défaut). Échantillon lu en octets seulement (≤ 32 Mo), jamais exécuté ni ouvert autrement sur l'hôte ;
   arch par en-tête ELF (`arm`, `aarch64`, `mips`, `mipsel`, `i386`, `x86_64`) ou `#!` (`sh`). Inconnue : refus
   `arch_inconnue` audité, aucun clone.
2. Verrou `/run/secubox-sas-banc/passage.verrou` : un seul passage. Sous verrou, nettoyage des restes d'un passage
   interrompu : clones `banc-*` orphelins (arrêt + destruction), `charges/.tmp-clair-*` et `.tmp-zip-*` d'un puits
   tué, identifiant périmé.
3. Preuve d'isolement **du banc** (celle de sas-telnet, `secubox-sas-telnetctl preuve-isolement`, ne couvre que le
   conteneur du sas, pas `br-banc`) : `secubox-sas-bancctl preuve` exige la table `inet secubox_sas_banc` chargée,
   forward en `policy drop`, aucun `masquerade`/`snat`, 10.101.0.1/24 sur br-banc, `puits-pret` présent. Sinon
   refus `preuve_isolement` (audit `banc_refus`), aucun clone. La preuve est REFAITE juste avant le démarrage du clone
   (après sa création) : échec ⇒ clone jamais démarré, détruit, rapport `erreur = preuve_isolement`.
4. Identifiant `AAAAMMJJhhmmss-<8 hex>` écrit dans `/run/secubox-sas-banc/passage` (lu par le puits), effacé en fin
   de passage **même en erreur**. Clone `banc-<id>` créé sans démarrage puis démarré par l'unité vérifiée.
5. Échantillon copié par stdin dans le **tmpfs** du clone : `/tmp/banc/x`, mode 0555, au root du clone (le rootfs est
   en lecture seule par la propriété : `/banc/x` n'y est pas inscriptible). Capture `tcpdump` sur la veth du clone
   côté hôte → `flux.pcap` (root via le ctl, `-Z secubox-sas-banc`, 16 Mo au plus par `prlimit --fsize`).
6. Exécution par l'invité (uid/gid 1000, `--clear-env`) : `qemu-<arch>-static -strace /tmp/banc/x` (script :
   `qemu-<arch hôte>-static -strace /bin/busybox sh /tmp/banc/x`). La trace (stderr) va dans `strace.txt`, coupée à
   16 Mo (la suite est lue et jetée). À l'échéance, l'attache est tuée ; dans tous les cas `kill -9 -1` sous l'uid
   de l'invité tue ensuite tous ses processus (forks compris).
7. Fichiers produits, relevés AVANT l'arrêt : tmpfs `/tmp` par `busybox tar -c` dans le clone, lu en flux et haché
   (rien n'est extrait, 80 Mo et 30 s au plus ; l'échantillon exclu) ; couche haute de l'overlay
   (`<clone>/overlay/delta`) parcourue sans suivre les liens. Liste `{zone, chemin, taille, sha256}` dans le rapport.
8. Arrêt (`lxc-stop -k` par l'unité, sous secubox-sas-banc), destruction par `secubox-sas-banc-detruire` (root,
   **aucun outil LXC** : root ne lit jamais la config d'un clone, `lxc.hook.destroy`/`rootfs.path` piégés restent
   sans effet ; suppression par descripteurs sans suivre aucun lien, refus si le clone est un lien, a un autre
   propriétaire que secubox-sas-banc ou contient un montage), `rapport.json`, audit `banc_passage`.
9. Bornes contre un orchestrateur tué : `RuntimeMaxSec=600` (300 avant 0.18.0) sur `secubox-sas-banc@` ; SIGTERM/SIGHUP passent par le
   nettoyage ; au démarrage suivant, `bancctl captures-orphelines` (seuls les pid notés, et seulement un tcpdump
   écrivant `passages/<id>/flux.pcap`), clones orphelins, temporaires du puits.

### Seconde charge annoncée (0.18.0, #4657)

Un ver annonce son propre serveur dans ses exploits de propagation (Mozi : `wget http://%s:%d/Mozi.m`, adresse
gabarit `192.168.1.1:8088`, serveur réel sur un port TCP **aléatoire** du clone). Le banc la tire, l'exécute et
l'évalue :

- Pendant la fenêtre de la charge, relevé toutes les 5 s par `bancctl processus banc-*` (lecture seule : processus
  du même espace de pid que l'init du clone, vus de l'hôte, et ports TCP en écoute lus dans `/proc/<init>/net/tcp`).
  `execution_charge` = `executee` (preuves : processus `qemu-*` du clone) | `non_vue` | `non_evaluee` (aucun relevé).
- Charge vue : annonces `http(s)://hôte:port/nom` lues dans `c2/*.bin` et `flux.jsonl` (sans suivre de lien, 4 Mo,
  `%20` décodé, 3 noms au plus) ; chaque nom est demandé au port annoncé puis aux ports ouverts par le clone (4 au
  plus), 12 tirages au plus, jusqu'à la première réussite. `bancctl tirer banc-* PORT NOM` : `busybox wget` de
  l'invité **dans le clone**, vers **sa propre adresse 10.101.0.2** (jamais l'hôte annoncé), 15 s ; trafic local au
  clone, aucune règle nft ouverte ; audité `banc_seconde`. Corps borné à 20 Mo, gardé **chiffré**
  (`charges/<sha256>.zip`), jamais en clair. Liste `secondes_charges` (port, nom, statut, sha256, `annonce`,
  `identique_a_la_charge`).
- Après la fenêtre de la charge (tuée, son verrou d'instance unique aussi) et les relances : déposée en
  `/tmp/banc/s1` (`deposer banc-* s1`) et exécutée comme elle (`executer banc-* ARCH COMPTE s1`, qemu -strace, même
  compte), **même identique** à la charge, pendant 90 s bornés par la vie du clone (600 s, réserve 45 s ; sinon
  `non_evaluee`/`vie_du_clone`). Traces `seconde/strace.txt|hote.txt|sortie.txt`, section `seconde` dans
  `executions`, tmpfs relevé de nouveau. `execution_seconde.statut` = `executee` (processus `…/tmp/banc/s1` vu) |
  `executee_sortie` (sortie avant tout relevé, appels système tracés) | `non_executable` (126/127, ou architecture
  ELF inconnue : jamais lancée) | `non_vue` | `non_evaluee`.

Couche haute bornée : le modèle n'a aucun répertoire inscriptible par autrui (prep retire `go-w` puis vérifie ;
seul le tmpfs `/tmp` de 64 Mo l'est) ; son parcours s'arrête à 100 000 entrées, 256 Mo hachés ou 30 s, et le rapport
le signale (`couche_haute_tronquee`).

Garde `secubox-sas-banc-verifie` (Python) : ouverture unique `O_NOFOLLOW`, fichier régulier ≤ 16 Kio, et l'audit ne
porte jamais le contenu d'une ligne refusée (numéro de ligne, clé si elle a la forme `lxc.*`, sinon « cle illisible »).

Actions root : `secubox-sas-bancctl` seulement (sudoers : verbes fixes `preuve`, `creer|etat|veth|deposer|tuer|relever|processus|couche-haute banc-*`, `tirer banc-* PORT NOM`,
`executer banc-* ARCH` (commande qemu construite par le ctl), `demarrer|arreter|detruire banc-*`,
`capture-debut ID veth*`, `capture-fin ID`, `captures-orphelines`, `audit banc_refus|banc_passage …`), chaque argument revalidé par motif
strict ; `env_reset`.

Constaté sur gk6 (0.4.1, 2026-12-08) : `lxc-copy` sous secubox-sas-banc refusé (userns interdit, HOME=/nonexistent) ;
corrigé en 0.4.2 (verbes root ci-dessus ; couche haute `overlay/delta` (et non `delta0`) relevée par `couche-haute`, en JSON). À valider sur gk6 : passage
témoin complet, règle du pare-feu principal pour br-banc.

## Rapport, file et liaison avec la box d'analyse (Tâche 5, 0.4.0)

- **Rapport** (`sas_banc/rapport.py`) : après chaque passage tiré, `rapport.jsonl` = HoneyEvent `banc_rapport` scellé
  (`capteur` `sas-banc/banc`, `session` `banc-<id>`, `appels` = lignes `<pid> appel(` de `strace.txt`, `flux` de
  `flux.jsonl`, `charges` de `charges/<sha256>.zip` avec `evid` `EVID-<jour>-<sha[:12]>`, `issue` fin/echeance/erreur).
  Listes TRONQUÉES pour que l'événement enveloppé `{echantillon, evenement}` tienne sous 16 Kio (borne du compte de
  service) : charges, puis flux relayés, puis fichiers, puis autres flux. `passage-<id>.zip` (AES « infected ») :
  `rapport.json` complet (listes entières, `couche_haute_tronquee`, décompte de troncature, pièces omises), `strace.txt`,
  `flux.jsonl`, `flux.pcap`, charges ; 32 Mo de clair au plus. Son SHA-256 est dans `origine` (`banc-zip/1`).
  Depuis 0.10.0 l'archive est complète : `rapport.pdf`, `scenario.json`, `sortie.txt`, `relances/<n>.txt|.sortie`,
  `c2/*.bin`, `traces/<pid>.txt`, `echantillon/<sha256>.zip` (écrit chiffré au début du passage) et
  `catalogue/<nom>.zip` (chaque charge du catalogue chiffrée) ; tout binaire y reste chiffré (zip AES imbriqué).
- **Aperçus, PDF, alerte (0.10.0)** : `sas_banc/apercu.py` (pur) donne pour chaque fichier cité (persistance,
  déposés, relances, strace, c2, catalogue ; 16 au plus) 6 lignes de 120 caractères : début d'un texte, en-tête d'un
  ELF (classe, boutisme, arch, statique/dynamique, chaînes parlantes), 16 octets d'un autre binaire ; jamais exécuté,
  1 Mo lu au plus → `rapport["apercus"]`. Depuis 0.18.0 (#4657), un script texte relayé et exécuté à la volée
  (« wget -O- … | sh », install.sh : jamais écrit dans le clone, seulement `charges/<sha>.zip`) est déchiffré en
  mémoire (`#!` ou UTF-8, 256 Kio et 8 charges au plus, jamais un ELF), gardé en entier dans `textes.zip` (zone
  `charge`, chemin `charges/<sha>.zip`) et en aperçu de genre `charge_texte`. Score anti-analyse lu dans un `.bot_debug.log` relevé → `anti_analyse`.
  `sas_banc/rapport_pdf.py` (fpdf2, DejaVu) écrit `passages/<id>/rapport.pdf` après `rapport.json` (échec ⇒
  `pdf_erreur`, jamais d'échec du passage). `sas_banc/alerte.py` : rouge (persistance, T1036.005/T1053.003/T1037.004,
  C2 contacté par une charge exécutée), ambre (signature C2 inconnue, score anti-analyse > 0, nouvelle famille) ; une
  alerte par empreinte (sha256 ou session) dans `/var/lib/secubox-sas-banc/alertes.jsonl` (500 lignes au plus),
  audit `sas_banc_alerte`, `rapport["alerte"]`, bandeau de la page labo.
  `honeyevent.py` et `zipae.py` sont des COPIES de secubox-sas-analyse (le banc tourne sans lui) ; un test exige
  l'identité octet pour octet.
- **File** (`sas_banc/file.py`, `sbx-banc-file`, `secubox-sas-banc-file.service`) : minuterie 5 min ou demande de
  l'API (`secubox-sas-banc-file.path`). Un tour : renvoi des rapports non acceptés, `GET /banc/file`, UNE empreinte,
  `GET /banc/echantillon/<sha>.zip`, déchiffrement en mémoire, empreinte revérifiée, échantillon 0400 dans
  `/var/lib/secubox-sas-banc/entrants/` le temps du passage, `passer`, rapport, `POST /banc/rapport`. Verrou de la file
  + verrou de l'orchestrateur : un passage à la fois. Passage en cours ou isolement non prouvé : reporté ; arch
  inconnue, zip invalide, empreinte fausse : refusé localement (`file-refuses.json`), plus jamais tiré.
- **Liaison** : compte de service Ed25519 `sas-banc` (secubox-core ≥ 1.8.60), clé privée sur le banc seulement
  (`secubox-sas-bancctl cle-file`, root, imprime la clé publique ; sur la box d'analyse :
  `secubox-sas-analysectl banc-autoriser FICHIER|-`, secubox-sas-analyse ≥ 0.1.15, écrit et audité), remise par
  `LoadCredential`. `/etc/secubox/sas-banc.toml` : `[analyse] nom = "gk2"`, `adresse = "10.10.0.x"` (maillage).
- **API locale** (`/run/secubox/sas-banc.sock`, `/api/v1/sas-banc/`) :

  | Route | Garde | Rôle |
  |---|---|---|
  | `GET /passages` | `require_lecture` | résumé des passages (aucune adresse) |
  | `GET /passages/{id}` | `require_lecture` | données de l'événement, destinations des flux masquées |
  | `GET /passages/{id}.zip` | `require_jwt` | zip complet du passage |
  | `POST /passer` | `require_jwt` + `X-SBX-Geste: 1` | demande un tour de file maintenant |
  | `GET /passages/en-cours` | `require_lecture` | passage en cours : id, type, début, durée, `ecoule_s`, `reste_s`, commandes prévues masquées (0.7.0) |
  | `GET /passages/{id}/analyse` | `require_lecture` | groupes contacts/c2, fichiers, sortie, scénario du rejeu, adresses masquées (0.7.0) |
  | `GET /passages/{id}/direct?strace=N&sortie=N` | `require_lecture` | suite bornée (64 Kio par flux) de `strace.txt` et `sortie.txt`, lignes complètes, adresses masquées, groupes c2 (0.7.0) |
  | `GET /passages/{id}/flux.pcap` | `require_jwt` | capture brute du passage fini (16 Mio au plus) (0.7.0) |
  | `GET /passages/{id}/rapport.pdf` | `require_jwt` | rapport PDF du passage, 4 pages A4, aucune adresse hors puits (0.10.0) |
  | `GET /alertes` | `require_lecture` | 20 dernières alertes rouge/ambre, une par empreinte, adresses masquées (0.10.0) |
  | `GET /propositions` | `require_lecture` | 50 dernières propositions de permanence SBX Vivarium (`/run/secubox-sas-banc/propositions.jsonl`), plus récente d'abord (0.22.0, #4667) ; l'armement passe par `POST /pensionnaire` (0.24.0, #4674) |
  | `GET /pensionnaire` | `require_lecture` | pensionnaire courant `{passage, depuis}` ou `null` (`/run/secubox-sas-banc/pensionnaire.json`), `demande_en_attente`, `dernier` résultat (0.22.0, #4667 ; 0.24.0, #4674) |
  | `POST /pensionnaire` | `require_jwt` + `X-SBX-Geste: 1` | `{action: armer\|retirer, id, modele?}` : dépose `/run/secubox-sas-banc/demande-pensionnaire`, appliquée en root par `secubox-sas-banc-pensionnaire.path` → `secubox-sas-bancctl permanence-appliquer` (quota d'un seul pensionnaire, audit) (0.24.0, #4674). `modele` (facultatif, armement seulement, motif `[a-z0-9][a-z0-9-]*` ; 0.30.0, #4663) : modèle de device DeviceLab à cloner, enregistré avec le pensionnaire. La page le propose dans un `<select>` peuplé par `GET /api/v1/devicelab/modeles` (via l'agrégateur), pré-sélectionné par `proposer_modele` (arch puis port de service). Le pont Vivarium → DeviceLab honore le modèle enregistré s'il est réellement présent dans `modeles.d`, sinon repli sur le modèle déduit par l'exploit (défaut `iot-telnet-busybox`) |
  | (0.34.0, #4666) | | Survie réelle : un passage à C2 vivant garde son clone arrêté en sursis 30 min (`/run/secubox-sas-banc/sursis/`) ; `armer` refusé `clone_absent` sans sursis ni clone ; la vie (`secubox-sas-banc-vie.service`) tient le verrou des passages, journalise sous le passage du pensionnaire et réapplique son réglage `pensionnaire-c2.json` (v5, collecte) ; un seul clone vivant sur br-banc |
  | `GET /pensionnaire/vivant` | `require_lecture` | bandeau vivant du pensionnaire sur DONNÉES ENREGISTRÉES (pensionnaire armé, à défaut dernier passage à C2 vivant). RESTITUTION seule, **sans score/verdict/gravité calculés**, regroupée PAR C2 DISTINCT (dest masquée, port, proto) : échanges C2 DÉCODÉS côté serveur (requête, exploit nommé par `exploits.json`, commandes LITTÉRALES relevées — jamais exécutées) et charge(s) LIÉE(S) (`secondes_charges` : collectée sha/taille, ou demandée non collectée). Plus famille/arch, C2 actifs, alertes textuelles horodatées, état brut (vivant/éteint, compteurs, fraîcheur) ; champ `evolution` réservé à l'étape 2. Objet vide propre sans C2 ; adresses masquées, 20 échanges au plus (0.26.0, #4677) |

Bac à sable de `secubox-sas-banc-file.service` (#4574, revue finale) : AppArmor ENFORCE `secubox-sas-banc-file`
(interpréteur `ix` ; `sudo`, `lxc-copy`, `lxc-info`, `lxc-attach`, `newuidmap`/`newgidmap` en `Ux` ; aucun shell ; état
et clones jamais exécutables), `ProtectSystem=strict` + `ReadWritePaths` (`/var/lib/secubox-sas-banc`,
`/run/secubox-sas-banc`, `/data/lxc/sas-banc-clones`, `/var/log/secubox`, `-/run/secubox-sas-bancctl`,
`-/run/secubox-sas-banc-verifie`, `-/run/sudo`), `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelModules`,
`ProtectKernelLogs`, `ProtectClock`, `RestrictRealtime`, `RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK AF_PACKET`,
`IPAddressDeny=any` + `IPAddressAllow=10.10.0.0/24`. Non posables (détail dans l'unité) : `NoNewPrivileges` et
`CapabilityBoundingSet` (sudo, newuidmap setuid, enfants root du ctl), `RestrictNamespaces` (setns de lxc-attach),
`ProtectControlGroups`/`ProtectKernelTunables` (cgroup délégué du clone), `MemoryDenyWriteExecute`/`SystemCallFilter`/
`LockPersonality` (hérités par l'invité via lxc-attach : qemu-user exige W+X).

À valider sur gk6 (non fait) : le tour de file sous ce bac à sable (verrous LXC d'un utilisateur sans `$HOME`,
`lxc-attach` sous `PrivateDevices`, profil AppArmor en enforce : surveiller `journalctl -k | grep DENIED` au premier
passage), joignabilité de :8799 de gk2 depuis gk6.

## Rejeu, catalogue et flux de commande (0.5.0)

- `sbx-banc-passer --session <session.jsonl> [--catalogue DIR] [--duree N]` : rejoue les commandes d'une session du
  sas telnet (événements `commande`) dans le clone, une étape après l'autre (`eval`, sortie dans `/tmp/.rejeu/<n>.out`,
  répertoire courant conservé). `scenario.json` (format `secubox-sas-banc/scenario/1`) : pour chaque étape la commande,
  l'instant d'origine, l'instant rejoué, le code, la sortie et les flux du puits survenus pendant l'étape ; c'est le
  format d'une future interface lecture / pause / pas à pas.
- `--catalogue DIR` : charges déjà collectées, nommées comme le chargeur les demande (`bot.arm7`, `loader.sh`…),
  20 fichiers et 20 Mo chacun au plus, jamais suivies par lien. Si le relais échoue (serveur tombé, quota), le puits
  remet la charge du même nom de fichier : verdict `catalogue`, raison `<raison du refus>;<nom>`.
- Raison de chaque refus dans `flux.jsonl` (`raison`) : `quota`, `chemin_long`, `nom_invalide`, `adresse_non_publique`,
  `resolutions_max`, `resolution_echec`, `port_refuse`, `trop_grand`, `amont_refus`, `amont_coupe`,
  `amont_injoignable`, `amont_delai`, `amont_http_<code>`, `amont_ftp_<code>`, `amont_erreur`.
- Flux de commande : chaque flux TCP vers un tiers (ni DNS ni téléchargement) garde ses 4 premiers Kio dans
  `c2/<n>-<ip>_<port>.bin` (200 au plus, champ `fichier` de la ligne) ; le rapport liste `c2` et `contacts` (destinations
  d'ORIGINE, TCP et UDP, lues dans `flux.pcap` pris avant la redirection : postes de commande, pairs DHT, balayages).
- Groupes (0.6.2, terrain du 08/12 : un Mozi vivant atteignait 500 contacts et 200 flux c2) : listes bornées gardées,
  plus `contacts_groupes` (TOUS les contacts du pcap par `(proto, port)` : `destinations` distinctes, `paquets`,
  `octets`, `syn`, `premier`, `dernier`, 5 `exemples`), `contacts_total`, `pcap_tronque` (200 000 paquets lus au plus),
  et `c2_groupes` (`(proto, port, signature)`, signature = première ligne de l'échange sans version HTTP ni adresse,
  ou `hex:` + 8 octets ; `flux`, `octets`, `destinations`, `exemples`, `premier`, `dernier`), `c2_total`. Le puits
  compte et regroupe CHAQUE flux de l'acceptant au-delà des 200 fichiers (`passages/<id>/c2_groupes.json`, 200 groupes
  au plus puis `(autres)`).
- Simulateur de C2 (0.13.0, #4634) : chaque flux de l'acceptant reçoit une réponse minimale réglée par `[c2] reponse`
  de `/etc/secubox/sas-banc.toml` (`rien` par défaut, `echo`, `ligne`), recopiée par l'orchestrateur dans
  `/run/secubox-sas-banc/c2.json` le temps du passage. La conversation (64 segments de 512 octets au plus, horodatés
  en ms, sens `recu` = du robot / `envoye` = vers le robot, totaux) est écrite dans `c2/<n>-<ip>_<port>.echange.json`
  (format `secubox-sas-banc/c2-echange/1`, script rejouable) ; ligne de flux : `envoyes`, `echange`. Rapport :
  `c2_reglage`, `c2_conversations` (16 au plus, 8 lignes assainies et masquées chacune), page PDF « Conversations avec
  le C2 », API `/passages/{id}/analyse`. Aucun contact réel.
- Relais vers le vrai C2 par Tor (0.14.0, #4634, niveau 2) — DÉSACTIVÉ par défaut, démarre en observation :
  `[c2.relais_tor] actif = true`, `destination = "ip:port"` (le C2 identifié, adresse publique), `socks`
  (`127.0.0.1:9058` par défaut, boucle locale exigée), `duree_max` (s, ≤ 600, défaut 120), `octets_max` (par sens,
  ≤ 1 Mio, défaut 256 Kio). Prérequis : `cp /usr/share/secubox-sas-banc/tor-sas-banc.conf
  /etc/tor/torrc.d/80-secubox-sas-banc.conf && systemctl reload tor`. La PREMIÈRE connexion du robot vers cette
  destination est relayée dans les deux sens par SOCKS5 (le robot reçoit les ordres, le C2 voit ses réponses) et tout
  est enregistré dans le même `.echange.json` (mode `relais_tor`, script orienté et horodaté, rejouable par le
  simulateur) ; ligne de flux `relaye`, raison `c2_tor_<s>`. Toute autre connexion (autres destinations, second flux
  vers le C2, attaques déclenchées par les ordres) reste au puits. Tor absent ou refus : la connexion est servie par le
  simulateur, `relais = refus_tor_indisponible | refus_tor_connexion | refus_socks_non_local | refus_socks_pas_tor` (le SOCKS doit répondre comme Tor : « Tor is not an HTTP Proxy »), jamais de repli en clair.
- Rejeu d'une session : `uname` (fonction shell en tête du script) annonce la machine du décor de la session (table
  figée, mêmes valeurs que les décors du sas telnet), pas celle de l'hôte.
- `sortie.txt` : sortie standard de la charge (1 Mio au plus), aperçu de 4 Kio dans `rapport.sortie`.

## Réglage du relais Tor, rejeu et dialogue C2 (0.15.0, #4634)

- `GET /relais[?passage=ID]` (`require_lecture`) : `actif`, `valide`, `destination_masquee` (« 203.x.x.x:6667 »), `tor`
  (`drop_in`, `ecoute` : SOCKS 127.0.0.1:9058 à l'écoute, lu dans /proc/net/tcp), `demande_en_attente`, `dernier`
  (résultat du ctl), `suggestion` (C2 du passage, masqué). `POST /relais` (`require_jwt` + `X-SBX-Geste: 1`) :
  `{actif, destination? | depuis_passage?}` ; destination = IPv4 publique `ip:port`. L'API dépose
  `/run/secubox-sas-banc/demande-relais` ; `secubox-sas-banc-relais.path` lance en root `secubox-sas-bancctl
  relais-appliquer` (`sas_banc/reglage.py` : double tampon `.nouveau` → validation → `.avant` → remplacement atomique →
  relecture, audit `banc_relais`, résultat dans `/run/secubox-sas-banc-reglage/resultat.json`). Le drop-in tor n'est posé
  (et tor rechargé) qu'à une activation. Désactivé par défaut. Modèle `sas-banc.toml` : voir `[c2.relais_tor]`.
- **Relais par passage (0.23.0, #4671)** : `[c2.relais_tor] mode = "passage"` (absent : `"fixe"`, destination unique,
  comportement antérieur). Chaque passage relaie, par Tor seulement, vers les C2 **déjà identifiés par le puits pour
  le même échantillon** (`c2_groupes` TCP des passages antérieurs de même sha256, 200 passages récents relus au plus) :
  4 destinations au plus, IPv4 publiques seulement, figées dans `c2.json` **avant** le démarrage du clone (aucune
  autorisation en cours de passage : une adresse contactée peut être une victime de balayage). Aucun C2 connu (premier
  passage d'un échantillon) : pas de relais, le simulateur répond (`c2_reglage.relais_refus = "aucun_c2"`). Rapport :
  `relais_passage` (masqué) ; audit `banc_relais_passage` (destinations masquées). API : `POST /relais {actif, mode:
  "passage"}` sans destination ; `GET /relais` expose `mode`.
- **Relais transparent (0.25.0, #4675)** : `[c2.relais_tor] mode = "transparent"` — **pass-through pur** vers le **vrai
  C2**, dès le **1er passage**, sans C2 connu d'avance (« comme le collecteur de charge : enregistrer ET transférer »).
  Dès que le robot établit une connexion vers une destination **publique**, le puits ouvre Tor vers **cette** destination
  (SOCKS 127.0.0.1, jamais en clair, jamais notre IP) et relaie **les deux sens de bout en bout**, sans lecture
  préalable, **sans jamais jouer le serveur ni fabriquer de réponse** : le hello d'un C2 *server-first* revient
  naturellement. Le puits n'est au milieu que pour **tout enregistrer** (`.echange.json`, deux sens, mode `relais_tor`,
  rejeu). **Multi-C2** : un échantillon peut contacter plusieurs postes de commande ; chacun est relayé dans son
  **propre circuit Tor isolé** (isolation de flux Tor : un couple nom/mot de passe SOCKS distinct par C2) et enregistré
  à part. **Deux plafonds durs** par passage : **8 C2 distincts** (`TransparentC2Max`) et **32 tentatives Tor**
  (`TransparentTentativesMax`, borne l'amplification même sous balayage). **Garde anti-balayage** : une destination
  n'est retenue/auditée que si elle tient un vrai **dialogue bidirectionnel** ; un contact de scan n'est jamais retenu,
  et au-delà du budget de C2 une destination nouvelle est **contenue sans atteindre Tor**. Tor ne joint pas la
  destination (C2 mort, port fermé, Tor absent) : **repli de connectivité seulement**, en mode `rien` — le puits
  lit/enregistre mais **ne répond jamais** à la place du C2 (aucune émulation). Durée et octets par sens bornés.
  Transparent est le seul mode relayé **aussi** sur l'acceptant 19999 (le seul écouteur câblé sur le banc) ; `fixe` et
  `passage` restent canal seulement, sans isolation (#4650). `relayerTor` est découplé du contexte « un passage » pour
  resservir au clone résident (#4677). Rapport : `relais_transparent` (masqué) ; audit `banc_relais_transparent`
  (destination masquée) par **C2 distinct** réellement relayé. Autorisation root transparente (`c2-autorise-<id>.json`
  mode `"transparent"`, sans destination) honorée quand `C2Autorise` est posé (DeviceLab). API : `POST /relais {actif,
  mode: "transparent"}` sans destination ; `GET /relais` expose `mode`. **OFF par défaut** : démarre en observation,
  l'activation est un geste délibéré (avertissement i18n).
- Bouton « Rejouer ce passage » : `POST /api/v1/sas-analyse/banc/mettre-en-file {sha256}` (route existante de la box
  d'analyse, échantillons seulement) ; le prochain tour de file le rejoue. Depuis une box sans `sas-analyse` (gk6), la
  page indique que la mise en file se fait depuis la box d'analyse.
- `/passages/{id}/analyse` et `/direct` portent `c2_conversations` (50 × 40 lignes, masquées) : section « Dialogue avec le C2 ».

## SBX C2 Catcher : adaptateurs du puits (0.19.0, #4661)

Spécification : `docs/superpowers/specs/2026-12-11-c2-catcher-adaptateurs-design.md`. Garder les robots vivants dans
leur clone et observer ce qu'ils demandent, sans route nouvelle : un adaptateur n'appelle jamais `composer` ni le
relais, ne renvoie jamais de commande, borne et journalise tout ce qu'il reçoit. Actifs par défaut ;
`[c2] adaptateurs = false` (sas-banc.toml → `c2.json`) les coupe pour les passages suivants.

- iothunt (`internal/puits/c2_iothunt.go`) : `GET|POST /agent/checkin|poll|result` non autorisé par la session, avec
  `agent_id` hexadécimal, reçoit 200 `OK 60` / vide / vide au lieu du 404 ; ligne `verdict: "emule"`,
  `raison: "c2_iothunt_<verbe>"`, champs `agent_id`, `arch`, `ver`, `task` (`[a-z0-9_]`), `rc` (-1..255), `jeton`
  (12 hex de SHA-256, jamais en clair ; la requête est retirée de `dest`). Corps de `result` : 64 Kio dans
  `c2/<n>-….bin` (plafond `C2FichiersMax`). `install`/`agent.sh` inchangés (catalogue ou 404). Dans `banc_rapport`
  la ligne compte comme `puits`.
- DHT de Mozi (`internal/puits/c2_dht.go`) : voir l'acceptant UDP plus haut ; observation seule, aucune réponse.
- `rapport.json` → `agents_c2` (`sas_banc/agents.py`) : par agent iothunt ou nœud DHT, `premier`, `dernier`,
  `duree_s`, `intervalle_s` (médian), `appels` par verbe, `destinations` (16), `info_hash` (DHT), `arch` ; 100 agents
  au plus. API `/passages/{id}/analyse` (masqué) et panneau « Agents observés par le puits » de la page labo.
- Limites : port d'origine UDP inconnu (la marque ne porte que l'adresse) ; DeviceLab garde sa propre table nft
  (`marque_tftp`), donc `dest` UDP = `inconnu` hors TFTP ; aucune réponse DHT ni tâche leurre (étapes suivantes).

## SBX Vivarium (0.20.0, #4663)

Spécification : `docs/superpowers/specs/2026-12-11-vivarium-c2-vivant-design.md`. Garder le robot **vivant** dans son
clone pour l'observer dans la durée. **Tout est OFF par défaut** (absent réglage = comportement #4661 inchangé) ; chaque
mode est armé **par geste explicite, par passage**, écrit dans `<run>/c2.json` en double-tampon
(root:secubox-sas-banc 0640). Invariants : fail-closed ; **jamais notre IP** ; la sortie C2 passe **par Tor
uniquement** ; les attaques du robot (exploits, scans, C2 secondaire, DHT publique) sont toujours coupées au puits
(diode) ; rien de ce que le C2 envoie n'est exécuté ni relayé à un tiers (modules stockés pour analyse seulement) ;
liste blanche C2 par passage ; un passage à la fois ; tout est audité ; ne jamais servir un artefact hors catalogue.

- **V1b — servir iothunt inertement.** `/agent/install` et `/agent/agent.sh` sont servis au clone depuis le
  **catalogue** du passage (remise #4574/#4657, verdict `catalogue`), même avec `?token=…` (seul le nom final compte) ;
  l'acceptant TCP route un flux HTTP `GET` (p. ex. sur le port haut 8081) vers le gestionnaire. Catalogue vide ⇒ 404.
  Aucune sortie réelle. Le geste `c2-iothunt-servir ID` ne fait que **déposer** les artefacts capturés dans
  `passages/<id>/catalogue/` (orchestrateur) ; rien à armer côté puits.
- **V-vivant — relais C2 par Tor.** Geste `c2-vivant-armer ID "ip:port[,…]"` : liste blanche `vivant` (IPv4 **publiques**,
  cap **8**). Quand la destination d'origine y figure, la requête (`?token=…` conservé — protocole du C2) est **relayée
  par Tor** (`composerTor`, SOCKS `127.0.0.1`) vers le seul C2 armé ; l'install réel et ses modules sont captés dans
  `passages/<id>/c2/modules/<sha>.bin` (bornés, 64 max), **jamais exécutés ni déposés dans le clone**. Tor absent/refus
  ⇒ connexion coupée, jamais en clair. Le refus `?token=` du **relais nommé en clair** (#4657, anti-exfiltration) reste
  intact : c'est un chemin distinct. `c2-vivant-desarmer ID` retire la liste.
- **V4 — DHT privée bornée.** Geste `v4-armer ID` (`v4:true`, adaptateurs requis) : les requêtes KRPC décodées
  reçoivent une réponse bencode **bornée** (`find_node`, `get_peers`, `ping`), limitée au **pont `10.101.0.0/24`**
  (`10.101.0.1/.2:19999`), jamais un pair public ; `announce_peer` est acquitté puis **signalé**. Sans `v4`, observation
  seule (#4661). `v4-desarmer ID` repasse en observation.
- **Signalement (dormant → activation).** Chaque réveil (tâche iothunt reçue, module poussé, pair DHT annoncé) écrit
  `passages/<id>/alertes.jsonl`, dépose une demande pour **secubox-garde** (`<run>/alertes-garde/`, relais par
  l'orchestrateur car le puits est confiné) et un événement d'audit, **débit borné** par type (fenêtre 60 s, 256 max).
- Réglages `c2.json` : `vivant` (liste ip:port), `v4` (bool). Gestes via `secubox-sas-bancctl`
  (`c2-vivant-armer|c2-vivant-desarmer|v4-armer|v4-desarmer`), validés et confinés par sudoers.
- **Reste à faire** (livré documenté, hors CI unitaire) : étape « Permanence » (cgroup dédié, un seul locataire,
  `propositions.jsonl` + Hall, gestes `permanence-armer|retirer`) ; glu orchestrateur du geste `c2-iothunt-servir`
  (dépôt catalogue) et du relais `<run>/alertes-garde/` → secubox-garde / audit / Hall (passage.py).

## Canal C2 du puits pour DeviceLab (0.16.0-0.17.0, #4650)

Options de `sbx-banc-puits`, utilisées par l'instance DeviceLab (`secubox-devicelab-puits.service`) ; le banc ne les
pose pas :
- `-canal-c2 PORT` (0 = désactivé) : écouteur du canal C2 (DeviceLab : 19998). Il enregistre le texte sans troncature
  (`….canal.txt`, borné par `octets_max`) et c'est le seul écouteur qui peut relayer par Tor.
- `-c2-autorise DIR` (vide = sans objet) : répertoire root des autorisations. Le relais exige
  `DIR/c2-autorise-<passage courant>.json`, un fichier régulier (jamais un lien) qui nomme ce passage, la même
  destination et `"mode":"relais"`. Le canal tenu (mode 3) exige `c2-canal-<passage>.json` ou
  `c2-emule-<passage>.json`.

Réponse `script` (c2.json `"reponse":"script"`, `"script":"scenarios/<modele>/<empreinte>.json"`, relatif à `-etat`) :
le puits rejoue un dialogue capturé au format `secubox-devicelab/c2-scenario/1`. Les segments ⬆️ servent de repères
(préfixe ou longueur), les segments ⬇️ partent à leur délai ; en cas de divergence, il note et continue. Un
scénario illisible fait retomber sur `rien`. Format complet : `docs/superpowers/specs/2026-12-10-sbx-devicelab-lot2-c2-design.md`, § « Du dialogue capturé au scénario
rejouable », et `internal/puits/script.go`.

`origine` d'un segment ⬇️ dans `.echange.json` : `relais` (vrai C2 par Tor), `script` (rejeu), `emule` (C2 émulé)
ou `puits`. Seuls les trois premiers peuvent être un ordre du C2.

C2 émulé (mode 3, c2.json `"canal_tenu":true`, jamais avec un relais) : la connexion du canal est tenue 300 s au
plus. La requête `<run>/c2-injecter.json` `{passage, commande_id, octets_b64}` (≤ 4 Kio, O_NOFOLLOW) n'est envoyée
qu'une fois, et seulement si `c2-emule-<passage>.json` porte le sha256 de ces octets. Après un envoi réussi, le
puits écrit le témoin `<run>/c2-injecter.envoye.json`. Sans ce témoin, DeviceLab ne note jamais une commande
« injectée ». Une requête périmée, malformée, d'un autre passage ou atteinte par un lien est retirée sans envoi.

## Analyseur automatique (0.6.0)

La box d'analyse met en file, sans geste, chaque échantillon collecté et chaque session du sas avec commandes (les
siennes et celles remontées de ses sites), y compris tout l'archivé (rattrapage). Un tour de file prend UN élément :
- `echantillon` : comme avant ;
- `session` : `GET /banc/session/<id>` (commandes seules), `GET /banc/catalogue` ; les charges dont le nom paraît dans
  les commandes (20 au plus) sont tirées, déchiffrées, empreinte revérifiée, posées dans `entrants/catalogue-<id>/`
  (0400) le temps du rejeu, puis effacées ; `passer(None, session=…, catalogue=…)`.
Le rapport part en `{echantillon|session, evenement, resume}` ; `resume` = décomptes (`contacts`, `c2`, `catalogue`,
`sortie_octets`, `etapes`), hors sceau ; depuis 0.6.2 `contacts` et `c2` sont les totaux réels (`contacts_total`,
`c2_total`) et `attaques` (si non vide) liste au plus 10 `{proto, port, signature, flux}` tirés de `c2_groupes`,
flux décroissants, signature ASCII imprimable de 120 caractères au plus, sans adresse IP ni en-tête Host. Session sans commande : refusée localement (`file-refuses.json`, clé `s-<id>`).

## Page « Labo d'analyses » (0.7.0)

`https://admin.<box>/sas-banc/` (vhost d'administration, déjà derrière HAProxy → sbxwaf → nginx ; root statique
`/usr/share/secubox/www/sas-banc/`, API par `/etc/nginx/secubox-routes.d/sas-banc.conf` inchangé ; aucune route sbxwaf
propre : la page n'a pas de vhost à elle). Menu : `menu.d/475-sas-banc.json` (catégorie `wall`, espace surveillance).
- Tuiles du jour (heure du navigateur) avec 24 barres horaires tirées de la liste : passages, bots vivants
  (`contacts_total > 0`), flux d'attaque piégés (`c2_total`), contacts, sessions rejouées. File d'attente, rattrapage
  des archives et site de capture ne sont pas connus du banc : non affichés.
- Lecteur : frise et étapes de `scenario.json`, lecture/pause/précédent/suivant côté page ; tranche du strace de
  l'étape (repère : ouverture de `/tmp/.rejeu/<n>.out` par le script du rejeu) ; les lignes de strace des processus
  de l'étape restent dans le zip (`strace_lignes`).
- Direct : `depart.json` (écrit par l'orchestrateur au début du passage) + `/passages/en-cours` ; la page relit
  `/direct` toutes les 1,5 s depuis son décalage (sondage borné plutôt que SSE : rien de long à tenir à travers
  HAProxy, sbxwaf et nginx, et l'unité de l'API garde un seul worker). Pastille « EN DIRECT écoulé / durée ».
- Adresses : toute IPv4/IPv6 (≥ 3 « : ») des textes servis en lecture devient `<ip>` ; une heure `hh:mm:ss` reste lisible.
  Zip, pcap et le geste « Tour de file » (confirmé dans la page) : administrateur seulement.
- `?demo=1` : données fictives, aucun geste ; `?embed=1` : sans menu, hauteur postée (`sbxVue`, onglet `sas-banc`).

## Couche analyste (0.8.0)

Chaque passage fini porte `analyse` dans `rapport.json` (`sas_banc/analyste.py`), calculée à la fin du passage :
exploits reconnus, signatures inconnues, équipements visés, techniques MITRE ATT&CK **avec leurs preuves**, impact,
verdict d'une ligne, chronologie par seconde. Rien n'y est deviné.

- **Base d'exploits** `sas_banc/exploits.json` (versionnée, installée à côté du code) : motif (méthode + chemin),
  nom, description, CVE, vendeur, équipement, catégorie (routeur, caméra, passerelle FAI, NAS, IoT), emoji, techniques,
  `confiance` (`documentée` ou `à confirmer`), `source` et `references` (NVD, cve.org). Une CVE n'y figure que fondée
  (donnée du dépôt ou correspondance publique largement documentée) ; sinon `cve: []` et « à confirmer ». Une
  signature absente reste « signature inconnue — à identifier ». Un test refuse une CVE sans source.
- **KEV** : seulement depuis une copie locale du catalogue CISA (`/var/lib/secubox-sas-banc/kev.json`, variable
  `SBX_SAS_BANC_KEV`, format CISA `vulnerabilities[].cveID`). Absente : `kev_connu = false`, KEV « — » dans la page.
- **Techniques prouvées** : T1190 (flux d'exploit reconnus), T1210 (exploits vers ≥ 10 destinations : ver), T1595
  (≥ 100 contacts avec SYN), T1105 (wget/tftp/ftpget/curl dans les commandes, le strace ou la charge d'exploit),
  T1110 (≥ 2 tentatives d'identification dans la session telnet), T1059.004, T1222.002, T1070.004 (effacement réussi),
  T1489 (killall telnetd…), T1564.001 (fichier caché créé), T1053.003, T1037.004 ; chacune liste ses preuves (5 au
  plus, adresses masquées) et son lien attack.mitre.org. Comportements : port écouté (`bind`), démon (`setsid`),
  `/dev/watchdog`, M-SEARCH UPnP.
- **Score d'agressivité 0-100** : `35·min(1, cibles/min ÷ 1000) + 25·min(1, exploits ÷ 5) + 10·min(1, ports distincts
  ÷ 10) + 15·min(1, techniques ÷ 6) + 15·[T1210]`. Cibles/min = contacts distincts ÷ fenêtre d'activité du pcap.
- **Chronologie** : `analyser_pcap` compte désormais par seconde (paquets, SYN, contacts neufs, 600 s au plus) ;
  sans elle, estimation depuis les groupes c2 (`source = "estimee"`).
- **Recalcul** des passages existants : `sudo -u secubox-sas-banc sbx-banc-analyser --tous` (ou des identifiants).
- `GET /passages/{id}/analyse` porte `analyse` (celle du rapport, ou calculée à la volée sans réécrire) ; `GET
  /passages` porte `analyste` (nature, catégorie, score, CVE, KEV) pour les badges de la liste.
- Vers gk2 : `resume.analyse_resume` (facultatif) = `verdict` (≤ 160 car., sans IP), `score`, `techniques` (≤ 20),
  `categories` (≤ 10, flux), `cves` (≤ 20), `kev`, `passage`, `premier`, `dernier` : des identifiants seulement, gk2
  bâtit lui-même les liens NVD et ATT&CK.
- Page : carte d'impact (verdict, jauge, indicateurs), chronologie, table des exploits (puces CVE, KEV), équipements
  visés, puces ATT&CK dépliables avec leurs preuves, badges 🦠 / 📡 / ⚠️ dans la liste.

## Rejeu chaîné des sessions liées (0.11.0, #4617)

Un robot télécharge sa charge (`wget -O /tmp/pkgd.armv4l …`), un autre revient quelques minutes plus tard vérifier
qu'elle est en place (`ls -l /tmp/pkgd.armv4l`). Au tour de file, une session est prolongée par les sessions en file
qui citent, en mot entier, un chemin absolu qu'elle a écrit (`-O`, `-o`, `-l`, `>`, `>>`, `cp`/`mv`, `of=`),
capturées après elle et dans les 6 h, 3 sessions au plus (`sas_banc/chaine.py`). Rattachement par preuve dans les
commandes, jamais par adresse. La chaîne est rejouée dans le même clone jetable (durée maximale 120 s), chaque
nouvelle connexion repart du répertoire d'accueil ; un seul passage, `rapport["rejeu"]["chaine"]` et `["debuts"]`,
rapport renvoyé pour chaque session. Une candidate non servie ou illisible passe seule plus tard. La liste `GET /passages` porte `sessions` (nombre) et `debuts` (étapes où commence chaque session suivante, 3 au plus), jamais les identifiants (0.11.3).

## Compte racine, persistance, traces par charge (0.9.0)

- **Compte d'exécution** (décision du propriétaire du 08/12) : `[execution] compte = "invite" | "racine"` dans
  `/etc/secubox/sas-banc.toml`, « invite » par défaut (absent ou invalide aussi). Lu par `sbx-banc-passer`, passé
  EXPLICITEMENT au ctl : `executer NOM ARCH COMPTE`, `tuer NOM COMPTE`, `relever NOM COMPTE` (liste blanche, sinon
  rc 2). « racine » = root DU CLONE (uid 1325000 de l'hôte), sans capacité (`lxc.cap.keep = none`, `no_new_privs`),
  même seccomp (ptrace, mount, unshare refusés), même AppArmor, même pont et même table nft : l'isolement réseau ne
  dépend pas du compte. `tuer` racine : `kill -9 -1` du root du clone (l'init, uid 1000 et pid 1, n'est pas visé) ;
  `relever` racine : tar lancé par le root du clone (ses fichiers 0600 restent lisibles). Noté `compte` dans
  rapport.json et depart.json, servi par l'API, badge « root du clone » dans la liste du labo.
- **Limite du modèle** : le rootfs appartient au root de l'HÔTE (hors de l'idmap) ; le root du clone ne peut donc pas
  créer `/etc/init.d/.kworker`, `/etc/crontab`, `/var/...` ni `/usr/lib/.udevd_cache` (EACCES, visible dans la
  trace : `crees` marqués « (refusé) »). busybox porte `crontab`/`crond` (applets ; aucun lien posé, aucun démon
  lancé, `/var/spool/cron` absent).
- **Persistance** : `persistance` (rapport.json) = fichiers de la couche haute sous `/etc`, `/var/spool/cron`,
  `/usr/lib`, `/var/cache`, `/var/tmp`.
- **Contenus texte** : petits fichiers TEXTE (≤ 8 Kio, 32 au plus, persistance d'abord) du tmpfs (dont
  `/tmp/.bot_debug.log`) et de la couche haute : contenu dans `textes.zip` (AES « infected », jamais de clair sur
  disque), recopié dans `passage-<id>.zip` ; liste `textes` (zone, chemin, taille, sha256, entrée) dans rapport.json.
- **Traces par charge** : le qemu de tête passe `-E QEMU_STRACE=1 -E QEMU_LOG_FILENAME=/tmp/.banc-strace-%d` à
  l'environnement de l'invité ; chaque charge ÉTRANGÈRE lancée par binfmt (bot.x86_64, bot.mips…) écrit sa trace
  qemu dans `/tmp/.banc-strace-<pid>`, relevée avec le tmpfs (4 Mio par trace, 16 Mio en tout), copiée en
  `traces/<pid>.txt` et dans le zip. `executions` (rapport.json, API) : une section par execve réussi (chemin, pid,
  `trace` = qemu|absente, sha256, ouverts, créés, supprimés, renommés, connexions, `PR_SET_NAME`, `memfd_create`,
  forks, setsid, `auto_suppression`, `vivants` = processus sans sortie tracée, tués à l'échéance). Un ELF exécuté
  encore présent dans /tmp est gardé chiffré comme une charge (`charges/<sha256>.zip`).
- **Charge de l'architecture de l'hôte** (bot.aarch64 sur gk6) : exécutée nativement, sans qemu ni ptrace (refusé par
  le seccomp du clone) : section `trace = "absente"`. Pour la tracer : la passer comme échantillon (un ELF passe
  toujours sous `qemu-<arch>-static -strace`, même natif).

## Registre des botnets (0.40.0, #4713)

Dossier `/var/lib/secubox-sas-banc/botnets/` (0750, `secubox-sas-banc`) :

- `registre.json` — écrit par l'orchestrateur à la fin de chaque passage qui contacte un C2 (verrou `.verrou`, écriture
  atomique, 16 Mio au plus ; un registre illisible n'est **jamais** réécrit) ;
- `reglages.json` — seul fichier écrit par l'API (réglages manuels).

Clé d'un botnet : `b-` + 12 hex du sha256 de la plus petite clé de C2 ; deux passages qui partagent un C2 fusionnent.
Un C2 est une destination contactée au moins deux fois ou qui a répondu (contacts uniques = pairs ; ports 53/853 exclus).
Un ordre est un message reçu hors du rythme des battements, après le premier battement.

États : `force` (réglage) > `mort` (tous les C2 muets ≥ 24 h entre premier et dernier essai et ≥ 7 jours depuis la
dernière réponse) > `attaquant` (ordre capté) > `vivant` > `orphelin` > `inconnu`.

| Route | Garde | Rôle |
|---|---|---|
| `GET /botnets` | `require_lecture` | liste, attaquants d'abord, adresses masquées |
| `GET /botnets/{cle}` | `require_jwt` | détail et statistiques (pairs, charges, scripts, échanges C2, particularités) |
| `GET /botnets/{cle}/rapport.pdf` | `require_jwt` | rapport PDF (2 pages, sans adresse IP) |
| `POST /botnets/{cle}/reglage` | `require_jwt` + `X-SBX-Geste` | `{force, surveillance, pensionnaire}` ; audit déposé AVANT application (503 sinon) |

L'audit d'un réglage est déposé dans `/run/secubox-sas-banc/audit-botnet/` et relayé vers `audit.log` par
l'orchestrateur. Le résumé `botnet` (clé, état, C2, noms, ordres) part dans l'enveloppe du rapport vers la box
d'analyse, hors sceau. Panneau « Botnets » en bas de `/sas-banc/`.
