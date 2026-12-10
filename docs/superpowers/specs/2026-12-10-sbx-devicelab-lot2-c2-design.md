<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# SBX DeviceLab, lot 2 : chaînage C2 — conception (#4650)

Statut : **proposition, à approuver par le propriétaire**. Aucune ligne de code produit n'est écrite.
Lot 1 : `docs/superpowers/specs/2026-12-10-sbx-devicelab-design.md` (#4637, branche `feature/4637-devicelab-lot1`).

## Intention

Au lot 1, la victime (clone LXC d'un firmware extrait, pont `br-devlab` 10.102.0.0/24) appelle son C2 et tombe sur
le puits (10.102.0.1) : on sait **qui** elle appelle, pas **ce qu'elle fait quand on lui répond**. Le rapport laisse
donc `ordre_attaque` et `octets_sortis` à `null` (« non mesuré »).

Recadrage du propriétaire (10/12) : le but des cartographes d'appareils est de **laisser une attaque complète se
dérouler** et de juger si la vulnérabilité devient une **infection pertinente et persistante** sur nos vrais
appareils. Seul un dialogue C2 **complet** le montre. Le lot 2 a donc trois modes, en couches :

1. **Capture vivante** (premier passage d'un modèle, geste d'un administrateur) : la victime parle au **vrai C2 par
   Tor** ; le dialogue de commande complet est enregistré ; le trafic d'attaque reste enfermé au puits ; persistance
   et pertinence de l'infection sont jugées ici. C'est ce mode qui débloque `ordre_attaque` et `octets_sortis`.
2. **Rejeu simulé** (défaut ensuite) : le simulateur du banc rejoue le dialogue capturé, entièrement hors ligne dans
   `br-devlab`, pour des passages répétables et peu coûteux, sans ressortir.
3. **C2 émulé** : **nous** jouons le C2 contre la victime, avec la grammaire de commandes apprise en mode 1 (et par
   rétro-ingénierie de l'échantillon), pour tester ce qu'un C2 pourrait faire faire au botnet. Entièrement dans
   `br-devlab`, chaque commande est un geste audité.

En complément de premier rang, une **approche vivante** (front multi-service du sas, § dédié) amène le **vrai
attaquant** d'Internet sur l'émulateur du bon appareil, par service de destination, et remplit le corpus que les
modes rejeu et émulé consomment ensuite hors ligne.

## État réel vérifié dans le code (pas dans la doc)

Lu le 2026-12-10 sur `origin/master` (`packages/secubox-sas-banc`) et sur la branche du lot 1 :

- Le puits est un binaire Go, `sbx-banc-puits` (`internal/puits/`). DeviceLab le lance déjà en seconde instance
  (`secubox-devicelab-puits.service` : `-adresse 10.102.0.1 -etat /data/devicelab -run /run/secubox-devicelab`,
  utilisateur `secubox-devicelab`, `IPAddressAllow=10.102.0.0/24 127.0.0.1/32`, tout le reste refusé). Le puits tourne
  sur l'hôte, confiné ; **le code du robot, lui, ne tourne que dans la victime LXC**.
- Le « simulateur de C2 » (`conversation.go`, #4634 niveau 1) ne **rejoue pas** un dialogue : il répond `rien`, `echo`
  ou `ligne` et enregistre l'échange (`c2/<n>-<ip>_<port>.echange.json`, segments orientés et horodatés, bornés à
  64 × 512 octets). Le commentaire de `relais_tor.go` annonce un « script rejouable plus tard par le simulateur
  local » : **ce rejeu n'existe pas encore**. Le lot 1 de DeviceLab l'avait supposé (« Replay ») : c'est un écart.
- Le relais Tor (`relais_tor.go`, PR #4636) existe : une seule destination `ip:port`, une seule connexion relayée par
  passage, SOCKS en boucle locale prouvé être Tor (`estTor`), aucun repli en clair, bornes `duree_max` ≤ 600 s et
  `octets_max` ≤ 1 Mio par sens. Le réglage passe par `<Run>/c2.json`, écrit par l'orchestrateur ; le reste du
  trafic (attaques) n'est jamais relayé. Réglage côté banc : `[c2.relais_tor]` de `sas-banc.toml`, inactif livré,
  modifié par `reglage.py` (double tampon, audit, drop-in Tor `SocksPort 127.0.0.1:9058 IsolateDestAddr`).
- `sas_banc.contacts.lire_c2_groupes` lit `c2_groupes.json` (groupes par proto/port/signature, adresses déjà
  remplacées par `<ip>` dans la signature) ; le lot 1 l'utilise déjà.
- Isolation `br-devlab` (`nft/…devicelab.nft`) : `forward` en DROP compté, `entree` limitée aux 6 ports du puits,
  `sortie` vers hors pont jetée, tout TCP/UDP non servi redirigé vers 10.102.0.1:19999. **La séparation entre canal
  C2 et trafic d'attaque n'existe aujourd'hui que dans le puits** (comparaison de la destination d'origine), pas
  dans nftables.
- Le lot 1 trace la victime par `strace` côté hôte (`ctl tracer`, `strace-hote.txt`) : la matière pid / descripteur
  pour attribuer un `connect()` existe.

## Objectifs

1. **Capture vivante** : sur action explicite d'un administrateur authentifié, **pour un passage**, auditée, seul le canal de commande
   sort, par Tor ; tout autre trafic de la victime reste enfermé. Dialogue complet enregistré, effet de chaque ordre
   observé (balayage, propagation, attaque, téléchargement), persistance jugée à travers un redémarrage de la victime.
2. **Scénario rejouable** : le dialogue capturé devient un scénario figé pour le simulateur.
3. **Rejeu simulé** : la victime dialogue avec le pseudo-C2 qui rejoue ce scénario ; tout reste dans `br-devlab`.
4. **Grammaire C2** : catalogue de commandes par famille/modèle (commande, effet observé, réponse attendue), tiré de
   l'échantillon (statique) et de l'homme du milieu sur le canal de commande (mode 1).
5. **C2 émulé** : commandes choisies par le propriétaire, une par geste, jouées contre la victime ; leur effet
   n'atteint jamais une cible externe.
6. **Mesures** : `ordre_attaque`, `octets_sortis` (compteurs nft sur `br-devlab` et en sortie vers Tor), niveaux L0
   et L4-ordre ; établies en capture vivante, **reproduites** (et comparées) en rejeu.

## Non-objectifs

- Relayer un C2 UDP, ou un C2 désigné par un nom de domaine : Tor ne porte que TCP, et le relais exige une
  destination `ip:port` littérale. Un C2 par nom reste servi par le simulateur.
- Forger des ordres **vers le vrai C2** ou vers des bots réels : le C2 émulé ne parle qu'à notre victime, dans le pont.
- Un homme du milieu ou une terminaison TLS : le canal visé est du texte en clair, capté passivement au puits.
- Le direct SSE, la matrice ATT&CK et la frise (autres volets du lot 2 du lot 1) : hors de ce document.
- Plusieurs victimes reliées au même C2 dans un même passage.

## Anti-objectifs (échec même si ça marche)

- Un seul octet de la victime hors de `br-devlab` autrement que par le canal C2 relayé, plafonné, par Tor.
- L'adresse de la maison vers un C2, même une fois, même en repli.
- Un relais actif sans geste d'un administrateur **pour ce passage** (un réglage « toujours actif » est un échec).
- Une adresse d'attaquant dans un contenu public ou une lecture anonyme.
- Un `ordre_attaque` ou un L0 affirmé sans trace (corrélation devinée, compteur non lu).
- Un ordre forgé par nous et envoyé au vrai C2 ou à un bot hors du pont (le relais ne transporte que ce que la
  victime émet ; le C2 émulé n'existe qu'en mode 3, hors ligne).
- Une commande émulée jouée sans geste du propriétaire, ou par lot.

## Contraintes

AGENTS.md : LXC seulement, nftables `DEFAULT DROP`, AppArmor enforce, utilisateur dédié, API sur socket Unix,
`require_jwt` sur toute action, audit append-only, double tampon de la configuration, observation d'abord. Propres
au lot :

- **Isolement prouvé à chaque passage**, pas supposé (voir « Preuve d'isolement »).
- Chaque action (activation, passage, coupure, refus) dans `/var/log/secubox/audit.log`.
- Rien du robot ne s'exécute hors de la victime LXC.
- Arbitrage du 10/12 : rapport figé en clair (mode 0640, lisible des administrateurs), lectures anonymes sans texte
  libre d'attaquant ni adresse.
- gk6 : racine presque pleine ; toutes les données (passages, échanges, captures) sur `/data` (SSD).

## Approches considérées

### A. Étendre le puits de DeviceLab (recommandée)

Ajouter au puits existant un mode de réponse `script` (rejeu des segments ⬇️ d'un échange enregistré) et un
**écouteur dédié au canal C2** (10.102.0.1:19998), seul autorisé à composer vers Tor. nftables envoie la seule
destination C2 réglée vers 19998 ; tout le reste continue vers 19999, qui ne relaie jamais.

- Pour : réutilise le relais déjà relu et testé (#4636), son confinement systemd et AppArmor, son format
  d'échange ; un seul processus à prouver ; le banc profite du même rejeu.
- Pour : la séparation canal C2 / attaque devient **double** : nft (destination et port) puis puits (écouteur).
- Contre : le puits analyse des octets de robot sur l'hôte. Risque déjà accepté au lot 1 (il les reçoit déjà) ; il ne
  fait que les stocker, comparer et renvoyer des octets enregistrés, sans rien interpréter.

### B. Simulateur dans un LXC dédié sur `br-devlab`

Un conteneur `c2sim` (10.102.0.2) porte le puits en mode script ; la destination C2 y est redirigée.

- Pour : même le traitement des octets du robot quitte l'hôte.
- Contre : la victime et `c2sim` partagent le pont L2 ; il faut filtrer le pont (br_netfilter) pour que la victime
  n'attaque pas `c2sim`. Le relais Tor exigerait une sortie depuis le pont, ce que la politique du pont interdit
  aujourd'hui sans exception : on ouvrirait un trou neuf. Un conteneur de plus sur gk6 (8 Go, déjà chargé).

### C. Mandataire côté DeviceLab (Python)

L'orchestrateur de DeviceLab écoute le port C2 et répond lui-même.

- Contre : réécrit en Python ce que le puits sait faire, deuxième chemin vers Tor à prouver, divergence avec le banc.

**Recommandation : A.** Elle ajoute le minimum (un mode de réponse, un écouteur, des compteurs) à un composant déjà
prouvé, et elle met la séparation canal / attaque dans nftables, là où elle se prouve.

## Conception (approche A)

### Composants

| Composant | Paquet | Changement |
|---|---|---|
| `sbx-banc-puits` | `secubox-sas-banc` | mode `script` ; option `-canal-c2 19998` ; seul cet écouteur peut relayer ; refus explicite du relais sur 19999 |
| `nft/secubox-devicelab.nft` | `secubox-devicelab` | règle C2 vers 19998 (jeu `c2_canal`, vide par défaut) ; compteurs nommés ; quota sur la sortie Tor |
| `devicelab/c2.py` (nouveau) | `secubox-devicelab` | choix du script, écriture de `<Run>/c2.json`, lecture des compteurs, corrélation `ordre_attaque` |
| ctl root `devicelab` | `secubox-devicelab` | verbes `c2-armer`, `c2-desarmer`, `c2-emuler`, `compteurs` (nft), toujours audités |
| `devicelab/grammaire.py` (nouveau) | `secubox-devicelab` | catalogue de commandes, ajout seul ; analyse statique lancée dans un LXC sans réseau |
| API | `secubox-devicelab` | `GET /api/v1/devicelab/c2` (lecture, masquée) ; `GET …/c2/vivant` (`require_jwt`, clair) ; `POST …/c2/capture`, `…/c2/couper`, `…/c2/emuler` (`require_jwt` + `X-SBX-Geste: 1`) |
| Tor | `secubox-devicelab` | drop-in propre : `SocksPort 127.0.0.1:9059 IsolateDestAddr` (distinct du 9058 du banc, compteurs séparés) |

Le format `secubox-sas-banc/c2-echange/1` est réutilisé tel quel ; le mode `script` ajoute au réglage
`{"reponse":"script","script":"<chemin relatif sous l'état>"}`, lu borné, sans suivre de lien.

### Flux — mode 1, capture vivante (premier passage, geste d'un administrateur)

1. Un administrateur authentifié clique « Capture vivante de ce modèle » : `POST /api/v1/devicelab/c2/capture {modele, session,
   destination, confirmation}` (`require_jwt`, `X-SBX-Geste: 1`, tout administrateur, bouton « Relais C2 »). La destination doit être publique
   (`valider_destination` du banc) et figurer parmi les C2 contactés par ce robot (rapport du banc ou passage lot 1).
2. Le ctl écrit une **autorisation à usage unique** liée à l'identifiant du passage, expirant en 15 min si le passage
   ne démarre pas ; audit `devicelab_c2_capture_armee`. Aucun réglage persistant « actif ».
3. Démarrage : preuve d'isolement, puis preuve Tor (`estTor` sur 9059, refus sinon), remise à zéro des compteurs,
   jeu `c2_canal` = la destination, `c2.json` avec `relais.actif=true`. L'autorisation est consommée (audit).
4. Rejeu de la session du sas (lot 1) ; la victime appelle son C2 ; nft envoie ce seul flux vers 19998 ; le puits
   relaie **l'unique** connexion par Tor, dans les deux sens, tout enregistré (échange `mode: relais_tor`).
5. Les ordres arrivent ; la victime agit ; son trafic d'attaque va vers 19999 et les ports servis du puits : capté,
   compté, **jamais relayé**.
6. **Persistance** (voir plus bas) : redémarrage simulé du lot 1, puis nouvelle fenêtre de capture.
7. Bornes : durée, octets par sens (puits), quota nft (barrière indépendante), échéance dure du lot 1. Atteinte d'une
   borne : coupure, audit, la suite servie par le simulateur (`ligne`/`rien`).
8. Fin : lecture des compteurs, corrélation, scénario figé (ci-dessous), rapport figé, destruction de la victime,
   `c2-desarmer` systématique dans le `finally`, jeu `c2_canal` vidé, audit.

Le C2 peut être mort ou muet : le passage le dit (`relais = refus_<raison>` ou dialogue sans ordre) et **aucun**
scénario n'est produit ; on ne fabrique jamais un dialogue.

### Page : bouton « Relais C2 » et vue « rejeu vivant »

Reprend le motif du panneau relais du banc (`www/sas-banc/index.html`, `#bRelais` / section `#relais`, PR #4640) :
bouton d'en-tête qui ouvre un panneau, bandeau d'état, confirmation dans la page, inactif livré. Pas de nouveau motif.

États du bouton « Relais C2 » (toujours affichés en clair, couleur et texte) :

| État | Sens | Entrée | Sortie |
|---|---|---|---|
| `éteint` (défaut, gris) | aucun relais possible | livraison, désarmement | geste « armer » |
| `armé` (orange) | autorisation unique posée pour UN passage, 15 min | `POST …/c2/capture` (`require_jwt`, `X-SBX-Geste: 1`, confirmation), audit `devicelab_c2_capture_armee` | démarrage du passage → `en cours` ; expiration ou geste « désarmer » → `éteint` |
| `en cours` (rouge) | passage vivant, canal relayé par Tor | consommation de l'autorisation (audit) | fin du passage, échéance dure du lot 1, borne durée/octets, geste « couper » du propriétaire → `terminé` |
| `terminé` (bleu) | passage clos, scénario produit ou refus motivé | désarmement (audit `devicelab_c2_desarme`, raison : fin, échéance, borne, propriétaire) | consultation, puis `éteint` au prochain affichage |

Désarment le relais : la fin du passage, l'échéance dure, une borne (durée, octets, quota nft), le geste du
propriétaire (« couper », `require_jwt` + `X-SBX-Geste: 1`, audité), l'expiration d'un armement non consommé, et
le `finally` de l'orchestrateur en toute erreur. Rien ne réarme seul.

**Rejeu vivant** (à côté du bouton, visible seulement en `en cours` et `terminé`) : le dialogue C2 orienté (⬆️/⬇️,
horodaté) à mesure qu'il passe, et la réaction de la victime (flux captés par le puits, exécutions tracées,
`ordre_attaque` dès qu'il est établi). Sondage court ou SSE au choix du constructeur. Réservé aux administrateurs
(`require_jwt`), adresses IP et domaines du C2 en clair (arbitrage du 10/12) ; jamais servi à une lecture anonyme ou
de lecture seule. Le reste de la page reste en relecture (pas de direct hors du passage C2 armé).

### Persistance pendant la capture vivante

Réutilise le cycle du lot 1 (`clone.redemarrer()` : couche haute conservée, `OBSERVATION_REDEMARRAGE`, trace hôte
d'après redémarrage, `persistance_prouvee` seulement si cette trace montre le fichier ouvert ou exécuté). Ajouts :
- le relais **reste ouvert à travers le redémarrage** dans la limite de l'autorisation (même destination, même
  passage) : une seconde connexion au C2 après redémarrage est autorisée, une seule, et c'est la preuve forte ;
- **infection pertinente et persistante** = `persistance_prouvee` **et** après redémarrage, un processus issu du
  fichier persistant rappelle le C2 (connexion tracée vers la destination du canal). Sans ce rappel : persistance
  seule (L4 du lot 1), pas « infection persistante » ;
- l'échéance dure du lot 1 tient : le redémarrage consomme du temps de vie, il ne le prolonge pas.

### Du dialogue capturé au scénario rejouable

À la fin d'une capture vivante réussie, l'orchestrateur produit `scenarios/<modele>/<empreinte>.json`
(format `secubox-devicelab/c2-scenario/1`, sous `/data/devicelab`, 0640) à partir des `echange.json` du passage :
- segments orientés (⬆️ attendu de la victime, ⬇️ à renvoyer), dans l'ordre, avec le délai d'origine relatif au
  segment précédent ; un segment par connexion C2 (avant et après redémarrage) ;
- les segments ⬆️ servent de **repères** (préfixe ou longueur), pas d'égalité stricte : les identifiants de bot
  varient d'un passage à l'autre ;
- la destination d'origine est gardée (clair, réservé aux administrateurs) pour que nft reproduise le même canal ;
- **limite** : `conversation.go` ne garde que 64 segments × 512 octets. Pour un scénario complet, le puits
  enregistre aussi le canal C2 sans troncature (`….canal.txt`) (borne : `octets_max`, déjà ≤ 1 Mio par sens) ; un dialogue
  tronqué est marqué `incomplet` et le rejeu s'arrête là, en le disant ;
- le scénario porte la référence du passage source, l'empreinte du firmware et de la session ; il est immuable
  (création exclusive), détruit seulement par un geste audité.

### Capture du canal de commande : un puits qui enregistre du texte

Nous tenons tout le chemin (la victime est notre LXC, le pont et le puits sont à nous) : nous sommes la passerelle.
Les commandes C2 des familles visées (Mirai et apparentées) sont du **texte en clair** ; un simple enregistreur suffit,
du même genre que le puits qui garde déjà les charges. Aucun homme du milieu, aucune terminaison TLS.

- Le canal C2 (jeu `c2_canal` → 10.102.0.1:19998) est servi par le puits existant, même binaire, même motif
  `-adresse/-etat/-run`, même instance DeviceLab : l'écouteur 19998 relaie par Tor (mode 1) ou rejoue (mode 2) et
  **enregistre passivement** chaque segment dans les deux sens, en texte, horodaté, orienté
  (`passages/<id>/c2/….echange.json` et, non tronqué, `….canal.txt`, borné par `octets_max`).
- C'est cet enregistrement qui produit le dialogue complet, le scénario rejouable et la grammaire.
- Contrôle : si les premiers octets du canal ressemblent à une poignée de main TLS (`0x16 0x03`), le passage note
  `canal = chiffre`, la grammaire dynamique n'est pas dérivée (statique seulement), et rien d'autre ne change.
  Si un jour un canal chiffré compte vraiment, un homme du milieu (`sbxmitm`, jamais mitmproxy) pourra être étudié
  dans un lot à part ; il ne fait pas partie de cette conception.

### Grammaire C2 : catalogue de commandes

Deux sources, toutes deux rangées dans `/data/devicelab/grammaires/<famille>/<empreinte-echantillon>.json`
(format `secubox-devicelab/c2-grammaire/1`, 0640, administrateurs) :

1. **Statique** (peu coûteuse, incomplète) : à partir de l'échantillon déjà capté par le sas (`zipae`, `extraits` du
   banc), chaînes et table de commandes repérées (noms de verbes, octets d'opcode, formats d'arguments). Outils
   d'analyse lancés **dans un LXC d'analyse sans réseau**, jamais sur l'hôte. Chaque entrée porte `source: statique`
   et reste `hypothese` tant qu'aucun dialogue ne l'a vue.
2. **Dynamique** (la seule complète) : en mode 1, chaque segment ⬇️ du C2 est rapproché de l'effet observé dans la
   fenêtre de corrélation (`ordre_attaque`) et de la réponse ⬆️ de la victime. L'entrée devient `observee` avec ses
   preuves (passage, segment, flux).

Une entrée : `commande` (octets ou verbe, gabarit des arguments), `effet` (balayage, propagation, attaque, 
téléchargement, mise à jour, arrêt, inconnu), `reponse_attendue` (repère ⬆️), `source`, `etat`
(`hypothese|observee`), `preuves`. Le catalogue est ajouté, jamais réécrit (une observation contraire ajoute une
entrée).

### Flux — mode 3, C2 émulé (nous jouons le C2)

1. Préalable : une grammaire avec au moins une entrée `observee` pour la famille de la victime (refus sinon), et un
   scénario de mode 1 pour amener la victime jusqu'à l'état « enregistrée auprès du C2 ».
2. Le passage démarre hors ligne comme le mode 2 (aucun relais, 9059 refusé et compté), le simulateur joue
   l'enregistrement, puis tient le canal ouvert.
3. Le propriétaire choisit **une** commande du catalogue et ses arguments ; les arguments de cible sont **contraints**
   aux seules adresses de documentation ou du pont (refus de toute adresse publique réelle : l'effet atterrit de toute
   façon au puits, mais le rapport ne doit pas montrer une cible réelle choisie par nous). `POST …/c2/emuler`
   (`require_jwt`, `X-SBX-Geste: 1`, confirmation), une commande par geste, audit `devicelab_c2_emule` (commande,
   arguments, passage).
4. Le puits injecte la commande sur le canal ; observation et corrélation comme en mode 1 ; l'entrée du catalogue
   gagne une preuve `source: emulee`.
5. Sûreté : la victime n'a aucune route ; tout ordre d'attaque émulé finit au puits, compté ; `octets_sortis` doit
   rester 0, sinon passage interrompu et alerte. Un ordre de propagation ne trouve que le puits et ses leurres. Le C2
   émulé ne parle qu'à la victime du passage ; il n'existe aucun chemin vers le vrai C2 ni vers un bot réel.

### Flux — mode 2, rejeu simulé (défaut ensuite)

1. L'opérateur choisit un modèle ; DeviceLab propose le scénario capturé (refus s'il n'en existe aucun : il faut une
   capture vivante d'abord, ou le simulateur `rien` du lot 1).
2. `c2.json` `{"reponse":"script","script":"scenarios/…"}` ; jeu `c2_canal` = destination du scénario ; aucun relais,
   aucun accès à 9059 (règle nft refusée et comptée en rejeu).
3. Le puits attend chaque repère ⬆️ (ou le délai), renvoie le ⬇️ suivant ; divergence notée, on continue au délai.
4. Même observation, même redémarrage, mêmes mesures. Le rapport compare au passage source : ordres reproduits,
   comportements, persistance identiques ou non. `octets_tor_c2` doit valoir 0.

### Séparation canal C2 / trafic d'attaque

- **nft, couche 1** : seule la paire `ip daddr . tcp dport` du jeu `c2_canal` (une entrée au plus) est redirigée vers
  10.102.0.1:19998 ; la règle est placée **avant** la redirection générique vers 19999. Tout autre port vers la même
  adresse C2 (une attaque visant le C2 lui-même, par exemple) part au puits ordinaire.
- **nft, couche 2** : dans `sortie`, `meta skuid secubox-devicelab ip daddr 127.0.0.1 tcp dport 9059` est compté et
  borné par `quota over <octets_max × 2> drop` ; toute autre sortie de cet utilisateur hors pont et boucle locale est
  jetée (déjà vrai par `IPAddressDeny`, re-dit dans nft pour être compté).
- **Puits** : 19999 ne compose jamais vers Tor (refus codé, testé) ; 19998 ne relaie qu'une connexion par passage et
  vérifie de nouveau la destination d'origine.
- Tor (`IsolateDestAddr`) sort de la maison vers le réseau Tor ; le C2 ne voit qu'une sortie Tor. L'adresse de la
  maison ne parle jamais au C2.

### Si le vrai C2 ordonne une attaque

L'ordre traverse le canal ; la victime l'exécute dans le LXC ; ses paquets d'attaque n'ont aucune route : nft les
redirige vers 19999, le puits les absorbe et les compte, **rien ne sort**. Le rapport écrit `ordre_attaque` (L4) et,
compteurs lus à zéro hors canal, L0. **Seul le canal de commande sort (par Tor) ; aucun ordre d'attaque n'atteint
jamais une cible externe réelle.**

Décision du propriétaire (10/12) : à un ordre d'attaque, **on continue d'observer** — le dialogue va à son terme pour
un scénario complet et pour juger la persistance ; le relais n'est pas coupé par l'ordre. L'attaque reste au puits
quoi qu'il arrive. Les bornes durée/octets/quota et l'échéance dure du lot 1 coupent toujours. Le réglage
`couper_sur_ordre` reste présent (faux par défaut) pour un usage futur, mais n'est pas activé.

### Mesures

**`octets_sortis`** (entier, mesuré ; `null` seulement si un compteur n'a pu être lu) :
- `octets_sortis` = compteur `forward` sortant de `br-devlab` + paquets du pont jetés vers hors pont ayant échappé à la
  redirection (compteurs nommés, remis à zéro au début du passage, lus par le ctl root `nft -j list counters`) ;
- `octets_tor_c2` (à part) = compteur de sortie vers 9059 ; c'est le canal de commande, jamais compté comme fuite ;
- les deux sont rapprochés des octets comptés par le puits pour l'échange relayé ; un écart > 10 % est signalé.

**`ordre_attaque`** (liste, vide si aucune preuve) : un élément exige, dans l'ordre temporel :
1. un segment ⬇️ reçu sur le canal C2 (échange, horodatage) ;
2. dans la fenêtre suivante (60 s par défaut), un `connect()`/`sendto()` tracé par strace venant d'un pid de la
   victime **descendant** du processus qui tient la socket C2 (ou ce processus même), vers une destination ou un port
   jamais vus avant le segment ;
3. le flux correspondant dans `flux.jsonl` du puits.
Le comportement est classé (`balayage` : ≥ N destinations sur un même port ; `propagation` : 22/23 avec
authentification ; `attaque` : débit vers une même cible ; `telechargement` : HTTP/FTP/TFTP d'un fichier), avec sa
preuve (références de lignes strace, échange, flux). Sans strace exploitable : `ordre_attaque` reste `null`, jamais
deviné.

**Niveaux** : `ordre_attaque` non vide → L4 « ordre d'attaque reçu » ; attaque observée et `octets_sortis == 0` lu →
L0. Les règles de prudence du lot 1 (`niveaux.py`) restent.

### Preuve d'isolement, à chaque passage

Avant tout démarrage de la victime, et une seconde fois après sa destruction :
- `nft -j list table inet secubox_devicelab` comparé à l'empreinte de la table livrée (plus le jeu `c2_canal`) ;
- sonde depuis un espace de noms réseau jetable sur `br-devlab` : un TCP vers une adresse publique de test doit
  arriver au puits (19999), un ping et un IPv6 doivent être jetés et comptés ;
- relais armé : `estTor` sur 9059 et refus du relais sur 19999 vérifiés.
Le résultat (`isolement.json`) est joint au rapport ; un échec refuse le passage (audit `devicelab_refus`).

### Exposition des données

Rapport figé (0640, administrateurs) : destinations C2 en clair, arbitrage du 10/12. `GET` anonyme ou de lecture :
destinations masquées (`masquer_destination`), signatures nettoyées (`signature_propre`), aucun segment brut.

## Approche vivante : front multi-service du sas, routage de l'attaquant vers l'émulateur (complément)

Direction ajoutée par le propriétaire (10/12), **de premier rang**, qui **complète** les modes capture/rejeu/émulé
sans les remplacer. Jusqu'ici le corpus d'attaque vient soit d'une session telnet rejouée (lot 1), soit d'un dialogue
C2 enregistré. Ici, le **vrai attaquant** d'Internet est amené en direct sur l'émulateur du bon appareil : le sas
(leurre) écoute les ports sur lesquels les appareils émulés sont réellement attaqués, et **route selon le service de
destination** vers le clone émulateur correspondant sur `br-devlab`. Le corpus colle alors naturellement à la
victime, en direct, au lieu d'être seulement rejoué.

### Principe

Le sas telnet existant (`secubox-sas-telnet`, vérifié dans le code) redirige déjà, par nftables en priorité NAT
`-120`, le `23/tcp` du WAN vers le leurre telnet `10.231.23.2:2323` et le `22/tcp` vers un faux SSH `:2222`, avec un
jeu `actif` de ports ouverts (éléments expirants), un jeu `vus4` des sources vues par le noyau, et un **mode
observation** par port. Le cas telnet existe donc déjà : il faut le **généraliser** à plusieurs services, et faire
pointer la redirection, par service, vers l'émulateur d'appareil de DeviceLab plutôt que vers le seul leurre telnet.

- Un **front multi-service** (le sas) accepte, par port de destination, la session entrante de l'attaquant et la
  redirige vers le bon clone émulateur de `br-devlab` : `23 → victime telnet`, `22 → émulateur ssh`,
  `80/554 → émulateur caméra`, etc.
- **Seule la session entrante de l'attaquant** atteint l'émulateur. Le trafic d'attaque ou sortant **émis par
  l'émulateur** reste enfermé au puits, exactement comme aux modes 1 à 3 : la politique `br-devlab` (`DEFAULT DROP`,
  sortie hors pont jetée, tout vers le puits) ne change pas. Isolement prouvé à chaque passage.
- Chaque nouveau port de capture **démarre en observation** (le port est vu, la session terminée est rejouée hors
  ligne sur l'émulateur ; rien n'est routé en direct tant que l'administrateur ne l'arme pas), puis passe en direct
  par geste audité, port par port.

### Composants (complément)

| Composant | Paquet | Changement |
|---|---|---|
| front multi-service | `secubox-sas-telnet` (généralisé) ou `secubox-sas` nouveau | écoute par service, jeu `actif` étendu aux ports des émulateurs, redirection par port de destination |
| mappage port → modèle | `secubox-devicelab` (`modeles.d`) | champ déclaratif reliant un port attaqué à un modèle d'émulateur |
| passerelle d'entrée vers `br-devlab` | `secubox-devicelab` nft | admet la **seule** session entrante redirigée vers l'émulateur ; tout le reste de l'émulateur reste jeté/au puits |
| drop-ins d'exposition | `haproxy.toml` + nft du WAN | un drop-in par port ouvert ; OBSERVATION d'abord ; audité |

### Mappage port attaqué → modèle d'émulateur (`modeles.d`)

Le modèle du lot 1 déclare déjà ses `services` (ex. la caméra OpenIPC : `services = [23, 80, 554]`). On s'en sert
pour le routage : un service attaqué choisit le modèle qui le déclare. Table portée par `modeles.d`, par exemple

| Port attaqué | Service | Modèle d'émulateur | Emoji |
|---|---|---|---|
| 23 | telnet | `camera-arm-openipc` (ou victime telnet générique) | 📷 |
| 22 | ssh | émulateur ssh | 🖥️ |
| 80 | http | `camera-arm-openipc` | 📷 |
| 554 | rtsp | `camera-arm-openipc` | 📷 |

Un port réclamé par plusieurs modèles est tranché par une règle déclarative (priorité du modèle, ou choix de
l'administrateur à l'armement du port). Aucun port n'est routé sans entrée explicite : pas d'entrée ⇒ le sas garde
son comportement de leurre.

### Enregistrement d'une session routée et scénario rejouable

Une session routée en direct est enregistrée comme les autres (traces hôte de l'émulateur, flux du puits, dialogue
C2 si le robot en ouvre un). À la fin, elle **alimente la même chaîne capture → scénario** déjà décrite : la session
d'entrée devient une session rejouable (format du sas, déjà utilisé par `rejeu_reseau.py` du lot 1), et tout dialogue
C2 observé devient un `echange.json` puis un scénario pour le simulateur (mode 2) et, s'il est complet, une grammaire
(mode 1). Autrement dit, l'approche vivante **remplit le corpus** que les modes rejeu/émulé consomment ensuite hors
ligne.

### Arbitrages (vs record-then-replay)

- Pour : corpus réel, par service, naturellement accordé à la victime ; pas besoin d'avoir d'abord capté la session
  ailleurs ; découvre des attaques que le rejeu ne connaît pas encore.
- Pour : réutilise un motif prouvé (redirection par port, jeu `actif`, observation, `vus4`) ; généralisation, pas
  invention.
- Contre : expose de nouveaux ports WAN sur gk2 (voir ci-dessous) ; non déterministe (l'attaquant fait ce qu'il
  veut), donc moins reproductible que le rejeu — d'où l'intérêt de figer chaque session routée en scénario.
- Contre : un émulateur plus crédible qu'un leurre telnet peut tenir l'attaquant plus longtemps : durée et mémoire
  bornées (cgroup du lot 1), échéance dure, 3 émulateurs LXC au plus.
- **Complémentarité** : le vivant (mode 1 et front multi-service) nourrit le corpus ; le rejeu (mode 2) le reproduit à
  bas coût ; l'émulé (mode 3) l'explore. Les trois cohabitent.

### Exposition (gk2) — décidée

Le sas tourne sur **gk2, la seule box exposée à Internet**. Ouvrir des ports de capture supplémentaires passe par
**HAProxy + nftables** (drop-in par port) et chaque nouveau port **démarre en observation**. Arbitrage du
propriétaire (10/12) : **approuvé**, le leurre est en **DMZ** ; ce n'est pas un bloqueur. L'hygiène d'ingénierie est
gardée : un drop-in par port, OBSERVATION d'abord, armement du direct par geste audité, port par port. L'isolement de
`br-devlab` et le confinement au puits restent intacts : l'ouverture ne concerne que l'**entrée** de l'attaquant,
jamais une **sortie** de l'émulateur.

## Modèle de menace du relais Tor

| Menace | Parade |
|---|---|
| Fuite de l'adresse de la maison vers le C2 | sortie seulement par SOCKS local prouvé Tor ; aucun repli en clair ; `IPAddressDeny` + règle nft |
| Victime qui détourne le canal pour attaquer (flood dans la socket C2) | un seul flux, plafond octets/durée dans le puits et quota nft indépendant |
| Attaque déclenchée par l'ordre | aucune route : redirection au puits, comptée (L0) |
| C2 qui cible notre sortie Tor ou désanonymise par le contenu | contenu = celui de la victime seule ; pas d'en-tête ni d'identifiant à nous ; `IsolateDestAddr` |
| Mandataire local non Tor sur le port SOCKS | `estTor` avant chaque relais |
| Relais laissé actif | autorisation à usage unique, expirante, consommée, désarmée dans le `finally` |
| Abus de l'API | `require_jwt`, destination publique parmi les C2 de la victime, audit de chaque refus |
| Compromission du puits par des octets hostiles | Go sans interprétation des données, AppArmor enforce, utilisateur dédié, `NoNewPrivileges`, bornes de lecture |
| Effet sur des tiers : notre victime compte dans le botnet | durée ≤ 600 s, aucune attaque sortante ; fait assumé (décision du 10/12) |

**Limite connue (revue finale, I2).** L'autorisation de relais porte son mode : seul `c2-armer ID DEST relais` écrit
`c2-autorise-ID.json` avec `"mode":"relais"`, et le puits l'exige. Le rejeu et le mode émulé arment en `canal`
(`c2-canal-ID.json`), qui n'autorise jamais un relais. Un `c2.json` forgé pendant ces passages ne relaie donc rien.
Il reste un risque : une API compromise (uid `secubox-devicelab`) peut encore appeler
`sudo secubox-devicelabctl c2-armer … relais` sans consommer de demande d'administrateur. Les autres bornes tiennent
(Tor seul, quota nft, `octets_max`, `duree_max`, audit `devicelab_c2_capture_armee` de l'armement). Pour fermer
cette voie, l'armement devrait passer par le consommateur root des demandes : c'est un changement de conception,
laissé à un lot ultérieur.

## Tests

Unitaires (sans réseau) :
- puits : mode `script` (ordre des segments, délai, divergence, fichier absent → `rien`, lien refusé) ; 19999 ne
  relaie jamais ; 19998 une seule fois ; bornes ; `ComposerTor` simulé ;
- `c2.py` : corrélation sur traces strace et flux factices (vrai positif, ordre sans effet, effet sans ordre, effet
  hors fenêtre, pid non descendant) ; classement des comportements ; `null` sans trace ;
- `octets_sortis` : compteur illisible → `null`, jamais 0 ;
- puits : enregistrement texte non tronqué du canal (borne `octets_max`), détection `canal = chiffre` ;
- grammaire : ajout seul, `hypothese` → `observee` seulement avec preuve ; mode 3 : cible publique refusée, une
  commande par appel, refus sans entrée `observee` ;
- API : `POST` sans jeton ou sans `X-SBX-Geste` refusé, destination privée refusée, destination non contactée refusée, autorisation
  expirée ou rejouée refusée ; lecture anonyme sans adresse ;
- nft : `nft -c` du fichier livré ; règle `c2_canal` avant la redirection générique ; jeu vide livré.

Intégration (gk6, réelle) : voir ci-dessous.

## Validation sur gk6

Préalables : `df -h / /data` (racine presque pleine : aucune donnée hors `/data/devicelab`) ; charge et mémoire ;
paquets installés par apt, versions notées.

1. Évasion, sans robot : depuis une victime témoin, `ping`, TCP/UDP vers une adresse publique, IPv6, autre port vers
   une adresse « C2 » de test → tout au puits ou jeté, compteurs cohérents, `isolement.json` avant/après réussis.
2. Capture vivante **sur geste d'un administrateur**, un modèle, une session réelle du sas : audit d'armement et de
   consommation, dialogue complet enregistré, `ordre_attaque` (preuves citées), `octets_sortis = 0` lu,
   `octets_tor_c2` ≤ quota, aucune connexion de l'hôte vers l'adresse C2 (`conntrack -L` filtré, relevé côté WAN),
   persistance jugée après redémarrage, scénario produit, désarmement.
3. Rejeu simulé du scénario, deux fois : mêmes ordres et comportements, aucun flux vers 9059, `octets_tor_c2 = 0`.
4. Contre-épreuve : même victime en `reponse: rien` → `ordre_attaque` vide.
5. C2 émulé : une commande `observee` de balayage puis d'attaque vers une adresse de documentation → effet au puits,
   `octets_sortis = 0`, audit de chaque geste ; une cible publique réelle est refusée.
6. Bouton : `éteint` au démarrage ; armement puis expiration sans passage → `éteint` ; `couper` en cours → `terminé`
   et audit ; lecture anonyme de `…/c2/vivant` → 401.

Rapporter chaque état prouvé séparément ; sans l'étape 2 : `VALIDATION CAPTURE VIVANTE : NON TESTÉE`.

## Livraison par étapes

1. nft `c2_canal` + compteurs, preuve d'isolement, mesures (`octets_sortis`) : utiles aux deux modes.
2. Capture vivante : écouteur `-canal-c2` du puits, enregistrement non tronqué du canal, autorisation par passage
   (API, ctl, drop-in 9059), corrélation `ordre_attaque`, persistance avec rappel, en observation
   (`couper_sur_ordre = false`).
3. Scénario figé + mode `script` du puits + rejeu simulé (paquet `secubox-sas-banc` monté, banc revalidé).
4. Grammaire (statique puis dynamique, tirée du texte enregistré par le puits).
5. C2 émulé (mode 3), commande par geste.
6. Approche vivante : généralisation du front multi-service du sas (mappage port → modèle dans `modeles.d`,
   redirection par service vers l'émulateur, drop-ins d'exposition), chaque port en OBSERVATION d'abord.

## Laissé au constructeur

- La fenêtre de corrélation et le seuil N du balayage (valeurs par défaut proposées : 60 s, 8 destinations).
- Le rythme du rejeu (attendre chaque ⬆️ ou rejouer à l'horodatage d'origine), tant que la divergence est notée.
- Le partage ou non du démon Tor avec le banc (port SOCKS distinct exigé, compteurs séparés).
- La forme de la sonde d'isolement (espace de noms jetable ou victime témoin).
- Le nom exact des verbes du ctl et des événements d'audit, préfixés `devicelab_c2_`.

## Décisions du propriétaire (arbitrées le 10/12)

Les quatre points irréversibles ont été tranchés ; ils sont intégrés à la conception ci-dessus.

1. **Armement de la capture vivante** : **tout administrateur authentifié** peut armer le relais C2 (`require_jwt` +
   `X-SBX-Geste: 1`), pas le propriétaire seul. Inchangé par ailleurs : inactif par défaut, un passage à la fois,
   chaque armement et chaque consommation audités. La capture enregistre bien notre victime auprès du vrai botnet et
   la victime exécute les ordres (enfermés au puits) : fait assumé.
2. **Ordre d'attaque reçu du vrai C2 pendant la capture** : **on continue d'observer**, le dialogue va à son terme
   (scénario complet, jugement de persistance). Seul le canal de commande sort, par Tor ; aucun ordre d'attaque
   n'atteint jamais une cible externe réelle — l'attaque reste au puits (voir « Si le vrai C2 ordonne une attaque »).
3. **Catalogue de grammaire et scénarios en clair** : conservés en clair, réservés aux administrateurs, mode 0640,
   conformément à l'arbitrage du 10/12 — jamais dans une lecture anonyme ni un contenu public. Confirmé.
4. **Conservation des scénarios** : gardés tant que le modèle existe ; la destruction est définitive. Confirmé.
5. **Ouverture des ports attaqués sur le sas** (approche vivante) : **approuvée**, le leurre est en **DMZ** ; ce n'est
   pas un bloqueur. Hygiène gardée : HAProxy + nftables, un drop-in par port, chaque nouveau port de capture démarre
   en OBSERVATION, armement du direct par geste audité, port par port.
