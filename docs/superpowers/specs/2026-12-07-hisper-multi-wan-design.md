<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# HISPER — accès multi-WAN des box par le maillage (conception)

Date : 2026-12-07. Demande du propriétaire (« HISPER : home internet service providing extended resurrected »,
« ISP emancipation »). Option B choisie le 2026-12-07.

## 1. Intention

Qu'un vhost d'une box reste joignable quand le lien Internet d'une box tombe : « si je coupe la Freebox de gk2,
gk1 reste accessible, même vhost ». Chaque box prête son WAN aux autres : les adresses WAN du parc sont mutualisées
dans `secubox.in`, le DNS public et l'API DNS sont pilotés par le maillage, la charge est répartie entre les liens.

Constat de départ (2026-12-07) :
- `*.gk1.secubox.in` pointe vers l'IP WAN de **gk2** (82.67.100.75) : gk2 termine le TLS (certificat joker du pair)
  et relaie vers gk1 par wg-mesh (`secubox-relais-maillage`). gk1 a son propre WAN (82.65.224.119, DMZ du routeur
  10.6.2.1) mais n'y sert aucun certificat valide pour `*.gk1` : tout accès à gk1 dépend du lien de gk2.
- Des relais périmés subsistent sur gk2 (`livekit.gk1`, `peertube.gk1` → 10.10.0.11) et provoquent un refus horaire
  « domaine déjà relayé vers un autre pair ».
- Le tunnel wg-mesh gk1↔gk2 passe par les deux WAN (endpoint de gk1 = 82.65.224.119:51822, relevé le
  2026-12-07). **Conséquence** : si le lien de gk2 est coupé, gk1 ne joint plus gk2 ; les noms `*.gk2` ne peuvent
  pas être servis par gk1 (les services sont sur gk2). Le secours croisé ne vaut que si la box cible est vivante
  mais injoignable en public (filtrage FAI, port bloqué — cas constaté sur gk2 le 2026-12-07 pour 22/23), ou si
  le maillage a un autre chemin. L'objectif du propriétaire (« je coupe la Freebox de gk2, gk1 reste accessible »)
  est tenu par le **direct** de gk1 (étape 2), pas par le secours.
- gk1 est derrière la Freebox 82.65.224.119 → routeur du site 10.6.2.1 (DMZ) → gk1 ; le 443 entrant est prouvé
  (kforum.kerma.eu et lgm.kerma.eu servis en direct sur cette IP le 2026-12-07). Aucun AAAA publié pour `*.gk1`.
- Le registraire est Gandi LiveDNS (`secubox-dns-joker`, fournisseurs de `secubox-dns`) ; gk2 sait déjà émettre un
  certificat joker de pair par défi DNS-01.

## 2. Objectifs, non-objectifs, anti-objectifs

Objectifs
- O1. `<nœud>.secubox.in` et `*.<nœud>.secubox.in` portent **plusieurs A** : l'IP WAN du nœud lui-même (direct) et
  celle d'au moins une box de secours (gk2 pour gk1 ; gk1 pour gk2).
- O2. Chaque box porteuse d'un A sert **tous** les noms de ce nœud avec un certificat valide : en direct si elle est
  le nœud, sinon en relais par le maillage vers le nœud (TLS terminé localement, WAF local, jamais de bypass).
- O3. Un **contrôle de santé** distribué retire du DNS l'A d'une box injoignable depuis l'extérieur, et le remet à
  son retour ; un A n'est jamais retiré s'il est le dernier.
- O4. L'API DNS et l'état du parc (qui porte quels noms, quels liens sont vivants) sont **partagés par le maillage** :
  plus de point unique sur gk2 pour écrire chez Gandi.
- O5. Étendu ensuite à `secubox.in` et aux noms maîtres `<service>.secubox.in` (nommage distribué du 2026-11-03).

Non-objectifs
- Pas de BGP, d'anycast ni d'IP propre : on reste sur les IP des FAI.
- Pas d'équilibrage fin par poids ou par latence dans cette phase (DNS round-robin + bascule des clients).
- Pas de haute disponibilité des services eux-mêmes (une box qui s'arrête rend ses services indisponibles : seul
  l'**accès** est rendu résilient). Voir `project_single_box_no_ha`.

Anti-objectifs (ce qui serait un échec même si ça « marche »)
- Exposer l'administration ou SSH d'une box sur un WAN où elle ne l'était pas : les gardes publiques actuelles
  (`hotes-dmz.lst`, refus 403 des noms non servis) restent la règle ; seuls les noms déjà publiés par le relais
  deviennent servis en direct.
- Un relais vers Internet ou hors maillage (toute cible reste une IP du maillage ou RFC 1918).
- Une écriture DNS qui écrase un enregistrement que SecuBox n'a pas posé (règle « jamais écrasé » de `secubox-dns-joker`).
- Bloquer un vhost parce que le contrôleur de santé se trompe : en cas de doute, on garde les A.

## 3. Contraintes

- Gandi LiveDNS seulement (les autres fournisseurs ne tiennent pas « jamais écrasé ») ; clés dans
  `/etc/secubox/secrets/` ou `providers.json` 0600, jamais lues par l'outillage d'agent ni écrites en sortie.
- TTL des A gérés : 300 s (borne basse raisonnable chez Gandi) ; la bascule de secours effective repose sur le
  repli des clients (multi-A), pas sur le TTL.
- Certificats : un joker `*.<nœud>.secubox.in` par DNS-01 Gandi, émis par la box qui sert le nom ; chaque box
  porteuse en détient une copie valide (émission locale, pas de copie de clé privée entre box).
- Tout passe par HAProxy TLS 1.3 → sbxwaf → amont (direct : nginx local ; relais : IP maillée du nœud :9080).
- LXC, nftables DEFAULT DROP, audit.log pour chaque écriture DNS et chaque changement de porteur.
- Validation sur gk2 + gk1 d'abord ; une protection neuve démarre en observation (le contrôleur rapporte avant d'écrire).

## 4. Approches considérées

- **A. Bascule DNS pilotée par sonde** : un seul A, réécrit vers la box de secours quand la sonde échoue. Simple,
  mais bascule ≥ TTL + détection, et dépend de l'API Gandi au moment de la panne. Écartée.
- **B. Multi-A permanent + sonde (retenue)** : tous les porteurs vivants sont publiés ; les clients changent d'A en
  quelques secondes quand une IP ne répond pas ; la sonde n'élague que les porteurs durablement morts. Répartit
  aussi la charge. Coût : une partie du trafic de gk1 passe toujours par gk2 (et inversement).
- C. Relais permanent par une seule box (état actuel) : point unique, ce que la demande veut supprimer.

## 5. Conception retenue (B)

### 5.1 Registre des porteurs (manifeste partagé)
Fichier `/etc/secubox/hisper.toml` par box, synchronisé par le maillage (même canal que les manifestes de pairs) :
- `[noeud]` nom, IP WAN publique constatée (relevée, pas devinée), drapeau `porteur = true|false` ;
- `[[porte]]` liste des nœuds dont cette box porte les noms (par défaut : elle-même + secours déclarés) ;
- `ttl = 300`, `mode = "observation"|"actif"`.
Défaut à l'installation : chaque box se porte elle-même ; gk2 porte gk1 et gk1 porte gk2 (décision du 2026-12-07).

### 5.2 Service des noms
- Nom du nœud lui-même : route sbxwaf locale (comme aujourd'hui) + certificat joker local.
- Nom d'un nœud porté : `secubox-relais-maillage relayer` existant (TLS local, WAF local, amont IP maillée :9080),
  certificat joker local du nœud porté. Les relais périmés (pair qui ne répond plus ou n'est plus le nœud) sont
  retirés par `synchroniser`.
- Garde publique : la liste des noms servis inclut ceux des nœuds portés ; rien d'autre ne s'ouvre.

### 5.3 Contrôleur de santé distribué
- Unité `secubox-hisper-sonde` (minuteur 1 min) sur chaque porteur : sonde HTTPS (`/health` d'un nom du nœud, SNI
  correct, certificat vérifié) vers **chaque IP WAN publiée**, depuis la box elle-même puis confirmée par un autre
  pair par le maillage (deux avis indépendants avant de retirer).
- Décision : retrait d'un A après 3 échecs consécutifs confirmés ; remise après 3 succès ; jamais retrait du dernier A.
- Écriture DNS par un **seul élu** à la fois (le plus petit nom de nœud vivant parmi les porteurs disposant de la
  clé Gandi) pour éviter les écritures concurrentes ; les autres proposent.
- Mode observation par défaut : journalise ce qu'il aurait fait (audit + page), n'écrit pas.

### 5.4 API DNS maillée
- Extension de `secubox-dns-joker` : `publier <zone> <nom> <ip1,ip2,…>` (jeu d'A complet, idempotent, refus si un A
  étranger existe) et `etat <nom>`.
- Accès par le maillage : un pair demande une publication à l'élu (requête signée par le canal de pilotage
  existant) ; seul l'élu détient et utilise la clé.

### 5.5 Vue
Page (famille Réseau) « Accès multi-WAN » : par nœud, ses porteurs, l'état de chaque lien (vivant / mort / retiré),
les A publiés chez Gandi vs voulus, l'historique des bascules. Sans flou (#4532).

## 6. Étapes (ordre de livraison)
1. Nettoyage : retirer sur gk2 les relais `*.gk1` périmés vers 10.10.0.11.
2. gk1 sert ses propres noms en direct : certificat joker `*.gk1.secubox.in` émis sur gk1, noms `*.gk1` ajoutés à
   sa garde publique, routes sbxwaf locales ; essai par `--resolve` sur l'IP de gk1 avant tout changement DNS.
3. `secubox-dns-joker publier` + passage de `gk1.secubox.in` à deux A (gk1, gk2) ; idem `gk2.secubox.in` (gk2, gk1)
   une fois gk1 porteur de gk2.
4. Contrôleur de santé en observation, puis actif après validation (coupure volontaire d'un lien).
5. Vue ; puis extension à `secubox.in` et aux noms maîtres.

## 7. Laissé au constructeur
- Reprise des enregistrements existants (`*.gk1` → IP de gk2, posés par SecuBox) : commande d'adoption unique
  ou marqueur de propriété, au choix du constructeur, sans jamais écraser un enregistrement étranger.
- Format exact de synchronisation de `hisper.toml` (réutiliser le canal des manifestes de pairs existant).
- Choix du chemin `/health` sondé (un vhost public léger existant par nœud).
- Détails d'élection (bail renouvelé dans le registre partagé, durée).

## 8. Validation
- Coupure volontaire (débrancher le WAN de gk2 **côté Freebox**, jamais down/up de eth2 à distance) : `*.gk1` et un
  nom `*.gk2` restent joignables depuis l'extérieur en quelques secondes (navigateur et `curl --resolve` sur chaque
  IP) ; le contrôleur retire l'A mort en ≤ 5 min (en mode actif) et le remet au retour.
- Aucun nom nouveau exposé (comparer la garde publique avant/après).

## 9. Décisions du propriétaire (2026-12-07)
- **Clé Gandi propre à gk1**, restreinte si possible à la zone `secubox.in` : chaque porteur peut écrire le DNS et
  émettre ses certificats joker, sans dépendre du lien de gk2. L'élection désigne l'écrivain parmi les porteurs qui
  détiennent une clé.
- **Avis de panne** : chaque box sonde l'autre par Internet ; la box sondée confirme par le maillage si elle est
  vivante. Retrait d'un A après 3 échecs consécutifs ; dans le doute (maillage coupé aussi), on garde les A.
