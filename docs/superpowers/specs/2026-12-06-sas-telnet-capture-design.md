<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->

# Sas telnet : capture des robots telnet par un faux shell confiné (#4393, #4394)

## Constat

Sur gk2 (24 h), le leurre telnet de `sbx-authwatch` (port 23 WAN, `leurre.go`, ouvert par #3728 dans
`secubox-wan-guard.nft`) a reçu 73 touches, premier leurre après le vhost non routé. Il présente `login:`, capte
les identifiants (`identifiants.go`) puis le ban nft (`waf_drop`, priorité -100) coupe la connexion en 3 à 10 s.
On voit qui frappe et avec quels identifiants, **jamais le script d'infection** (wget/tftp, URL de charge,
architecture visée). Or c'est lui qui nomme la famille (Mirai, Gafgyt, Mozi…) et les hôtes de distribution.

## Approches

| | Principe | Pour | Contre |
|---|---|---|---|
| A | Allonger la session du leurre authwatch (réponses statiques dans l'hôte) | aucun paquet neuf | du code d'analyse d'entrées hostiles dans un démon **root** de l'hôte qui pose des bans ; aucune isolation |
| **B** | Émulateur Go dédié, **simulé**, dans un conteneur LXC « sas » sans aucune sortie réseau ; DNAT 23 vers le sas, repli vers le leurre | isolement en profondeur (nft + netns + AppArmor + utilisateur + FS RO) ; aucune exécution réelle ; léger | un paquet de plus ; réalisme limité à ce que l'émulateur sait jouer |
| C | Pot de miel tiers (Cowrie…) ou vrai BusyBox jetable | réalisme maximal | télécharge ou exécute de vrais binaires ; dépendances lourdes (Python, Twisted) ; contraire à la règle « aucun binaire réel » |

**B retenu** (arbitrage du propriétaire, 06/12). A met l'analyse d'entrées hostiles dans un processus privilégié ;
C fait exactement ce qu'on s'interdit. B ne fait rien de réel : il **raconte** au robot que tout a marché.

## Architecture

```
WAN eth2 :23 ──► table ip secubox_sas_telnet (nat prerouting -120, avant dstnat)
                  ├─ élément « actif » présent (battement)  ─► DNAT 10.231.23.2:2323 (veth br-sas)
                  └─ élément expiré / table absente          ─► :23 de l'hôte = leurre authwatch (inchangé)
conteneur LXC « sas-telnet » (netns propre, br-sas 10.231.23.0/30, sans route par défaut)
  └─ sbx-sas-telnetd (Go statique, uid non root mappé, FS RO) ─► /capture (seul montage RW, quota)
hôte : secubox-sas-telnet.service (secubox-sas) — battement nft, lecture des JSONL, reconstitution,
       campagnes, IoC proposés, fin de session → signal de ban à authwatch ; API socket Unix (lecture, require_jwt)
```

### Structure du code (prévue pour d'autres émulateurs et arrière-plans)

- `internal/sas/session` : cycle de vie d'une session, plafonds, journal JSONL (commun à tout protocole).
- `internal/sas/frontal/telnet` : protocole (IAC, login). Plus tard `frontal/ssh`, `frontal/redis` — **non faits**.
- `internal/sas/arriereplan` : interface `ArrierePlan { Executer(ctx, ligne) Reponse }`.
  - `simule` (**seul implémenté dans le POC**) : shell BusyBox simulé, FS en mémoire neuf par session.
  - `reel` et `hybride` : **interfaces et refus explicite seulement** (voir § Arrière-plans).
- `internal/sas/analyse` : découpage de commandes, URLs/IoC, empreintes de famille, reconstitution.
- Aiguillage par service déclaré dans `/etc/secubox/sas-telnet.toml` : `arriere_plan = "simule"` ; toute autre
  valeur est **refusée au chargement** dans le POC (journal + repli sur `simule`).

## Arrière-plans interchangeables (complément du propriétaire, 06/12)

Le sas aiguille une session vers l'un de trois arrière-plans :

- **(a) simulé** : l'émulateur du POC. Aucune commande exécutée nulle part.
- **(b) réel jetable** : un vrai service dans un LXC jetable (instantané remis à zéro à chaque session, aucune sortie
  réseau, même confinement que le sas). Les commandes de sortie (wget, curl, tftp, ftpget, nc) y restent interceptées
  par des relais consignés et détournés, jamais exécutés vers l'extérieur.
- **(c) hybride** : émulateur devant, réel derrière pour les seules commandes que l'émulateur ne sait pas jouer.

**Cache du réel.** Une réponse produite par l'arrière-plan réel est enregistrée sous la clé (commande normalisée,
empreinte de l'appareil imité, version du décor), puis rejouée par l'émulateur : le décor gagne en réalisme sans
relancer le réel. Contraintes : jamais de secret de la box (le réel ne voit aucun montage de l'hôte, ses sorties
sont filtrées : adresses, noms d'hôte et clés de la box remplacés avant écriture), jamais de binaire (seules les
sorties texte bornées, 64 Kio, sans octet nul, sont gardées ; un contenu de fichier téléchargé n'est jamais mis en
cache), cache signé par version de décor et vidable. Dans le POC, le cache est **lu seulement** s'il existe et
n'existe pas : **le POC ne lit aucun cache**, ni code ni chemin (I8). Plus tard : cache possédé par root, en lecture seule
dans le conteneur, signé par l'hôte (clé sous `/etc/secubox/secrets/`), alimenté sur **liste blanche** de commandes
sans état (`uname`, `cat /proc/cpuinfo`, `busybox X`), jamais une sortie dépendant du FS de session (fuite d'un robot à
l'autre), refus des chaînes à haute entropie ou base64/hex longues (binaire encodé), réel sans machine-id ni clés de la box (M2).

**GARDE-FOU.** L'arrière-plan (b) — et donc (c) — exécute du vrai code : c'est le seul cas où un vrai binaire de
robot pourrait tourner (le robot peut écrire un ELF par `echo -e '\x7fELF…'` sans aucun réseau). Il est **hors POC**.
Il ne sera activable que par une **décision explicite du propriétaire**, après **sa propre relecture de sécurité**
(au minimum : seccomp, aucun montage d'hôte, noexec partout où possible, cgroup strict, instantané détruit à chaque
session, et preuve d'absence de sortie). La règle par défaut reste : **aucun binaire réel, aucune action réelle vers
l'extérieur**. Le code du POC ne contient aucun chemin qui lance un processus à partir d'une entrée du robot
(test : aucun `os/exec`, `syscall.Exec`, `net.Dial*`, `http.*` dans le paquet de l'émulateur). Le garde-fou est aussi
**technique** (M1) : aucun code `reel`/`hybride` dans l'arbre construit, même derrière une étiquette de build ; un test
échoue si un tel symbole apparaît ; la PR qui l'introduirait exige `relecteur-securite`.

## Garanties d'isolement (POC, arrière-plan simulé)

1. **Aucune exécution** : l'émulateur n'appelle jamais `os/exec` ni le système ; les « commandes » sont des fonctions
   Go sur un FS en mémoire (taille plafonnée, 1 Mio par session, 256 fichiers). Test statique d'importations.
2. **Aucune sortie réseau** : (i) le code n'importe ni `net/http` ni `net.Dial` (test) ; (ii) le conteneur n'a ni
   route par défaut ni résolveur ; (iii) nft sur l'hôte : `iifname "br-sas"` → **drop** en `forward` et en `input`
   (DNS vers l'hôte compris), sauf `ct status dnat ct direction reply`, **sans `related`** (I1) ;
   vers br-sas, seul `ct status dnat ct direction original` vers 10.231.23.2:2323 ; table de famille **`inet`**, IPv6
   désactivé sur br-sas et le veth (hôte et `lxc.sysctl`) (B2) ; jeu chargé `nft -c` avant application. Preuve réelle exigée : ping,
   ping6, DNS (53 udp/tcp vers l'hôte et 1.1.1.1), TCP 80/443, fe80::1%eth0 et ::1 depuis le conteneur échouent.
3. **Confinement** : LXC non privilégié (idmap), utilisateur non root dans le conteneur, `lxc.apparmor.profile`
   dédié en enforce, `lxc.cap.drop` large, rootfs **en lecture seule** (binaire statique + `/etc/passwd` minimal),
   seul `/capture` en écriture sur un **système de fichiers de taille fixe** (fichier loop ~200 Mio sous `/data`, ou tmpfs),
   `noexec,nosuid,nodev` (I4) ; `no_new_privs` ; `lxc.mount.auto = proc:mixed sys:ro` ; `lxc.seccomp.profile` refusant
   `ptrace`, `mount`, `keyctl`, `bpf`, `unshare` ; `lxc.init.cmd` = le binaire ; plage idmap propre (hors 100000, prise
   par couture) ; utilisateur hôte `secubox-sas-telnet` (I7).
4. **Ressources** : cgroup `memory.max` 64 Mio, `pids.max` 64, `cpu.max` 20 % ; sessions simultanées ≤ 32, ≤ 2 par
   source ; durée ≤ 300 s, inactivité ≤ 60 s ; ligne ≤ 4 Kio ; commandes ≤ 500 par session ; récursion de script ≤ 3.
5. **Repli** : la redirection passe par un ensemble nft dont l'élément expire en 3 battements (patron #3924 de
   `messagerie_bascule.go`) ; `ExecStopPost` retire la table ; l'élément n'est renouvelé **qu'après une sonde réussie de
   10.231.23.2:2323 depuis l'hôte** et une copie à jour des bannis (I3, B1) ; sas ou conteneur arrêté ⇒ le port 23
   revient au leurre authwatch, jamais à « rien de plus ». Le port d'écoute du sas relève de la chaîne **forward** :
   10.231.23.2:2323 est **injoignable depuis eth2 et depuis le LAN** (I2). La chaîne forward de base de gk2
   (`/etc/nftables.conf`, netmodes) est relevée avant d'activer la redirection : un `policy drop` y serait final (I3).
6. **Pas de nouvelle exposition** : IPv4 seulement (IPv6 23 reste fermé par wan-guard) ; adresses privées et
   maillage exclus du DNAT ; les tests se font depuis l'hôte (`lxc-attach`, netns, sonde vers 2323), jamais en ouvrant
   un accès LAN direct (I2).

## Capture

- Par session, une ligne JSONL par événement : horodatage, source (IP/port), identifiants essayés, chaque commande et
  sa réponse (tronquée), URLs/hôtes/ports/fichiers demandés, fin et motif. Dossier `/capture` du conteneur, lu par
  l'hôte ; rotation par l'hôte (plafond 200 Mio).
- Les JSONL sont écrits par un processus exposé, donc **hostiles** (I5) : lus en `O_NOFOLLOW`, fichier ordinaire
  appartenant à l'uid mappé seulement, lecture bornée ; l'adresse source vient de **conntrack côté hôte**, jamais du
  JSONL. Les entrées du robot sont jamais interprétées comme chemin, regex ou HTML ; échappées à l'affichage ; longueurs
  bornées ; octets non imprimables encodés.
- Contenu binaire déposé (`echo -e '\x7fELF…'`) : consigné en hexadécimal tronqué + empreinte, jamais écrit comme
  fichier sur l'hôte ni affiché brut ; affichage par `textContent`, séquences ANSI neutralisées (M3).
- Reconstitution : suite ordonnée des commandes + contenu des scripts déposés dans le FS simulé.
- Empreinte de famille : heuristiques documentées, formulées « ressemble à Mirai (motif `/bin/busybox ECCHI`) »,
  jamais affirmées. Campagnes : empreinte du script normalisé (adresses et noms aléatoires masqués).
- IoC (URL, hôtes, noms de fichiers) **proposés** aux mécanismes existants (sbx-actord, populations du WAF,
  annuaire) en **observation** : aucun ban automatique nouveau.

## Login et shell simulés

Bannière et `login:` d'un équipement BusyBox ; identifiants acceptés après 1 à 3 essais (tirage par session) pour
paraître crédible. Commandes jouées : `echo` (`-e`, `-n`), `printf`, `cat`, `cd`, `ls`, `pwd`, `uname -a`,
`/proc/cpuinfo` et `/proc/mounts` (ARMv7 ou MIPS selon le décor), `chmod`, `rm`, `mkdir`, `cp`, `ps`, `enable`,
`system`, `shell`, `sh`, `/bin/busybox X` (`X: applet not found` pour une applet inconnue, ce que Mirai teste),
enchaînements `;` `|` `&&` `||`, redirections `>` `>>`. Sortie (wget, curl, tftp, ftpget, nc, busybox wget) :
**aucune connexion** ; URL/hôte/port/fichier consignés, faux fichier de taille plausible créé. Exécution
(`./x`, `sh x.sh`) : réponse plausible ; si le fichier est un script déposé par le robot, il est interprété en
simulation (récursion ≤ 3).

## Ban en fin de session

**Les bans existants doivent rester valables (B1).** `waf_drop` (input -100) et `secubox_waf_blocs` (input -101) ne
voient pas une connexion redirigée, qui passe en forward. La table du sas porte donc, en prerouting -120 **avant** la
redirection, une condition « source absente de `@bannis4` / `@blocs4` », ensembles **miroirs** recopiés à chaque
battement depuis les tables du WAF (lecture `nft -j`, nft ne lit pas un ensemble d'une autre table). Copie impossible
⇒ l'élément de redirection n'est pas renouvelé ⇒ repli sur le leurre, couvert par les bans en input. Test exigé : une
adresse bannie qui frappe le 23 n'atteint pas le sas.

Le DNAT fait que le leurre authwatch ne voit plus la connexion : aucun ban à 3 s. À la fin de session, le service
hôte écrit une ligne dans `/var/log/secubox/sas-telnet/fins.log` composée **seulement de champs de l'hôte**
(horodatage, IP conntrack validée par `netip`, motif d'une énumération), motif `services.json` ancré `^…$`, test
d'injection (identifiant contenant saut de ligne ou faux `ip=`) (I5) ; une entrée déclarative de
`/etc/secubox/authwatch/services.json` (#1223, motif avec `(?P<ip>…)`) la transforme en ban authwatch habituel
(liste blanche et adresses privées respectées). Aucun nouveau mécanisme de ban.

## Modes

`arret` (pas de DNAT, le leurre reste), `observation` (**défaut** : DNAT actif, capture, IoC proposés seulement),
`actif` (IoC poussés aux mécanismes, **avec** liste blanche, adresses non routables écartées, seuil de plusieurs
sources distinctes, aucun nom de domaine banni seul, ajout réversible et consigné dans `audit.log` : un script qui cite
`deb.debian.org` ne doit rien faire bloquer, I6). Changement par la page « Captures » (`require_jwt` ; lectures `require_lecture`), `sas-telnet.toml` en double tampon
(shadow → validation → swap) avec retour arrière 4R, écrit dans `audit.log` (M4).

## Déploiement gk2

Conteneur sous `/data/lxc` (racine à 80 %), mémoire fortement bornée (swap déjà à 5 Go). Pas de touche au WAN eth2
(ni MTU ni down/up). Si une étape nft/WAN paraît risquée, arrêt et compte rendu.

## Conformité et écarts

- `MODULE-COMPLIANCE.md` : utilisateur `secubox-sas-telnet`, socket `/run/secubox/sas-telnet.sock` 0660, AppArmor enforce
  pour le service hôte **et** le profil LXC, `UMask=0027`, version `X.Y.Z-N~trixie1`.
- **Écart déclaré (I7)** : le conteneur n'a pas de rootfs Debian complet mais un binaire Go statique (construit sur
  trixie) et un `/etc/passwd` minimal. Motif : aucune distribution, aucun paquet, aucun shell réel dans le sas — moins
  de surface, rien à mettre à jour. À inscrire dans `RULES-CODE.md` § Exceptions avec son test au livrable 1.

## Relecture sécurité (06/12)

`relecteur-securite` : 2 bloquants (B1 bans contournés par le DNAT, B2 IPv6/lien local), 8 importants, 4 mineurs, tous
intégrés ci-dessus. Restent à vérifier sur la box : chaîne forward réelle de gk2 avant activation.

## Décisions du propriétaire et constats de terrain (06/12, après la spécification)

- **Écart rootfs accepté** (binaire statique seul) : inscrit dans `RULES-CODE.md` § Exceptions.
- **Redirection du 23 ACTIVE par défaut** (`redirection_wan = true`), mais posée par `sbx-sas-hote` seulement si
  `/var/lib/secubox-sas-telnet/preuve.json` (écrit par root) dit « prouvé » depuis moins de 2 h. La preuve
  (`secubox-sas-telnetctl preuve-isolement`) est lancée par le postinst puis par une minuterie horaire ; une fuite
  coupe la redirection sur-le-champ et l'écrit dans `audit.log`. Retour arrière : `secubox-sas-telnetctl redirection off`.
  Une valeur posée par l'administrateur survit aux mises à jour (fichier de configuration dpkg, jamais réécrit).
- **Collecte des charges** (livrable 6, #4393) : demandée active par défaut ; non livrée à ce jour, l'interrupteur
  n'existe pas encore dans le code (`collecte` affichée `false`).
- **Terrain gk2** : un bind `ro` du rootfs et `lxc.sysctl` sont refusés dans l'espace de noms (EPERM) ; le rootfs reste
  en lecture seule par la propriété (root de l'hôte non mappé) et l'IPv6 est coupé côté pont, refusé par AppArmor et
  jeté par nft. En `output`, la priorité -200 est celle du suivi de connexion : la chaîne `sortie` n'utilise pas `ct`.
  `newuidmap` exige la plage dans `/etc/subuid` et `/etc/subgid` (postinst).

## Limites

- Un robot qui vérifie finement l'environnement (temps de réponse, `/proc` incohérent, applets réelles) peut
  détecter le simulé et partir ; on capte alors moins, jamais plus de risque.
- Aucun binaire n'est récupéré (voulu) : la famille se déduit des commandes, pas de l'échantillon.
- `VALIDATION sur vrais robots : NON TESTÉE` tant qu'une session réelle n'a pas été capturée sur gk2.

## Livrable 6 : collecteur des charges (#4428)

Décision du propriétaire du 06/12 : la collecte est active par défaut (`collecte = true`), gardée par des sondes.
Le postinst n'ajoute la clé que si elle manque.

- `sbx-sas-collecte` tourne hors du sas. Une minuterie le lance toutes les 5 minutes, sous l'utilisateur `secubox-sas-collecte`, avec AppArmor enforce sans aucun droit d'exécution.
- Il lit les URL des sessions dans `analyse.json`, puis rejoue un GET HTTP(S) sur les ports 80, 443, 8080 ou tout port TCP 1024-65535 (décision du 06/12, #4455 : les chargeurs Mirai écoutent sur des ports hauts ; 25, 465, 587 et les autres ports bas restent refusés, au contrôle Go comme dans nft), ou un RRQ TFTP sur le port 69. Une redirection n'est suivie que vers le même hôte, le même schéma et le même port.
- Une adresse privée, de boucle, lien-local, de maillage, de documentation ou de multidiffusion est refusée trois fois : par la garde logicielle sur l'adresse résolue, par le dialer au moment du connect, puis par le noyau (`IPAddressDeny` et la chaîne nft `collecte` propre à l'uid).
- Plafonds : 20 Mo, 30 s, une tentative par URL et par 24 h, 20 par passage.
- Le résultat est rangé dans `/data/secubox/sas/echantillons/<sha256>.zip`, en WinZip AES-256 (AE-2), mot de passe `infected`. Le brut reste en mémoire et n'est jamais écrit. Le dossier est un montage lié noexec, nosuid, nodev.
- `historique.jsonl` (en ajout seul) et `index.json` tiennent les premières et dernières vues ainsi que les comptes. Chaque tentative est aussi écrite dans `audit.log`. Au-delà du quota de 2 Go, les zips les plus anciens sont purgés.
- À chaque passage, 7 sondes de connexion vers 10.x, 192.168.x, 127.x, ::1 et fe80:: doivent toutes échouer côté noyau, et la preuve d'isolement du sas doit avoir moins de 2 h. Sinon, rien n'est collecté et l'échec est audité.
- Le robot voit toujours la réponse simulée : le collecteur agit après coup, jamais pendant la session.
- API : `/echantillons` et `/echantillons/<sha256>.zip` sous `require_jwt`. nginx ne sert jamais le dossier.
- Retour arrière : `secubox-sas-telnetctl` ne gère pas encore cette clé. Il faut mettre `collecte = false` dans `/etc/secubox/sas-telnet.toml`, ou lancer `systemctl disable --now secubox-sas-collecte.timer`.

## Bannis redirigés vers le sas, port 23 seulement (06/12, #4428)

Constat sur gk2 : 1 seul SYN vers le port 23 en 120 s sur eth2, compteur dnat à 1. Le port 23 n'arrive presque pas jusqu'à gk2 : son ouverture sur la Freebox revient au propriétaire. Décision (le coordinateur, au nom du propriétaire) :

- La règle de redirection ne teste plus `@bannis4`. Une adresse bannie est désormais menée au sas, pour le seul port 23. Les drops d'entrée restent en vigueur pour tout le reste.
- `secubox_blacklist` (secubox-toolbox) reçoit une exemption étroite, placée avant ses drops de transit : `iifname eth2 oifname br-sas ip daddr 10.231.23.2 tcp dport 2323 ct status dnat accept`.
- Une session dont la source est déjà bannie porte `deja_banni`. Sa fin de session n'écrit rien dans `fins.log` : pas de second ban.
- L'élément `actif` est vérifié : il se renouvelle en continu, son expiration reste vers 1 min 14 s.

## Terrain gk2 (06/12) : collecteur et gestes de la webui

- **Résolveur.** gk2 résout par 1.1.1.1 et non par 127.0.0.1. Le collecteur peut donc envoyer du DNS (port 53) vers des résolveurs publics ; les adresses privées restent rejetées avant cette règle.
- **audit.log.** Le fichier n'accorde au groupe qu'un droit de lecture. Le postinst pose une ACL d'écriture pour `secubox-sas-collecte`, sur le modèle des autres modules.
- **Refus prouvés sur gk2.** Le collecteur a refusé 10.0.0.1, 192.168.1.1, 127.0.0.1, fe80::1, ::1 et localhost (ce dernier par l'adresse résolue). Ses 5 sondes à écoute témoin sont bloquées par le noyau.
- **Gestes de la webui** (décision du propriétaire du 06/12 : « ajouter switch »).
  - `POST /redirection` et `POST /collecte` exigent `require_jwt` et l'en-tête `X-SBX-Geste: 1`.
  - L'API dépose la demande dans un dossier collant en 1770. Root l'applique (`secubox-sas-telnetctl geste`, unité par chemin, durcie) et écrit la réponse dans un dossier où lui seul écrit.
  - Toute activation est refusée sans preuve d'isolement, côté API (réponse 409) comme côté ctl, et chaque geste est écrit dans audit.log.
- **Correction du 06/12 (0.5.3).** Le DNS passe uniquement par Unbound sur 127.0.0.1:53, selon la règle « DNS unique vers la box » ; la règle nft vers les résolveurs publics est retirée. Chaque adresse résolue est essayée, IPv4 d'abord, et un échec de route passe à l'adresse suivante. Un geste sur la collecte relance un passage, pour que `demandee` soit cohérent tout de suite. La vue Échantillons affiche le dernier échec et sa cause.

## Mode banzaï (06/12, #4428)

Décision du propriétaire, qui veut des attaques : `mode = "banzai"`, réglable par un interrupteur dans la vue Captures (confirmation dans les deux sens). Activation refusée sans preuve d'isolement. Toutes les garanties restent : aucune sortie du sas, rien n'est exécuté, la collecte se fait hors du sas.

- **Ports.** `ports_banzai` (par défaut `"23 2323 23231"`) ajoute ces ports au set `actif`, tous menés vers 10.231.23.2:2323 avec les mêmes conditions que le 23. Seuls 23, 2323 et 23231 sont admis : une redirection ne masque jamais un service.
- **Identifiants.** Un couple de la liste Mirai et dérivées est accepté au premier essai. Les autres suivent toujours le seuil de 1 à 3 essais.
- **Décor.** Bannière et nom d'hôte de DVR ou de caméra tirés au hasard dans une bibliothèque de 6 (texte seulement, aucun binaire).
- **Bans.** Aucun ban de fin de session : le même robot doit pouvoir revenir. Le ban reste actif sur tous les autres ports.
- **Redémarrage.** Changer de mode relance le conteneur, qui se prouve de nouveau avant toute redirection.
- **Retour arrière** : `secubox-sas-telnetctl mode observation`.
- **Freebox.** Elle doit aussi transférer 2323 et 23231 vers gk2 (à faire par l'agent Freebox).

## Route par défaut du conteneur (06/12, #4396)

Constat de terrain du coordinateur : un SYN réel venu du WAN a été redirigé (compteur dnat à 1), mais aucun SYN-ACK n'est revenu. Le conteneur n'avait pas de route par défaut, donc pas de chemin de retour vers une adresse Internet. Mes premiers tests partaient tous de l'hôte, à l'intérieur du /30, et ne pouvaient pas le voir.

- **Correction.** Ajout de `lxc.net.0.ipv4.gateway = 10.231.23.1`. L'isolement reste tenu par nft : dans `transit`, seules les réponses `ct status dnat ct direction reply` sortent de br-sas, tout le reste est jeté, et l'hôte aussi.
- **Preuve d'isolement.** Elle exige désormais la route par défaut comme témoin : les essais prouvent le filtrage, et non une simple absence de route.
- **Exemption des bannis.** `secubox_blacklist` laisse aussi passer les seules réponses du sas vers un robot banni. Sans cela, `ip daddr @blacklist_v4 drop` les jetterait.
