<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Sas SSH : faux SSH interactif dans le sas (#4509, épopée #4393)

Complément de `2026-12-06-sas-telnet-capture-design.md` : tout ce qui n'est pas redit ici reste valable
(isolement, capture hostile, analyse, campagnes, collecte hors du sas, bans).

## Constat

Le port 22 de gk2 est le vrai sshd (administration, LAN et maillage seulement). `sbx-authwatch` relève des
identifiants sur d'autres leurres, mais aucun robot SSH n'est mené jusqu'à un shell : on ne voit jamais le script
qu'il déroule après connexion (téléchargeur, mineur, ajout de clé). Demande du propriétaire du 07/12 : étendre le sas
au-delà de telnet, SSH d'abord.

## Choix

- **Même binaire, même conteneur.** `sbx-sas-telnetd` écoute aussi `10.231.23.2:2222` (SSH) à côté de `:2323`
  (telnet). Même émulateur BusyBox simulé, mêmes décors, même journal JSONL, mêmes plafonds de sessions (partagés
  entre les deux protocoles). Pas de second conteneur ni de second processus.
- **Bibliothèque** `golang.org/x/crypto/ssh` v0.23.0 (dernière version en cache compatible go 1.22 ; trixie
  construit en 1.24), **vendorisée** avec `golang.org/x/sys` v0.20.0 : la construction Debian reste sans réseau
  (`GOPROXY=off`, `-mod=vendor`).
- **Garde d'imports ajustée.** Le test `internal/garde` analysait tout le code non standard du binaire. La
  bibliothèque SSH contient du code client (`ssh.Dial`) jamais appelé. Le contrôle des appels reste entier pour le
  code du dépôt ; le code tiers est limité à une **liste fermée** de paquets (`x/crypto/ssh`, ses sous-paquets
  internes, `x/crypto/{chacha20,curve25519,blowfish}`, `x/sys/cpu`), et un test vérifie que le code du dépôt
  n'appelle aucune fonction cliente (`Dial`, `NewClient`, `NewClientConn`) ; un second test construit le binaire et
  vérifie par `go tool nm` qu'aucun symbole client SSH n'y est lié. L'absence de sortie reste tenue par nft
  et l'espace réseau du conteneur.

## Protocole

- Version annoncée `SSH-2.0-dropbear_2019.78` (cohérente avec un équipement BusyBox) ; algorithmes anciens admis
  (`diffie-hellman-group1/14-sha1`, `aes128-cbc`, `3des-cbc`) pour ne pas perdre les vieux robots.
- **Authentification** : mot de passe et clavier-interactif suivent la règle du telnet (`accepter` : 1 à 3 essais par
  source ; banzaï : couples courants au premier essai). Clé publique : **toujours refusée**, empreinte SHA256 et
  type consignés. Chaque tentative note utilisateur, mot de passe, méthode, empreinte, version du client. Au plus
  6 tentatives par connexion.
- **Canaux** : un seul canal `session` par connexion. `shell` (avec ou sans `pty-req`, écho et effacement si pty) et
  `exec` passent par l'émulateur. Refusés **et consignés** (événement `refus`) : `direct-tcpip`,
  `forwarded-tcpip`, `tcpip-forward`, `x11`, `x11-req`, `auth-agent-req@openssh.com`, `subsystem` (sftp compris),
  tout autre type de canal. La cible d'un `direct-tcpip` est notée en texte, jamais suivie ni proposée en indicateur.
- **Bornes** : poignée de main ≤ 20 s ; durée de session, inactivité, nombre de commandes et longueur de ligne
  (4 Kio) identiques au telnet. Une fenêtre de canal peut retenir 2 Mio si le robot cesse de lire : au plus
  **8 sessions SSH** simultanées (en plus du plafond commun) et `GOMEMLIMIT=40MiB` sous le cgroup de 64 Mio.
  Un document en ligne resté ouvert à la fin d'un `exec` est capté quand même.
- **Clé d'hôte propre au leurre** : ed25519 et RSA 2048, générées par le binaire au premier démarrage du conteneur
  (postinst), dans `/cle` (montage lié de `.cle-ssh` dans l'image loop de taille fixe de la capture, uid mappé du sas,
  0700, `noexec` : jamais sur la racine de l'hôte), écrite par fichier temporaire puis renommage, refusée si elle
  n'est pas 0600.
  Jamais `/etc/ssh` de l'hôte : le conteneur n'y a aucun accès.

## Journal et analyse

Champs ajoutés au JSONL : `protocole` (`ssh` ; absent = `telnet`), `client` (version SSH, assainie),
`methode`, `cle` (empreinte). Événement `refus` (motif = type refusé). L'analyse rend `protocole`, `client` et
`refus` par session ; campagnes, signatures, collecte, EVID et fins de session sont inchangés.

## Redirection

- Interrupteur `redirection_ssh` dans `/etc/secubox/sas-telnet.toml`, **`false` par défaut** (observation :
  l'administrateur l'active). Mode `arret` l'éteint aussi.
- Table `inet secubox_sas_telnet`, prerouting -120 : `iifname <WAN>`, IPv4, source **publique** (privées, CGNAT,
  boucle, lien-local, multidiffusion et donc LAN 192.168.0.0/16, 10.0.0.0/8 dont le maillage 10.10.0.0/24 exclus),
  source absente de `@bannis4` (contrairement au 23, un banni n'est pas mené au sas SSH), `tcp dport 22` présent dans
  `actif_ssh` ⇒ DNAT `10.231.23.2:2222`. `br-lan`, `wg-mesh` et toute autre interface ne sont jamais redirigées.
- `actif_ssh` expire en 90 s ; `sbx-sas-hote` ne le renouvelle qu'avec une preuve d'isolement de moins de 2 h, une
  sonde SSH réussie (bannière `SSH-2.0-`) et une copie fraîche des bannis.
- **Repli = drop** : tant que l'interrupteur est allumé (`voulu_ssh`), un SYN public arrivant par le WAN sur le 22 qui
  n'est pas redirigé est jeté en input -200 : jamais le vrai sshd. Interrupteur éteint : la table ne touche pas au 22.
- **Échec fermé** : `prep` repose `voulu_ssh` dans la transaction qui recrée la table ; une configuration illisible
  éteint les redirections sans faire tomber l'interrupteur.
- IPv6 : rien de changé (le 22 v6 reste à la politique existante).

## Vue Captures

Pastille « SSH » sur les sessions SSH, version du client dans le rejeu ; état de la redirection SSH dans `/status`.
Textes dans les catalogues existants (fr-FR source dans la page, en-US, en-GB, de-DE, es-ES, it-IT).

## Relecture sécurité (07/12)

`relecteur-securite` : 0 bloquant, 3 importants, 1 à corriger, 6 remarques. Intégrés : clés dans l'image loop,
plafond SSH et `GOMEMLIMIT`, échec fermé de l'interrupteur, contrôle `go tool nm`, écriture atomique et mode des
clés, panique journalisée, document en ligne ouvert capté. Non retenu : liste d'exception d'administration publique
(le vrai sshd n'est jamais ouvert au WAN par règle ; l'interrupteur est coupé par défaut).

## Limites

- `DÉPLOIEMENT : NON FAIT`, `VALIDATION : NON TESTÉE` sur gk2 ; la chaîne forward réelle de gk2 et le transfert du 22
  par la Freebox restent à vérifier avant d'allumer l'interrupteur.
- v0.23.0 précède les correctifs de déni de service de la poignée de main (CVE-2025-22869, v0.35.0, go 1.23) :
  atténué par les délais, les plafonds de sessions et le cgroup du conteneur ; montée de version à faire quand la
  chaîne de construction le permet.
- Une administration SSH venue d'une IPv4 **publique** par le WAN serait menée au leurre (ou jetée) une fois
  l'interrupteur allumé : voulu (le vrai sshd n'est jamais exposé au WAN), à savoir avant `ssh on`.
- Un robot qui teste finement le shell détecte le simulé, comme pour le telnet.
