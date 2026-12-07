<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# secubox-freebox

Connecteur de l'API Freebox OS (v0.1, lecture). Conception : `docs/dossiers/connecteur-freebox.md`.

- **Autorisation** : `POST /api/v1/freebox/autoriser` (admin), puis appui sur ✓ sur la Freebox ; droits réglés dans
  Freebox OS → Paramètres → Gestion des accès → Applications. Le jeton d'application reste dans
  `/var/lib/secubox/freebox/app.json` (0600) et n'est jamais renvoyé ni journalisé.
- **Lecture** (`require_lecture`) : `/status`, `/appareils`, `/connexion`, `/pare-feu`, `/redirections`, `/autoriser/etat`.
- **Admin** (`require_jwt`) : `/autoriser`, `/revoquer`, `/explorer` (liste blanche de chemins).
- Panneau : `/freebox/` (menu Réseau). Socket `/run/secubox/freebox.sock`, utilisateur `secubox-freebox`, sans capacité.
- Contrôle des DNS annoncés (#3769) : `GET /dns` (réglage, attendus, dernier contrôle, sans requête Freebox),
  `POST /dns/reglage` {reglage:{actif, mode: alerter|corriger, ipv4, ipv6 ("auto" ou adresse)}}, `POST /dns/appliquer`
  {confirme, corriger}, `POST /dns/reinitialiser` {confirme} (admin). Réglage `/var/lib/secubox/freebox/dns-reglage.json`,
  état `dns-controle.json`. IPv6 « auto » : dns-lan.toml, sinon l’IPv6 stable relevée par le minuteur. Passage toutes les 15 min (`freeboxctl dns-controle`, unité `secubox-freebox-maillage`).
  Jamais de DNS secondaire ; jamais de correction vers un serveur qui ne répond pas ; en « auto », jamais de remplacement d’un autre résolveur du réseau qui répond (état « délégué ») ; sur une clé mobile, surveillance seule (secubox-mobile possède le réglage). Défaut : actif, corriger.
- Arrêt et redémarrage de la box (#4230) : unité `secubox-freebox-dns-relais` (active d'office). À l'arrêt (ExecStop,
  avant la coupure du réseau, 25 s au plus), si le contrôle est actif et que la Freebox annonce la box (IPv4 et/ou IPv6),
  son réglage d'origine lui est rendu (`dns-origine.json`, mémorisé à la première pose par la box ; sinon elle-même)
  et la marque `dns-a-reposer.json` est écrite. Au démarrage (`freeboxctl dns-reprendre`), la box ne reprend le DNS
  qu'après une résolution UDP+TCP réussie sur son adresse LAN (10 essais, 30 s d'écart), par le même chemin gardé que
  le contrôle (sonde, écriture relue, retour arrière) ; sinon la Freebox garde son DNS. Décisions dans l'audit
  (`dns_rendu_arret`, `dns_reprise_demarrage`, `dns_reprise_abandon`). Rien si la Freebox n'annonce pas la box.
- Autoconfiguration : `GET /autoconfig` (écarts), `POST /autoconfig` {ids, confirme, confirme_dmz} (admin, droit « settings », audit ; la DMZ exige `confirme_dmz`).
- DMZ (#4439) : `GET /dmz` (activée ? vers la box ou un autre appareil ?) ; `POST /dmz` {actif, confirme, confirme_dmz} (admin, double
  confirmation, audit). Une DMZ qui vise un autre appareil n'est jamais modifiée.
- Sas telnet (#4439) : `GET /sas-telnet`, `POST /sas-telnet` {confirme} ; élément `sas_telnet` de l'autoconfig. La redirection TCP 23 →
  box (commentaire `SecuBox : sas telnet (port 23)`) suit la demande du sas (`/etc/secubox/sas-telnet.toml` : `redirection_wan`, `mode`),
  posée/retirée aussi par le minuteur (`freeboxctl sas23-synchroniser`, 15 min). DMZ vers la box : rien d'écrit (le port 23 y passe déjà).
  Règle tierce sur un de ces ports : conflit signalé, jamais écrasée, les autres ports posés quand même.
  Mode banzaï du sas (#4447) : une redirection par port de `ports_banzai` (bornés à 23, 2323, 23231), même port, commentaire
  `SecuBox : sas telnet (port N)` ; les ports abandonnés sont retirés. `secubox-freebox` est ajouté au groupe `secubox-sas-telnet` (lecture du TOML).
- Maillage automatique (#4566, suite de #4562) : `GET /maillage-auto`, `POST /maillage-auto` {confirme} ; verbes `freeboxctl
  maillage-auto-lire` / `maillage-auto-synchroniser` (minuteur, 15 min). La redirection UDP du port d'écoute de wg-mesh vers la box
  (commentaire `SecuBox : maillage auto (wg-mesh)`) est posée seulement si : `/etc/secubox/p2p.toml` `[automesh] freebox_redirection`
  n'est pas `false` (clé absente = vrai), l'interface wg-mesh existe, `[wireguard] listen_port` (défaut 51822) est dans 1024-65535 ET
  un socket UDP l'écoute (`/proc/net/udp`) ; jamais un autre port, jamais TCP. DMZ vers la box : « dmz : rien à faire », rien posé et
  notre règle retirée. Règle tierce sur ce port : identique vers la box = laissée, sinon conflit signalé (audit), jamais écrasée.
  Réglage faux ou wg-mesh absente : seule notre règle est retirée. Décisions dans l'audit (`maillage_auto_redirection`).
- Écriture : `POST /pare-feu/ipv6` {actif, confirme:true} (réglage `ipv6_prefix_firewall` de la Freebox, `ipv6_firewall` sur les anciens firmwares ; un interrupteur global : le désactiver laisse entrer l'IPv6 vers tout le réseau) (admin, droit « settings », relecture, audit). Redirections de ports : celle du maillage distant (ci-dessous).
- **Maillage distant (#3742)** : sur un rendez-vous qui déclare `[wireguard] public_endpoint` dans `/etc/secubox/p2p.toml`,
  `GET /maillage-distant` (lecture) rend la redirection IPv4 UDP du port annoncé vers la box, l'exception IPv6 et le dernier
  contrôle ; `POST /maillage-distant` {confirme:true} (admin, droit « settings ») la pose par `fw/redir/` : lecture d'abord,
  création seulement si absente, jamais de doublon, relecture et audit. Seule la règle portant le commentaire
  « SecuBox maillage distant (wg-mesh) » est corrigée (PUT) ; une autre règle qui prend le port (plage, `tcp_udp` compris)
  vers un autre appareil est refusée (`port_pris`, IP occupante, journalisé) et jamais réécrite ; une règle tierce déjà
  identique compte comme conforme ; des doublons SecuBox sont signalés, jamais supprimés. DMZ active vers la box (et aucune règle tierce
  active sur le port, qui l'emporterait) : l'IPv4 est déjà ouverte, état `couvert_par_dmz`, aucune redirection créée (cas
  de gk2). Une exception IPv6 tierce active vers une autre IPv6 sur ce port est signalée (`occupants`), jamais modifiée. Exception IPv6 ciblée (UDP vers l'IPv6
  fixe) seulement si la Freebox expose une voie d'exceptions (`fw/ipv6/`, `fw/ipv6/redir/`, `fw/pinhole/`) ; sur la
  Freebox de gk2 les trois sont **refusés** : état `indisponible`, aucune écriture IPv6 tentée, et le pare-feu IPv6 global
  n'est jamais désactivé d'office (les nœuds distants passent par l'IPv4). Aussi item `maillage_distant` de
  l'autoconfiguration et verbes `freeboxctl maillage-lire|maillage-appliquer <ip_box>`.
- **Next hop IPv6 (#3807)** : `freeboxctl nexthop-lire` rend `{prefix, next_hop}` du préfixe principal
  (`connection/ipv6/config/`, `delegations[0]`) ; `freeboxctl nexthop-regler <fe80::…|vide>` route ce /64 vers une
  adresse lien-local (la Freebox cesse alors de l'annoncer) ou le lui rend (`vide`). Droit « settings » exigé, tableau
  `delegations` relu puis renvoyé en entier (seul `delegations[0].next_hop` change), relu après écriture, audité
  (`ipv6_next_hop`), erreur si la Freebox ne l'a pas pris. Utilisé par le relais IPv6 de `secubox-pseudo-routeur`.
- **Contrôle de l'IPv6 fixe** : `secubox-freebox-maillage.timer` (15 min) lance `freeboxctl maillage-controle` (lecture
  seule : `ip -j -6 addr`, résolution AAAA du nom annoncé) ; état dans `/var/lib/secubox/freebox/maillage-controle.json`,
  alerte au journal (priorité avertissement) si l'IPv6 fixe disparaît du WAN ou diffère de l'AAAA publiée. IPv6 attendue :
  `[maillage] ipv6_fixe` de `/etc/secubox/freebox.toml`, sinon la première adresse globale à durée illimitée de
  l'interface de la route IPv6 par défaut ; sans route par défaut ni déclaration : aucune IPv6, donc aucune ouverture IPv6.
  Unité durcie (`ProtectProc=invisible`, `ProcSubset=pid`, `MemoryDenyWriteExecute=yes`) ; `freeboxctl` sous profil
  AppArmor enforce `secubox-freeboxctl` (`/etc/apparmor.d/usr.sbin.freeboxctl` : écriture sous `/var/lib/secubox/freebox/`
  seulement, ajout à l'audit, exécution de `ip`, réseau inet + netlink), déchargé par le postrm. Aucune modification
  DNS automatique : aucun module ne publie l'AAAA aujourd'hui ; pour l'ajouter, poser l'AAAA de `gk2.secubox.in` à la main
  chez le registrar (valeur = `ipv6_attendue` du contrôle), le contrôle vérifie ensuite qu'elle reste juste.
- UPnP : `GET /upnp` (état + ports ouverts par les appareils), `POST /upnp` {actif, confirme:true} (admin, droit « settings », audit).
