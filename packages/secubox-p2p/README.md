<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🔗 P2P Network

Peer-to-peer networking

**Category:** VPN

## Screenshot

![P2P Network](../../docs/screenshots/vm/p2p.png)

## Features

- Direct connections
- NAT traversal
- Encryption
- DHT

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-p2p
```

## Configuration

Configuration file: `/etc/secubox/p2p.toml`

## API Endpoints

- `GET /api/v1/p2p/status` - Module status
- `GET /api/v1/p2p/health` - Health check

## Evolutions (#774): DHT discovery, service federation health-checks, hierarchical master-link

Three additional subsystems, built on top of the existing WireGuard mesh and
the annuaire-backed identity/registry. **All three are OFF by default** and
are OPAD opt-in (enable explicitly in `/etc/secubox/p2p.toml`) — with every
section absent or disabled, `secubox-p2p` behaves exactly as before.

### DHT discovery (`api/dht.py`)

A custom Kademlia DHT (asyncio/UDP, JSON wire protocol) that lets nodes
publish and resolve **signed reachability records** (`{did, id_pubkey,
wg_pubkey, endpoint, ts, sig}`, Ed25519-signed) without depending on the
central annuaire being reachable. It implements standard Kademlia buckets
(k=20, alpha=3, 160-bit id space via SHA1(did)), an iterative `find_node` /
`find_value` lookup, bootstrap from annuaire nodes and/or seed addresses, and
persists its routing table to disk across restarts. It also carries an
advisory (unsigned) key/value store used to mirror federation health
snapshots (see below).

- `GET /dht/peers` — public read; routing-table snapshot (`enabled`, `peers`,
  `buckets`). Returns `{"enabled": false, "peers": [], "buckets": 0}` when the
  DHT is disabled.
- `POST /dht/announce` — JWT required; signs and publishes this node's own
  reachability record to the DHT (k nodes closest to its own id). Returns
  `{"ok": true, "key": <node_id_hex>}`. 400 if DHT is disabled.
- `GET /dht/find/{did}` — public read; resolves a DID to its verified
  reachability record via an iterative lookup. 404 if not found, 400 if DHT
  is disabled.

### Service federation health-checks (`api/federation.py`)

An opt-in async health-checker that sweeps the services published in the
local annuaire catalog and records debounced up/down status (a service only
flips to "down" after `fail_threshold` consecutive failures, avoiding flapping
on a single blip). The default probe (`default_probe`) does an HTTP(S)
`GET <endpoint><health_path>` when the service exposes an http(s) endpoint, or
a plain TCP connect otherwise; probes run concurrently under a semaphore cap.
When the DHT is also enabled, every sweep additionally mirrors the health
snapshot into the DHT's advisory store (`make_dht_publisher`), so health
status becomes visible to other DHT nodes too.

- `GET /federation/services` — public read; the federated service list (from
  the annuaire) with each entry's current health status. Always returns the
  service list even when health-checks are disabled (health reported as
  `"unknown"`); `enabled` reflects whether the background checker is running.
- `POST /federation/healthcheck` — JWT required; forces an immediate
  health-check sweep. Returns `{"ok": true, "probed": <n>}`. 400 if
  health-checks are disabled.

### Hierarchical master-link (`api/masterlink.py`)

A deterministic master-election and heartbeat-based failover state machine
for a small hierarchy of nodes (e.g. designating one mesh node as the
service-federation "master"). Election picks the candidate with the lowest
`(priority, node_id_hex)` tuple; a monotonic term (persisted to disk,
`TermStore`) guards against split-brain, and equal-term collisions between
two self-elected masters are resolved with the same deterministic tie-break so
exactly one survives. Heartbeats are Ed25519-signed (bound to the sender's
identity key) and broadcast over UDP to the configured peer addresses; a
satellite that stops hearing valid heartbeats for `election_timeout` seconds
starts a new election.

- `GET /masterlink/topology` — public read; this node's view of the topology
  (`master`, `term`, `self_role`, `self_id`, `peers`). Returns
  `{"enabled": false}` when master-link is disabled.
- `POST /masterlink/promote` — JWT required; forces an on-demand promotion
  attempt (bumps the term and re-runs the election immediately, rather than
  waiting for `election_timeout`). Returns `{"promoted", "term", "master",
  "role"}`. 400 if master-link is disabled.

### Configuration (`/etc/secubox/p2p.toml`)

Each subsystem has its own section in `p2p.toml`, all disabled by default.
The real defaults, from `api/mesh.py` (`DHT_DEFAULTS` / `FEDERATION_DEFAULTS`
/ `MASTERLINK_DEFAULTS`):

```toml
[dht]
enabled = false
port = 51823
bootstrap = []            # list of "host:port" seed addresses
announce = false
announce_interval = 900
rps = 50

[federation]
health_checks = false
interval = 30             # seconds between sweeps
probe_timeout = 5
max_concurrency = 20
fail_threshold = 3        # consecutive failures before marking a service "down"

[masterlink]
enabled = false
role_preference = "auto"
priority = 100            # lower priority value wins the election
heartbeat_interval = 5
election_timeout = 15
port = 51824
peer_addrs = []           # list of "host:port" masterlink peer endpoints
```

Startup for all three subsystems is best-effort: if a section is disabled, if
the node has no annuaire identity yet, or if the transport fails to bind, the
subsystem is simply left off (`app.state.dht` / `app.state.masterlink` /
`app.state.health_checker` stay `None`) and the rest of `secubox-p2p` starts
normally.

### Audit log

Two security-relevant events are appended to `/var/log/secubox/p2p-audit.log`
(JSON lines, best-effort/append-only): `dht_announce` (when a node publishes
its own reachability record) and `masterlink_promote` (every on-demand
promotion attempt, successful or not).

## Relais WAN par le maillage (#1670, #1672, #1682)

Un nœud sans accès Internet (ex. gk3) est servi par un nœud qui en a un (ex. gk2), à travers `wg-mesh`. Le TLS se termine sur le relais et son WAF inspecte tout ; le trafic va ensuite au pair en HTTP, chiffré par WireGuard.

| Commande | Où | Effet |
|---|---|---|
| `secubox-relais-maillage relayer <nom> <ip-maillée> [port]` | relais | Relaie un nom : pair vérifié, DNS public vérifié, certificat (joker s'il existe), vhost HAProxy derrière le WAF, route sbxwaf |
| `secubox-relais-maillage amont <hôte> <ip-maillée> <port> [--tls] [--certificat-non-verifie] [--sni <nom>]` | WAF | Route sbxwaf seule (ni DNS, ni certificat, ni vhost), hôte = nom ou IPv4 ; `--tls` : amont HTTPS (`amonts-tls.json`), auto-signé accepté pour cette route seule ; auditée ; `retirer-amont <hôte>` (#4239). Régénère HAProxy : l'hôte est exclu de l'administration par IP (`hotes-amont.lst`), échec = route retirée (#4244) |
| `secubox-relais-maillage retirer <nom>` | relais | Retire le vhost et la route (certificat et DNS inchangés) |
| `secubox-relais-maillage relayer --sans-sonde <nom> <ip-maillée> [port]` | relais | **Root, réservé au retour arrière** de `secubox-pilotage-vhost` (#3126) : mêmes contrôles et mêmes vhost/route, sans sonde du pair ni DNS — jamais pour exposer un nouveau nom |
| `secubox-relais-maillage pair-de <box>` | relais | IP maillée du pair `<box>` (wg_mesh.json, présent une fois et connu de wg-mesh), lue sous le verrou commun |
| `secubox-relais-maillage joker-local [--autre] [<domaine>]` | partout | Certificat joker `*.<domaine>` de la box elle-même (défaut : son domaine ; un autre domaine exige `--autre` et n'est jamais un nom de box réservé), DNS-01 Gandi par acme.sh, pem 0640 dans `/data/haproxy/certs`, puis `haproxyctl reload` ; audit `joker_local`. 0 si déjà en place, 2 si le domaine n'est pas `<box>.secubox.in`, 4 si aucune clé Gandi n'est enregistrée pour acme.sh (rien écrit) (HISPER #4536) |
| `secubox-relais-maillage joker-pousser [<domaine>]` | relais | Recopie chaque joker déclaré (`[[joker_pousse]]`, voir ci-dessous) chez son pair, par SSH root sur wg-mesh (clé root déjà en place, `BatchMode`, clé d'hôte vérifiée), **seulement si** l'empreinte sha256 du pair diffère : temporaire dans le dossier cible, 0640, propriétaire des autres pem, renommage, puis `haproxyctl reload` du pair ; audit `joker_pousse` des deux côtés, jamais le pem en sortie. Pair = /32 de wg-mesh, domaine `<box>.secubox.in`, pem présent ici, sinon code 1. Lancé après chaque `secubox-certs-deploy` (drop-in `ExecStartPost`) et par `secubox-relais-joker-pousse.timer` (quotidien, 04:30) (HISPER #4540) |
| `secubox-relais-maillage etat` | relais | Noms relayés vers le maillage |
| `secubox-relais-maillage ouvrir <ip-relais> [port]` | pair | Port des vhosts ouvert au seul relais ; nginx croit l'adresse de visiteur qu'il transmet |
| `secubox-relais-maillage synchroniser` | partout | Minuteur horaire `secubox-relais-maillage.timer` (voir ci-dessous) |

`relayer`, `retirer` et `synchroniser` tiennent le verrou commun `/var/lib/secubox-pilotage-pages/verrou-relais.lock` (flock) pendant toute leur passe, comme `secubox-pilotage-vhost` pendant un basculement (#3126). Un `admin.<box>` listé dans `exclusions-relais.json` n'est ni créé ni retiré ; fichier présent mais non sûr : aucun `admin.<box>` créé ni retiré dans le doute.

**Noms d'une box sans webos (#3126 L5, E4).** Pour un pair connu du pilotage du maître **dont webos ne répond pas** (pas de `/public/noms`), `synchroniser` lit ses noms dans le plan d'exposition `/var/lib/secubox/pilotage/exposition.json` écrit par `secubox-pilotage` (noms déclarés par l'agent, `Device.X_SECUBOX_Exposure.Names`) au lieu de `webos/public/noms`. Aucune route sans jeton n'est ajoutée au contrôleur : le plan est un fichier, relu par root sans suivre de lien (fichier ordinaire, un seul lien, non inscriptible par groupe/autres, ≤ 1 Mio). Repli sur `webos/public/noms` si le plan est absent, non sûr, illisible, d'une autre version, si le relevé de la box a plus de 24 h, si l'adresse du pair n'y figure pas une seule fois ou si le nom de box diffère de celui de `wg_mesh.json`. Les noms sont revalidés (`<svc>.<box>.secubox.in`, svc `^[a-z0-9-]{1,40}$`, 64 au plus) puis passent les mêmes contrôles qu'avant (domaine du pair, exclusions, DNS public). Box déclarée « distante » : `admin.<box>` n'est jamais publié ni retiré par la synchronisation. Noms venus du plan : jamais de retrait (seulement des ajouts ; les retraits restent à webos ou au basculement du pilotage), au plus `nouveaux_noms_max` (défaut 3, `relais-maillage.toml`) nouveaux noms par passe et par box (quota Let's Encrypt). Dossier et fichier du plan : au compte `secubox-pilotage` ou à root, sans écriture groupe/autres ; suffixe des noms dérivé de la zone du relais. Les ports du plan (tous les ports TCP en écoute, sans protocole ni module) ne sont **jamais** relayés : les ports bruts restent ceux que la box publie par `webos/public/ports`.

**Exposition par défaut (`synchroniser`).**
- *Sur un satellite* : le port est ouvert au maître maillé.
- *Sur le relais* : pour chaque pair, lecture de `GET /api/v1/webos/public/noms`. Un nom `<service>.<domaine-du-pair>` est relayé seulement si :
  1. avec `services_des_pairs = "communs"` seulement : `<service>.<domaine-du-relais>` est lui-même exposé par le relais. Par défaut (`"tous"`, #3132), les services propres au pair sont publiés aussi ;
  2. le service n'est pas exclu (défaut : `wpad`, `boot`) ;
  3. le domaine du pair n'est pas celui du relais ;
  4. le DNS public du nom pointe vers le relais ;
  5. le service répond sur le pair (pas de 5xx).

Un nom relayé vers un pair qui, joint avec succès, ne le publie plus est retiré (vhost, route, Hall du parc) ; un pair injoignable garde ses noms (#3132).

**`admin.<box>` d'office (#3686).** Pour tout pair vivant (ni muet, ni « à valider »), quelle que soit la source de ses autres noms (webos, plan du pilotage, jonction), `admin.<box>.<zone-du-relais>` est ajouté s'il répond vraiment (`Host: admin.<box>…` sur le port 9080 du pair, code 2xx ou 3xx), puis relayé par la chaîne ordinaire (DNS public, certificat, vhost, route). Il n'est jamais retiré par une synchronisation suivante, même si le pair ne le publie pas ou ne répond plus un moment (seul le retrait d'un pair disparu, ci-dessous, l'emporte). Rien n'est sondé ni touché si : le domaine du pair n'est pas `<box>.<zone-du-relais>` ou `<box>` est un nom réservé (`admin`, `hall`, `www`, `secubox`…) ; le domaine est celui du relais ou déjà relayé vers une autre cible (dont le vhost de pilotage d'une box légère sur le maître : refus audité `relais_domaine_refuse`) ; la box est « distante » ou `admin.<box>` figure dans les exclusions du pilotage ; `admin` est exclu (`exclure`) ou hors des communs ; le plan du pilotage est rejeté ou en désaccord avec `wg_mesh.json`.

Ports d'un pair sans webos : `GET /api/v1/webos/public/ports` y tombe sur le serveur nginx par défaut, qui répond 200 avec la page HTML « mauvais domaine ». Le journal le dit tel quel (« page HTML au lieu de la liste de ports (pas de webos sur ce pair) ») ; réponse vide ou corps non JSON ont aussi leur message. Dans tous ces cas, aucun port n'est ajouté ni retiré.

Apparitions et disparitions (#3638) :
- un pair sans webos ni plan du pilotage (box en profil mobile) est exposé par `admin.<box>` (nom de sa jonction dans `wg_mesh.json`), s'il répond ; jamais si le plan du pilotage est rejeté ou désigne une autre box (voir aussi `admin.<box>` d'office, #3686) ;
- un pair dont la dernière poignée de main a plus de `retrait_disparus_h` heures (72 par défaut, `0` : jamais ; une poignée à 0 après remontée de l'interface vaut « inconnu ») perd ses noms et ports relayés ; il reste dans le maillage (l'oublier reste un geste de l'administrateur) et retrouve ses noms à son retour ;
- une jonction d'un pair neuf (ou sa validation) pose `/var/lib/secubox/p2p/relais.demande` : `secubox-relais-maillage-demande.path` lance la synchronisation sans attendre l'heure (au plus une passe ainsi déclenchée toutes les 5 min) ; un pair « à valider » n'est jamais exposé.

Un seul certificat joker `*.<domaine-du-pair>` est émis par DNS-01 (acme.sh + Gandi LiveDNS), renouvelé comme `*.gk2.secubox.in`.

Réglages facultatifs, `/etc/secubox/relais-maillage.toml` :

```toml
auto = true                  # false : plus d'exposition automatique
exclure = ["wpad", "boot"]   # services jamais relayés
services_des_pairs = "tous"  # "communs" : seulement les services que le relais expose lui-même
retrait_disparus_h = 72      # pair muet depuis N heures : noms et ports retirés (0 : jamais)

[[joker_pousse]]             # joker émis ici pour un pair sans clé Gandi (HISPER #4540) ; absent : rien
domaine = "gk1.secubox.in"
pair = "10.10.0.8"
```

Les vhosts des services répondent à `<service>.*` en plus de leur nom gk2 : c'est ce qui permet à un pair de servir ses services sous son propre domaine.

## Autojoin derrière un maître SecuBox (#3638)

Faire entrer une box branchée DERRIÈRE un maître, sans jeton à recopier :

1. sur le maître, page **Flotte** → « Ouvrir l'appairage (15 min) » (`POST /api/v1/p2p/master-link/appairage`, administrateur ; 1 à 60 min, 5 box au plus) ;
2. sur la box, en root : `secubox-autojoin` (rien si elle est déjà maillée ou maître de ses propres pairs).

La box demande un jeton à sa passerelle (`POST http://<passerelle>:7331/api/v1/p2p/master-link/autojoin`), le dépose dans `automesh.code` et lance `secubox-automesh`. Le maître ne délivre ce jeton (usage unique, 5 min) que si : l'en-tête `X-SecuBox-Enrol-Cle` porte le secret de son écouteur 7331 (un en-tête forgé par une autre route ne vaut rien), l'adresse est dans un réseau qu'il relie directement hors WAN (ponts de conteneurs et tunnels exclus), et la fenêtre est ouverte. Un jeton d'autojoin n'entre jamais à la place d'une empreinte, d'une clé ou d'un nom déjà inscrits, ni sous un nom réservé.

La box entre **« à valider »** : WireGuard seul, aucun nom public, port ni certificat. Flotte : **Valider** (`POST /master-link/valider`, administrateur) l'expose ; **Oublier** l'exclut. Audit : `appairage_ouvert`, `appairage_ferme`, `autojoin_jeton_emis`, `jonction_autojoin`, `jonction_autojoin_refusee`, `autojoin_valide`.

## Association automatique au maillage (#3100)

| Commande | Où | Effet |
|---|---|---|
| `sbx-mesh-invite --code [--nom N] [--flash] [--ttl S] [--adresse A] [--json]` | maître | Code `sbxmesh1.…` (automesh) ; seul le SHA-256 du jeton est gardé. `--flash` : ne vaut que pour N et remplace la clé du pair approuvé de ce nom |
| `sbx-mesh-ancre rattraper [--dump F]` | pair | Pose l'ancre du maître depuis le tunnel existant (rôle `peer`/`satellite`, un seul pair couvrant le réseau maillé) ; sinon audit `ancre_non_rattrapee` avec sa raison |

- **Ancre** : `/etc/secubox/p2p/ancre-maitre.json` (clé publique, adresse, nom, empreinte du maître).
  Présente, elle impose à `sbx-mesh-join` de ne rejoindre que ce maître.
- **Nom déjà pris** : hors jeton `flash`, `POST /api/v1/p2p/master-link/join` répond 409
  « nom déjà pris : préparer un flash sur le maître (page Netboot) ou retirer l'ancien pair ».
  Les jetons `flash` sont émis par secubox-netboot sur préparation de l'administrateur seulement.
- Audit (`/var/log/secubox/audit.log`) : `code_emis`, décisions de jonction, `ancre_rattrapee`,
  `ancre_non_rattrapee` ; jamais de jeton ni de code.

## Liens directs (#3133)

`sudo -u secubox secubox-maillage-pairs [synchroniser|etat]` (sans privilège ; `synchroniser` refuse de tourner en root, `etat` reste permis, `User=secubox` ; l'application passe par `sbx-mesh-up` (root) ; minuterie `secubox-maillage-pairs.timer` : 2 min après le démarrage,
puis toutes les minutes, ±10 s ; charge sur le maître : au plus 32 requêtes par minute) relie les pairs en direct, sans passer par le maître, pour le trafic entre eux.

- Le maître publie `GET /api/v1/p2p/master-link/pairs` (`{"version":1,"pairs":[{nom, mesh_ip, cle_publique, endpoint}]}`).
- Le pair ne lit cette liste que sur `http://<mesh_ip du maître>:7331` (le maître est l'entrée de `wg_mesh.json` dont la
  clé est celle de l'ancre), à travers le tunnel : sans redirection, 6 s, 256 Kio. Tout échec (réseau, 4xx/5xx — le
  maître répond 503 quand sa propre mesure des poignées manque —, JSON, version, ancre absente ou autre maître)
  n'ajoute, ne promeut ni ne retire rien, mais les **rétrogradations s'appliquent quand même** : elles ne dépendent que
  des poignées locales (soupape de sécurité, jamais suspendue au maître). Une liste vide valide retire seulement les liens directs.
- Les liens sont des entrées `direct: true` de `wg_mesh.json` ; `secubox-p2p-mesh.path` déclenche `sbx-mesh-up`
  (`wg set` ciblés par pair depuis 1.30.0, voir #4562 ci-dessous ; secubox-maillage-pairs lui-même n'appelle jamais `wg`). **Sonde puis promotion** (champ `direct_etat`, `direct_depuis` = dernier
  changement d'état) :
  - pair listé par le maître → **sonde** : clé, endpoint et `PersistentKeepalive = 25`, **sans `AllowedIPs`** : elle ne
    prend aucun trafic au maître ; ses keepalives provoquent la poignée de main si l'autre pair a lui aussi notre clé ;
  - poignée de main de moins de 180 s → **actif** : `AllowedIPs = <ip>/32`, le trafic vers ce pair passe en direct ;
  - actif sans poignée depuis plus de 180 s (et promu depuis plus de 180 s) → redevient **sonde** : le `/32` disparaît,
    le trafic revient au maître ; la sonde reste et se repromeut d'elle-même quand le chemin revient ;
  - entrée retirée seulement quand le maître ne liste plus le pair.

  Un pair qui ne participe pas (ancien p2p, liens désactivés, chemin direct injoignable) n'a jamais notre clé : aucune
  poignée, la sonde reste inerte et rien n'est capté. Coût d'une sonde : une tentative de poignée toutes les 5 à 25 s
  vers au plus 32 endpoints. Limites connues (bornes = 180 s + une période ;
  mesurées par la simulation à deux nœuds, 20 graines) : à la coupure d'un chemin direct actif, le trafic est perdu
  jusqu'au passage de la minuterie qui suit les 180 s sans poignée (110 à 170 s mesurés, borne 250 s) ; à la promotion,
  les deux pairs peuvent être en désaccord au plus une période (l'un actif, l'autre encore sonde : 60 s mesurés au plus) ;
  convergence en 95 s au plus après que chacun a la clé de l'autre.
  Sans mesure de ses propres poignées (fichier `wg-mesh-handshakes.json` absent ou périmé), le pair ne change rien.
  `mesh.render_wg_conf` n'écrit `AllowedIPs` pour une entrée directe que si elle est `actif`, et ne lui donne jamais le
  réseau maillé entier.
- Écriture de `wg_mesh.json` : relecture juste avant le calcul, remplacement atomique, mode conservé (fchmod sur le descripteur), propriétaire = celui du processus.
  L'API écrit aussi ce fichier : la fenêtre de concurrence est courte et acceptée.
- Réglage : `/etc/secubox/p2p.toml`, `[maillage] liens_directs = true` (défaut ; `false` : plus aucune requête au
  maître ni ajout, et toutes les entrées directes de CETTE box, sondes et actifs, sont retirées au passage suivant).
- `etat` : `{"actif": <réglage>, "liens_directs": [entrées directes avec direct_etat], "sondes": n, "actifs": n}`.
- Audit : `pair_direct_ajoute` (sonde), `pair_direct_promu`, `pair_direct_retrograde`, `pair_direct_retire` (nom, clé
  publique, mesh_ip) ; seulement pour ce qui a réellement changé dans le fichier écrit.
- `secubox-relais-maillage` ignore les entrées `direct: true` (un lien direct n'est pas un pair à relayer) et tolère
  la sortie `(none)` de `wg show allowed-ips` pour une sonde.
- Variables `SBX_PAIRS_*` (dont `SBX_PAIRS_MAITRE_URL`) : réservées aux tests ; ne jamais les poser en production,
  `SBX_PAIRS_MAITRE_URL` remplaçant l'adresse du maître.

### Choix d'endpoint par pair, automesh (#4562, étapes 1 et 5)

- Preuve (maître) : `sbx-mesh-liveness` (root) dépose `wg show wg-mesh endpoints` dans
  `/run/secubox/p2p/wg-mesh-endpoints.json` (0640 root:secubox, mesure de 120 s au plus). La route
  `/master-link/pairs` ajoute alors à chaque pair, champs absents sans mesure : `site` (`"maitre"` si l'adresse vue
  est privée, sinon l'IP WAN vue), `endpoint_lan` (l'adresse privée vue), `endpoint_public` (l'adresse publique vue,
  **seulement si le port vu est le port d'écoute wg-mesh du pair** : un port traduit par le routeur ne prouve rien).
- Choix (pair, `pairs_directs.choisir_endpoints`) : mon site = celui de ma propre entrée dans la liste ; même site →
  `endpoint_lan` ; autre site → `endpoint_public` ; sinon **aucun lien direct** (le trafic reste au rebond par le
  maître). Validation stricte (`re.fullmatch`), entrée mal typée écartée.
- Réglage `/etc/secubox/p2p.toml`, `[automesh] mode` : `"observation"` (défaut, toute autre valeur comprise) laisse le
  comportement #3133 inchangé et rapporte ce que le choix ajouterait/retirerait : journal, fichier
  `/var/lib/secubox/p2p/automesh-observation.json`, audit `automesh_observation` quand le rapport change ;
  `"actif"` applique le choix (un lien dont l'endpoint change est retiré puis réajouté au cycle suivant), audits
  `automesh_pair_ajoute` / `automesh_pair_retire`. Site local inconnu (maître ancien, sans mesure) : rétrogradations
  seulement. `etat` montre `automesh_mode` et le dernier rapport.
- Jamais : clé privée échangée, pair maître touché, interface montée/descendue, MTU.

### Preuve active d'endpoint public par sonde (#4562, 1.29.0)

Un routeur qui traduit le port SOURCE sortant (gk1 vu depuis `82.65.224.119:59631`) fait échouer la preuve « port vu =
port d'écoute », alors que l'entrée sur le port d'écoute marche. La sonde le prouve directement :

- `sbx-mesh-sonde` (User=secubox, minuteur 1 min) constate l'IP WAN (`api.ipify.org`, comme `get_wan_ip`) au plus tous
  les quarts d'heure : `/var/lib/secubox/p2p/ip-publique.json`. Sur le maître, il envoie les sondes dues : charge UDP
  de 16 octets `SBXSONDE` + jeton aléatoire du cycle (aucun secret), **au plus une toutes les 5 min par cible**, 90 s
  après l'émission du jeton (le temps que la cible pose sa règle), jamais vers sa propre IP WAN.
- `secubox-maillage-pairs` (pair) déclare au maître, à chaque cycle, son **candidat** (IP WAN constatée + port d'écoute
  wg-mesh) et les jetons comptés : `POST /api/v1/p2p/master-link/sonde` `{candidat, recus}` sur l'écouteur 7331. Garde :
  `X-SecuBox-Pair` (jeton de l'écouteur) **et** adresse source maillée (`X-SecuBox-Enrol-IP`, écrasée par nginx), liée
  par WireGuard à la clé du pair (`/32`) ; pas de repli lecture. Réponse `{version, jeton, motif}` : le jeton à compter,
  écrit dans `/var/lib/secubox/p2p/sonde-attendue.json`.
- Le maître ne sonde **pas** : un pair vu en adresse privée (même site), de site inconnu, de même IP WAN que lui, ou
  dont le candidat n'est pas l'adresse d'où il parle (jamais une adresse tierce). Un jeton vit 10 min, puis tourne.
- `sbx-mesh-sonde-cible` (root, minuteur 1 min) : table **propre** `inet secubox_p2p_sonde` (chaîne input, priorité
  filter - 5, politique accept), drop-in `/etc/nftables.d/secubox-p2p-sonde.nft` validé par `nft -c` puis `nft -f`,
  réécrit seulement quand le jeton ou le port change. Deux règles : `udp dport <port wg réel> @th,64,64 <SBXSONDE>
  @th,128,64 <jeton> counter name sonde_jeton drop`, puis le marqueur seul `counter name sonde_marquees drop`. Un
  message WireGuard (premier octet 1..4) ne peut pas correspondre ; les sondes ne l'atteignent jamais. Aucun port
  ouvert (le port wg est déjà accepté), aucune autre table touchée. Jetons comptés :
  `/run/secubox/p2p/sonde-recues.json` (0640 root:secubox).
- **Prouvé** = jeton courant de la cible reçu dans les 10 min de son émission. `/master-link/pairs` publie alors, pour un
  pair d'un autre site sans preuve « port », `endpoint_public` + `preuve: "sonde"` + `prouve_a` (epoch ; la preuve vit
  30 min sans renouvellement). La preuve par port reste valable et prime (`preuve: "port"`).
- Audit `automesh_preuve_endpoint` : `pair`, `resultat` (`prouve` au changement, `jeton_refuse`), `endpoint` ; jamais
  de jeton ni de clé.
- `[automesh] sonde = false` (p2p.toml) : plus de sonde, plus de jeton, table et drop-in retirés. Le choix d'endpoint
  reste gouverné par `[automesh] mode` (observation par défaut).

### Endpoint du maître chez un pair et garde du mode actif (#4562, 1.30.0)

Incident du 07/12 : gk1, enrôlé sur le LAN de gk2 puis installé sur un autre site, gardait l'endpoint LAN du maître
(`192.168.1.200:51822`) ; le passage de l'automesh en actif a réappliqué la conf (`wg syncconf`) et gk1 a perdu gk2 ~1 min.

- **Jonction** (`sbx-mesh-join`, `POST /master-link/join` côté pair via `mesh.appliquer_offre`) : même site = adresse du
  maître IPv4 privée ET sur un réseau directement relié du pair (`/proc/net/route`, routes sans passerelle) → endpoint
  LAN ; sinon la box se déclare `distant` et écrit l'annonce publique du maître (`master_endpoint`, sinon
  `master_endpoint_public`), jamais son adresse LAN. Autre site sans annonce publique : jonction du tunnel refusée.
  Module `api/endpoint_maitre.py`.
- **Réparation** à chaque cycle de `secubox-maillage-pairs` (quel que soit le mode) : endpoint maître configuré privé et
  hors des réseaux locaux, wg voit le maître sur une IP publique avec poignée de main < 180 s → `wg_mesh.json` (donc
  `wg-mesh.conf`) prend l'endpoint vu. Audit `automesh_endpoint_maitre_corrige` (`cle` publique, `ancien`, `nouveau`).
  Déjà bon : rien n'est réécrit. Aucune clé touchée.
- **Application à chaud** (`sbx-mesh-up`, `api/wg_appliquer.py`) : plus de `wg syncconf`. `wg set` ciblés par pair :
  l'endpoint d'un maître dont la poignée a < 180 s n'est pas réimposé (l'endpoint appris est gardé) ; un pair qui route
  plus qu'un /32 (le maître) n'est jamais retiré ; port d'écoute réaligné ; clés jamais touchées ; jamais de down/up ni
  de MTU. Une clé privée changée dans l'état ne s'applique plus à chaud (première montée par `wg-quick` seulement).
- **Garde du mode actif** : après une écriture de l'automesh actif, attente ≤ 90 s (pas de 10 s, hors verrou) d'une
  poignée de main du maître < 180 s ET d'une réponse du maître (connexion TCP à `<mesh_ip>:7331` par le tunnel ; l'ICMP
  est indisponible au service). Sinon retour arrière : entrées directes d'avant, endpoint maître vu avant ; audit
  `automesh_retour_arriere` ; marque `/var/lib/secubox/p2p/automesh-retour.json` : l'automesh reste en **observation
  30 min**. `TimeoutStartSec` du service porté à 4 min.

## Nœud distant, hors du LAN (#3742)

Un nœud placé dans une autre maison (derrière une autre box) joint le maître par Internet (`sbx-mesh-join admin.gk2.secubox.in
<jeton>`) : le script se déclare alors `"distant": true` dans la requête de jonction (parent non local au sens de
`es_adresse_locale`).

- Côté maître, l'adresse annoncée par un nœud distant (celle de SON LAN) ne devient jamais un `Endpoint` ; le pair est marqué
  `distant` dans `wg_mesh.json`, WireGuard apprend son adresse à la poignée de main.
- Si le rendez-vous déclare `[wireguard] public_endpoint = "gk2.secubox.in:51822"` dans `/etc/secubox/p2p.toml` (nom DNS,
  IPv4 ou `[IPv6]`, validé strictement : ce texte finit dans un fichier lu en root par wg-quick), l'offre WireGuard remise au
  nœud distant porte `master_endpoint` et `persistent_keepalive = 25` ; le nœud écrit cet Endpoint et
  `PersistentKeepalive = 25` (c'est lui qui appelle). Sans annonce valide remise (ou module p2p introuvable pour la
  valider), la jonction distante **échoue** (code 5, message clair) : jamais de repli silencieux sur l'adresse jointe.
  `PersistentKeepalive` est borné à 0..65535 (refus au-delà) dans `sbx-mesh-join` comme au rendu de la configuration ;
  au rendu, une chaîne numérique d'un état existant est normalisée en entier.
- Les nœuds du LAN ne reçoivent rien de plus : offre et configuration inchangées.
- Migration : le postinst ne modifie jamais un `p2p.toml` existant (clé absente = aucune annonce, comportement d'avant) ; un
  rendez-vous (`role = "master"`) sans annonce est seulement signalé.
- Ouverture du port sur la Freebox : `secubox-freebox` (`POST /api/v1/freebox/maillage-distant` ou item d'autoconfiguration
  « maillage distant »).

## Projection des pairs enrôlés pour le pilotage (#3126)

`/var/lib/secubox/p2p` est 0700 `secubox` : le contrôleur du pilotage (compte `secubox-pilotage`) n'y lit rien. À chaque écriture de
`peers.json`, l'API publie `/var/lib/secubox/p2p-public/pairs-enroles.json` (dossier 0755 `secubox` créé par le postinst, fichier 0644,
renommage atomique par descripteur, lien jamais suivi) : `{"version": 1, "pairs": [{"name", "mesh_ip", "fingerprint", "joined_via"}]}`,
pairs ENRÔLÉS seulement (aucune découverte mDNS, aucune clé, aucun jeton, aucune adresse LAN). Le postinst la republie depuis `peers.json`
(`runuser -u secubox -- python3 -I /usr/lib/secubox/p2p/api/pairs_enroles.py`). Un échec de publication est journalisé et ne bloque
jamais l'écriture du registre.

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).

## Oublier un nœud (#3335)

`POST /api/v1/p2p/master-link/oublier` (`require_jwt`) `{"nom", "confirmation" (= nom), "public_key"?, "fingerprint"?, "force"?}` : retire un nœud obsolète du registre des pairs (`peers.json`, donc `pairs-enroles.json`) et de `wg_mesh.json` ; `sbx-mesh-up` (root, sur changement du fichier) retire le pair de wg-mesh. Refus (409, audité `p2p_noeud_oubli_refuse`) : nom invalide, nœud local, `master`, nom inconnu, nœud en ligne (poignée de main < 180 s) sans `force`. Succès audité `p2p_noeud_oublie`. Pair désigné par sa clé publique (la Flotte la transmet) ; plusieurs pairs du même nom sans clé : 409. Mesure des poignées absente : `force` exigé. Le pair maître (rôle `master` ou clé de l'ancre) n'est jamais oublié. Écritures atomiques sous le verrou `.etat.lock` du dossier du maillage, commun aux écrivains de `peers.json` et `wg_mesh.json` ; un état présent mais illisible n'est jamais réécrit (503).

### Partout, par un seul point d'entrée (#3362)

Cette route est LE point d'entrée de l'oubli sur le maître ; la Flotte (secubox-annuaire) n'appelle qu'elle. Elle enchaîne :

| Étape | État retiré | Comment |
|---|---|---|
| `registre` | `peers.json` (entrées du pair : par clé désignée, son adresse ; un homonyme garde la sienne) et `wg_mesh.json` | sous `.etat.lock`, écritures atomiques ; `secubox-p2p-mesh.path` → `sbx-mesh-up` rend `/etc/wireguard/wg-mesh.conf` |
| `jonctions` | `master-link/requests.json` (demande approuvée : sinon le pair revenait à sa jonction suivante) et `tokens.json` (jetons consommés, jeton flash prévu pour le nom : `revoked`) | même verrou, atomique |
| `projection` | `p2p-public/pairs-enroles.json` | republiée |
| `wg_direct` | interface wg-mesh | `secubox-oubli-pair` (root, sudo, argv fixe) : `wg set wg-mesh peer <clé exacte> remove`, puis vérification |
| `relais` | noms relayés vers l'adresse du pair (vhost HAProxy, route sbxwaf) et ses ports médias | `secubox-relais-maillage oublier-pair <ip>` |
| `noms` | `/etc/unbound/unbound.conf.d/60-secubox-noms.conf` | `secubox-annuaire-noms` régénère, puis le nom ne doit plus y paraître |
| `autoload` | `abonnements_maillage` et `droits-maillage.json` | `autoloadctl maillage-oublier --nom` |
| `pilotage` | Flotte du pilotage (boites, inventaire, événements) | `POST /boxes/{nom}/oublier` sur `/run/secubox/pilotage.sock`, jeton de l'administrateur |

**Asynchrone** (correction #3362) : la partie sous verrou (registre, transport, jonctions, projection) est synchrone ; la route répond ensuite **202** `{"operation", "etat": "en_cours", "suivi"}` et les étapes root et pilotage tournent en tâche de fond. `GET /api/v1/p2p/master-link/oublier/{operation}` (`require_jwt`) rend `{"etat": "en_cours"|"termine", "status", "etapes", "restes"}` ; les 50 dernières opérations sont gardées en mémoire du service (404 après un redémarrage). La Flotte suit l'opération.

**Jamais de verrou dans la boucle asyncio** (#3362, passe 3) : les routes de jetons (`token/validate`, `token/revoke`, `token/cleanup`, `cleanup-local`) sont des `def` exécutées dans le pool ; `approve` prend le verrou dans `asyncio.to_thread` et lance la notification d'une promotion après le retour du fil. `POST /master-link/token/validate` (publique) prend le verrou sans bloquer et réessaie au plus 2 s, puis répond 503. `secubox-maillage-pairs` lit la liste du maître (appel HTTP) hors du verrou. Il relève avant l'appel un repère de `wg_mesh.json` (inode, mtime, taille) : si l'état a changé entre-temps (un oubli, par exemple), ou si le maître n'est plus celui de l'ancre, la liste est ignorée pour ce cycle (rétrogradations seulement). Aucune coroutine du module n'atteint `save_json`, `oubli.verrou` ni `jetons.generer` : les routes sans `await` sont des `def`, les autres écrivent par `asyncio.to_thread`. Un test AST le garde. `POST /master-link/oublier` répond 429 quand 50 opérations sont en cours et qu'aucune n'est terminée.

**Lecture-modification-écriture sous un seul verrou** (#3362, passe 5) : toute écriture de `peers.json` ou `wg_mesh.json` passe par `oubli.maj_json`, qui fait lecture stricte, modification et écriture atomique sous `.etat.lock`. C'est le cas pour les routes `/peers`, `/discover`, `/discover/bridge`, `/announcers/sync`, la sonde, `/wireguard/*`, la jonction, l'approbation et le transport. `requests.json` et `tokens.json` sont modifiés dans les sections critiques de la passe 2. La découverte, les annonceurs, le pont et la sonde font leur appel réseau hors du verrou, puis fusionnent contre l'état courant. Ils ne réintroduisent jamais une entrée présente à la lecture initiale et absente au moment d'écrire : elle a été oubliée entre-temps. La projection `pairs-enroles.json` est publiée sous le même verrou, juste après l'écriture du registre (rappel `apres_ecriture` de `maj_json`) : une publication plus ancienne ne peut plus écraser celle d'un oubli. Les clés `wg genkey` et `wg pubkey` sont calculées hors du verrou.

**Jonctions** : `requests.json` et `tokens.json` sont lus strictement (illisibles : 503, rien n'est modifié) et réécrits seulement si une entrée du pair en part. Tous leurs écrivains (`save_json`, `jetons.generer`, donc `sbx-mesh-invite`) écrivent atomiquement sous le même verrou `.etat.lock`.

**Garde de vivacité côté root** : `secubox-oubli-pair` refuse une clé dont la poignée de main sur l'interface (`wg show wg-mesh latest-handshakes`, source du noyau que le compte `secubox` n'écrit pas) a moins de 180 s, sauf `--force`, audité avec l'acteur (`--acteur`). Garde FERMÉE : si la mesure échoue, l'oubli est refusé (sauf `--force`) ; seule une interface que `ip link show wg-mesh` dit inexistante vaut « aucun pair vivant ». Profil AppArmor enforce `/etc/apparmor.d/usr.sbin.secubox-oubli-pair`, chargé par le postinst ; un échec du chargement est écrit dans `audit.log`.

**Exception AppArmor** : `secubox-relais-maillage`, `secubox-annuaire-noms` et `autoloadctl`, lancées par l'assistant, n'ont pas de profil propre. Elles tournent hors confinement (`Pux` : `Px` sans profil refuserait de les lancer et casserait l'oubli). Leurs profils restent à écrire.

**Risque résiduel du compte partagé** : l'API p2p tourne sous `secubox`, compte partagé par d'autres modules, qui écrit `wg_mesh.json` et `peers.json` et peut lancer `secubox-oubli-pair` par sudo. `--force` est accepté par l'assistant de tout appelant du compte `secubox` : seule la ROUTE ne le transmet que sur décision de l'administrateur. Un processus compromis sous ce compte peut donc retirer un pair de l'état, puis faire appliquer les suites root, y compris avec `--force` sur un pair vivant ; ces appels restent audités. Un compte dédié `secubox-p2p` le supprimerait (à faire).

Un nom encore porté par un autre pair (ancienne clé d'un nœud réinstallé, désignée par `public_key`) garde son abonnement, ses noms et sa Flotte. `secubox-oubli-pair` revérifie chaque cible contre l'état écrit (clé absente de `wg_mesh.json` et différente de l'ancre, adresse libre et dans le réseau, nom porté par aucun pair) et refuse sinon (code 2). Réponse : `{"status": "ok" | "partiel", "oublie", "retires", "etapes": {étape: {ok, detail}}, "restes": [étapes en échec]}` ; chaque étape en échec est journalisée et auditée (`p2p_noeud_oubli_partiel`), chaque suite root aussi (`p2p_oubli_suite`).

Statut d'un pair : `/peers` et `/status` le MESURENT (poignée de main WireGuard du pair wg-mesh de même adresse, `mesh.statut_registre`) ; le `status` écrit dans `peers.json` n'est jamais rendu, et un pair approuvé n'y est plus écrit `online`.

### Membre déplacé : repli public automatique (#4259)

Tout membre garde l'annonce publique du maître (`endpoint_public` sur l'entrée `master` de `wg_mesh.json`,
`persistent_keepalive = 25`), remise par l'offre à toute jonction (`master_endpoint_public`) ou posée par le postinst
pour un maître connu du paquet. Quand le maître est muet depuis plus de 150 s sur un endpoint littéral (adresse LAN
d'un autre réseau), `sbx-mesh-reresolve` (minuterie, chaque minute) bascule l'endpoint à chaud vers l'annonce,
écrit `maillage_repli_public` dans `audit.log` et pose une marque dans `/run/secubox/p2p-mesh-bascule.json` : on reste
sur l'annonce jusqu'à une poignée de main, ensuite le roaming WireGuard décide (retour LAN compris). `wg_mesh.json`
n'est jamais réécrit par le repli. Aucune commande à l'arrivée sur un nouveau réseau (clé USB mobile comprise).
