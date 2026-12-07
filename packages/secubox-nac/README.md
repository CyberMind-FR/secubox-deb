<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# 🛡️ Network Access Control

Client guardian and NAC with quarantine

**Category:** Security

## Screenshot

![Network Access Control](../../docs/screenshots/vm/nac.png)

## Features

- Device control
- MAC filtering
- Quarantine
- VLAN assignment

## Installation

```bash
# Add SecuBox repository
curl -fsSL https://apt.secubox.in/install.sh | sudo bash

# Install package
sudo apt install secubox-nac
```

## Configuration

Configuration file: `/etc/secubox/nac.toml`

## API Endpoints

- `GET /api/v1/nac/status` - Module status
- `GET /api/v1/nac/health` - Health check

## License

LicenseRef-CMSD-1.0 (Source-Disclosed License) — CyberMind © 2024-2026.
See [LICENCE-CMSD-1.0.md](../../LICENCE-CMSD-1.0.md).


## Application réseau du blocage et des zones (#1766)

L'API tourne sans privilège (`NoNewPrivileges`, aucune capacité) : elle n'appelle jamais `nft`.

1. Bloquer / mettre en quarantaine / changer de zone écrit l'**état voulu** dans
   `/var/lib/secubox/nac/nft-desired.json` (écriture atomique, verrouillée).
2. `secubox-nac-apply.path` voit le changement et lance `secubox-nac-apply` (root, étroit :
   `CAP_NET_ADMIN` seul). Il **valide chaque MAC et chaque nom d'ensemble**, puis charge en une
   transaction les règles `/etc/nftables.d/secubox-nac.nft` et les éléments.
3. Au démarrage de nftables (et à chaque redémarrage), le service reconstruit la table.

| Ensemble | Effet |
|---|---|
| `blocked` | rien n'entre ni ne sort, ni vers la box ni à travers elle |
| `quarantine_zone` | rien à travers la box ; vers la box seulement DHCP et DNS |
| `iot_zone`, `guest_zone` | internet oui ; LAN et conteneurs (RFC 1918) non |
| `lan_allowed`, `lxc_zone` | aucune restriction |

Statut réel : `/var/lib/secubox/nac/nft-applied.json` (repris par `/status`). Les chaînes tournent à
`priority filter - 5` : un drop est final, un oubli ne rend rien accessible. `POST /sync_zones`
redemande l'application. Preuve de bout en bout : topologie client/routeur/serveur en espaces de noms.

### Depuis le LAN du mode routeur (br-lan, 3.9.5, #3206)

netmodes 1.7.0 accepte `br-lan` en entrée comme le réseau de la Freebox. Pour que « IoT isolé » et « Invités » le
restent, la chaîne d'entrée du NAC (filter - 5, avant tout accept) n'y laisse aux zones IoT et Invités que DNS (53) et
DHCP (67) vers la box ; les réponses aux connexions ouvertes par la box (ping de dnsmasq avant bail) passent. Hors
`br-lan`, rien ne change.

## Détection passive de l'OS et du type fin (#2236)

`devices.db` porte quatre colonnes de plus, remplies par le collecteur (`api/osdetect.py`, fonctions pures) et exposées par `GET /api/v1/nac/clients` et
`GET /api/v1/nac/client/{mac}` :

| Colonne | Sens |
|---|---|
| `os` | système d'exploitation déduit (`iOS 17`, `Android 13`, `Windows`, `OpenWrt (Linux)`…), ou `null` |
| `os_source` | **la preuve**, obligatoire dès qu'`os` est renseigné : `dhcp-vendor-class:…`, `user-agent:…`, `dns:<domaine>`, `hostname:<nom>`, `empreinte-nac:openwrt` |
| `device_subtype` | type fin (`smartphone`, `tablette`, `télévision`, `imprimante`, `streaming`, `objet connecté`…), ou `null` |
| `mac_random` | `1` si le bit « localement administré » de la MAC est posé (confidentialité iOS/Android/Windows) |

Règles : **aucune inférence sans preuve** (`store.set_detection` refuse un OS sans `os_source`) ; le fabricant (OUI) seul ne donne jamais d'OS ; une MAC aléatoire
n'est pas typée par son fabricant ; une preuve plus forte l'emporte (classe vendeur DHCP > User-Agent > domaines DNS > nom de l'appareil > empreinte du NAC) ;
une conclusion dont la preuve a disparu est retirée au cycle suivant.

Preuves effectivement branchées : le **nom** de l'appareil, les **domaines DNS de connectivité** (lus en lecture seule dans la base d'ad-guard,
`api/dnsevidence.py`, jamais d'autre domaine), l'empreinte OpenWrt/SecuBox du NAC. La classe vendeur DHCP, le User-Agent et les services mDNS sont compris par le
détecteur mais **pas encore alimentés** : sur gk2 le DHCP est servi par la Freebox (la box ne voit pas l'option 60) et sbxmitm ne remonte pas encore de
User-Agent par appareil.

Conteneurs LXC : chaque entrée de `/clients` porte `conteneur` (br-lxc, 10.100.0.0/16, OUI `00:16:3e`) ; `?exclure_conteneurs=true` les retire (`conteneurs_exclus`
donne leur nombre). Le défaut est inchangé : la zone `lxc` du NAC, la toolbox et Tor comptent sur eux.

## Quarantaine automatique d'un appareil du LAN (#2274)

Quand actord publie pour un appareil du réseau local la mesure `QUARANTINE` (niveau BLOCK : risque ≥ 75, confiance ≥ 80, deux capteurs distincts au moins), le NAC
l'**isole lui-même** dans sa zone de quarantaine existante — la même que pour un appareil inconnu (DNS et le reste comme aujourd'hui). Il lit `GET /mesures`
sur la socket locale d'actord, à la racine (vue complète : c'est la seule qui porte les adresses). Libération : un administrateur reconnaît et valide l'appareil ; il n'y a pas de libération automatique, et une même mesure
n'isole qu'une fois.

| Réglage (`[nac]` de `/etc/secubox/secubox.conf`) | Défaut | Rôle |
|---|---|---|
| `quarantaine_auto` | `auto` | `auto` isole, `propose` consigne seulement le candidat, `off` coupe ; toute autre valeur vaut `off` |
| `quarantaine_protegees` | `[]` | adresses MAC jamais isolées |

Jamais la box, un routeur, un équipement OpenWrt/SecuBox, ni un appareil absent depuis plus de 3 h. `GET /api/v1/nac/quarantaine/auto` rend le mode et les candidats ; chaque
isolement laisse une ligne `quarantine_auto` dans l'historique de l'appareil et un événement `client_quarantined_auto`.

## Pilotage distant (#3126, L5)

`pilotage/routes-ouvertes.d/nac.toml`, installé dans `/usr/share/secubox/pilotage/routes-ouvertes.d/` (root, 0644),
déclare les seules écritures que le porteur délégué du pilotage (portée `admin`) peut faire sur ce module : celles
qu'appellent ses pages. Toute autre écriture déléguée est refusée par `secubox_core.auth` (403) ; les lectures
restent soumises à la liste de refus (secrets). Voir le README de secubox-core.

`POST /api/v1/nac/sync_zones` (GET avant 3.9.6) réapplique les zones. `POST /api/v1/nac/send_test_alert` (GET avant 3.9.6) envoie une alerte de test.

## Politique d'admission (#4537)

`GET|POST /api/v1/nac/policy` (compat `get_policy`/`set_policy`, `require_jwt`). Écrite par l'API dans
`/etc/secubox/nac-politique.toml` (double tampon : ombre relue et revalidée, `.prev`, bascule atomique), chaque
changement et chaque refus dans `/var/log/secubox/audit.log`. Fichier absent : `[nac]` de `secubox.conf`, puis les
défauts — `default_zone = "quarantine"`, `auto_approve = false`, `quarantine_timeout = 0` (comportement d'avant).

- `default_zone` (zone NAC existante, hors `blocked`) : zone d'un appareil vu pour la première fois.
- `auto_approve` : un appareil neuf qui irait en quarantaine est placé aussitôt en `lan` (la zone de `approve_client`).
- `quarantine_timeout` (0 à 2 592 000 s) : un appareil EN ATTENTE (jamais placé, ni banni ni refusé) depuis plus
  longtemps (`first_seen`) est placé en `lan`. Une quarantaine explicite (administrateur, quarantaine automatique
  #2274) n'est jamais levée.
- Jamais appliquée à un conteneur LXC, un routeur / OpenWrt, `192.168.1.254`, `10.6.2.0/24`, `10.10.0.0/24`.

## Partages et renvois vers le maillage (#4218, #4239)

`/etc/secubox/nac-partages.toml`, appliqué par `secubox-nac-partages` (root, `.path`), tout fermé par défaut :

- `[[partage]]` (« distribuer ») : `pair -> <IP maillée d'ici>:port_relais (16000-16999) -> appareil:service`,
  services `ipp` (631), `http` (80), `https` (443) ; défaut `port_relais` = 16000 + port.
- `[[renvoi]]` (#4239, sens inverse) : `port_entree` côté LAN (8000-8999, hors 8085) -> `pair:port_pair` (80|443, ou l'entrée maillée dédiée du pair 1024-65535 hors 8085, #4246),
  masquerade vers `wg-mesh` pour que la réponse revienne par cette box. Aucun HAProxy ni WAF ici : le filtrage
  est celui du pair.

Commandes : `secubox-nac-partages partage-poser <nom> <ip-appareil> <ipp|http|https> <ip-pair> [port-relais]`,
`renvoi-poser <nom> <port-entree> <ip-pair> [80|443]`, `retirer <nom>`, `etat`. Chaque déclaration et chaque
ouverture/fermeture est écrite dans `/var/log/secubox/audit.log`. L'API (`POST /partages`) garde les renvois.
