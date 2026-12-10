<!--
SPDX-License-Identifier: LicenseRef-CMSD-1.0
Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
Source-Disclosed License — All rights reserved except as expressly granted.
See LICENCE-CMSD-1.0.md for terms.
-->
# secubox-sas-telnet

Leurre telnet/SSH (sas) en conteneur LXC isolé, collecteur et API. Ce fichier couvre le ban de fin de session, le contrat HoneyEvent, la collecte par rebond et l'import manuel.

## Ban de fin de session (0.9.1-0.9.2, #4643)

Mode observation : une session telnet TERMINÉE, dont la source a été vue par le noyau dans la redirection (`vus4`),
bannit la source **7 jours** dans `inet secubox waf_ban`, par le chemin du WAF (`wafctl ban <ip> 7d
--exiger-protegees`, celui de `sbx-sas-bannir-malware`).

- `sbx-sas-hote` (sans privilège, `NoNewPrivileges`) ne bannit pas : il écrit le plan
  `/var/lib/secubox-sas-telnet/hote/bans-fin.json` (une entrée par source, ses sessions ; réécrit seulement s'il
  change, entrées de plus de 24 h retirées).
- `secubox-sas-telnet-ban-fin.path` lance `sbx-sas-bannir-fin` (root, `NoNewPrivileges`, sans AppArmor comme l'unité du malware : exception RULES-CODE § 10) : plan lu
  sans suivre de lien (fichier ordinaire du compte du sas, 256 Kio), source revalidée, gardes `waf-blocs verifier
  --exiger` (box, pairs, plages protégées dont le routeur amont), déjà dans `waf_ban` ⇒ aucun nouveau ban.
- Jamais bannis : LAN et plages privées, maillage (10.10.0.0/24), CGNAT, loopback, lien local, multidiffusion, box,
  pairs, plages protégées. Une source déjà bannie (copie des bannis) n'entre pas au plan.
- Audit (`/var/log/secubox/audit.log`) : une ligne JSON par source et par passage, jamais deux fois pour une session
  (`/var/lib/secubox-sas-telnet/bans-fin-fait.json`, 8 jours) : `{"ts","module":"sas-telnet","evenement":"sas_ban",
  "source","sessions","resultat":"applique|deja_banni|refuse|echec","ensemble":"inet secubox waf_ban","duree":"7d"}`.
- Banzaï : aucun ban ; `sbx-sas-hote` écrit `sas_ban_omis` (`resultat` `omis`, `detail` `banzai`), une ligne par
  session (ACL `u:secubox-sas-telnet:w`, `ReadWritePaths`, AppArmor `w`).
- `fins.log` (lu par personne) n'est plus écrit. L'exclusion « bannis compris » du DNAT telnet (#4428) est inchangée.

## Front multi-service DeviceLab (0.9.3, #4650)

La map `ports_devlab` (table `inet secubox_sas_telnet`, port → `ip . port` d'un émulateur sur `br-devlab`) est
**livrée vide**. Une règle placée après les redirections existantes redirige une connexion vers l'émulateur
seulement si toutes ces conditions tiennent : elle arrive par le WAN ; sa source est une IPv4 publique non bannie ;
son port est dans la liste blanche constante `PORTS_IOT { 554, 7547 }` (RTSP, TR-069) et présent dans la map. Les
ports 443, 25, 53, 22 et 23 ne peuvent jamais être armés.

L'observation vient d'abord : la map reste vide tant qu'aucun geste d'administrateur ne l'a remplie. Le sas
enregistre la session comme avant, et DeviceLab la rejoue hors ligne. Aucun code de cette version ne remplit la
map, et un rechargement de la table la vide. Le geste futur d'armement doit passer la garde
`modeles.garde_front_meme_boite()` de DeviceLab : elle exige `br-devlab` et la table `inet secubox_devicelab` sur
cette box, sinon refus audité (`devicelab_refus front_hors_boite`), car la DNAT ne joint `br-devlab` que sur la
même box. Détail : README de `secubox-devicelab`, § « Front multi-service du sas ».

## HoneyEvent v1 (#4570, #4574)

Bibliothèque Go `honeyevent/` (validation, forme canonique, empreinte chaînée, adaptateurs de lecture), jumelle de
`secubox-sas-analyse/sas_analyse/honeyevent.py` : mêmes règles, mêmes octets. Contrat : `docs/sas/HONEYEVENT.md`.

Type `banc_rapport` (0.8.4, banc simulateur HG-06) : `donnees` = `arch`, `duree_s` (0-120), `issue` (fin, echeance,
erreur), `appels`, `fichiers` `[{chemin, sha256, taille}]`, `flux` `[{proto, dest, port, octets, verdict}]`, `charges`
`[{sha256, evid, url_assainie}]` ; listes de 256 éléments au plus, chaînes de 512 octets au plus, tous les champs
requis, aucune clé en plus. Exemple et cas invalides partagés avec le jumeau Python :
`secubox-sas-analyse/schema/banc_rapport.{exemple,invalides}.json` (lus par `go test`, sautés hors du dépôt ; le build
Debian n'en dépend pas). Bibliothèque seulement : aucun binaire ni format écrit ne change.

## Collecte par rebond (0.9.0, #4574)

`sbx-sas-collecte` collecte les URL notées en session (http, https, tftp, et ftp anonyme depuis 0.9.0). Quand
l'échantillon obtenu est un script (`#!`), son texte est lu, **jamais exécuté**, pour en tirer les robots qu'il
télécharge (`internal/collecte/rebond.go`) :

- URL littérales `http`, `https`, `ftp`, `tftp` ; gabarits `$VAR` / `${VAR}` développés par toutes les valeurs
  littérales affectées dans le script (`VAR=x`, `[ "$VAR" = a ] && VAR=b` remplace `a` par `b`, `for VAR in a b c`) ;
  une variable sans valeur littérale écarte le gabarit ;
- `tftp HOTE -c get F`, `tftp -r F -g HOTE`, `busybox tftp -g -l L -r F HOTE`, `ftpget [-u U -p P] [-P port] HOTE
  LOCAL DISTANT` (les identifiants ne sont jamais rejoués : connexion anonyme).

Bornes : 32 cibles par script, URL de 512 octets, collectes séquentielles dans 2 min par parent, profondeur 1 (un
script trouvé au second niveau est rangé, pas suivi), une URL tentée il y a moins de 24 h n'est pas retentée. Mêmes
gardes que le premier niveau (adresse publique résolue et vérifiée au connect, ports admis, 20 Mo, 30 s, quota).
Chaque tentative ajoute une ligne à `historique.jsonl` avec `session`, `evid`, `campagne` du parent, `rebond_de`
(sha256 du script) et `arch` (en-tête ELF de la charge), et une entrée `sas_collecte` à `audit.log`.

## Import manuel d'une charge (0.9.0, #4574)

```
secubox-sas-telnetctl importer bot.aarch64.zip --url http://IP/bot.aarch64 [--session ID] [--evid EVID] [--campagne C]
```

Root seulement. Le zip (WinZip AES, mot de passe « infected », une seule entrée, 20 Mo au plus) est lu par root et
passé sur l'entrée standard à `sbx-sas-collecte --importer -`, sous l'uid `secubox-sas-collecte` et son profil
AppArmor ; le contenu est déchiffré en mémoire, jamais écrit en clair, puis rangé comme une charge collectée
(`<sha256>.zip` ré-chiffré, `index.json`). L'URL est validée comme une cible de collecte (adresse publique, ports
admis) mais jamais jointe ; son dernier segment doit être un nom de charge (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`) :
c'est le nom sous lequel `/banc/catalogue` de sas-analyse sert la charge. Ligne d'historique : `origine: "manuel"`,
`resultat: "collectee"`, `ip` (hôte littéral), `arch` et `type` de l'en-tête ELF, `importe_par` (SUDO_USER),
session/evid/campagne facultatifs. Réimporter la même charge pour la même URL n'ajoute rien.
