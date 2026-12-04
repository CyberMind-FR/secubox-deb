<!--
  SPDX-License-Identifier: LicenseRef-CMSD-1.0
  Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
  Source-Disclosed License — All rights reserved except as expressly granted.
  See LICENCE-CMSD-1.0.md for terms.
-->

# Essayer SecuBox dans VirtualBox en une commande

Deux scripts, publiés avec la release `v3.0.0-beta.2` et présents dans `image/` :
`secubox-vbox.sh` (Linux, macOS Intel) et `secubox-vbox.ps1` (Windows). Ils téléchargent l'image depuis la
release GitHub, vérifient sa somme SHA256 (`SHA256SUMS` ou `SHA256SUMS.installer`), la gardent en cache, créent
une VM VirtualBox (EFI, 4 Go, 2 vCPU, NAT) et la démarrent. Une VM existante n'est jamais remplacée : le nom
reçoit un suffixe `-2`, `-3`… ou le script refuse si `--nom` est déjà pris.

Prérequis : VirtualBox 7 ou plus récent, sur un hôte x86-64. Sur un hôte ARM64 (Mac Apple Silicon) le script
refuse : utilisez UTM ou QEMU avec `secubox-<profil>-vm-arm64-trixie.img.gz` (`create-qemu-arm64-vm.sh`).

## Usage

Aucun clone du dépôt : un seul fichier, téléchargé puis lancé.

Linux, macOS (Intel ; profil `lite` : `brew install xz`) :

```bash
curl -fsSLO https://github.com/CyberMind-FR/secubox-deb/releases/latest/download/secubox-vbox.sh
bash secubox-vbox.sh test
```

Windows (PowerShell ; profil `lite` : 7-Zip) :

```powershell
Invoke-WebRequest https://github.com/CyberMind-FR/secubox-deb/releases/latest/download/secubox-vbox.ps1 -OutFile secubox-vbox.ps1
powershell -ExecutionPolicy Bypass -File .\secubox-vbox.ps1 test
```

Modes :

- `test` (ou `vm`) : image prête `secubox-<profil>-vm-x64-trixie` convertie en disque VDI, démarre directement.
  `--profil minimal` (défaut), `mobile` ou `lite`.
- `install` : installeur `.iso` en DVD et disque VDI vide de 20 Go. Le menu GRUB démarre au bout de 10 s l'entrée par
  défaut « SecuBox Install », qui installe seule sur le disque vide ; la seconde entrée, « SecuBox Live », démarre le
  système live sans rien écrire. Un disque qui porte déjà des partitions n'est jamais effacé sans console (#3529).
  Le DVD peut rester branché : l'entrée UEFI « SecuBox » démarre le disque une fois l'installation finie.

Options (PowerShell : `-Profil`, `-Nom`, `-Memoire`, `-Cpus`, `-Version`, `-Headless`, `-Attendre`, …) :
`--nom`, `--memoire` (Mo), `--cpus`, `--version` (défaut `v3.0.0-beta.2`, `latest` possible), `--headless`,
`--attendre` (attend la réponse HTTPS), `--port-ssh`, `--port-https`, `--fichier` (image locale, sans
téléchargement ni vérification), `--cache`.

## Connexion

Ports redirigés sur l'hôte (le suivant libre si déjà pris ; le script affiche les ports retenus) :

- administration : `https://127.0.0.1:9443/` (certificat auto-signé), compte `admin`, mot de passe de démarrage
  `secubox`, changement imposé au premier accès ([Premier démarrage](FIRST-BOOT.md)) ;
- SSH : `ssh -p 2222 root@127.0.0.1`, mot de passe `secubox` (celui des images construites).

Changez ces mots de passe dès la première connexion.

## Supprimer

```bash
VBoxManage controlvm SecuBox-minimal poweroff
VBoxManage unregistervm SecuBox-minimal --delete
```

Cache : `~/.cache/secubox-vbox` (Linux), `~/Library/Caches/secubox-vbox` (macOS), `%LOCALAPPDATA%\secubox-vbox`
(Windows). En mode `install`, la VM lit l'`.iso` dans ce cache : ne le videz qu'après l'installation.
