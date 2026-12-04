#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# ══════════════════════════════════════════════════════════════════
#  SecuBox-DEB :: secubox-vbox.sh — lanceur rapide VirtualBox (#4322)
#
#  Essayer SecuBox en une commande sur Linux ou macOS (Intel).
#  Équivalent Windows : image/secubox-vbox.ps1 (mêmes modes, mêmes options).
#
#    install  installeur .iso en DVD + disque VDI vide de 20 Go ;
#             l'entrée GRUB par défaut « SecuBox Install » installe seule (#4324).
#    test|vm  image prête (vm-x64) convertie en VDI, démarre directement.
#
#  Télécharge depuis la release GitHub (curl, sans gh), vérifie la somme
#  SHA256, garde un cache, ne remplace jamais une VM existante.
#  (image/create-vbox-vm.sh reste le script de l'image live-USB.)
#
#  Exemples :
#    bash secubox-vbox.sh test                       # profil minimal
#    bash secubox-vbox.sh test --profil lite --headless --attendre
#    bash secubox-vbox.sh install --memoire 4096 --cpus 2
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

DEPOT="CyberMind-FR/secubox-deb"
VERSION="v3.0.0-beta.2"
MODE=""
PROFIL="minimal"
NOM=""
MEMOIRE=4096
CPUS=2
HEADLESS=0
ATTENDRE=0
PORT_SSH=2222
PORT_HTTPS=9443
FICHIER=""
CACHE=""
DISQUE_MO=20480

log()  { printf '[secubox-vbox] %s\n' "$*"; }
err()  { printf '[secubox-vbox] ERREUR : %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage : $(basename "$0") install|test|vm [options]

  install               installeur .iso + disque vide 20 Go (installation à l'écran)
  test, vm              image prête secubox-<profil>-vm-x64, démarre directement

Options :
  --profil P            minimal (défaut) | mobile | lite   (modes test/vm)
  --nom NOM             nom de la VM (refusé s'il existe déjà)
  --memoire MO          mémoire en Mo (défaut $MEMOIRE)
  --cpus N              processeurs (défaut $CPUS)
  --version TAG         release (défaut $VERSION ; « latest » = dernière publiée)
  --headless            démarre sans fenêtre
  --attendre            attend que https://127.0.0.1:<port>/ réponde (mode test)
  --port-ssh N          port hôte vers SSH (défaut $PORT_SSH, suivant libre sinon)
  --port-https N        port hôte vers HTTPS (défaut $PORT_HTTPS, suivant libre sinon)
  --fichier CHEMIN      fichier local déjà téléchargé (.iso, .img, .img.gz, .img.xz) :
                        pas de téléchargement, pas de vérification
  --cache DOSSIER       cache des téléchargements
EOF
}

# ── Arguments ────────────────────────────────────────────────────
[ $# -ge 1 ] || { usage; exit 1; }
case "$1" in
    install) MODE="install" ;;
    test|vm) MODE="test" ;;
    -h|--help) usage; exit 0 ;;
    *) usage; err "mode inconnu : $1" ;;
esac
shift
while [ $# -gt 0 ]; do
    case "$1" in
        --profil)     PROFIL="${2:?}"; shift 2 ;;
        --nom)        NOM="${2:?}"; shift 2 ;;
        --memoire)    MEMOIRE="${2:?}"; shift 2 ;;
        --cpus)       CPUS="${2:?}"; shift 2 ;;
        --version)    VERSION="${2:?}"; shift 2 ;;
        --headless)   HEADLESS=1; shift ;;
        --attendre)   ATTENDRE=1; shift ;;
        --port-ssh)   PORT_SSH="${2:?}"; shift 2 ;;
        --port-https) PORT_HTTPS="${2:?}"; shift 2 ;;
        --fichier)    FICHIER="${2:?}"; shift 2 ;;
        --cache)      CACHE="${2:?}"; shift 2 ;;
        -h|--help)    usage; exit 0 ;;
        *) usage; err "option inconnue : $1" ;;
    esac
done
case "$PROFIL" in minimal|mobile|lite) ;; *) err "profil inconnu : $PROFIL (minimal|mobile|lite)" ;; esac
for v in "$MEMOIRE" "$CPUS" "$PORT_SSH" "$PORT_HTTPS"; do
    case "$v" in ''|*[!0-9]*) err "valeur numérique attendue : $v" ;; esac
done

# ── Hôte ─────────────────────────────────────────────────────────
case "$(uname -m)" in
    arm64|aarch64)
        err "hôte ARM64 (Apple Silicon ?) : VirtualBox n'y démarre pas d'image x86-64.
  Utilisez UTM ou QEMU avec l'image secubox-<profil>-vm-arm64-trixie.img.gz de la release
  (script : create-qemu-arm64-vm.sh, publié avec la release)." ;;
esac
OS="$(uname -s)"

VB="$(command -v VBoxManage || true)"
if [ -z "$VB" ] && [ -x /Applications/VirtualBox.app/Contents/MacOS/VBoxManage ]; then
    VB=/Applications/VirtualBox.app/Contents/MacOS/VBoxManage
fi
[ -n "$VB" ] || err "VirtualBox introuvable (VBoxManage). Installez VirtualBox 7 : https://www.virtualbox.org/wiki/Downloads"
VBVER="$("$VB" --version 2>/dev/null | head -1)"
case "$VBVER" in
    [7-9].*|[1-9][0-9].*) ;;
    *) err "VirtualBox $VBVER trop ancien : 7.0 ou plus récent requis." ;;
esac
command -v curl >/dev/null || err "curl requis"

if command -v sha256sum >/dev/null; then sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null; then sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else err "ni sha256sum ni shasum : impossible de vérifier les téléchargements"; fi

if [ -z "$CACHE" ]; then
    if [ "$OS" = Darwin ]; then CACHE="$HOME/Library/Caches/secubox-vbox"
    else CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/secubox-vbox"; fi
fi
CACHE="$CACHE/$VERSION"
mkdir -p "$CACHE"

# ── VM : nom unique, ports libres ────────────────────────────────
vm_existe() { "$VB" list vms | grep -qF "\"$1\" {"; }
if [ -n "$NOM" ]; then
    vm_existe "$NOM" && err "une VM « $NOM » existe déjà : elle n'est jamais remplacée (choisissez un autre --nom)."
else
    base="SecuBox-$MODE"; [ "$MODE" = test ] && base="SecuBox-$PROFIL"
    NOM="$base"; i=2
    while vm_existe "$NOM"; do NOM="$base-$i"; i=$((i + 1)); done
fi

# ── Téléchargement vérifié ───────────────────────────────────────
url_de() {
    if [ "$VERSION" = latest ]; then echo "https://github.com/$DEPOT/releases/latest/download/$1"
    else echo "https://github.com/$DEPOT/releases/download/$VERSION/$1"; fi
}
telecharger() {  # <fichier> <fichier de sommes>
    local f=$1 sommes=$2 attendu reel
    curl -fsSL --retry 3 -o "$CACHE/$sommes" "$(url_de "$sommes")" \
        || err "somme introuvable : $(url_de "$sommes")"
    attendu="$(awk -v f="$f" '$2 == f || $2 == "*"f {print $1}' "$CACHE/$sommes" | head -1)"
    [ -n "$attendu" ] || err "$f absent de $sommes ($VERSION)"
    if [ -f "$CACHE/$f.verifie" ] && [ "$(cat "$CACHE/$f.verifie")" = "$attendu" ]; then
        log "cache vérifié : $f"; return 0
    fi
    if [ ! -f "$CACHE/$f" ] || [ "$(sha256 "$CACHE/$f")" != "$attendu" ]; then
        log "téléchargement de $f ($VERSION)…"
        curl -fL# --retry 3 -C - -o "$CACHE/$f" "$(url_de "$f")" \
            || curl -fL# --retry 3 -o "$CACHE/$f" "$(url_de "$f")" \
            || err "échec du téléchargement de $(url_de "$f")"
    fi
    log "vérification SHA256 de $f…"
    reel="$(sha256 "$CACHE/$f")"
    if [ "$reel" != "$attendu" ]; then
        rm -f "$CACHE/$f"
        err "somme SHA256 incorrecte pour $f (attendu $attendu, obtenu $reel) : fichier supprimé, relancez."
    fi
    echo "$attendu" > "$CACHE/$f.verifie"
}
decompresser() {  # <archive> <sortie>
    local a=$1 s=$2
    [ -s "$s" ] && [ "$s" -nt "$a" ] && { log "déjà décompressé : $(basename "$s")"; return 0; }
    log "décompression de $(basename "$a")…"
    case "$a" in
        *.gz) gzip -dc "$a" > "$s.part" ;;
        *.xz) command -v xz >/dev/null || err "xz requis pour $a (macOS : brew install xz ; Debian : apt install xz-utils)"
              xz -dc "$a" > "$s.part" ;;
        *) err "format inconnu : $a" ;;
    esac
    mv "$s.part" "$s"
}

if [ -n "$FICHIER" ]; then
    [ -f "$FICHIER" ] || err "fichier introuvable : $FICHIER"
    SOURCE="$FICHIER"
    case "$SOURCE" in
        *.gz|*.xz) sortie="$CACHE/$(basename "${SOURCE%.*}")"; decompresser "$SOURCE" "$sortie"; SOURCE="$sortie" ;;
    esac
elif [ "$MODE" = install ]; then
    f=secubox-installer-amd64-trixie.iso.gz
    telecharger "$f" SHA256SUMS.installer
    SOURCE="$CACHE/${f%.gz}"; decompresser "$CACHE/$f" "$SOURCE"
else
    f="secubox-$PROFIL-vm-x64-trixie.img.gz"; [ "$PROFIL" = lite ] && f=secubox-lite-vm-x64-trixie.img.xz
    telecharger "$f" SHA256SUMS
    SOURCE="$CACHE/${f%.*}"; decompresser "$CACHE/$f" "$SOURCE"
fi

# Ports choisis juste avant la création (un autre lancement a pu en prendre entre-temps).
# Ports déjà redirigés par d'autres VM, ou écoutés sur l'hôte.
PORTS_VM="$("$VB" list -l vms 2>/dev/null | grep -oE 'host port = [0-9]+' | grep -oE '[0-9]+' || true)"
port_pris() {
    printf '%s\n' "$PORTS_VM" | grep -qx "$1" && return 0
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    return 1
}
port_libre() { local p=$1; while port_pris "$p"; do p=$((p + 1)); done; echo "$p"; }
PORT_SSH="$(port_libre "$PORT_SSH")"
PORT_HTTPS="$(port_libre "$PORT_HTTPS")"
[ "$PORT_SSH" != "$PORT_HTTPS" ] || PORT_HTTPS="$(port_libre $((PORT_HTTPS + 1)))"

# ── Création de la VM ────────────────────────────────────────────
log "création de la VM « $NOM » (EFI, $MEMOIRE Mo, $CPUS vCPU, SSH $PORT_SSH, HTTPS $PORT_HTTPS)"
"$VB" createvm --name "$NOM" --ostype Debian_64 --register >/dev/null
CFG="$("$VB" showvminfo "$NOM" --machinereadable | sed -n 's/^CfgFile="\(.*\)"$/\1/p')"
DOSSIER="$(dirname "$CFG")"
"$VB" modifyvm "$NOM" --firmware efi --memory "$MEMOIRE" --cpus "$CPUS" \
    --graphicscontroller vmsvga --vram 16 --audio-enabled off --usb-ohci off \
    --nic1 nat --natpf1 "ssh,tcp,127.0.0.1,$PORT_SSH,,22" --natpf1 "https,tcp,127.0.0.1,$PORT_HTTPS,,443"
"$VB" storagectl "$NOM" --name SATA --add sata --portcount 4 --bootable on
if [ "$MODE" = install ]; then
    "$VB" createmedium disk --filename "$DOSSIER/secubox.vdi" --size "$DISQUE_MO" >/dev/null
    "$VB" storageattach "$NOM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DOSSIER/secubox.vdi"
    "$VB" storageattach "$NOM" --storagectl SATA --port 1 --device 0 --type dvddrive --medium "$SOURCE"
else
    log "conversion de l'image en VDI…"
    "$VB" convertfromraw "$SOURCE" "$DOSSIER/secubox.vdi" --format VDI >/dev/null
    "$VB" storageattach "$NOM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DOSSIER/secubox.vdi"
fi

TYPE=gui; [ "$HEADLESS" = 1 ] && TYPE=headless
"$VB" startvm "$NOM" --type "$TYPE" >/dev/null
log "VM « $NOM » démarrée ($TYPE)."

if [ "$ATTENDRE" = 1 ] && [ "$MODE" = test ]; then
    log "attente de https://127.0.0.1:$PORT_HTTPS/ (5 min au plus)…"
    t0=$(date +%s); code=000
    while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
        code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://127.0.0.1:$PORT_HTTPS/" || true)"
        case "$code" in 2*|3*) break ;; esac
        sleep 5
    done
    log "réponse HTTPS : $code après $(( $(date +%s) - t0 )) s"
fi

cat <<EOF

────────────────────────────────────────────────────────────────
 SecuBox ($MODE$( [ "$MODE" = test ] && echo ", profil $PROFIL")) — VM « $NOM »
EOF
if [ "$MODE" = install ]; then cat <<EOF
 1. Le menu GRUB de la VM démarre « SecuBox Install » (entrée par défaut) au bout de 10 s :
    l'installation sur le disque vide se fait seule. « SecuBox Live » (seconde entrée)
    démarre le système live sans rien écrire. Un disque déjà utilisé n'est jamais effacé.
 2. À la fin, la VM redémarre sur le disque (entrée UEFI « SecuBox ») ;
    le DVD peut rester en place.
EOF
fi
cat <<EOF
 Administration : https://127.0.0.1:$PORT_HTTPS/   (certificat auto-signé)
                  compte admin, mot de passe de démarrage « secubox »
                  (changement imposé au premier accès)
 SSH            : ssh -p $PORT_SSH root@127.0.0.1   (mot de passe « secubox »)
 Changez ces mots de passe dès la première connexion.

 Supprimer la VM :
   VBoxManage controlvm "$NOM" poweroff
   VBoxManage unregistervm "$NOM" --delete
 Cache des téléchargements : $CACHE
────────────────────────────────────────────────────────────────
EOF
