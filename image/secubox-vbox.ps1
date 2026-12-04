# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

# ══════════════════════════════════════════════════════════════════
#  SecuBox-DEB :: secubox-vbox.ps1 — lanceur rapide VirtualBox, Windows (#4322)
#  Équivalent de image/secubox-vbox.sh (Linux, macOS) : mêmes modes, mêmes défauts.
#
#    powershell -ExecutionPolicy Bypass -File secubox-vbox.ps1 test
#    powershell -ExecutionPolicy Bypass -File secubox-vbox.ps1 test -Profil lite -Headless -Attendre
#    powershell -ExecutionPolicy Bypass -File secubox-vbox.ps1 install
#
#  install  : installeur .iso en DVD + disque VDI vide de 20 Go.
#  test, vm : image prête secubox-<profil>-vm-x64 convertie en VDI.
#  .gz : décompressé par .NET ; .xz (profil lite) : 7-Zip requis.
# ══════════════════════════════════════════════════════════════════
[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory = $true)][ValidateSet('install', 'test', 'vm')][string]$Mode,
    [ValidateSet('minimal', 'mobile', 'lite')][string]$Profil = 'minimal',
    [string]$Nom = '',
    [int]$Memoire = 4096,
    [int]$Cpus = 2,
    [string]$Version = 'v3.0.0-beta.2',
    [switch]$Headless,
    [switch]$Attendre,
    [int]$PortSsh = 2222,
    [int]$PortHttps = 9443,
    [string]$Fichier = '',
    [string]$Cache = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest très lent avec la barre
$Depot = 'CyberMind-FR/secubox-deb'
$DisqueMo = 20480
if ($Mode -eq 'vm') { $Mode = 'test' }

function Log([string]$m) { Write-Host "[secubox-vbox] $m" }
function Fail([string]$m) { Write-Host "[secubox-vbox] ERREUR : $m" -ForegroundColor Red; exit 1 }

# ── Hôte ─────────────────────────────────────────────────────────
$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
if ($arch -eq 'ARM64') {
    Fail "hôte ARM64 : VirtualBox n'y démarre pas d'image x86-64. Utilisez QEMU (ou UTM sur Mac) avec l'image secubox-<profil>-vm-arm64-trixie.img.gz de la release."
}

$VB = $null
$candidats = @()
if ($env:VBOX_MSI_INSTALL_PATH) { $candidats += (Join-Path $env:VBOX_MSI_INSTALL_PATH 'VBoxManage.exe') }
if ($env:ProgramFiles) { $candidats += (Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe') }
foreach ($c in $candidats) { if (Test-Path -LiteralPath $c) { $VB = $c; break } }
if (-not $VB) { $cmd = Get-Command VBoxManage -ErrorAction SilentlyContinue; if ($cmd) { $VB = $cmd.Source } }
if (-not $VB) { Fail "VirtualBox introuvable (VBoxManage.exe). Installez VirtualBox 7 : https://www.virtualbox.org/wiki/Downloads" }
$vbver = (& $VB --version | Select-Object -First 1)
if (-not ($vbver -match '^(\d+)\.') -or [int]$Matches[1] -lt 7) { Fail "VirtualBox $vbver trop ancien : 7.0 ou plus récent requis." }

function VB { & $VB @args; if ($LASTEXITCODE -ne 0) { Fail "VBoxManage $($args -join ' ') a échoué ($LASTEXITCODE)" } }

if (-not $Cache) { $Cache = Join-Path $env:LOCALAPPDATA 'secubox-vbox' }
$Cache = Join-Path $Cache $Version
New-Item -ItemType Directory -Force -Path $Cache | Out-Null

# ── VM : nom unique, ports libres ────────────────────────────────
$vms = (& $VB list vms) -join "`n"
function VmExiste([string]$n) { return $vms.Contains("""$n"" {") }
if ($Nom) {
    if (VmExiste $Nom) { Fail "une VM « $Nom » existe déjà : elle n'est jamais remplacée (choisissez un autre -Nom)." }
} else {
    $base = if ($Mode -eq 'install') { 'SecuBox-install' } else { "SecuBox-$Profil" }
    $Nom = $base; $i = 2
    while (VmExiste $Nom) { $Nom = "$base-$i"; $i++ }
}
# ── Téléchargement vérifié ───────────────────────────────────────
function UrlDe([string]$f) {
    if ($Version -eq 'latest') { return "https://github.com/$Depot/releases/latest/download/$f" }
    return "https://github.com/$Depot/releases/download/$Version/$f"
}
function Sha([string]$p) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }
function Telecharger([string]$f, [string]$sommes) {
    $fs = Join-Path $Cache $sommes
    try { Invoke-WebRequest -UseBasicParsing -Uri (UrlDe $sommes) -OutFile $fs } catch { Fail "somme introuvable : $(UrlDe $sommes)" }
    $attendu = $null
    foreach ($l in Get-Content -LiteralPath $fs) {
        $p = $l -split '\s+', 2
        if ($p.Count -eq 2 -and ($p[1] -eq $f -or $p[1] -eq "*$f")) { $attendu = $p[0].ToLower(); break }
    }
    if (-not $attendu) { Fail "$f absent de $sommes ($Version)" }
    $cible = Join-Path $Cache $f
    $marque = "$cible.verifie"
    if ((Test-Path -LiteralPath $marque) -and ((Get-Content -LiteralPath $marque -Raw).Trim() -eq $attendu)) { Log "cache vérifié : $f"; return }
    if (-not (Test-Path -LiteralPath $cible) -or (Sha $cible) -ne $attendu) {
        Log "téléchargement de $f ($Version)…"
        try { Invoke-WebRequest -UseBasicParsing -Uri (UrlDe $f) -OutFile $cible } catch { Fail "échec du téléchargement de $(UrlDe $f)" }
    }
    Log "vérification SHA256 de $f…"
    $reel = Sha $cible
    if ($reel -ne $attendu) { Remove-Item -LiteralPath $cible -Force; Fail "somme SHA256 incorrecte pour $f (attendu $attendu, obtenu $reel) : fichier supprimé, relancez." }
    Set-Content -LiteralPath $marque -Value $attendu
}
function Decompresser([string]$a, [string]$s) {
    if ((Test-Path -LiteralPath $s) -and (Get-Item -LiteralPath $s).LastWriteTime -gt (Get-Item -LiteralPath $a).LastWriteTime) { Log "déjà décompressé : $(Split-Path -Leaf $s)"; return }
    Log "décompression de $(Split-Path -Leaf $a)…"
    if ($a.EndsWith('.gz')) {
        $in = [System.IO.File]::OpenRead($a)
        $out = [System.IO.File]::Create("$s.part")
        try {
            $gz = New-Object System.IO.Compression.GZipStream($in, [System.IO.Compression.CompressionMode]::Decompress)
            $gz.CopyTo($out, 4MB)
        } finally { $out.Dispose(); $in.Dispose() }
    } elseif ($a.EndsWith('.xz')) {
        $sept = $null
        foreach ($c in @((Join-Path $env:ProgramFiles '7-Zip\7z.exe'), (Join-Path ${env:ProgramFiles(x86)} '7-Zip\7z.exe'))) { if ($c -and (Test-Path -LiteralPath $c)) { $sept = $c; break } }
        if (-not $sept) { $cmd = Get-Command 7z -ErrorAction SilentlyContinue; if ($cmd) { $sept = $cmd.Source } }
        if (-not $sept) { Fail "7-Zip requis pour décompresser $(Split-Path -Leaf $a) (profil lite) : https://www.7-zip.org/ — ou prenez -Profil minimal|mobile (.gz)." }
        & $sept e -y "-o$(Split-Path -Parent $s)" $a | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "7-Zip a échoué sur $a" }
        return
    } else { Fail "format inconnu : $a" }
    Move-Item -Force -LiteralPath "$s.part" -Destination $s
}

if ($Fichier) {
    if (-not (Test-Path -LiteralPath $Fichier)) { Fail "fichier introuvable : $Fichier" }
    $Source = (Resolve-Path -LiteralPath $Fichier).Path
    if ($Source -match '\.(gz|xz)$') {
        $sortie = Join-Path $Cache ([System.IO.Path]::GetFileNameWithoutExtension($Source))
        Decompresser $Source $sortie; $Source = $sortie
    }
} elseif ($Mode -eq 'install') {
    $f = 'secubox-installer-amd64-trixie.iso.gz'
    Telecharger $f 'SHA256SUMS.installer'
    $Source = Join-Path $Cache 'secubox-installer-amd64-trixie.iso'
    Decompresser (Join-Path $Cache $f) $Source
} else {
    $f = if ($Profil -eq 'lite') { 'secubox-lite-vm-x64-trixie.img.xz' } else { "secubox-$Profil-vm-x64-trixie.img.gz" }
    Telecharger $f 'SHA256SUMS'
    $Source = Join-Path $Cache ([System.IO.Path]::GetFileNameWithoutExtension($f))
    Decompresser (Join-Path $Cache $f) $Source
}

# Ports choisis juste avant la création (un autre lancement a pu en prendre entre-temps).
$portsVm = @(((& $VB list -l vms) | Select-String -Pattern 'host port = (\d+)' -AllMatches).Matches | ForEach-Object { [int]$_.Groups[1].Value })
function PortPris([int]$p) {
    if ($portsVm -contains $p) { return $true }
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $p); return $true } catch { return $false } finally { $client.Dispose() }
}
function PortLibre([int]$p) { while (PortPris $p) { $p++ }; return $p }
$PortSsh = PortLibre $PortSsh
$PortHttps = PortLibre $PortHttps
if ($PortHttps -eq $PortSsh) { $PortHttps = PortLibre ($PortHttps + 1) }

# ── Création de la VM ────────────────────────────────────────────
Log "création de la VM « $Nom » (EFI, $Memoire Mo, $Cpus vCPU, SSH $PortSsh, HTTPS $PortHttps)"
VB createvm --name $Nom --ostype Debian_64 --register | Out-Null
$cfg = ((& $VB showvminfo $Nom --machinereadable) | Where-Object { $_ -like 'CfgFile=*' }) -replace '^CfgFile="(.*)"$', '$1'
$dossier = Split-Path -Parent $cfg
$vdi = Join-Path $dossier 'secubox.vdi'
VB modifyvm $Nom --firmware efi --memory $Memoire --cpus $Cpus --graphicscontroller vmsvga --vram 16 --audio-enabled off --usb-ohci off `
    --nic1 nat --natpf1 "ssh,tcp,127.0.0.1,$PortSsh,,22" --natpf1 "https,tcp,127.0.0.1,$PortHttps,,443"
VB storagectl $Nom --name SATA --add sata --portcount 4 --bootable on
if ($Mode -eq 'install') {
    VB createmedium disk --filename $vdi --size $DisqueMo | Out-Null
    VB storageattach $Nom --storagectl SATA --port 0 --device 0 --type hdd --medium $vdi
    VB storageattach $Nom --storagectl SATA --port 1 --device 0 --type dvddrive --medium $Source
} else {
    Log "conversion de l'image en VDI…"
    VB convertfromraw $Source $vdi --format VDI | Out-Null
    VB storageattach $Nom --storagectl SATA --port 0 --device 0 --type hdd --medium $vdi
}
$type = if ($Headless) { 'headless' } else { 'gui' }
VB startvm $Nom --type $type | Out-Null
Log "VM « $Nom » démarrée ($type)."

if ($Attendre -and $Mode -eq 'test') {
    Log "attente de https://127.0.0.1:$PortHttps/ (5 min au plus)…"
    $t0 = Get-Date; $code = '000'
    while (((Get-Date) - $t0).TotalSeconds -lt 300) {
        # curl.exe est livré avec Windows 10 1803+ ; -k : certificat auto-signé
        $code = (& curl.exe -sk -o NUL -w '%{http_code}' --max-time 5 "https://127.0.0.1:$PortHttps/" 2>$null)
        if ($code -match '^[23]') { break }
        Start-Sleep -Seconds 5
    }
    Log "réponse HTTPS : $code après $([int]((Get-Date) - $t0).TotalSeconds) s"
}

$titre = if ($Mode -eq 'test') { "test, profil $Profil" } else { 'install' }
Write-Host ''
Write-Host '────────────────────────────────────────────────────────────────'
Write-Host " SecuBox ($titre) — VM « $Nom »"
if ($Mode -eq 'install') {
    Write-Host " 1. Le menu GRUB démarre « SecuBox Install » (par défaut) au bout de 10 s : installation seule sur le disque vide. « SecuBox Live » (2e entrée) n'écrit rien."
    Write-Host " 2. À la fin, la VM redémarre sur le disque (entrée UEFI « SecuBox ») ; le DVD peut rester."
}
Write-Host " Administration : https://127.0.0.1:$PortHttps/   (certificat auto-signé)"
Write-Host '                  compte admin, mot de passe de démarrage « secubox » (changement imposé)'
Write-Host " SSH            : ssh -p $PortSsh root@127.0.0.1   (mot de passe « secubox »)"
Write-Host ' Changez ces mots de passe dès la première connexion.'
Write-Host ''
Write-Host ' Supprimer la VM :'
Write-Host "   & '$VB' controlvm `"$Nom`" poweroff"
Write-Host "   & '$VB' unregistervm `"$Nom`" --delete"
Write-Host " Cache des téléchargements : $Cache"
Write-Host '────────────────────────────────────────────────────────────────'
