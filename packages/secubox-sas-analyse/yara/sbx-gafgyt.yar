// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// Règles MAISON (#4460) : commandes de contrôle en clair de Gafgyt/Bashlite et chargeurs shell des robots telnet.

rule sbx_gafgyt_commandes
{
  meta:
    famille = "Gafgyt"
    auteur = "SecuBox"
    description = "ELF portant plusieurs commandes de contrôle Gafgyt/Bashlite"
  strings:
    $c1 = "GETLOCALIP" ascii
    $c2 = "KILLATTK" ascii
    $c3 = "LOLNOGTFO" ascii
    $c4 = "HTTPFLOOD" ascii nocase
    $c5 = "SCANNER ON" ascii nocase
    $c6 = "gayfgt" ascii nocase
    $c7 = "BOGOMIPS" ascii
    $c8 = "PONG!" ascii
  condition:
    uint32(0) == 0x464c457f and 3 of them
}

rule sbx_chargeur_shell
{
  meta:
    famille = ""
    auteur = "SecuBox"
    description = "script de chargement : télécharge puis lance des binaires multi-architectures"
  strings:
    $t1 = "wget " ascii
    $t2 = "tftp " ascii
    $t3 = "curl " ascii
    $x1 = "chmod 777" ascii
    $x2 = "chmod +x" ascii
    $a1 = /\b(arm7|armv7l|mips|mipsel|mpsl|x86_64|i686|m68k|sh4|ppc|arm5|arm6|aarch64)\b/
  condition:
    filesize < 64KB and uint32(0) != 0x464c457f and 1 of ($t*) and 1 of ($x*) and #a1 >= 2
}
