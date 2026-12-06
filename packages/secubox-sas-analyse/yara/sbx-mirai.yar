// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// Règles MAISON (#4460), écrites pour SecuBox : chaînes en clair fréquentes des variantes Mirai observées sur
// les robots telnet. Indice, pas preuve : la vue affiche « ressemble à », jamais une attribution certaine.

rule sbx_mirai_chaines
{
  meta:
    famille = "Mirai"
    auteur = "SecuBox"
    description = "ELF avec plusieurs chaînes typiques de Mirai (chien de garde, balayage telnet, attaques)"
  strings:
    $w1 = "/dev/watchdog" ascii
    $w2 = "/dev/misc/watchdog" ascii
    $a1 = "TSource Engine Query" ascii
    $a2 = "/proc/net/tcp" ascii
    $a3 = "POST /cdn-cgi/" ascii
    $b1 = "/bin/busybox" ascii
    $b2 = "MIRAI" ascii nocase
    $b3 = "enable\x00system\x00shell\x00sh\x00" ascii
  condition:
    uint32(0) == 0x464c457f and (1 of ($w*)) and 2 of ($a*, $b*)
}
