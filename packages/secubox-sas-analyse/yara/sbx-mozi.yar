// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.
//
// Règles MAISON (#4468), écrites pour SecuBox d'après l'échantillon décompressé du 06/12 (f79df4d8…) : aucune
// règle tierce recopiée. Elles visent le binaire DÉCOMPRESSÉ (réparation UPX de sbx-sas-analyse) : la version
// tassée n'expose pas ces chaînes. Chaque règle est UN indice technique ; la famille reste « à confirmer » tant
// qu'une source externe ne la nomme pas.

rule sbx_mozi_configuration
{
  meta:
    famille = "Mozi"
    auteur = "SecuBox"
    description = "Balises de configuration Mozi et amorçage DHT (nœuds BitTorrent publics)"
  strings:
    $t1 = "[atk]" ascii
    $t2 = "[cnc]" ascii
    $t3 = "[count]" ascii
    $t4 = "[cpu]" ascii
    $t5 = "[dip]" ascii
    $t6 = "[idp]" ascii
    $t7 = "[set]" ascii
    $t8 = "[ver]" ascii
    $d1 = "dht.transmissionbt.com" ascii
    $d2 = "router.bittorrent.com" ascii
    $d3 = "router.utorrent.com" ascii
    $d4 = "bttracker.debian.org" ascii
  condition:
    uint32(0) == 0x464c457f and 5 of ($t*) and 1 of ($d*)
}

rule sbx_mozi_propagation
{
  meta:
    famille = "Mozi"
    auteur = "SecuBox"
    description = "Charges d'exploitation HTTP qui téléchargent Mozi.m / Mozi.a, mot de passe cfgtool acsMozi"
  strings:
    $m1 = "Mozi.m" ascii
    $m2 = "Mozi.a" ascii
    $m3 = "acsMozi" ascii
    $e1 = "/boaform/admin/formPing" ascii
    $e2 = "/GponForm/diag_" ascii
    $e3 = "/board.cgi" ascii
    $e4 = "login.cgi" ascii
    $p1 = "CMCCAdmin" ascii
    $p2 = "CUAdmin" ascii
    $p3 = "adminHW" ascii
  condition:
    uint32(0) == 0x464c457f and 2 of ($m*) and (2 of ($e*) or 2 of ($p*))
}
