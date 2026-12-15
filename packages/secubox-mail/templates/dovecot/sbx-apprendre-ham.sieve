# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
# SecuBox #4722 lot 2 : message SORTI de Junk -> apprentissage « légitime » (sauf vers la corbeille).
require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.mailbox" "*" {
    set "mb" "${1}";
}
if string :is "${mb}" ["Trash", "Corbeille", "Deleted Messages", "Junk"] {
    stop;
}
if environment :matches "imap.user" "*" {
    set "u" "${1}";
}
pipe :copy "sbx-apprendre" ["ham", "${u}"];
