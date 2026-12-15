#!/usr/bin/env bats
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# #4738 : `sh -c '…' sh -- x` donne $1 = "--" ; mailctl ne doit jamais passer « -- » après le nom $0.

setup() { MAILCTL="$BATS_TEST_DIRNAME/../sbin/mailctl"; }

@test "aucun « sh -- » après un sh -c dans mailctl" {
    run grep -nE "sh -- \"\\\$" "$MAILCTL"
    [ "$status" -eq 1 ]
}

@test "l'argument positionnel arrive bien en \$1" {
    run sh -c 'printf %s "$1"' sh ident_switch
    [ "$output" = "ident_switch" ]
}
