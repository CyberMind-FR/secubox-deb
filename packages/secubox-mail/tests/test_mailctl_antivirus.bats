#!/usr/bin/env bats
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
# #4722 lot 3a : l'ancien `mailctl antivirus on|off|status` (LXC clamav local, #1912) est retiré et renvoie vers
# `mailctl clamav` (clamd déporté sur gk6).
load helpers

setup() {
  export DATA_PATH="$BATS_TEST_TMPDIR/data"; export CONTAINER="mail"
  export LXC_PATH="$BATS_TEST_TMPDIR/lxc"
  source_mailctl_functions
  cmd_clamav() { echo "clamav $*" >> "$BATS_TEST_TMPDIR/calls"; }
}

@test "antivirus off délègue au retrait du module écrit par mailctl clamav" {
  run cmd_antivirus off
  [ "$status" -eq 0 ]
  grep -qx 'clamav retirer' "$BATS_TEST_TMPDIR/calls"
}

@test "antivirus status montre l'état de mailctl clamav" {
  run cmd_antivirus status
  grep -qx 'clamav etat' "$BATS_TEST_TMPDIR/calls"
}

@test "antivirus on prévient de l'abandon et lance le cycle clamav" {
  run cmd_antivirus on
  [[ "$output" == *"retiré"* ]]
  grep -qx 'clamav cycle' "$BATS_TEST_TMPDIR/calls"
}

@test "l'ancien gabarit antivirus.conf n'est plus livré" {
  [ ! -e "$BATS_TEST_DIRNAME/../templates/rspamd/local.d/antivirus.conf" ]
}
