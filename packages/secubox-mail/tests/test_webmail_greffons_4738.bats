#!/usr/bin/env bats
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# #4738 : greffon ident_switch embarqué (épinglé) et activé dans le conteneur WEBMAIL, de façon idempotente et réversible.
load helpers

PKG="$BATS_TEST_DIRNAME/.."
SCRIPT="$BATS_TEST_DIRNAME/../lib/mail/roundcube-greffons.sh"

# Faux conteneur : arborescence Roundcube + commandes simulées (php, sqlite3, apt-get, systemctl).
faux_conteneur() {
  R="$BATS_TEST_TMPDIR/rc"; B="$BATS_TEST_TMPDIR/bin"; J="$BATS_TEST_TMPDIR/journal"
  mkdir -p "$R/etc" "$R/plugins/ident_switch/SQL" "$R/plugins/zipjointes" "$R/varlib" "$B"; : > "$J"
  cp "$PKG/roundcube/vendor/ident_switch/SQL/sqlite.initial.sql" "$R/plugins/ident_switch/SQL/"
  printf '%s\n' '<?php' '$config["plugins"] = ["secubox_sso", "archive", "zipdownload"];' \
    "\$config['plugins'][] = 'secubox_pgp';" > "$R/etc/config.inc.php.local"
  printf '%s\n' '<?php' "\$dsn = 'sqlite:///$R/roundcube.db?mode=0640';" > "$R/etc/debian-db.php"
  : > "$R/roundcube.db"
  cat > "$B/php" <<EOF
#!/bin/sh
echo "php \$*" >> "$J"
case "\$1" in
  -l) [ -n "\${PHP_LINT_KO:-}" ] && exit 255; exit 0 ;;
  -r) case "\$2" in *PHP_MAJOR_VERSION*) printf '8.4' ;; *ZipArchive*) exit 1 ;; esac ;;
esac
EOF
  cat > "$B/sqlite3" <<EOF
#!/bin/sh
echo "sqlite3 \$*" >> "$J"
case "\$*" in *select*) [ -f "$R/table" ] && echo 1 || echo 0; exit 0 ;; esac
cat > "$R/schema.vu"; [ -n "\${SQL_KO:-}" ] && exit 1; touch "$R/table"
EOF
  cat > "$B/runuser" <<EOF
#!/bin/sh
echo "runuser \$*" >> "$J"
while [ "\$1" != "--" ]; do shift; done; shift; exec "\$@"
EOF
  cat > "$B/curl" <<EOF
#!/bin/sh
echo "curl \$*" >> "$J"; printf '%s' "\${CURL_CODE:-200}"
EOF
  printf '#!/bin/sh\necho "apt-get $*" >> "%s"\n' "$J" > "$B/apt-get"
  printf '#!/bin/sh\necho "systemctl $*" >> "%s"\n' "$J" > "$B/systemctl"
  chmod +x "$B"/*
  export RC_CONF="$R/etc/config.inc.php.local" RC_DBCONF="$R/etc/debian-db.php" RC_PLUGDIR="$R/plugins" \
    RC_LIBPLUGDIR="$R/varlib" PHP="$B/php" SQLITE3="$B/sqlite3" APT_GET="$B/apt-get" SYSTEMCTL="$B/systemctl" \
    RUNUSER="$B/runuser" CURL="$B/curl"
}

@test "ident_switch embarqué : fichiers, licence amont, note d'épinglage avec sha256" {
  d="$PKG/roundcube/vendor/ident_switch"
  for f in ident_switch.php lib/IdentSwitchForm.php SQL/sqlite.initial.sql LICENSE localization/fr_FR.inc; do [ -f "$d/$f" ]; done
  grep -q 'AFFERO' "$d/LICENSE"
  grep -q 'b223412ecfa47666d4985f7d7651c7f38d6bac4c31167c605c8e08e3254df1ca' "$PKG/roundcube/vendor/README.md"
  grep -q '5.0.4' "$PKG/roundcube/vendor/README.md"
  grep -q 'roundcube/vendor/ident_switch' "$PKG/debian/rules"
}

@test "aucune construction dangereuse dans le PHP amont" {
  ! grep -rEn '\beval\(|shell_exec|passthru|proc_open|popen\(|\bsystem\(|curl_exec|unserialize\(' \
    "$PKG/roundcube/vendor/ident_switch" --include=*.php
}

@test "activation : lignes [] ajoutées une seule fois, table créée une fois, liens posés" {
  faux_conteneur
  run sh "$SCRIPT" ident_switch zipjointes
  [ "$status" -eq 0 ]
  run sh "$SCRIPT" ident_switch zipjointes
  [ "$status" -eq 0 ]
  [ "$(grep -c "\$config\['plugins'\]\[\] = 'ident_switch';" "$RC_CONF")" -eq 1 ]
  [ "$(grep -c "\$config\['plugins'\]\[\] = 'zipjointes';" "$RC_CONF")" -eq 1 ]
  grep -q 'secubox_sso' "$RC_CONF"
  [ "$(grep -c '^runuser -u [^ ]* -- .*sqlite3 -bail [^ ]*roundcube.db$' "$J")" -eq 1 ]
  head -1 "$R/schema.vu" | grep -qx 'BEGIN;'; tail -1 "$R/schema.vu" | grep -qx 'COMMIT;'
  [ -L "$RC_LIBPLUGDIR/ident_switch" ]
}

@test "greffon déjà dans la liste entre guillemets doubles : rien n'est ajouté" {
  faux_conteneur
  sed -i 's/"zipdownload"\]/"zipdownload", "ident_switch"]/' "$RC_CONF"
  run sh "$SCRIPT" ident_switch
  [ "$status" -eq 0 ]
  ! grep -q "\[\] = 'ident_switch'" "$RC_CONF"
}

@test "version de PHP détectée : php8.4-zip et php8.4-fpm, jamais 8.2" {
  faux_conteneur
  run sh "$SCRIPT" zipjointes
  [ "$status" -eq 0 ]
  grep -q 'apt-get install -y -qq php8.4-zip' "$J"
  grep -q 'systemctl restart php8.4-fpm' "$J"
  ! grep -q '8\.2' "$J"
}

@test "php -l en échec : configuration restaurée à l'identique, code 2" {
  faux_conteneur
  cp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
  PHP_LINT_KO=1 run sh "$SCRIPT" ident_switch zipjointes
  [ "$status" -eq 2 ]
  cmp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
}

@test "création de table en échec : configuration restaurée, code 3" {
  faux_conteneur
  cp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
  SQL_KO=1 run sh "$SCRIPT" ident_switch
  [ "$status" -eq 3 ]
  cmp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
}

@test "balise ?> : ajout refusé, fichier intact" {
  faux_conteneur
  echo '?>' >> "$RC_CONF"; cp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
  run sh "$SCRIPT" ident_switch
  [ "$status" -ne 0 ]
  cmp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
}

@test "mailctl webmail-greffons vise le conteneur webmail, pas le conteneur mail" {
  export DATA_PATH="$BATS_TEST_TMPDIR/data" CONTAINER="mail" WEBMAIL_CONTAINER="roundcube" LXC_PATH="$BATS_TEST_TMPDIR/lxc"
  source_mailctl_functions
  CONTAINER="mail"; WEBMAIL_CONTAINER="roundcube"  # le TOML de test est vide : on fixe les deux noms
  export ROUNDCUBE_PLUGINS_SRC="$BATS_TEST_TMPDIR/src" LIB_DIR="$PKG/lib/mail"
  export SECUBOX_MAIL_EXTERNES_SECRETS="$BATS_TEST_TMPDIR/s" SECUBOX_MAIL_EXTERNES_ETAT="$BATS_TEST_TMPDIR/e"
  mkdir -p "$ROUNDCUBE_PLUGINS_SRC/ident_switch" "$ROUNDCUBE_PLUGINS_SRC/zipjointes"
  CALLS="$BATS_TEST_TMPDIR/calls"; : > "$CALLS"
  lxc_running() { echo "RUNNING $1" >> "$CALLS"; return 0; }
  lxc_attach() { echo "ATTACH $*" >> "$CALLS"; cat > /dev/null; }
  run cmd_webmail_greffons
  [ "$status" -eq 0 ]
  grep -q '^ATTACH roundcube sh -s -- --preconfig /etc/roundcube/secubox-ident-switch-preconfig.php ident_switch zipjointes$' "$CALLS"
  grep -q '^ATTACH roundcube sh -c .* "\$1" .* -- ident_switch$' "$CALLS"
  ! grep -q '^ATTACH mail ' "$CALLS"
  grep -q '^RUNNING roundcube$' "$CALLS"
  grep -q "^ATTACH roundcube sh -c umask 077; cat > \"\$1.tmp\" && mv -f \"\$1.tmp\" \"\$1\" sh -- /etc/roundcube/secubox-ident-switch-preconfig.php$" "$CALLS"
}

@test "mailctl webmail-preconfig (#4740) : pose seule, puis rien tant que rien ne change ; état et audit" {
  export DATA_PATH="$BATS_TEST_TMPDIR/data" LXC_PATH="$BATS_TEST_TMPDIR/lxc"
  source_mailctl_functions
  CONTAINER="mail"; WEBMAIL_CONTAINER="roundcube"
  export LIB_DIR="$PKG/lib/mail" SECUBOX_AUDIT_LOG="$BATS_TEST_TMPDIR/audit.log" SBX_ACTEUR='al"ice'
  export SECUBOX_MAIL_EXTERNES_SECRETS="$BATS_TEST_TMPDIR/s" SECUBOX_MAIL_EXTERNES_ETAT="$BATS_TEST_TMPDIR/e"
  CALLS="$BATS_TEST_TMPDIR/calls"; : > "$CALLS"
  lxc_running() { return 0; }
  lxc_attach() { echo "ATTACH $*" >> "$CALLS"; cat > /dev/null; }
  run cmd_webmail_preconfig
  [ "$status" -eq 0 ]
  grep -q '^ATTACH roundcube sh -s -- --preconfig /etc/roundcube/secubox-ident-switch-preconfig.php$' "$CALLS"
  n=$(wc -l < "$CALLS")
  run cmd_webmail_preconfig
  [ "$status" -eq 0 ]
  [ "$(wc -l < "$CALLS")" -eq "$n" ]                       # inchangé : ni pose ni relance de php-fpm
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["ok"] and d["inchange"] and d["domaines"] == 2' "$SECUBOX_MAIL_EXTERNES_ETAT/preconfig.json"
  [ "$(grep -c '"action": "mail_preconfig"' "$SECUBOX_AUDIT_LOG")" -eq 2 ]
  python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$SECUBOX_AUDIT_LOG"   # JSON valide malgré le guillemet
  [ -z "$(ls "$SECUBOX_MAIL_EXTERNES_ETAT" | grep 'preconfig.php.')" ]   # temporaire retiré
  grep -q 'flock -w 300 9' "$PKG/sbin/mailctl"
}

@test "état webmail-comptes reconnaît la graphie [] = 'ident_switch'" {
  grep -q 'greffon_actif_dans' "$PKG/sbin/mailctl"
}

@test "sauvegarde horodatée, droits conservés, jamais écrasée" {
  faux_conteneur
  chmod 640 "$RC_CONF"
  run sh "$SCRIPT" ident_switch
  [ "$status" -eq 0 ]
  n=$(ls "$RC_CONF".avant-greffons-* | wc -l); [ "$n" -ge 1 ]
  f=$(ls "$RC_CONF".avant-greffons-* | head -1)
  [ "$(stat -c %a "$f")" = 640 ]
  ! grep -q ident_switch "$f"
}

@test "nom seulement dans un commentaire : le greffon est quand même activé" {
  faux_conteneur
  echo "// \$config['plugins'][] = 'ident_switch';" >> "$RC_CONF"
  run sh "$SCRIPT" ident_switch
  [ "$status" -eq 0 ]
  grep -q "^\$config\['plugins'\]\[\] = 'ident_switch';" "$RC_CONF"
}

@test "préconfiguration posée entre repères, remplacée sans doublon" {
  faux_conteneur
  printf '%s\n' "\$config['ident_switch.preconfig'] = [];" "\$config['ident_switch.preconfig_only'] = true;" > "$R/pre.php"
  run sh "$SCRIPT" --preconfig "$R/pre.php" ident_switch
  [ "$status" -eq 0 ]
  run sh "$SCRIPT" --preconfig "$R/pre.php" ident_switch
  [ "$status" -eq 0 ]
  [ "$(grep -c 'ident_switch.preconfig_only' "$RC_CONF")" -eq 1 ]
  [ "$(grep -c '>>> secubox ident_switch' "$RC_CONF")" -eq 1 ]
}

@test "page de connexion non 200 après relance : retour arrière, liens retirés, code 4" {
  faux_conteneur
  cp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
  CURL_CODE=500 run sh "$SCRIPT" ident_switch zipjointes
  [ "$status" -eq 4 ]
  cmp "$RC_CONF" "$BATS_TEST_TMPDIR/avant"
  [ ! -e "$RC_LIBPLUGDIR/ident_switch" ]
  [ "$(grep -c 'systemctl restart php8.4-fpm' "$J")" -eq 2 ]
}

@test "SHA256SUMS des fichiers embarqués vérifié" {
  cd "$PKG/roundcube/vendor/ident_switch"
  sha256sum -c --quiet ../SHA256SUMS
  [ "$(wc -l < ../SHA256SUMS)" -eq "$(find . -type f | wc -l)" ]
}
