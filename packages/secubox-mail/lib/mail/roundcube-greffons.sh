#!/bin/sh
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
#
# Active des greffons Roundcube DANS le conteneur webmail (#4738). Lu sur l'entrée standard par
# `mailctl webmail-greffons` : `lxc-attach -n <webmail> -- sh -s -- ident_switch zipjointes < ce-fichier`.
#
# Les fichiers des greffons sont déjà déballés dans $RC_PLUGDIR. Ce script :
#   1. ajoute `$config['plugins'][] = '<nom>';` à config.inc.php.local pour chaque greffon absent (idempotent : la liste
#      réelle de gk2 est `$config["plugins"] = [...]` suivie de lignes `[] =`, une substitution sed ne la retrouvait pas) ;
#   2. pose le lien /var/lib/roundcube/plugins/<nom> (Roundcube Debian charge ses greffons depuis là) ;
#   3. `php -l` de la configuration : échec → copie de sauvegarde restaurée, code 2 ;
#   4. crée la table ident_switch si elle manque (SQLite, schéma amont SQL/sqlite.initial.sql) : échec → restauration, code 3 ;
#   5. installe php<version>-zip si ZipArchive manque, relance php<version>-fpm (sinon recharge apache2).
# Toutes les commandes externes sont surchargeables (tests sans conteneur).
set -u

CONF="${RC_CONF:-/etc/roundcube/config.inc.php.local}"
DBCONF="${RC_DBCONF:-/etc/roundcube/debian-db.php}"
PLUGDIR="${RC_PLUGDIR:-/usr/share/roundcube/plugins}"
LIBPLUG="${RC_LIBPLUGDIR:-/var/lib/roundcube/plugins}"
PHP="${PHP:-php}"
SQLITE3="${SQLITE3:-sqlite3}"
APT_GET="${APT_GET:-apt-get}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
SAUVE="$CONF.avant-greffons"

restaurer() { cp "$SAUVE" "$CONF"; }

[ -f "$CONF" ] || { echo "  configuration absente : $CONF" >&2; exit 1; }
# Une balise fermante `?>` ferait sortir les lignes ajoutées du PHP : refus plutôt qu'une configuration cassée en silence.
if grep -q '^[[:space:]]*?>' "$CONF"; then echo "  balise ?> dans $CONF — ajout refusé" >&2; exit 1; fi
cp "$CONF" "$SAUVE" || exit 1

for g in "$@"; do
    case "$g" in ''|*[!a-z0-9_]*) echo "  nom de greffon invalide : $g" >&2; restaurer; exit 1 ;; esac
    [ -d "$PLUGDIR/$g" ] || { echo "  greffon $g absent de $PLUGDIR" >&2; restaurer; exit 1; }
    [ -d "$LIBPLUG" ] && ln -sfn "$PLUGDIR/$g" "$LIBPLUG/$g"
    if grep -Eq "[\"']${g}[\"']" "$CONF"; then
        echo "  $g deja actif"
    else
        printf "\$config['plugins'][] = '%s';  // #4738\n" "$g" >> "$CONF"
        echo "  $g active"
    fi
done

"$PHP" -l "$CONF" >/dev/null 2>&1 || { restaurer; echo "  configuration invalide (php -l) — restauree" >&2; exit 2; }

schema="$PLUGDIR/ident_switch/SQL/sqlite.initial.sql"
case " $* " in *" ident_switch "*)
    db=$(grep -ho "sqlite:///[^?\"']*" "$CONF" "$DBCONF" 2>/dev/null | head -1 | sed 's#^sqlite:///#/#')
    if [ -z "$db" ] || [ ! -f "$db" ]; then
        echo "  base SQLite de Roundcube introuvable — table ident_switch non creee" >&2
    else
        command -v "$SQLITE3" >/dev/null 2>&1 \
            || DEBIAN_FRONTEND=noninteractive "$APT_GET" install -y -qq sqlite3 >/dev/null 2>&1 || true
        n=$("$SQLITE3" "$db" "select count(*) from sqlite_master where type='table' and name='ident_switch'" 2>/dev/null)
        if [ "$n" = "1" ]; then
            echo "  table ident_switch presente"
        elif "$SQLITE3" "$db" < "$schema"; then
            echo "  table ident_switch creee"
        else
            restaurer; echo "  creation de la table ident_switch refusee — configuration restauree" >&2; exit 3
        fi
    fi ;;
esac

# Version de PHP du conteneur (trixie : 8.4), jamais écrite en dur.
v=$("$PHP" -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)
case "$v" in [0-9]*.[0-9]*) ;; *) v="" ;; esac
# php-zip conditionne zipjointes et zipdownload (sans lui, le bouton « télécharger en zip » n'apparaît jamais).
if [ -n "$v" ] && ! "$PHP" -r 'exit(class_exists("ZipArchive")?0:1);' >/dev/null 2>&1; then
    echo "  installation de php$v-zip"
    DEBIAN_FRONTEND=noninteractive "$APT_GET" install -y -qq "php$v-zip" >/dev/null 2>&1 || true
fi
if [ -n "$v" ] && "$SYSTEMCTL" restart "php$v-fpm" >/dev/null 2>&1; then
    echo "  php$v-fpm relance"
else
    "$SYSTEMCTL" reload apache2 >/dev/null 2>&1 || "$SYSTEMCTL" restart apache2 >/dev/null 2>&1 || true
    echo "  apache2 recharge"
fi
exit 0
