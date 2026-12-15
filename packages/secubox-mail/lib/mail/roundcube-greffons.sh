#!/bin/sh
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
#
# Active des greffons Roundcube DANS le conteneur webmail (#4738). Lu sur l'entrée standard par
# `mailctl webmail-greffons` : `lxc-attach -n <webmail> -- sh -s -- [--preconfig F] ident_switch zipjointes < ce-fichier`.
#
# Les fichiers des greffons sont déjà déballés dans $RC_PLUGDIR. Ce script :
#   1. sauvegarde config.inc.php.local (horodatée, `cp -p`, umask 077 : la conf porte des_key) ;
#   2. ajoute `$config['plugins'][] = '<nom>';` pour chaque greffon absent des lignes NON commentées `$config[plugins]`
#      (la liste réelle de gk2 est `$config["plugins"] = [...]` suivie de lignes `[] =` ; un sed ne la retrouvait pas) ;
#   3. pose le lien /var/lib/roundcube/plugins/<nom> (Roundcube Debian charge ses greffons depuis là) ;
#   4. --preconfig F : remplace le bloc entre repères par le contenu de F (ident_switch.preconfig + preconfig_only) ;
#   5. `php -l` : échec → restauration (conf + liens posés), code 2 ;
#   6. table ident_switch (SQLite) si elle manque, sous le propriétaire de la base, dans BEGIN;…COMMIT; : échec → code 3 ;
#   7. php<version>-zip si ZipArchive manque, relance php<version>-fpm (sinon apache2) ;
#   8. page de connexion en HTTP 200, sinon restauration + relance, code 4.
# Toutes les commandes externes sont surchargeables (tests sans conteneur).
set -u
umask 077

CONF="${RC_CONF:-/etc/roundcube/config.inc.php.local}"
DBCONF="${RC_DBCONF:-/etc/roundcube/debian-db.php}"
PLUGDIR="${RC_PLUGDIR:-/usr/share/roundcube/plugins}"
LIBPLUG="${RC_LIBPLUGDIR:-/var/lib/roundcube/plugins}"
RC_URL="${RC_URL:-http://127.0.0.1/}"
PHP="${PHP:-php}"
SQLITE3="${SQLITE3:-sqlite3}"
APT_GET="${APT_GET:-apt-get}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
RUNUSER="${RUNUSER:-runuser}"
CURL="${CURL:-curl}"
DEBUT='// >>> secubox ident_switch preconfig (#4738) — bloc regenere par mailctl webmail-greffons'
FIN='// <<< secubox ident_switch preconfig (#4738)'

PRECONF=""
if [ "${1:-}" = "--preconfig" ]; then PRECONF="${2:-}"; shift 2 || exit 1; fi

SAUVE="$CONF.avant-greffons-$(date +%Y%m%d%H%M%S)"
LIENS=""
v=""

restaurer() {
    cp -p "$SAUVE" "$CONF"
    for l in $LIENS; do rm -f "$l"; done
}

relancer() {
    if [ -n "$v" ] && "$SYSTEMCTL" restart "php$v-fpm" >/dev/null 2>&1; then
        echo "  php$v-fpm relance"
    else
        "$SYSTEMCTL" reload apache2 >/dev/null 2>&1 || "$SYSTEMCTL" restart apache2 >/dev/null 2>&1 || true
        echo "  apache2 recharge"
    fi
}

# Actif = cité sur une ligne non commentée qui commence par $config['plugins'] / $config["plugins"].
actif() {
    grep -E "^[[:space:]]*\\\$config\[[\"']plugins[\"']\]" "$CONF" | grep -Eq "[\"']${1}[\"']"
}

[ -f "$CONF" ] || { echo "  configuration absente : $CONF" >&2; exit 1; }
# Une balise fermante `?>` ferait sortir les lignes ajoutées du PHP : refus plutôt qu'une configuration cassée en silence.
if grep -q '^[[:space:]]*?>' "$CONF"; then echo "  balise ?> dans $CONF — ajout refusé" >&2; exit 1; fi
# Jamais écraser une sauvegarde existante.
n=0; while [ -e "$SAUVE" ]; do n=$((n + 1)); SAUVE="${SAUVE%.*}.$n"; done
cp -p "$CONF" "$SAUVE" || exit 1

for g in "$@"; do
    case "$g" in ''|*[!a-z0-9_]*) echo "  nom de greffon invalide : $g" >&2; restaurer; exit 1 ;; esac
    [ -d "$PLUGDIR/$g" ] || { echo "  greffon $g absent de $PLUGDIR" >&2; restaurer; exit 1; }
    if [ -d "$LIBPLUG" ] && [ ! -e "$LIBPLUG/$g" ]; then
        ln -s "$PLUGDIR/$g" "$LIBPLUG/$g" && LIENS="$LIENS $LIBPLUG/$g"
    fi
    if actif "$g"; then
        echo "  $g deja actif"
    else
        printf "\$config['plugins'][] = '%s';  // #4738\n" "$g" >> "$CONF"
        echo "  $g active"
    fi
done

if [ -n "$PRECONF" ]; then
    [ -f "$PRECONF" ] || { echo "  preconfiguration absente : $PRECONF" >&2; restaurer; exit 1; }
    tmp="$CONF.tmp.$$"
    cp -p "$CONF" "$tmp" || { restaurer; exit 1; }
    if ! { awk -v d="$DEBUT" -v f="$FIN" '$0==d{s=1;next} $0==f{s=0;next} !s' "$CONF" > "$tmp" \
        && { printf '%s\n' "$DEBUT"; cat "$PRECONF"; printf '%s\n' "$FIN"; } >> "$tmp" \
        && mv "$tmp" "$CONF"; }; then
        rm -f "$tmp"; restaurer; exit 1
    fi
    echo "  preconfiguration ident_switch posee (preconfig_only)"
fi

"$PHP" -l "$CONF" >/dev/null 2>&1 || { restaurer; echo "  configuration invalide (php -l) — restauree" >&2; exit 2; }

schema="$PLUGDIR/ident_switch/SQL/sqlite.initial.sql"
case " $* " in *" ident_switch "*)
    db=$(grep -ho "sqlite:///[^?\"']*" "$CONF" "$DBCONF" 2>/dev/null | head -1 | sed 's#^sqlite:///#/#')
    if [ -z "$db" ] || [ ! -f "$db" ]; then
        echo "  base SQLite de Roundcube introuvable — table ident_switch non creee" >&2
    else
        command -v "$SQLITE3" >/dev/null 2>&1 \
            || DEBIAN_FRONTEND=noninteractive "$APT_GET" install -y -qq sqlite3 >/dev/null 2>&1 || true
        # Sous le propriétaire réel de la base (www-data en Debian) : un journal créé par root la rendrait illisible.
        proprio=$(stat -c %U "$db" 2>/dev/null || echo root)
        if [ "$proprio" = root ]; then sq() { "$SQLITE3" "$@"; }
        else sq() { "$RUNUSER" -u "$proprio" -- "$SQLITE3" "$@"; }; fi
        n=$(sq -bail "$db" "select count(*) from sqlite_master where type='table' and name='ident_switch'" 2>/dev/null)
        if [ "$n" = "1" ]; then
            echo "  table ident_switch presente"
        elif { echo 'BEGIN;'; cat "$schema"; echo; echo 'COMMIT;'; } | sq -bail "$db"; then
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
relancer

# La page de connexion doit répondre 200 ; sinon retour arrière (la table créée reste : vide et sans effet).
if command -v "$CURL" >/dev/null 2>&1; then
    code=$("$CURL" -s -o /dev/null -m 15 -w '%{http_code}' "$RC_URL" 2>/dev/null)
    if [ "$code" != "200" ]; then
        restaurer; relancer
        echo "  page de connexion en HTTP ${code:-?} apres relance — configuration restauree" >&2
        exit 4
    fi
    echo "  page de connexion : HTTP 200"
else
    echo "  curl absent : page de connexion non verifiee" >&2
fi
exit 0
