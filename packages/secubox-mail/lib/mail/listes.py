#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Listes de diffusion mlmmj dans le conteneur mail (#4719).

Appelé par `mailctl listes …` (root). Chaque geste agit DANS le conteneur par `lxc-attach` avec une liste
d'arguments (jamais une chaîne interpolée : les valeurs passent en paramètres positionnels de `sh -c`).
Sortie : JSON sur stdout ; code 0 = réussi, 2 = refusé (validation), 1 = échec.

Postfix (conteneur) : deux tables À NOUS, jamais celles de l'administrateur :
  /etc/postfix/mlmmj_virtual    <nom>@<domaine>       <nom>@localhost.mlmmj
  /etc/postfix/mlmmj_transport  <nom>@localhost.mlmmj mlmmj:<nom>
L'extension (+subscribe, +unsubscribe, +moderate-…) suit d'elle-même : recipient_delimiter = + et
propagate_unmatched_extensions (défaut canonical, virtual). Toute modification de Postfix : copie de sauvegarde,
`postfix check`, rechargement, et retour à la copie si l'une échoue.

Types : « annonces » = modonlypost (seuls les modérateurs publient) ; « discussion » = subonlypost +
modnonsubposts (abonnés publient, non-abonnés en modération), `moderated` en option.
"""
import datetime
import email
import email.policy
import json
import os
import re
import ipaddress
import secrets
import subprocess
import sys
import time
from email.message import EmailMessage

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

CONFIG_FILE = os.environ.get("CONFIG_FILE", "/etc/secubox/mail.toml")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
SPOOL = "/var/spool/mlmmj"
CORBEILLE = "/var/spool/mlmmj-supprimees"
DOMAINE_INTERNE = "localhost.mlmmj"
TABLE_VIRTUAL = "/etc/postfix/mlmmj_virtual"
TABLE_TRANSPORT = "/etc/postfix/mlmmj_transport"
SERVICE_MASTER = ("mlmmj unix - n n - - pipe flags=ORhu user=mlmmj "
                  "argv=/usr/bin/mlmmj-receive -F -L /var/spool/mlmmj/$nexthop")
TYPES = ("annonces", "discussion")

RE_NOM = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
RE_DOMAINE = re.compile(r"^(?=.{3,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
RE_ADRESSE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
                        r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+$")
RE_COOKIE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
RE_NUMERO = re.compile(r"^[0-9]{1,9}$")
MAX_IMPORT = 500
MAX_FOOTER = 2000
MAX_PREFIX = 40
MAX_SUJET = 200
MAX_MESSAGE = 100_000
MAX_ARCHIVE = 262_144
# Alerte de domaine (#4755) : résolution DNS côté serveur, délai court, cache fichier.
CACHE_MX = os.environ.get("LISTES_CACHE_MX", "/var/cache/secubox/mail/listes-mx.json")
CACHE_MX_TTL = 600
DELAI_DNS = 3.0


class Refus(Exception):
    """Entrée invalide : code 2, rien n'a été touché."""


# ---------------------------------------------------------------- validation
def nom_valide(nom) -> str:
    if not isinstance(nom, str) or not RE_NOM.fullmatch(nom):
        raise Refus("nom de liste invalide (a-z, 0-9, tiret ; 2 à 31 caractères)")
    return nom


def domaine_valide(dom) -> str:
    if not isinstance(dom, str) or not RE_DOMAINE.fullmatch(dom):
        raise Refus("domaine invalide")
    return dom


def adresse_valide(adr) -> str:
    if not isinstance(adr, str) or not RE_ADRESSE.fullmatch(adr) or ".." in adr:
        raise Refus("adresse invalide")
    return adr.lower()


def type_valide(t) -> str:
    if t not in TYPES:
        raise Refus("type invalide (annonces ou discussion)")
    return t


def ligne_simple(v, maxi, quoi) -> str:
    if not isinstance(v, str) or len(v) > maxi or "\n" in v or "\r" in v or "\x00" in v:
        raise Refus(f"{quoi} invalide")
    return v


# ---------------------------------------------------------------- configuration
def config() -> dict:
    conf = {"container": "mail", "lxc_path": "/var/lib/lxc", "data_path": "/data/volumes/mail"}
    try:
        with open(CONFIG_FILE, "rb") as f:
            lu = tomllib.load(f) if tomllib else {}
        for cle in conf:
            v = lu.get(cle, lu.get("mail", {}).get(cle) if isinstance(lu.get("mail"), dict) else None)
            if isinstance(v, str) and v:
                conf[cle] = v
    except (OSError, ValueError):
        pass
    return conf


# ---------------------------------------------------------------- exécution dans le conteneur
def commande_conteneur(conf: dict, argv: list) -> list:
    """argv exécuté dans le conteneur, sans interpréteur intermédiaire."""
    return ["lxc-attach", "-P", conf["lxc_path"], "-n", conf["container"], "--"] + list(argv)


def script_conteneur(conf: dict, script: str, *args) -> list:
    """Script FIXE (`sh -c`), valeurs en paramètres positionnels $1… : jamais interpolées dans le script."""
    shell = "bash" if script in SCRIPTS_BASH else "sh"
    return commande_conteneur(conf, [shell, "-c", script, shell] + [str(a) for a in args])


def executer(cmd: list, entree=None, delai=120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=entree, capture_output=True, timeout=delai,
                          text=not isinstance(entree, bytes))


def dans(conf, script, *args, entree=None, delai=120, verifier=True):
    r = executer(script_conteneur(conf, script, *args), entree=entree, delai=delai)
    if verifier and r.returncode != 0:
        err = r.stderr if isinstance(r.stderr, str) else r.stderr.decode("utf-8", "replace")
        raise RuntimeError((err or "échec dans le conteneur").strip()[-400:])
    return r


def audit(action: str, **champs) -> None:
    ligne = {"ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "module": "mail", "action": action,
             "acteur": os.environ.get("SECUBOX_ACTEUR") or os.environ.get("SUDO_USER") or "root"}
    ligne.update(champs)
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


def rep(nom: str) -> str:
    return f"{SPOOL}/{nom_valide(nom)}"


# ---------------------------------------------------------------- init (idempotent)
# Verrou commun à TOUTE écriture Postfix (init, tables) : deux gestes simultanés ne s'entrelacent jamais.
VERROU = r"""
exec 9>/run/lock/secubox-mlmmj.lock
flock -w 120 9 || { echo "verrou des listes occupé" >&2; exit 1; }
"""

SCRIPT_INIT = r"""
set -eE
export DEBIAN_FRONTEND=noninteractive
command -v mlmmj-receive >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq mlmmj; }
id mlmmj >/dev/null 2>&1 || adduser --system --group --home /var/spool/mlmmj --no-create-home mlmmj >/dev/null
install -d -o mlmmj -g mlmmj -m 0750 /var/spool/mlmmj
install -d -m 0700 /var/spool/mlmmj-supprimees
""" + VERROU + r"""
touch "$2" "$3"
# Copie de sauvegarde avant toute écriture Postfix ; TOUTE commande en échec ensuite (trap ERR) la restaure.
sauve="/etc/postfix/secubox-avant-listes-$(date +%Y%m%d%H%M%S)"
mkdir -p "$sauve"; cp -p /etc/postfix/main.cf /etc/postfix/master.cf "$sauve/"
retour() {
  trap - ERR
  cp -p "$sauve/main.cf" "$sauve/master.cf" /etc/postfix/
  postfix reload >/dev/null 2>&1 || true
  echo "postfix refusé, configuration restaurée ($sauve)" >&2; exit 1
}
trap retour ERR
grep -q '^mlmmj[[:space:]]' /etc/postfix/master.cf || printf '%s\n' "$1" >> /etc/postfix/master.cf
tm=$(postconf -h transport_maps)
case "$tm" in *"$3"*) ;; '') postconf -e "transport_maps = hash:$3" ;; *) postconf -e "transport_maps = $tm, hash:$3" ;; esac
va=$(postconf -h virtual_alias_maps)
case "$va" in *"$2"*) ;; '') postconf -e "virtual_alias_maps = hash:$2" ;; *) postconf -e "virtual_alias_maps = $va, hash:$2" ;; esac
postconf -e mlmmj_destination_recipient_limit=1
postmap "$2"
postmap "$3"
postfix check
if cmp -s "$sauve/main.cf" /etc/postfix/main.cf && cmp -s "$sauve/master.cf" /etc/postfix/master.cf; then
  rm -rf "$sauve"
else
  postfix reload >/dev/null 2>&1
fi
trap - ERR
# Maintenance mlmmj (relances, rebonds, confirmations expirées) : minuterie systemd, le conteneur n'a pas cron.
if [ ! -f /etc/systemd/system/mlmmj-maintd.timer ]; then
  printf '[Unit]\nDescription=Maintenance mlmmj (SecuBox #4719)\n[Service]\nType=oneshot\nUser=mlmmj\nExecStart=/usr/bin/mlmmj-maintd -F -d /var/spool/mlmmj\n' > /etc/systemd/system/mlmmj-maintd.service
  printf '[Unit]\nDescription=Maintenance mlmmj toutes les 2 minutes\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=2min\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/mlmmj-maintd.timer
  systemctl daemon-reload && systemctl enable --now mlmmj-maintd.timer >/dev/null 2>&1 || true
fi
echo ok
"""


def init(conf) -> dict:
    # Jamais de délai court sur apt (installation possiblement longue) : 30 min de garde seulement.
    dans(conf, SCRIPT_INIT, SERVICE_MASTER, TABLE_VIRTUAL, TABLE_TRANSPORT, delai=1800)
    audit("listes_init")
    return {"success": True, "message": "mlmmj installé et branché à Postfix"}


# ---------------------------------------------------------------- tables Postfix
SCRIPT_TABLES = r"""
set -eE
# $1 = ajouter|retirer  $2 = nom  $3 = adresse publique  $4 = table virtual  $5 = table transport
""" + VERROU + r"""
tv="$4"; tt="$5"
sauve=$(mktemp -d /etc/postfix/.secubox-listes.XXXXXX)
cp -p "$tv" "$tt" "$sauve/"
retour() {
  trap - ERR
  # Dans une fonction, $4/$5 seraient SES arguments (vides) : on passe par tv/tt, fixés plus haut.
  cp -p "$sauve/$(basename "$tv")" "$tv"; cp -p "$sauve/$(basename "$tt")" "$tt"
  postmap "$tv" || true; postmap "$tt" || true; postfix reload >/dev/null 2>&1 || true
  rm -rf "$sauve"; rm -f "$tv.tmp" "$tt.tmp"
  echo "postfix refusé, tables restaurées" >&2; exit 1
}
trap retour ERR
interne="$2@localhost.mlmmj"
awk -v a="$3" '$1 != a' "$4" > "$4.tmp"
mv "$4.tmp" "$4"
awk -v a="$interne" '$1 != a' "$5" > "$5.tmp"
mv "$5.tmp" "$5"
if [ "$1" = ajouter ]; then
  printf '%s %s\n' "$3" "$interne" >> "$4"
  printf '%s mlmmj:%s\n' "$interne" "$2" >> "$5"
fi
postmap "$4"
postmap "$5"
postfix check
postfix reload >/dev/null 2>&1
trap - ERR
rm -rf "$sauve"
"""

# Scripts exécutés par bash (trap ERR, absent de dash).
SCRIPTS_BASH = (SCRIPT_INIT, SCRIPT_TABLES)


def tables(conf, action: str, nom: str, adresse: str) -> None:
    dans(conf, SCRIPT_TABLES, action, nom_valide(nom), adresse_valide(adresse), TABLE_VIRTUAL, TABLE_TRANSPORT)


def domaines_servis(conf) -> list:
    r = dans(conf, "postconf -h virtual_mailbox_domains virtual_alias_domains")
    return sorted({d for d in re.split(r"[\s,]+", r.stdout.lower()) if d and RE_DOMAINE.fullmatch(d)})


def adresse_deja_prise(conf, adresse: str) -> bool:
    """Boîte ou alias existant (tables de l'hôte, montées dans le conteneur) : refuser la collision."""
    for fichier in ("vmailbox", "virtual"):
        try:
            with open(os.path.join(conf["data_path"], "config", fichier), encoding="utf-8") as f:
                for ligne in f:
                    champs = ligne.split()
                    if champs and not champs[0].startswith("#") and champs[0].lower() == adresse:
                        return True
        except OSError:
            continue
    return False


# ---------------------------------------------------------------- lecture
SCRIPT_INVENTAIRE = r"""
for d in /var/spool/mlmmj/*/; do
  [ -f "$d/control/listaddress" ] || continue
  n=$(basename "$d")
  adr=$(head -n1 "$d/control/listaddress")
  typ=$(head -n1 "$d/control/x-secubox-type" 2>/dev/null)
  pub=0; [ -e "$d/control/x-secubox-public" ] && pub=1
  modo=0; [ -e "$d/control/moderated" ] && modo=1
  ab=$(/usr/bin/mlmmj-list -L "$d" -c 2>/dev/null || echo 0)
  att=$(find "$d/moderation" -maxdepth 1 -type f ! -name '*.*' 2>/dev/null | wc -li)
  conf=$(find "$d/subconf" -maxdepth 1 -type f 2>/dev/null | wc -li)
  der=$(find "$d/archive" -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -n1)
  printf 'L\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$adr" "$typ" "$pub" "$modo" "$ab" "$att" "$conf" "${der%.*}"
  find "$d/archive" -maxdepth 1 -type f -mtime -14 -printf 'H\t%f\t%TY-%Tm-%Td\n' 2>/dev/null | sed "s/^H\t[^\t]*/H\t$n/"
done
command -v mlmmj-receive >/dev/null 2>&1 && echo 'I	1' || echo 'I	0'
"""


def entier(v) -> int:
    try:
        return int(str(v).strip() or 0)
    except ValueError:
        return 0


def analyser_inventaire(sortie: str) -> dict:
    listes, hist, installe = {}, {}, False
    for ligne in sortie.splitlines():
        c = ligne.split("\t")
        if c[0] == "I" and len(c) > 1:
            installe = c[1] == "1"
        elif c[0] == "L" and len(c) >= 10 and RE_NOM.fullmatch(c[1]):
            listes[c[1]] = {"nom": c[1], "adresse": c[2], "type": c[3] if c[3] in TYPES else "discussion",
                            "public": c[4] == "1", "moderee": c[5] == "1", "abonnes": entier(c[6]),
                            "en_attente": entier(c[7]), "confirmations": entier(c[8]),
                            "dernier_envoi": entier(c[9]) or None}
        elif c[0] == "H" and len(c) >= 3:
            hist.setdefault(c[1], {}).setdefault(c[2], 0)
            hist[c[1]][c[2]] += 1
    aujourdhui = datetime.date.today()
    jours = [(aujourdhui - datetime.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    for nom, li in listes.items():
        li["envois_14j"] = [hist.get(nom, {}).get(j, 0) for j in jours]
    return {"installe": installe, "listes": sorted(listes.values(), key=lambda x: x["nom"]), "jours": jours}


def inventaire(conf) -> dict:
    r = dans(conf, SCRIPT_INVENTAIRE, delai=60)
    return analyser_inventaire(r.stdout)


def une_liste(conf, nom) -> dict:
    for li in inventaire(conf)["listes"]:
        if li["nom"] == nom:
            return li
    raise Refus("liste inconnue")


SCRIPT_CONFIRMATIONS = r"""
cd "$1/subconf" 2>/dev/null || exit 0
for f in *; do
  [ -f "$f" ] || continue
  printf '%s\t%s\t%s\n' "$f" "$(stat -c %Y "$f")" "$(head -n1 "$f" | tr -d '\t\r')"
done
"""


def analyser_confirmations(sortie: str, maintenant=None) -> list:
    """Lignes « cookie TAB mtime TAB adresse » du spool subconf de mlmmj → demandes en attente, plus récentes d'abord."""
    m = int(time.time() if maintenant is None else maintenant)
    items = []
    for ligne in (sortie or "").splitlines():
        c = ligne.split("\t")
        if len(c) < 3 or not RE_COOKIE_FICHIER.fullmatch(c[0]):
            continue
        adr = c[2].strip().lower()
        if not RE_ADRESSE.fullmatch(adr):
            continue
        depuis = entier(c[1])
        items.append({"adresse": adr, "depuis": depuis or None, "age_s": max(0, m - depuis) if depuis else None})
    items.sort(key=lambda x: x["depuis"] or 0, reverse=True)
    return items


# Fichier subconf : <cookie>-<adresse où @ devient => (ex. 3edb3cfa683609b7-alice=exemple.fr).
RE_COOKIE_FICHIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._=+%-]{0,200}$")


def confirmations(conf, nom) -> dict:
    r = dans(conf, SCRIPT_CONFIRMATIONS, rep(nom), delai=60)
    items = analyser_confirmations(r.stdout)
    return {"nom": nom, "confirmations": items, "total": len(items)}


# ---------------------------------------------------------------- alerte de domaine (#4755)
def _resoudre(nom: str, rdtype: str) -> list:
    """Réponses DNS (texte) ; [] si absent. dnspython si présent, sinon dig ; délai court. None = résolution impossible.

    Le nom est revalidé ici (commence par [a-z0-9]) : jamais pris pour une option de dig.
    """
    if not isinstance(nom, str) or not RE_DOMAINE.fullmatch(nom) or rdtype not in ("MX", "A", "AAAA"):
        return None
    try:
        import dns.resolver  # type: ignore
        res = dns.resolver.Resolver()
        res.lifetime = res.timeout = DELAI_DNS
        try:
            return [r.to_text() for r in res.resolve(nom, rdtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception:  # délai dépassé, serveur muet
            return None
    except ImportError:
        pass
    try:
        r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "-t", rdtype, nom],
                           capture_output=True, text=True, timeout=DELAI_DNS + 2)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return [x.strip() for x in r.stdout.splitlines() if x.strip() and not x.startswith(";")]


def cibles_mx(domaine: str):
    """Noms des serveurs MX du domaine (sans le point final). None = résolution impossible."""
    rep_ = _resoudre(domaine, "MX")
    if rep_ is None:
        return None
    cibles = []
    for r in rep_:
        champs = r.split()
        if len(champs) == 2:
            cible = champs[1].rstrip(".").lower()
            if cible and RE_DOMAINE.fullmatch(cible):
                cibles.append(cible)
    return sorted(set(cibles))


def adresses_de(hote: str) -> set:
    """Adresses A et AAAA du serveur, par _resoudre (délai DELAI_DNS) ; les noms (CNAME de dig) sont écartés."""
    ips = set()
    for rdtype in ("A", "AAAA"):
        for v in _resoudre(hote, rdtype) or []:
            try:
                ips.add(str(ipaddress.ip_address(v.strip())))
            except ValueError:
                continue
    return ips


def evaluer_domaine(domaine: str, servis: list, mx_par_domaine: dict, ip_par_hote: dict) -> dict:
    """Verdict PUR (testable) : servi par Postfix, MX présent, MX vers la box.

    « Vers la box » : une adresse d'un MX du domaine est aussi celle d'un MX d'un AUTRE domaine servi (domaine qui reçoit
    déjà ici). Sans référence, la présence d'un MX suffit et le verdict le dit (« non_verifie »).
    """
    servi = domaine in servis
    mx = mx_par_domaine.get(domaine)
    references = set()
    for d in servis:
        if d != domaine:
            for h in mx_par_domaine.get(d) or []:
                references |= ip_par_hote.get(h, set())
    ips = set()
    for h in mx or []:
        ips |= ip_par_hote.get(h, set())
    if not servi:
        etat = "non_servi"
    elif mx is None:
        etat = "inconnu"
    elif not mx:
        etat = "sans_mx"
    elif not references:
        etat = "non_verifie"
    elif ips & references:
        etat = "ok"
    else:
        etat = "mx_ailleurs"
    # Domaines à proposer : servis ici ET dotés d'un MX (les confirmations peuvent y revenir).
    recus = [d for d in servis if d != domaine and mx_par_domaine.get(d)]
    return {"domaine": domaine, "etat": etat, "alerte": etat in ("non_servi", "sans_mx", "mx_ailleurs"),
            "mx": mx or [], "domaines_servis": servis, "domaines_recus": sorted(recus)}


def _cache_lire() -> dict:
    try:
        with open(CACHE_MX, encoding="utf-8") as f:
            v = json.load(f)
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _cache_ecrire(v: dict) -> None:
    """Écriture sûre (mailctl = root) : répertoire 0750 qui n'est pas un lien, fichier temporaire au nom aléatoire
    ouvert O_CREAT|O_EXCL|O_NOFOLLOW en 0640, fsync, os.replace. Échec non bloquant mais journalisé (stderr)."""
    rep_ = os.path.dirname(CACHE_MX)
    tmp = None
    try:
        if not os.path.lexists(rep_):
            os.makedirs(rep_, mode=0o750, exist_ok=True)
            os.chmod(rep_, 0o750)
        if os.path.islink(rep_) or not os.path.isdir(rep_):
            raise OSError(f"répertoire du cache refusé (lien ou non-répertoire) : {rep_}")
        tmp = os.path.join(rep_, f".{os.path.basename(CACHE_MX)}.{secrets.token_hex(8)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(v, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)   # umask ne doit pas changer le mode
        os.replace(tmp, CACHE_MX)
        tmp = None
    except OSError as e:
        print(f"listes : cache MX non écrit ({e})", file=sys.stderr)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def releve_dns(domaines: list, maintenant=None) -> tuple:
    """MX et adresses des domaines servis, en cache CACHE_MX_TTL secondes (un passage n'interroge le DNS qu'au besoin)."""
    m = time.time() if maintenant is None else maintenant
    cache = _cache_lire()
    if cache.get("t", 0) + CACHE_MX_TTL > m and set(domaines) <= set(cache.get("mx", {})):
        return cache["mx"], {h: set(v) for h, v in cache.get("ip", {}).items()}
    mx = {d: cibles_mx(d) for d in domaines}
    ip = {h: adresses_de(h) for cibles in mx.values() for h in (cibles or [])}
    if all(v is not None for v in mx.values()):   # résolution complète seulement : un échec n'est pas mis en cache
        _cache_ecrire({"t": m, "mx": mx, "ip": {h: sorted(v) for h, v in ip.items()}})
    return mx, ip


def verifier_domaine(conf, domaine, servis=None) -> dict:
    domaine = domaine_valide(domaine.lower() if isinstance(domaine, str) else domaine)
    servis = servis if servis is not None else domaines_servis(conf)
    mx, ip = releve_dns(sorted(set(servis) | {domaine}))
    return evaluer_domaine(domaine, servis, mx, ip)


def lire_controle(conf, nom, fichier) -> str:
    r = dans(conf, 'cat "$1/control/$2" 2>/dev/null || true', rep(nom), fichier)
    return r.stdout


def ecrire_controle(conf, nom, fichier, contenu) -> None:
    if contenu is None:
        dans(conf, 'rm -f "$1/control/$2"', rep(nom), fichier)
    else:
        dans(conf, 'umask 022; cat > "$1/control/$2" && chown mlmmj:mlmmj "$1/control/$2"',
             rep(nom), fichier, entree=contenu)


def details(conf, nom) -> dict:
    li = une_liste(conf, nom_valide(nom))
    li["moderateurs"] = [a for a in lire_controle(conf, nom, "moderators").split() if RE_ADRESSE.fullmatch(a)]
    li["proprietaires"] = [a for a in lire_controle(conf, nom, "owner").split() if RE_ADRESSE.fullmatch(a)]
    li["prefixe"] = lire_controle(conf, nom, "prefix").strip()
    li["pied"] = lire_controle(conf, nom, "footer")
    adr = li["adresse"]
    if "@" in adr:
        local, dom = adr.split("@", 1)
        li["mailto_abonnement"] = f"mailto:{local}+subscribe@{dom}"
        li["mailto_desabonnement"] = f"mailto:{local}+unsubscribe@{dom}"
        try:
            li["alerte_domaine"] = verifier_domaine(conf, dom)
        except (Refus, RuntimeError, OSError, subprocess.SubprocessError):
            li["alerte_domaine"] = None
    return li


def abonnes(conf, nom) -> dict:
    r = dans(conf, '/usr/bin/mlmmj-list -L "$1"', rep(nom))
    adresses = sorted({a.strip().lower() for a in r.stdout.splitlines() if RE_ADRESSE.fullmatch(a.strip())})
    return {"nom": nom, "abonnes": adresses, "total": len(adresses)}


def entetes_courts(brut: bytes) -> dict:
    msg = email.message_from_bytes(brut, policy=email.policy.default)

    def h(n):
        try:
            return str(msg.get(n, "") or "")[:300]
        except Exception:  # en-tête malformé : jamais une page vide pour lui
            return ""
    return {"de": h("From"), "sujet": h("Subject"), "date": h("Date")}


SCRIPT_FILE = r"""
cd "$1/moderation" 2>/dev/null || exit 0
for f in *; do
  case "$f" in *.*|'*') continue ;; esac
  [ -f "$f" ] || continue
  printf '\001%s\t%s\n' "$f" "$(stat -c %Y "$f")"
  head -c 16384 "$f" | tr -d '\001' | sed -n '1,/^\r\{0,1\}$/p'
done
"""


def decouper_blocs(sortie: bytes):
    for bloc in sortie.split(b"\x01")[1:]:
        tete, _, corps = bloc.partition(b"\n")
        champs = tete.decode("utf-8", "replace").split("\t")
        yield champs, corps


def file_moderation(conf, nom) -> dict:
    r = executer(script_conteneur(conf, SCRIPT_FILE, rep(nom)), entree=b"")
    items = []
    for champs, corps in decouper_blocs(r.stdout or b""):
        if len(champs) >= 2 and RE_COOKIE.fullmatch(champs[0]):
            items.append(dict(entetes_courts(corps), id=champs[0], recu=entier(champs[1])))
    items.sort(key=lambda x: x["recu"], reverse=True)
    return {"nom": nom, "file": items, "total": len(items)}


SCRIPT_ARCHIVES = r"""
cd "$1/archive" 2>/dev/null || exit 0
for f in $(ls | grep -E '^[0-9]+$' | sort -rn | head -n "$2"); do
  printf '\001%s\t%s\n' "$f" "$(stat -c %Y "$f")"
  head -c 16384 "$f" | tr -d '\001' | sed -n '1,/^\r\{0,1\}$/p'
done
"""


def archives(conf, nom, limite=50) -> dict:
    limite = max(1, min(int(limite), 200))
    r = executer(script_conteneur(conf, SCRIPT_ARCHIVES, rep(nom), limite), entree=b"")
    items = []
    for champs, corps in decouper_blocs(r.stdout or b""):
        if len(champs) >= 2 and RE_NUMERO.fullmatch(champs[0]):
            items.append(dict(entetes_courts(corps), numero=int(champs[0]), recu=entier(champs[1])))
    return {"nom": nom, "archives": items, "total": len(items)}


def texte_du_message(brut: bytes) -> str:
    msg = email.message_from_bytes(brut, policy=email.policy.default)
    partie = msg.get_body(preferencelist=("plain",)) if msg.is_multipart() else msg
    if partie is None:
        return ""
    try:
        return str(partie.get_content())[:MAX_ARCHIVE]
    except Exception:
        charge = partie.get_payload(decode=True) or b""
        return charge.decode("utf-8", "replace")[:MAX_ARCHIVE]


def lire_archive(conf, nom, numero) -> dict:
    if not RE_NUMERO.fullmatch(str(numero)):
        raise Refus("numéro d'archive invalide")
    r = executer(script_conteneur(conf, 'head -c "$3" "$1/archive/$2"', rep(nom), str(numero), MAX_ARCHIVE),
                 entree=b"")
    if r.returncode != 0 or not r.stdout:
        raise Refus("archive introuvable")
    return dict(entetes_courts(r.stdout), numero=int(numero), texte=texte_du_message(r.stdout))


# ---------------------------------------------------------------- gestes
SCRIPT_CREER = r"""
set -e
# $1 rép  $2 nom  $3 domaine  $4 propriétaire
[ ! -e "$1" ] || { echo "la liste existe déjà" >&2; exit 3; }
langue=en; [ -d /usr/share/mlmmj/text.skel/fr ] && langue=fr
# mlmmj-make-ml 1.3.0 n'a pas d'options -d/-o/-l : il pose ses questions (domaine, propriétaire, langue) sur stdin.
printf '%s\n%s\n%s\n' "$3" "$4" "$langue" | mlmmj-make-ml -L "$2" -s /var/spool/mlmmj >/dev/null
[ -f "$1/control/listaddress" ] || { echo "mlmmj-make-ml n'a pas créé la liste" >&2; exit 1; }
printf '%s\n' "$4" > "$1/control/owner"
printf '%s\n' "$4" > "$1/control/moderators"
: > "$1/control/addtohdr"
chown -R mlmmj:mlmmj "$1"
"""


def reglages_type(conf, nom, type_liste, moderee: bool) -> None:
    ecrire_controle(conf, nom, "x-secubox-type", type_liste + "\n")
    if type_liste == "annonces":
        ecrire_controle(conf, nom, "modonlypost", "")
        ecrire_controle(conf, nom, "subonlypost", None)
        ecrire_controle(conf, nom, "modnonsubposts", None)
        # Modérée d'office : un envoi par e-mail, même avec un From de modérateur falsifié, attend en file.
        # L'annonce de la page d'admin ne passe pas par là (envoi direct, voir annonce()).
        ecrire_controle(conf, nom, "moderated", "")
    else:
        ecrire_controle(conf, nom, "modonlypost", None)
        ecrire_controle(conf, nom, "subonlypost", "")
        ecrire_controle(conf, nom, "modnonsubposts", "")
        ecrire_controle(conf, nom, "moderated", "" if moderee else None)


def creer(conf, nom, domaine, type_liste, proprietaire, public=False, moderee=False) -> dict:
    nom, domaine = nom_valide(nom), domaine_valide(domaine.lower() if isinstance(domaine, str) else domaine)
    type_liste, proprietaire = type_valide(type_liste), adresse_valide(proprietaire)
    if domaine not in domaines_servis(conf):
        raise Refus("domaine non servi par Postfix")
    adresse = f"{nom}@{domaine}"
    if adresse_deja_prise(conf, adresse):
        raise Refus("adresse déjà prise par une boîte ou un alias")
    r = dans(conf, SCRIPT_CREER, rep(nom), nom, domaine, proprietaire, verifier=False)
    if r.returncode == 3:
        raise Refus("la liste existe déjà")
    if r.returncode != 0:
        raise RuntimeError((r.stderr or "création refusée").strip()[-400:])
    try:
        reglages_type(conf, nom, type_liste, bool(moderee))
        ecrire_controle(conf, nom, "prefix", f"[{nom}]\n")
        if public:
            ecrire_controle(conf, nom, "x-secubox-public", "")
        tables(conf, "ajouter", nom, adresse)
    except Exception:
        # Pas de liste à moitié créée : le répertoire part à la corbeille.
        dans(conf, 'mv "$1" "$2/$3-$(date +%s)"', rep(nom), CORBEILLE, nom, verifier=False)
        raise
    audit("liste_creee", liste=adresse, type=type_liste, proprietaire=proprietaire)
    try:   # n'empêche pas la création : le MX peut venir plus tard, mais on prévient
        alerte = verifier_domaine(conf, domaine)
    except (Refus, RuntimeError, OSError, subprocess.SubprocessError):
        alerte = None
    return {"success": True, "adresse": adresse, "alerte_domaine": alerte}


def supprimer(conf, nom) -> dict:
    li = une_liste(conf, nom_valide(nom))
    tables(conf, "retirer", nom, li["adresse"])
    dans(conf, 'mv "$1" "$2/$3-$(date +%s)"', rep(nom), CORBEILLE, nom)
    audit("liste_supprimee", liste=li["adresse"])
    return {"success": True, "message": "liste supprimée (spool conservé dans " + CORBEILLE + ")"}


SCRIPT_ABONNER = r"""
# $1 rép de la liste  $2 = 1 : courriel de bienvenue
opt=; [ "$2" = 1 ] && opt=-c
while IFS= read -r a; do
  [ -n "$a" ] || continue
  if /usr/bin/mlmmj-sub -L "$1" -a "$a" -f -q -s $opt 2>/dev/null; then echo "OK $a"; else echo "KO $a"; fi
done
"""


def ajouter_abonnes(conf, nom, adresses, bienvenue=False) -> dict:
    une_liste(conf, nom_valide(nom))
    if not isinstance(adresses, list) or not adresses or len(adresses) > MAX_IMPORT:
        raise Refus(f"de 1 à {MAX_IMPORT} adresses")
    propres = sorted({adresse_valide(a.strip()) for a in adresses if isinstance(a, str)})
    # Un seul lxc-attach pour tout le lot : les adresses (déjà validées) arrivent sur l'entrée standard.
    r = dans(conf, SCRIPT_ABONNER, rep(nom), "1" if bienvenue else "0", entree="\n".join(propres) + "\n",
             delai=600, verifier=False)
    faits, echecs = [], []
    for ligne in (r.stdout or "").splitlines():
        etat, _, a = ligne.partition(" ")
        if a in propres:
            (faits if etat == "OK" else echecs).append(a)
    echecs += [a for a in propres if a not in faits and a not in echecs]   # sans réponse = échec
    for a in faits:
        audit("liste_abonne_ajoute", liste=nom, adresse=a)
    for a in echecs:
        audit("liste_abonne_echec", liste=nom, adresse=a)
    return {"success": not echecs, "ajoutes": len(faits), "echecs": echecs}


def retirer_abonne(conf, nom, adresse) -> dict:
    une_liste(conf, nom_valide(nom))
    a = adresse_valide(adresse)
    r = executer(commande_conteneur(conf, ["/usr/bin/mlmmj-unsub", "-L", rep(nom), "-a", a, "-q", "-s"]))
    if r.returncode != 0:
        raise RuntimeError("désabonnement refusé")
    audit("liste_abonne_retire", liste=nom, adresse=a)
    return {"success": True}


def definir_moderateurs(conf, nom, adresses) -> dict:
    une_liste(conf, nom_valide(nom))
    if not isinstance(adresses, list) or not adresses or len(adresses) > 50:
        raise Refus("de 1 à 50 modérateurs")
    propres = sorted({adresse_valide(a.strip()) for a in adresses if isinstance(a, str)})
    ecrire_controle(conf, nom, "moderators", "\n".join(propres) + "\n")
    audit("liste_moderateurs", liste=nom, nombre=len(propres))
    return {"success": True, "moderateurs": propres}


def moderer(conf, nom, cookie, decision) -> dict:
    li = details(conf, nom_valide(nom))
    if not isinstance(cookie, str) or not RE_COOKIE.fullmatch(cookie):
        raise Refus("identifiant de message invalide")
    if decision not in ("accepter", "rejeter"):
        raise Refus("décision invalide")
    present = dans(conf, '[ -f "$1/moderation/$2" ]', rep(nom), cookie, verifier=False)
    if present.returncode != 0:
        raise Refus("message absent de la file")
    if decision == "rejeter":
        dans(conf, 'rm -f "$1/moderation/$2" "$1/moderation/$2".*', rep(nom), cookie)
    else:
        # Chemin NATIF de mlmmj : la réponse d'un modérateur à <liste>+moderate-<id>@.
        if not li["moderateurs"]:
            raise Refus("aucun modérateur")
        local, dom = li["adresse"].split("@", 1)
        msg = EmailMessage()
        msg["From"] = li["moderateurs"][0]
        msg["To"] = f"{local}+moderate-{cookie}@{dom}"
        msg["Subject"] = "moderate"
        msg.set_content("ok\n")
        envoyer(conf, msg, li["moderateurs"][0], [msg["To"]])
    audit("liste_moderation", liste=nom, message=cookie, decision=decision)
    return {"success": True}


def envoyer(conf, msg: EmailMessage, expediteur: str, destinataires: list) -> None:
    argv = ["/usr/sbin/sendmail", "-i", "-f", adresse_valide(expediteur), "--"] + \
           [adresse_valide(d) for d in destinataires]
    r = executer(commande_conteneur(conf, argv), entree=msg.as_bytes(policy=email.policy.SMTP))
    if r.returncode != 0:
        raise RuntimeError("sendmail a refusé le message")


def annonce(conf, nom, sujet, message, test_a=None) -> dict:
    li = details(conf, nom_valide(nom))
    sujet = ligne_simple(sujet, MAX_SUJET, "objet").strip()
    if not sujet or not isinstance(message, str) or not message.strip() or len(message) > MAX_MESSAGE:
        raise Refus("objet et message requis")
    expediteur = (li["proprietaires"] or li["moderateurs"] or [None])[0]
    if not expediteur or expediteur not in li["moderateurs"]:
        raise Refus("le propriétaire doit être modérateur pour publier")
    msg = EmailMessage()
    msg["From"] = expediteur
    msg["To"] = li["adresse"]
    msg["Subject"] = ("[TEST] " + sujet) if test_a else sujet
    msg.set_content(message)
    if test_a:
        dest = adresse_valide(test_a)
        envoyer(conf, msg, expediteur, [dest])
        audit("liste_annonce_test", liste=li["adresse"], a=dest)
        return {"success": True, "message": "test envoyé à " + dest}
    # Envoi DIRECT dans le conteneur (mlmmj-send) : l'administrateur authentifié ne passe pas par la file de
    # modération, qui garde les envois par e-mail. mlmmj-process n'intervient pas : préfixe et pied posés ici.
    del msg["Subject"]
    msg["Subject"] = (li["prefixe"] + " " + sujet) if li.get("prefixe") else sujet
    if (li.get("pied") or "").strip():
        msg.set_content(message.rstrip("\n") + "\n\n-- \n" + li["pied"].strip() + "\n")
    # Fichier local lu par /usr/bin/mlmmj-send : fins de ligne LF, pas CRLF.
    dans(conf, SCRIPT_ENVOI_DIRECT, rep(nom), entree=msg.as_bytes(policy=email.policy.SMTP.clone(linesep="\n")),
         delai=600)
    audit("liste_annonce", liste=li["adresse"], abonnes=li["abonnes"])
    return {"success": True, "message": "annonce envoyée aux abonnés"}


SCRIPT_ENVOI_DIRECT = r"""
set -e
f="$1/queue/secubox-annonce-$(date +%s)-$$"
umask 027
cat > "$f"
chown mlmmj:mlmmj "$f"
runuser -u mlmmj -- /usr/bin/mlmmj-send -L "$1" -m "$f"
"""


def reglages(conf, nom, valeurs: dict) -> dict:
    li = une_liste(conf, nom_valide(nom))
    changes = []
    if "type" in valeurs and valeurs["type"] != li["type"]:
        t = type_valide(valeurs["type"])
        reglages_type(conf, nom, t, bool(valeurs.get("moderee", li["moderee"])))
        li["type"] = t
        changes.append("type")
    if "prefixe" in valeurs:
        p = ligne_simple(valeurs["prefixe"], MAX_PREFIX, "préfixe").strip()
        ecrire_controle(conf, nom, "prefix", (p + "\n") if p else None)
        changes.append("prefixe")
    if "pied" in valeurs:
        p = valeurs["pied"]
        if not isinstance(p, str) or len(p) > MAX_FOOTER or "\x00" in p:
            raise Refus("pied de message invalide")
        ecrire_controle(conf, nom, "footer", (p.rstrip() + "\n") if p.strip() else None)
        changes.append("pied")
    if "moderee" in valeurs:
        if li["type"] == "discussion":
            ecrire_controle(conf, nom, "moderated", "" if valeurs["moderee"] else None)
        changes.append("moderee")
    if "public" in valeurs:
        ecrire_controle(conf, nom, "x-secubox-public", "" if valeurs["public"] else None)
        changes.append("public")
    audit("liste_reglages", liste=nom, champs=",".join(changes))
    return {"success": True, "modifies": changes}


def demande_publique(conf, nom, adresse, sens) -> dict:
    """Double confirmation par mlmmj (-C) : seule la personne qui lit la boîte valide. Réponse muette."""
    li = une_liste(conf, nom_valide(nom))
    if not li["public"]:
        raise Refus("liste non publique")
    a = adresse_valide(adresse)
    outil = {"abonnement": "/usr/bin/mlmmj-sub", "desabonnement": "/usr/bin/mlmmj-unsub"}.get(sens)
    if not outil:
        raise Refus("sens invalide")
    executer(commande_conteneur(conf, [outil, "-L", rep(nom), "-a", a, "-C"]))
    audit("liste_demande_publique", liste=nom, sens=sens)  # pas l'adresse : la page publique n'en garde aucune trace
    return {"success": True}


def publiques(conf) -> dict:
    return {"listes": [{"nom": li["nom"], "adresse": li["adresse"], "type": li["type"]}
                       for li in inventaire(conf)["listes"] if li["public"]]}


# ---------------------------------------------------------------- CLI
def corps_json() -> dict:
    brut = sys.stdin.read(MAX_MESSAGE * 2) if not sys.stdin.isatty() else ""
    try:
        v = json.loads(brut) if brut.strip() else {}
    except ValueError:
        raise Refus("JSON invalide sur l'entrée standard")
    if not isinstance(v, dict):
        raise Refus("objet JSON attendu")
    return v


USAGE = """listes init | list | publiques | domaines | domain-check <domaine> | confirmations <nom> | show <nom> | create <nom> <domaine> <annonces|discussion> <propriétaire>
       delete <nom> | subscribers <nom> list|add|remove [adresse…] | moderators <nom> <adresse…>
       moderation <nom> list|accept|reject [id] | archives <nom> list|read [numéro]
       send <nom>  (JSON stdin : sujet, message, test_a?) | set <nom> (JSON stdin : type, prefixe, pied, moderee, public)
       public-request <nom> <adresse> abonnement|desabonnement"""


def principal(argv: list, conf=None) -> tuple:
    conf = conf or config()
    if not argv:
        raise Refus(USAGE)
    cmd, a = argv[0], argv[1:]
    if cmd == "init":
        return init(conf)
    if cmd == "list":
        return inventaire(conf)
    if cmd == "publiques":
        return publiques(conf)
    if cmd == "domaines":
        return {"domaines": domaines_servis(conf)}
    if cmd == "domain-check" and len(a) == 1:
        return verifier_domaine(conf, a[0])
    if cmd == "confirmations" and len(a) == 1:
        return confirmations(conf, nom_valide(a[0]))
    if cmd == "show" and len(a) == 1:
        return details(conf, a[0])
    if cmd == "create" and len(a) >= 4:
        opts = set(a[4:])
        return creer(conf, a[0], a[1], a[2], a[3], public="--public" in opts, moderee="--moderee" in opts)
    if cmd == "delete" and len(a) == 1:
        return supprimer(conf, a[0])
    if cmd == "subscribers" and len(a) >= 2:
        if a[1] == "list":
            return abonnes(conf, nom_valide(a[0]))
        if a[1] == "add" and len(a) >= 3:
            adresses = a[2:] if a[2] != "-" else corps_json().get("adresses", [])
            return ajouter_abonnes(conf, a[0], adresses, bienvenue=os.environ.get("LISTES_BIENVENUE") == "1")
        if a[1] == "remove" and len(a) == 3:
            return retirer_abonne(conf, a[0], a[2])
    if cmd == "moderators" and len(a) >= 2:
        return definir_moderateurs(conf, a[0], a[1:])
    if cmd == "moderation" and len(a) >= 2:
        if a[1] == "list":
            return file_moderation(conf, nom_valide(a[0]))
        if a[1] in ("accept", "reject") and len(a) == 3:
            return moderer(conf, a[0], a[2], "accepter" if a[1] == "accept" else "rejeter")
    if cmd == "archives" and len(a) >= 2:
        if a[1] == "list":
            return archives(conf, nom_valide(a[0]), a[2] if len(a) > 2 and a[2].isdigit() else 50)
        if a[1] == "read" and len(a) == 3:
            return lire_archive(conf, a[0], a[2])
    if cmd == "send" and len(a) == 1:
        c = corps_json()
        return annonce(conf, a[0], c.get("sujet"), c.get("message"), c.get("test_a"))
    if cmd == "set" and len(a) == 1:
        return reglages(conf, a[0], corps_json())
    if cmd == "public-request" and len(a) == 3:
        return demande_publique(conf, a[0], a[1], a[2])
    raise Refus(USAGE)


def main() -> int:
    try:
        print(json.dumps(principal(sys.argv[1:]), ensure_ascii=False))
        return 0
    except Refus as e:
        print(json.dumps({"success": False, "error": str(e)}, ensure_ascii=False))
        return 2
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        print(json.dumps({"success": False, "error": str(e)[-400:]}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
