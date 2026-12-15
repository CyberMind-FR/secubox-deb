# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Messagerie arc-en-ciel, lot 2 : Sieve à deux niveaux et apprentissage par les gestes (#4722).

Appelé par `mailctl arc ...` (root, sur l'hôte). Trois étages, dans l'ordre où Dovecot les exécute :

1. script GLOBAL (`sieve_before = /var/vmail/sieve/default.sieve`), écrit depuis mail.toml [couleurs.politique] :
   violet -> « Quarantaine » puis `stop` (jamais en INBOX, jamais supprimé, aucun script ne passe après) ;
   rouge -> Junk par défaut ; orange -> rien par défaut. Ni `discard` ni `reject`, nulle part.
2. règles de la BOÎTE (`sieve_before2 = file:%h/sbx-regles.sieve`) : quatre règles toutes faites, cochées par
   l'utilisateur, jamais de Sieve libre. Fichier à part : le script personnel actif (webmail, ManageSieve) n'est
   ni lu, ni réécrit, ni désactivé ; il s'exécute après.
3. script personnel de l'utilisateur, inchangé.

Apprentissage (imapsieve) : déplacer un message VERS Junk -> rspamc learn_spam + affinité retirée ; le sortir de Junk
-> learn_ham + affinité posée. Empreintes BLAKE2 à clé comme la règle rspamd, compteurs par tranche de score pour le
calibrage (calibrage.py). Aucune adresse en clair hors de la boîte elle-même.

Sous-commandes :
  politique [--json]             politique effective (mail.toml), validée
  politique-ecrire               JSON sur stdin -> mail.toml [couleurs.politique] (double tampon), puis deploy
  deploy                         script global + imapsieve + drop-in Dovecot (sauvegarde, sievec, doveconf, rollback)
  regles BOITE                   règles de la boîte (JSON)
  regles-ecrire BOITE            JSON sur stdin -> base + script de la boîte (sievec avant bascule, rollback)
  apercu                         vue administrateur : boîtes et règles actives, alertes du jour
  alertes                        relève les messages marqués $SbxPaiement (minuterie), file locale plafonnée
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

CONFIG = os.environ.get("CONFIG_FILE", "/etc/secubox/mail.toml")
ETAT_DIR = os.environ.get("SECUBOX_MAIL_ETAT", "/var/lib/secubox/mail")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
TEMPLATES = os.environ.get("TEMPLATES_DIR", "/usr/lib/secubox/mail/templates")

COULEURS = ("vert", "bleu", "jaune", "orange", "rouge", "violet")

# Dossiers (noms IMAP). Junk : le dossier déjà utilisé par default.sieve et par le webmail.
QUARANTAINE = "Quarantaine"
JUNK = "Junk"
A_VERIFIER = "À vérifier"
FACTURES = "Factures"

# Actions permises par couleur. Violet : quarantaine seulement, jamais assouplie. Aucune action « supprimer » ni
# « refuser » n'existe : un message ne disparaît jamais par le Sieve.
ACTIONS = {
    "violet": ("quarantaine",),
    "rouge": ("indesirables", "quarantaine", "aucun"),
    "orange": ("aucun", "a_verifier", "indesirables"),
}
POLITIQUE_DEFAUT = {"violet": "quarantaine", "rouge": "indesirables", "orange": "aucun"}
DOSSIER_ACTION = {"quarantaine": QUARANTAINE, "indesirables": JUNK, "a_verifier": A_VERIFIER}

# Règles toutes faites de la boîte.
REGLES = ("a_verifier", "factures", "alerte_paiement", "renvoi_vert")
REGLES_DEFAUT = {"a_verifier": False, "factures": False, "alerte_paiement": False, "renvoi_vert": False,
                 "renvoi_adresse": ""}
MOTS_FACTURE = ("facture", "invoice")
MOTS_PAIEMENT = ("paiement", "virement", "iban", "rib", "payment", "wire transfer")
DRAPEAU_ALERTE = "$SbxPaiement"
ALERTES_MAX_JOUR = 3          # plafond par boîte et par jour, en dur (valeur TOML bornée à 1..10)

RE_BOITE = re.compile(r"^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")

ENTETE = "# Généré par SecuBox (mailctl arc, #4722) — NE PAS ÉDITER : réécrit à chaque changement.\n"


# ─── Validation ───────────────────────────────────────────────────────────────
def boite_valide(boite) -> str:
    """Adresse d'une boîte, en minuscules ; refuse tout ce qui pourrait sortir de /var/vmail/<d>/<n>."""
    if not isinstance(boite, str):
        raise ValueError("adresse attendue")
    b = boite.strip().lower()
    if len(b) > 254 or ".." in b or not RE_BOITE.fullmatch(b):
        raise ValueError("adresse invalide")
    return b


def valider_politique(brut) -> dict:
    p = dict(POLITIQUE_DEFAUT)
    if brut is None:
        return p
    if not isinstance(brut, dict):
        raise ValueError("politique : table attendue")
    for k, v in brut.items():
        if k not in ACTIONS:
            raise ValueError(f"politique : couleur {k!r} non réglable")
        if v not in ACTIONS[k]:
            raise ValueError(f"politique : {k} = {v!r} refusé (permis : {', '.join(ACTIONS[k])})")
        p[k] = v
    return p


def valider_regles(brut, boite: str) -> dict:
    if not isinstance(brut, dict):
        raise ValueError("règles : objet attendu")
    r = dict(REGLES_DEFAUT)
    for k, v in brut.items():
        if k in REGLES:
            if not isinstance(v, bool):
                raise ValueError(f"{k} : booléen attendu")
            r[k] = v
        elif k == "renvoi_adresse":
            if v in (None, ""):
                r[k] = ""
            elif isinstance(v, list):
                raise ValueError("une seule adresse de renvoi")
            else:
                r[k] = adresse_renvoi(v, boite)
        else:
            raise ValueError(f"règle inconnue : {k}")
    if r["renvoi_vert"] and not r["renvoi_adresse"]:
        raise ValueError("renvoi : adresse attendue")
    return r


def adresse_renvoi(v, boite: str) -> str:
    """Une seule adresse, syntaxe stricte (aucun guillemet, espace, virgule ni saut de ligne), jamais la boîte même."""
    if not isinstance(v, str):
        raise ValueError("renvoi : adresse attendue")
    a = v.strip().lower()
    if any(c in a for c in "\"\\,;: \t\r\n<>()[]") or not RE_BOITE.fullmatch(a) or ".." in a:
        raise ValueError("renvoi : adresse invalide")
    if a == boite:
        raise ValueError("renvoi : l'adresse est la boîte elle-même")
    return a


# ─── Génération Sieve ─────────────────────────────────────────────────────────
def _q(s: str) -> str:
    """Chaîne Sieve entre guillemets ; les valeurs viennent de listes fixes ou validées, l'échappement est un filet."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _liste(mots) -> str:
    return "[" + ", ".join(_q(m) for m in mots) + "]"


def _couleur(*cs: str) -> str:
    """Test de couleur. L'en-tête X-SBX-Couleur est posé par rspamd ; toute copie venue de l'extérieur est retirée
    par rspamd ET par le header_checks de Postfix (lot 1)."""
    return f'header :matches "X-SBX-Couleur" {_liste([c + "*" for c in cs])}'


def generer_global(politique: dict) -> str:
    p = valider_politique(politique)
    out = [ENTETE, 'require ["fileinto", "mailbox"];\n',
           "# Violet (malveillant, usurpation, virus) : quarantaine, puis stop — aucun script de boîte ni script\n"
           "# personnel ne s'exécute après ; le message n'est jamais livré en INBOX ni supprimé.\n",
           f"if {_couleur('violet')} {{\n    fileinto :create {_q(QUARANTAINE)};\n    stop;\n}}\n"]
    for c in ("rouge", "orange"):
        a = p[c]
        if a == "aucun":
            out.append(f"# {c} : aucun classement par défaut.\n")
            continue
        out.append(f"if {_couleur(c)} {{\n    fileinto :create {_q(DOSSIER_ACTION[a])};\n    stop;\n}}\n")
    out.append("# Ancienne règle conservée : rspamd au-dessus du seuil add_header -> Junk (#1181).\n"
               'if header :matches "X-Spam-Status" "Yes*" {\n    fileinto :create "Junk";\n    stop;\n}\n')
    return "".join(out)


def generer_boite(regles: dict, boite: str) -> str | None:
    """Script de la boîte, ou None si aucune règle n'est active (le fichier est alors retiré)."""
    r = valider_regles(regles, boite)
    if not any(r[k] for k in REGLES):
        return None
    req = ["fileinto", "mailbox", "variables"]
    corps = []
    if r["alerte_paiement"]:
        req += ["imap4flags", "body"]
        corps.append(
            "# Alerte : un expéditeur inconnu ou douteux parle de paiement. Drapeau relevé par la minuterie\n"
            "# secubox-mail-arc-alertes (file locale plafonnée), le message reste livré normalement.\n"
            f"if allof({_couleur('jaune', 'orange')},\n"
            f"          anyof(header :contains \"Subject\" {_liste(MOTS_PAIEMENT)},\n"
            f"                body :text :contains {_liste(MOTS_PAIEMENT)})) {{\n"
            f"    addflag {_q(DRAPEAU_ALERTE)};\n    set \"sbx_alerte\" \"1\";\n}}\n")
    if r["a_verifier"]:
        corps.append(f"if {_couleur('orange')} {{\n    fileinto :create {_q(A_VERIFIER)};\n    set \"sbx_range\" \"1\";\n}}\n")
    if r["factures"]:
        corps.append(
            f"if allof({_couleur('vert', 'bleu')}, header :contains \"Subject\" {_liste(MOTS_FACTURE)}) {{\n"
            f"    fileinto :create {_q(FACTURES)};\n    set \"sbx_range\" \"1\";\n}}\n")
    if r["renvoi_vert"]:
        req.append("copy")
        corps.append(f"if {_couleur('vert')} {{\n    redirect :copy {_q(r['renvoi_adresse'])};\n}}\n")
    if r["alerte_paiement"]:
        # Le drapeau doit suivre le message : garder explicitement (avec le drapeau) s'il n'a pas été rangé ailleurs.
        corps.append('if allof(string :is "${sbx_alerte}" "1", string :is "${sbx_range}" "") {\n    keep;\n}\n')
    entete = ENTETE + "# Règles toutes faites de la boîte ; le script personnel actif s'exécute après, inchangé.\n"
    return entete + "require " + _liste(dict.fromkeys(req)) + ";\n" + "".join(corps)


# ─── Configuration ────────────────────────────────────────────────────────────
def lire_toml(chemin: str = CONFIG) -> dict:
    if tomllib is None or not os.path.exists(chemin):
        return {}
    with open(chemin, "rb") as f:
        return tomllib.load(f)


def lire_politique(chemin: str = CONFIG) -> dict:
    return valider_politique(lire_toml(chemin).get("couleurs", {}).get("politique"))


def remplacer_table(texte: str, nom: str, valeurs: dict) -> str:
    """Remplace (ou ajoute en fin) la table TOML `[nom]` par des paires simples, sans toucher au reste du fichier."""
    lignes = texte.splitlines(keepends=True)
    neuf = [f"[{nom}]\n"] + [f"{k} = {json.dumps(v, ensure_ascii=False)}\n" for k, v in valeurs.items()]
    debut = None
    for i, ligne in enumerate(lignes):
        if ligne.strip() == f"[{nom}]":
            debut = i
            break
    if debut is None:
        if lignes and not lignes[-1].endswith("\n"):
            lignes[-1] += "\n"
        return "".join(lignes) + "\n" + "".join(neuf)
    fin = len(lignes)
    for j in range(debut + 1, len(lignes)):
        if lignes[j].lstrip().startswith("["):
            fin = j
            break
    # garder les lignes vides / commentaires qui précèdent la table suivante
    while fin > debut + 1 and (not lignes[fin - 1].strip() or lignes[fin - 1].lstrip().startswith("#")):
        fin -= 1
    return "".join(lignes[:debut] + neuf + lignes[fin:])


def ecrire_politique(brut: dict, chemin: str = CONFIG) -> dict:
    """Double tampon : texte neuf -> relu par tomllib et revalidé -> copie .avant-politique -> bascule atomique."""
    p = valider_politique(brut)
    ancien = open(chemin, encoding="utf-8").read() if os.path.exists(chemin) else ""
    neuf = remplacer_table(ancien, "couleurs.politique", p)
    if valider_politique(tomllib.loads(neuf).get("couleurs", {}).get("politique")) != p:
        raise ValueError("relecture de mail.toml incohérente — rien n'est écrit")
    tmp = chemin + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(neuf)
    if os.path.exists(chemin):
        st = os.stat(chemin)
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:  # pragma: no cover - hors root
            pass
        with open(chemin + ".avant-politique", "w", encoding="utf-8") as f:
            f.write(ancien)
    os.replace(tmp, chemin)
    return p


# ─── Base locale (SQLite) ─────────────────────────────────────────────────────
def base(chemin: str | None = None) -> sqlite3.Connection:
    chemin = chemin or os.path.join(ETAT_DIR, "arc.db")
    os.makedirs(os.path.dirname(chemin), mode=0o750, exist_ok=True)
    c = sqlite3.connect(chemin, timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS regles (boite TEXT PRIMARY KEY, regles TEXT NOT NULL, maj TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS alertes (id INTEGER PRIMARY KEY, boite TEXT NOT NULL, ts TEXT NOT NULL,"
              " jour TEXT NOT NULL, plafonnee INTEGER NOT NULL DEFAULT 0)")
    c.execute("CREATE INDEX IF NOT EXISTS alertes_jour ON alertes (boite, jour)")
    try:
        os.chmod(chemin, 0o640)
    except OSError:  # pragma: no cover
        pass
    return c


def lire_regles(db: sqlite3.Connection, boite: str) -> dict:
    row = db.execute("SELECT regles FROM regles WHERE boite = ?", (boite,)).fetchone()
    if not row:
        return dict(REGLES_DEFAUT)
    try:
        return valider_regles(json.loads(row[0]), boite)
    except (ValueError, json.JSONDecodeError):
        return dict(REGLES_DEFAUT)


def maintenant() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(action: str, **champs) -> None:
    ligne = {"ts": maintenant(), "module": "mail", "action": action,
             "acteur": os.environ.get("SBX_ACTEUR") or os.environ.get("SUDO_USER") or "root", **champs}
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


# ─── Conteneur ────────────────────────────────────────────────────────────────
def attach(ct: str, *cmd: str, entree: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["lxc-attach", "-n", ct, "--", *cmd], input=entree, capture_output=True, text=True,
                          timeout=timeout)


def chemin_boite(boite: str) -> str:
    n, d = boite_valide(boite).split("@", 1)
    return f"/var/vmail/{d}/{n}"


# Script exécuté dans le conteneur : sauvegarde, écrit, compile, bascule. Valeurs passées en paramètres ($1..),
# jamais interpolées. Sortie 3 = sievec refuse (rien n'a basculé).
SCRIPT_BOITE = r'''
set -eu
f="$1/sbx-regles.sieve"
[ -d "$1" ] || { echo "boîte sans répertoire" >&2; exit 4; }
cat > "$f.new"
sievec "$f.new" "$1/.sbx-regles.svbin.essai" >/dev/null 2>&1 || { rm -f "$f.new" "$1/.sbx-regles.svbin.essai"; exit 3; }
rm -f "$1/.sbx-regles.svbin.essai"
[ -f "$f" ] && cp -p "$f" "$f.avant-arc"
mv -f "$f.new" "$f"
if sievec "$f" >/dev/null 2>&1; then
  chown 5000:5000 "$f" "${f%.sieve}.svbin"; chmod 0640 "$f" "${f%.sieve}.svbin"; rm -f "$f.avant-arc"
else
  if [ -f "$f.avant-arc" ]; then mv -f "$f.avant-arc" "$f"; sievec "$f" >/dev/null 2>&1 || true; else rm -f "$f" "${f%.sieve}.svbin"; fi
  exit 5
fi
'''
SCRIPT_RETIRER = r'''set -eu; rm -f "$1/sbx-regles.sieve" "$1/sbx-regles.svbin"'''


def appliquer_boite(ct: str, boite: str, texte: str | None, executer=attach) -> None:
    rep = chemin_boite(boite)
    if texte is None:
        r = executer(ct, "sh", "-c", SCRIPT_RETIRER, "sbx", rep)
    else:
        r = executer(ct, "sh", "-c", SCRIPT_BOITE, "sbx", rep, entree=texte)
    if r.returncode != 0:
        motif = {3: "sievec refuse le script", 4: "boîte inconnue", 5: "compilation finale refusée"}.get(
            r.returncode, "écriture impossible")
        raise RuntimeError(motif)


def boite_existe(ct: str, boite: str, executer=attach) -> bool:
    """Comparaison exacte du premier champ de passwd-file (jamais une sous-chaîne : « malice@ » ≠ « alice@ »)."""
    r = executer(ct, "cut", "-d:", "-f1", "/etc/mail-config/users")
    return r.returncode == 0 and boite in {x.strip().lower() for x in (r.stdout or "").splitlines()}


def ecrire_regles(ct: str, boite: str, brut: dict, db=None, executer=attach) -> dict:
    boite = boite_valide(boite)
    r = valider_regles(brut, boite)
    if not boite_existe(ct, boite, executer):
        raise ValueError("boîte inconnue")
    texte = generer_boite(r, boite)
    appliquer_boite(ct, boite, texte, executer)        # rollback dans le conteneur si sievec refuse
    db = db or base()
    with db:
        db.execute("INSERT INTO regles (boite, regles, maj) VALUES (?, ?, ?) ON CONFLICT(boite) DO UPDATE SET "
                   "regles = excluded.regles, maj = excluded.maj", (boite, json.dumps(r), maintenant()))
    audit("arc_regles_boite", regles=sorted(k for k in REGLES if r[k]),
          renvoi=bool(r["renvoi_vert"]))              # jamais l'adresse de renvoi ni la boîte en clair dans l'audit
    return r


# ─── Déploiement global (double tampon + retour arrière) ──────────────────────
FICHIERS_GLOBAUX = ("/var/vmail/sieve/default.sieve", "/var/vmail/sieve/sbx-apprendre-spam.sieve",
                    "/var/vmail/sieve/sbx-apprendre-ham.sieve", "/usr/lib/dovecot/sieve-pipe/sbx-apprendre",
                    "/etc/dovecot/sbx-arc.conf", "/etc/dovecot/dovecot.conf", "/etc/dovecot/sbx_arc_en_ciel.key")

SCRIPT_SAUVER = r'''for f in "$@"; do rm -f "$f.avant-arc" "$f.absent"; if [ -f "$f" ]; then cp -p "$f" "$f.avant-arc"; else : > "$f.absent"; fi; done'''
SCRIPT_RESTAURER = r'''for f in "$@"; do if [ -f "$f.absent" ]; then rm -f "$f"; elif [ -f "$f.avant-arc" ]; then mv -f "$f.avant-arc" "$f"; fi; rm -f "$f.absent" "$f.avant-arc"; done
for s in /var/vmail/sieve/*.sieve; do [ -f "$s" ] && sievec "$s" >/dev/null 2>&1; done; doveadm reload >/dev/null 2>&1; true'''
SCRIPT_NETTOYER = r'''for f in "$@"; do rm -f "$f.avant-arc" "$f.absent"; done'''
SCRIPT_ECRIRE = r'''set -eu; d="$(dirname "$1")"; mkdir -p "$d"; cat > "$1.new"; chmod "$2" "$1.new"; chown "$3" "$1.new"; mv -f "$1.new" "$1"'''
INCLUDE = "!include_try /etc/dovecot/sbx-arc.conf"


def deployer(ct: str, executer=attach, cle_hote: str = "/etc/secubox/secrets/mail-couleurs.key") -> None:
    politique = lire_politique()
    texte = generer_global(politique)
    # Tampon : le script global neuf doit compiler AVANT toute bascule.
    r = executer(ct, "sh", "-c", 'cat > /tmp/sbx-global.sieve && sievec /tmp/sbx-global.sieve /tmp/sbx-global.svbin'
                 ' >/dev/null 2>&1; rc=$?; rm -f /tmp/sbx-global.sieve /tmp/sbx-global.svbin; exit $rc', entree=texte)
    if r.returncode != 0:
        audit("arc_deploy_refuse", motif="sievec_global")
        raise RuntimeError("le script global ne compile pas — rien n'a changé")
    tpl = os.path.join(TEMPLATES, "dovecot")
    pieces = [
        ("/var/vmail/sieve/default.sieve", texte, "0644", "5000:5000"),
        ("/var/vmail/sieve/sbx-apprendre-spam.sieve", open(os.path.join(tpl, "sbx-apprendre-spam.sieve")).read(), "0644", "5000:5000"),
        ("/var/vmail/sieve/sbx-apprendre-ham.sieve", open(os.path.join(tpl, "sbx-apprendre-ham.sieve")).read(), "0644", "5000:5000"),
        ("/usr/lib/dovecot/sieve-pipe/sbx-apprendre", open(os.path.join(tpl, "sbx-apprendre")).read(), "0755", "root:root"),
        ("/etc/dovecot/sbx-arc.conf", open(os.path.join(tpl, "sbx-arc.conf")).read(), "0644", "root:root"),
    ]
    if os.path.exists(cle_hote):
        # Copie de la clé d'empreinte pour le programme d'apprentissage (exécuté en vmail, gid 5000) ; jamais affichée.
        pieces.append(("/etc/dovecot/sbx_arc_en_ciel.key", open(cle_hote).read(), "0640", "root:5000"))
    if executer(ct, "sh", "-c", SCRIPT_SAUVER, "sbx", *FICHIERS_GLOBAUX).returncode != 0:
        raise RuntimeError("sauvegarde impossible — rien n'a changé")

    def retour(motif: str) -> None:
        executer(ct, "sh", "-c", SCRIPT_RESTAURER, "sbx", *FICHIERS_GLOBAUX)
        audit("arc_retour_arriere", motif=motif)
        raise RuntimeError(f"échec ({motif}) — configuration précédente remise")

    for chemin, contenu, mode, prop in pieces:
        if executer(ct, "sh", "-c", SCRIPT_ECRIRE, "sbx", chemin, mode, prop, entree=contenu).returncode != 0:
            retour("ecriture")
    if executer(ct, "sh", "-c", f"grep -qxF '{INCLUDE}' /etc/dovecot/dovecot.conf || "
                f"printf '\\n%s\\n' '{INCLUDE}' >> /etc/dovecot/dovecot.conf").returncode != 0:
        retour("include")
    if executer(ct, "doveconf", "-n").returncode != 0:
        retour("doveconf")
    for s in ("default", "sbx-apprendre-spam", "sbx-apprendre-ham"):
        if executer(ct, "sh", "-c", 'sievec "$1" && chown 5000:5000 "${1%.sieve}.svbin"', "sbx",
                    f"/var/vmail/sieve/{s}.sieve").returncode != 0:
            retour("sievec_" + s)
    if executer(ct, "doveadm", "reload").returncode != 0:
        retour("reload")
    executer(ct, "sh", "-c", SCRIPT_NETTOYER, "sbx", *FICHIERS_GLOBAUX)
    audit("arc_politique_posee", **{c: politique[c] for c in ACTIONS})


# ─── Alertes « paiement » ─────────────────────────────────────────────────────
def plafond_jour(conf: dict | None = None) -> int:
    v = ((conf or {}).get("couleurs", {}).get("alertes", {}) or {}).get("max_par_jour", ALERTES_MAX_JOUR)
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 10 else ALERTES_MAX_JOUR


def noter_alertes(db: sqlite3.Connection, par_boite: dict, plafond: int, jour: str | None = None) -> dict:
    """Range les alertes relevées ; au-delà du plafond du jour elles sont notées « plafonnées » (jamais notifiées)."""
    jour = jour or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    bilan = {"notees": 0, "plafonnees": 0}
    with db:
        for boite, n in par_boite.items():
            deja = db.execute("SELECT COUNT(*) FROM alertes WHERE boite = ? AND jour = ? AND plafonnee = 0",
                              (boite, jour)).fetchone()[0]
            for _ in range(n):
                cap = 1 if deja >= plafond else 0
                db.execute("INSERT INTO alertes (boite, ts, jour, plafonnee) VALUES (?, ?, ?, ?)",
                           (boite, maintenant(), jour, cap))
                deja += 1 - cap
                bilan["plafonnees" if cap else "notees"] += 1
        db.execute("DELETE FROM alertes WHERE jour < ?",
                   ((dt.date.fromisoformat(jour) - dt.timedelta(days=40)).isoformat(),))
    return bilan


def relever_alertes(ct: str, db=None, executer=attach) -> dict:
    """Messages portant $SbxPaiement : comptés par boîte ayant la règle active, puis drapeau remplacé par
    $SbxPaiementVu (une alerte par message, jamais deux)."""
    db = db or base()
    actives = {b for (b, j) in db.execute("SELECT boite, regles FROM regles")
               if json.loads(j).get("alerte_paiement")}
    r = executer(ct, "doveadm", "-f", "tab", "fetch", "-A", "user mailbox uid", "keyword", DRAPEAU_ALERTE, timeout=120)
    if r.returncode != 0:
        raise RuntimeError("doveadm fetch refusé")
    par_boite: dict = {}
    for ligne in r.stdout.splitlines()[1:]:
        champs = ligne.split("\t")
        if len(champs) != 3 or not champs[2].isdigit():
            continue
        boite, mbox, uid = champs[0].lower(), champs[1], champs[2]
        executer(ct, "doveadm", "flags", "add", "-u", boite, DRAPEAU_ALERTE + "Vu", "mailbox", mbox, "uid", uid)
        executer(ct, "doveadm", "flags", "remove", "-u", boite, DRAPEAU_ALERTE, "mailbox", mbox, "uid", uid)
        if boite in actives:
            par_boite[boite] = par_boite.get(boite, 0) + 1
    bilan = noter_alertes(db, par_boite, plafond_jour(lire_toml()))
    if bilan["notees"] or bilan["plafonnees"]:
        audit("arc_alertes_paiement", **bilan)      # comptes seuls : ni boîte, ni expéditeur
    return bilan


def apercu(db=None) -> dict:
    db = db or base()
    jour = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    boites = []
    for b, j, maj in db.execute("SELECT boite, regles, maj FROM regles ORDER BY boite"):
        r = valider_regles(json.loads(j), b)
        n = db.execute("SELECT COUNT(*) FROM alertes WHERE boite = ? AND jour = ?", (b, jour)).fetchone()[0]
        boites.append({"boite": b, "regles": [k for k in REGLES if r[k]], "renvoi": bool(r["renvoi_vert"]),
                       "maj": maj, "alertes_jour": n})
    return {"boites": boites, "politique": lire_politique(), "plafond_alertes": plafond_jour(lire_toml())}


def mes_alertes(db: sqlite3.Connection, boite: str, jours: int = 7) -> list:
    lim = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=jours)).isoformat()
    return [{"ts": ts, "plafonnee": bool(p)} for ts, p in db.execute(
        "SELECT ts, plafonnee FROM alertes WHERE boite = ? AND jour >= ? ORDER BY ts DESC LIMIT 50", (boite, lim))]


# ─── CLI ──────────────────────────────────────────────────────────────────────
def main(argv: list[str]) -> int:
    ct = "mail"
    if "--conteneur" in argv:
        i = argv.index("--conteneur")
        if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
            print("--conteneur : nom attendu", file=sys.stderr)
            return 2
        ct = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, reste = argv[0], argv[1:]
    try:
        if cmd == "politique":
            print(json.dumps(lire_politique()))
        elif cmd == "politique-ecrire":
            p = ecrire_politique(json.load(sys.stdin))
            audit("arc_politique_ecrite", **p)
            deployer(ct)
            print(json.dumps({"politique": p}))
        elif cmd == "deploy":
            deployer(ct)
            print("Sieve à deux niveaux posé (violet en quarantaine, aucun refus ni suppression)")
        elif cmd == "regles" and len(reste) == 1:
            b = boite_valide(reste[0])
            db = base()
            print(json.dumps({"boite": b, "regles": lire_regles(db, b), "alertes": mes_alertes(db, b)}))
        elif cmd == "regles-ecrire" and len(reste) == 1:
            print(json.dumps({"regles": ecrire_regles(ct, reste[0], json.load(sys.stdin))}))
        elif cmd == "apercu":
            print(json.dumps(apercu()))
        elif cmd == "alertes":
            print(json.dumps(relever_alertes(ct)))
        else:
            print(f"sous-commande inconnue : {cmd}", file=sys.stderr)
            return 2
    except (ValueError, json.JSONDecodeError) as e:
        print(f"refusé : {e}", file=sys.stderr)
        return 1
    except (RuntimeError, OSError, subprocess.TimeoutExpired, sqlite3.Error) as e:
        print(f"échec : {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
