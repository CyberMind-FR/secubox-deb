# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""SecuBox-Deb :: racines déclarées et zones interdites du module médias (#4272).

Appelé par `mediactl` (root, via sudo) — jamais importé par l'API. Une seule
source pour trois questions :

  - quelles racines sont déclarées (paquet ou personnalisées) ;
  - un chemin est-il une ZONE INTERDITE (rootfs de conteneur, secrets,
    sauvegardes, configuration), et pourquoi ;
  - ajouter / retirer une racine personnalisée, en double tampon
    (ombre -> validation -> échange atomique, copie `.prev` pour le retour
    arrière) et avec une ligne d'audit en ajout seul.

L'explorateur ne rend QUE des noms de répertoires, jamais un contenu de
fichier ; une zone interdite n'est pas parcourable, même par une racine
personnalisée : la vérification est refaite à chaque lecture des racines.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import sys
import time

DATA = os.environ.get("SECUBOX_MEDIA_DATA_ROOT", "/data").rstrip("/") or "/data"
ROOTS_FILE = os.environ.get("SECUBOX_MEDIA_ROOTS_FILE", "/etc/secubox/media.roots")
DENY_FILE = os.environ.get("SECUBOX_MEDIA_DENY_FILE", "/etc/secubox/media-interdits.conf")
MOUNT_ROOT = os.environ.get("SECUBOX_MEDIA_MOUNT_ROOT", "/media/secubox-media").rstrip("/")
STATE_DIR = os.environ.get("SECUBOX_MEDIA_STATE_DIR", "/var/lib/secubox/media")
AUDIT = os.environ.get("SECUBOX_MEDIA_AUDIT", "/var/log/secubox/audit.log")
AUTO_FILE = os.environ.get("SECUBOX_MEDIA_AUTO_FILE", "/etc/secubox/media-automount.json")
MOUNTINFO = os.environ.get("SECUBOX_MEDIA_MOUNTINFO", "/proc/1/mountinfo")

MARQUE = "# ── Racines personnalisées (écrites par mediactl roots-add/roots-del, #4272) ──"

# Racines livrées par le paquet : grand-fathered (Podcaster vit sous /data/secubox),
# jamais retirables depuis la page.
PAQUET = {
    ("PeerTube", "/data/peertube"), ("PhotoPrism", "/data/photoprism"),
    ("Nextcloud", "/data/volumes/nextcloud"), ("Podcaster", "/data/secubox/podcaster"),
    ("Torrent", "/data/torrent"), ("Musique", "/data/music"),
    ("Medias", "/data/media"), ("Partage", "/data/shared"),
}

# Zones interdites intégrées : elles ne dépendent d'aucune configuration.
def _zones_integrees():
    return [
        (DATA + "/lxc", "rootfs des conteneurs : leur /etc et leurs secrets"),
        (DATA + "/secubox", "configurations et état SecuBox"),
        (DATA + "/secubox-backups", "sauvegardes : s'exportent chiffrées, pas par l'explorateur"),
        (DATA + "/backups", "sauvegardes : s'exportent chiffrées, pas par l'explorateur"),
        (DATA + "/config-vault", "coffre de configuration"),
        (DATA + "/mailserver", "boîtes aux lettres et clés du serveur de messagerie"),
        (DATA + "/lib", "état système déporté sur /data (montage lié)"),
        (DATA + "/var", "état système déporté sur /data (montage lié)"),
        ("/var/lib/lxc", "rootfs des conteneurs"),
        ("/var/lib/secubox", "état des modules SecuBox"),
        ("/etc", "configuration système"),
        ("/root", "répertoire de l'administrateur"),
        ("/boot", "partition de démarrage"),
    ]

# Un composant de chemin qui désigne un magasin de clés ou un /etc de conteneur.
NOMS_SENSIBLES = {
    "rootfs": "rootfs de conteneur", "etc": "répertoire de configuration (/etc)",
    ".ssh": "clés SSH", ".gnupg": "trousseau GnuPG", "secrets": "magasin de secrets",
    "private": "clés privées", ".lxc": "configuration LXC",
}
FICHIERS_CLES = re.compile(r"^(id_(rsa|ecdsa|ed25519|dsa)|.*\.(key|pem|p12|pfx|jks|keystore)|shadow|gshadow)$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$")
MAX_LISTE = 500


def _sortie(d, rc=0):
    print(json.dumps(d, ensure_ascii=False))
    sys.exit(rc)


def _refus(msg, rc=2):
    _sortie({"ok": False, "error": msg}, rc)


def _sous(p, base):
    return p == base or p.startswith(base.rstrip("/") + "/")


def zones():
    """Zones intégrées + liste configurable `chemin | motif` (une par ligne)."""
    z = list(_zones_integrees())
    try:
        with open(DENY_FILE, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne or ligne.startswith("#"):
                    continue
                chemin, _, motif = ligne.partition("|")
                chemin = os.path.normpath(chemin.strip())
                if chemin.startswith("/") and chemin != "/":
                    z.append((chemin, motif.strip() or "zone interdite (liste locale)"))
    except OSError:
        pass
    return z


def verdict(p, profondeur=1):
    """None si le chemin est utilisable comme racine, sinon le motif du refus.

    `profondeur` : niveaux de contenu inspectés (noms seulement) pour repérer
    un magasin de clés ou un /etc de conteneur caché sous le répertoire."""
    if not isinstance(p, str) or not p.startswith("/") or "\x00" in p or "\n" in p or "|" in p:
        return "chemin absolu requis (sans | ni retour à la ligne)"
    n = os.path.normpath(p)
    if n == "/":
        return "racine du système"
    reel = os.path.realpath(n)
    if reel != n:
        return f"lien symbolique dans le chemin (résolu en {reel})"
    for zone, motif in zones():
        if _sous(n, zone):
            return f"zone interdite {zone} : {motif}"
        if _sous(zone, n):
            return f"contient la zone interdite {zone} : {motif}"
    for comp in n.strip("/").split("/"):
        if comp in NOMS_SENSIBLES:
            return f"{NOMS_SENSIBLES[comp]} ({comp})"
    r = _identite(n)
    if r:
        return r
    return _contenu_sensible(n, profondeur)


def _ident(p):
    try:
        st = os.stat(p)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _identite(n):
    """Un montage lié (ou la partition de /data remontée ailleurs) échappe à la
    comparaison de chaînes : on compare périphérique et inode."""
    try:
        st = os.stat(n)
    except OSError:
        return None
    if st.st_uid >= 100000:
        return f"appartient à un conteneur (uid {st.st_uid})"
    zones_id, ancetres_id = {}, {}
    for zone, motif in zones():
        z = _ident(zone)
        if z:
            zones_id[z] = (zone, motif)
        a = os.path.dirname(zone)
        while a and a != "/":
            i = _ident(a)
            if i:
                ancetres_id.setdefault(i, (zone, motif))
            a = os.path.dirname(a)
    moi = (st.st_dev, st.st_ino)
    if moi in ancetres_id:
        zone, motif = ancetres_id[moi]
        return f"contient la zone interdite {zone} (montage lié) : {motif}"
    a = n
    while a and a != "/":
        i = _ident(a)
        if i in zones_id:
            zone, motif = zones_id[i]
            return f"zone interdite {zone} (montage lié) : {motif}"
        a = os.path.dirname(a)
    if _sous(n, MOUNT_ROOT):
        systeme = {x[0] for x in (_ident("/"), _ident(DATA)) if x}
        if st.st_dev in systeme:
            return "même partition que le système ou /data (montage lié) : déclarer sous /data"
    return None


def _contenu_sensible(n, profondeur):
    if profondeur <= 0 or not os.path.isdir(n):
        return None
    try:
        with os.scandir(n) as it:
            entrees = [e for _, e in zip(range(400), it)]
    except OSError:
        return None
    noms = {e.name for e in entrees}
    if {"passwd", "shadow"} <= noms:
        return "ressemble à un /etc (passwd et shadow présents)"
    if "config" in noms and "rootfs" in noms:
        return "répertoire de conteneur LXC (config + rootfs)"
    for e in entrees:
        if e.name in NOMS_SENSIBLES and e.is_dir(follow_symlinks=False):
            return f"contient {e.name} : {NOMS_SENSIBLES[e.name]}"
        if FICHIERS_CLES.match(e.name) and e.is_file(follow_symlinks=False):
            return f"contient un fichier de clé ou de secret ({e.name})"
    for e in entrees[:64]:
        if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
            r = _contenu_sensible(e.path, profondeur - 1)
            if r:
                return f"{e.name}/ {r}"
    return None


# ── fichier des racines ─────────────────────────────────────────────────────
def _parse(texte):
    """(entête, [lignes avant la marque], [entrées perso])."""
    avant, perso, dans = [], [], False
    for ligne in texte.splitlines():
        if ligne.strip() == MARQUE:
            dans = True
            continue
        if dans:
            e = _entree(ligne)
            if e:
                perso.append(e)
        else:
            avant.append(ligne)
    return avant, perso


def _entree(ligne):
    s = ligne.strip()
    if not s or s.startswith("#"):
        return None
    morceaux = [m.strip() for m in s.split("|")]
    if len(morceaux) < 2 or not morceaux[1]:
        return None
    mode = morceaux[2] if len(morceaux) > 2 and morceaux[2] in ("ro", "rw") else "ro"
    return (morceaux[0], morceaux[1], mode)


def _lire():
    try:
        with open(ROOTS_FILE, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def declarees():
    """[(label, chemin, mode, nature, motif_refus)] — nature : paquet | perso."""
    avant, perso = _parse(_lire())
    out = []
    for ligne in avant:
        e = _entree(ligne)
        if not e:
            continue
        nature = "paquet" if (e[0], e[1]) in PAQUET else "perso"
        out.append(e + (nature, None if nature == "paquet" else verdict(e[1], 0)))
    for e in perso:
        out.append(e + ("perso", verdict(e[1], 0)))
    return out


def _ecrire(avant, perso, action, details):
    """Double tampon : ombre -> relecture et validation -> copie .prev -> échange atomique."""
    while avant and not avant[-1].strip():
        avant.pop()
    texte = "\n".join(avant) + "\n\n" + MARQUE + "\n"
    texte += "".join(f"{lb} | {p} | {m}\n" for lb, p, m in perso)
    rep = os.path.dirname(ROOTS_FILE) or "."
    ombre = os.path.join(rep, ".media.roots.ombre")
    with open(ombre, "w", encoding="utf-8") as f:
        f.write(texte)
        f.flush()
        os.fsync(f.fileno())
    # Validation de l'ombre RELUE : ce qui sera servi, pas ce qu'on croit avoir écrit.
    _, relu = _parse(open(ombre, encoding="utf-8").read())
    if relu != perso:
        os.unlink(ombre)
        _refus("validation de l'ombre en échec : fichier non modifié", 1)
    for lb, p, _m in relu:
        if not LABEL_RE.match(lb) or verdict(p, 0):
            os.unlink(ombre)
            _refus(f"validation de l'ombre en échec ({lb}) : fichier non modifié", 1)
    os.chmod(ombre, 0o644)
    # Audit AVANT l'échange : une décision non tracée n'est pas appliquée.
    if not audit(action, **details):
        os.unlink(ombre)
        _refus("journal d'audit inscriptible requis : fichier non modifié", 1)
    if os.path.exists(ROOTS_FILE):
        prev = ROOTS_FILE + ".prev"
        with open(ROOTS_FILE, "rb") as s, open(prev + ".tmp", "wb") as d:
            d.write(s.read())
        os.replace(prev + ".tmp", prev)
    os.replace(ombre, ROOTS_FILE)
    _fsync_rep(rep)


def _fsync_rep(rep):
    try:
        fd = os.open(rep, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def audit(action, **kv):
    ligne = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "module": "media", "action": action,
             "par": os.environ.get("SUDO_USER") or os.environ.get("USER") or "?"}
    ligne.update({k: str(v) for k, v in kv.items()})
    try:
        os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
        return True
    except OSError:
        return False


class _Verrou:
    def __enter__(self):
        os.makedirs(STATE_DIR, exist_ok=True)
        self.f = open(os.path.join(STATE_DIR, ".racines.lock"), "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        self.f.close()


def _base_autorisee(n):
    """Une racine personnalisée vit sous /data ou sur un support monté."""
    return _sous(n, DATA) or _sous(n, MOUNT_ROOT)


# ── commandes ───────────────────────────────────────────────────────────────
def cmd_list():
    rows = []
    for label, path, mode, nature, refus in declarees():
        ok = os.path.isdir(path) and not refus
        n = 0
        if ok:
            try:
                n = len(os.listdir(path))
            except OSError:
                ok = False
        rows.append({"label": label, "path": path, "mode": mode, "writable": mode == "rw",
                     "exists": ok, "entries": n, "kind": nature, "interdit": refus})
    _sortie({"ok": True, "roots": rows})


def cmd_tsv():
    """Racines EFFECTIVES pour le confinement bash : une racine perso devenue interdite disparaît."""
    for label, path, mode, nature, refus in declarees():
        if nature == "perso" and refus is None:
            refus = verdict(path, 1)
        if refus is None and "\t" not in label + path:
            print(f"{label}\t{path}\t{mode}")


def cmd_zone(p):
    r = verdict(p, 2)
    _sortie({"ok": True, "path": p, "interdit": r is not None, "raison": r})


def cmd_explore(p):
    """Noms des sous-répertoires seulement, chacun avec son verdict."""
    p = p or DATA
    n = os.path.normpath(p) if p.startswith("/") else ""
    if not n or not _base_autorisee(n):
        _refus(f"explorateur limité à {DATA} et aux supports montés")
    if os.path.realpath(n) != n:
        _refus("lien symbolique dans le chemin : refusé")
    # Parcourir un répertoire qui CONTIENT une zone (/data) est permis ; entrer
    # DANS une zone ou un nom sensible, non.
    for zone, motif in zones():
        if _sous(n, zone):
            _refus(f"zone interdite {zone} : {motif}")
    for comp in n.strip("/").split("/"):
        if comp in NOMS_SENSIBLES:
            _refus(f"zone interdite : {NOMS_SENSIBLES[comp]}")
    if not os.path.isdir(n):
        _refus("pas un répertoire")
    deja = {path for _l, path, *_ in declarees()}
    out = []
    try:
        with os.scandir(n) as it:
            for e in it:
                if len(out) >= MAX_LISTE:
                    break
                lien = e.is_symlink()
                if not lien and not e.is_dir(follow_symlinks=False):
                    continue
                if e.name.startswith(".") and e.name not in NOMS_SENSIBLES:
                    continue
                motif = "lien symbolique : non suivi" if lien else verdict(e.path, 1)
                out.append({"name": e.name, "path": e.path, "interdit": motif is not None,
                            "raison": motif, "racine": e.path in deja})
    except OSError as exc:
        _refus(f"lecture refusée ({exc.strerror})")
    out.sort(key=lambda x: (x["interdit"], x["name"].lower()))
    _sortie({"ok": True, "path": n, "parent": os.path.dirname(n) if n != DATA else None,
             "entries": out, "truncated": len(out) >= MAX_LISTE})


def cmd_add(label, path, mode):
    label = (label or "").strip()
    if not LABEL_RE.match(label):
        _refus("étiquette invalide (lettres, chiffres, espace . _ -, 32 au plus)")
    if mode not in ("ro", "rw"):
        _refus("mode attendu : ro ou rw")
    n = os.path.normpath(path or "")
    if not n.startswith("/") or not _base_autorisee(n):
        _refus(f"une racine personnalisée vit sous {DATA} ou sur un support monté")
    if not os.path.isdir(n):
        _refus("le répertoire n'existe pas")
    r = verdict(n, 2)
    if r:
        audit("racine-refusee", label=label, chemin=n, motif=r)
        _refus(f"refusé : {r}")
    with _Verrou():
        avant, perso = _parse(_lire())
        for lb, p, _m, *_ in declarees():
            if lb.lower() == label.lower():
                _refus(f"étiquette déjà utilisée : {lb}")
            if p.rstrip("/") == n:
                _refus(f"déjà déclaré sous l'étiquette {lb}")
        perso.append((label, n, mode))
        _ecrire(avant, perso, "racine-ajoutee", {"label": label, "chemin": n, "mode": mode})
    _sortie({"ok": True, "label": label, "path": n, "mode": mode})


def cmd_del(label):
    with _Verrou():
        avant, perso = _parse(_lire())
        reste = [e for e in perso if e[0] != label]
        if len(reste) == len(perso):
            if any(_entree(lb) and _entree(lb)[0] == label for lb in avant):
                _refus("racine du paquet ou ajoutée hors de la page : elle ne se retire pas ici")
            _refus(f"racine inconnue : {label}")
        retiree = next(e for e in perso if e[0] == label)
        _ecrire(avant, reste, "racine-retiree", {"label": label, "chemin": retiree[1]})
    _sortie({"ok": True, "label": label})


def cmd_rollback():
    """Retour arrière : la version précédente (.prev) redevient active."""
    prev = ROOTS_FILE + ".prev"
    with _Verrou():
        if not os.path.isfile(prev):
            _refus("aucune version précédente")
        if not audit("racines-retour-arriere", depuis=prev):
            _refus("journal d'audit inscriptible requis", 1)
        tmp = ROOTS_FILE + ".retour.tmp"
        with open(prev, "rb") as s, open(tmp, "wb") as d:
            d.write(s.read())
            d.flush()
            os.fsync(d.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, ROOTS_FILE)
        _fsync_rep(os.path.dirname(ROOTS_FILE) or ".")
    _sortie({"ok": True})


def cmd_migrate():
    """postinst : les racines ajoutées à la main (hors paquet) passent dans le bloc
    personnalisé, sans rien perdre. Une racine interdite reste où elle est —
    ignorée par le confinement — et l'audit le dit."""
    with _Verrou():
        texte = _lire()
        if not texte:
            _sortie({"ok": True, "deplacees": []})
        avant, perso = _parse(texte)
        garde, deplacees = [], []
        for ligne in avant:
            e = _entree(ligne)
            if e and (e[0], e[1]) not in PAQUET:
                if verdict(e[1], 0) is None and LABEL_RE.match(e[0]) \
                        and all(x[0] != e[0] for x in perso):
                    perso.append(e)
                    deplacees.append(e[0])
                    continue
                audit("racine-ignoree", label=e[0], chemin=e[1], motif=verdict(e[1], 0) or "étiquette")
            garde.append(ligne)
        if deplacees or MARQUE not in texte:
            _ecrire(garde, perso, "racines-migrees", {"labels": ",".join(deplacees)})
    _sortie({"ok": True, "deplacees": deplacees})


def cmd_montages():
    """Montages système (information, non démontables), montages du module,
    supports mémorisés pour le démarrage."""
    systeme, module, autres = [], [], []
    try:
        lignes = open(MOUNTINFO, encoding="utf-8").read().splitlines()
    except OSError:
        lignes = []
    for lb in lignes:
        g, _, d = lb.partition(" - ")
        gp, dp = g.split(), d.split()
        if len(gp) < 6 or len(dp) < 2:
            continue
        cible = gp[4].replace("\\040", " ")
        m = {"target": cible, "fstype": dp[0], "source": dp[1],
             "ro": "ro" in gp[5].split(",")}
        if cible in ("/", "/boot", "/boot/efi", DATA):
            try:
                st = os.statvfs(cible)
                m["size"] = st.f_blocks * st.f_frsize
                m["free"] = st.f_bavail * st.f_frsize
            except OSError:
                pass
            systeme.append(m)
        elif _sous(cible, MOUNT_ROOT) and cible != MOUNT_ROOT:
            module.append(m)
        elif (_sous(cible, "/media") or _sous(cible, "/mnt")) and dp[0] not in ("tmpfs", "autofs"):
            autres.append(m)
    try:
        d = json.load(open(AUTO_FILE, encoding="utf-8"))
        d = d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        d = {}
    auto = []
    for uuid, v in d.items():
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", uuid):
            continue
        v = v if isinstance(v, dict) else {}
        auto.append({"uuid": uuid, "label": str(v.get("label", ""))[:64], "rw": bool(v.get("rw")),
                     "present": os.path.exists(f"/dev/disk/by-uuid/{uuid}")})
    _sortie({"ok": True, "systeme": systeme, "module": module, "autres": autres, "automount": auto})


def main(argv):
    if not argv:
        _refus("commande attendue")
    c, a = argv[0], argv[1:] + ["", "", ""]
    if c == "list":
        cmd_list()
    elif c == "tsv":
        cmd_tsv()
    elif c == "zone":
        cmd_zone(a[0])
    elif c == "explore":
        cmd_explore(a[0])
    elif c == "add":
        cmd_add(a[0], a[1], a[2])
    elif c == "del":
        cmd_del(a[0])
    elif c == "migrate":
        cmd_migrate()
    elif c == "rollback":
        cmd_rollback()
    elif c == "montages":
        cmd_montages()
    else:
        _refus(f"commande inconnue : {c}")


if __name__ == "__main__":
    main(sys.argv[1:])
