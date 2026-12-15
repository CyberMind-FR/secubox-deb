# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox-clamav, mode MAILLAGE (#4722 lot 3a, arbitrage du 15/12) : clamd servi à UN pair du maillage.

Box visée : gk6 (banc de détonation). clamd vit dans le LXC `clamav`, toujours actif, sur un PONT À LUI
(`br-clamav`, 10.103.0.0/24), jamais sur br-lxc, br-banc ou br-devlab. Menace : gk6 fait exploser des maliciels
(clones du banc sur br-banc, émulateurs sur br-devlab) ; un clone qui atteindrait clamd pourrait l'attaquer (analyseurs
de formats) ou empoisonner sa base. D'où :

- nftables (table `inet secubox_clamav`) : DNAT de `<interface>:<adresse_locale>:3310` vers le LXC SEULEMENT depuis
  `client` (gk2 dans le maillage) ; tout autre trafic VERS le pont est jeté (banc, devlab, LAN, autres pairs, public),
  drop explicite depuis br-banc/br-devlab ; le LXC ne parle pas à l'hôte (entrée jetée) ni au réseau privé ; il ne
  sort que vers Internet en 53/80/443 (freshclam). Jamais de port sur la LAN ni sur l'adresse publique.
- base SBX : TIRÉE de gk2 (paquet signé Ed25519, clé publique épinglée à la main), série croissante seulement,
  essai (clamscan -d sur la seule base SBX, canari détecté), copie, bascule, RELOAD, canari vérifié par clamd ;
  échec -> base précédente remise, rechargée, état final audité. Le répertoire d'essai est toujours nettoyé.
- garde mémoire : RSS de clamd mesurée ; au-delà de `rss_max_mo` (1400) -> clamd arrêté, audit.

Choix du transport (justifié) : gk6 TIRE. Pousser depuis gk2 demanderait que gk2 détienne un accès d'écriture (clé SSH,
jeton) vers la box qui exécute des maliciels, et que gk6 expose un point d'écriture. Ici gk2 ne publie qu'un fichier
public (des empreintes) sur l'écouteur du maillage, et gk6 ne fait confiance qu'à une clé publique épinglée.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import time

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

CONF = os.environ.get("SECUBOX_CLAMAV_CONF", "/etc/secubox/clamav.toml")
AUDIT_LOG = os.environ.get("SECUBOX_AUDIT_LOG", "/var/log/secubox/audit.log")
NFT_FICHIER = os.environ.get("SECUBOX_CLAMAV_NFT", "/var/lib/secubox/clamav/clamav-maillage.nft")
SERIE_FICHIER = os.environ.get("SECUBOX_CLAMAV_SERIE", "/var/lib/secubox/clamav/sbx-serie-max")
SYS_NET = os.environ.get("SECUBOX_SYS_NET", "/sys/class/net")
VETH = "veth-clamav0"
# Ponts qui signalent une box de BANC (détonation) : le mode local (LXC sur br-lxc + mandataire de l'hôte) y est refusé.
PONTS_BANC = ("br-banc", "br-devlab")
DB_DIR = "/var/lib/clamav"
ESSAI = DB_DIR + "/.sbx-essai"
AVANT = DB_DIR + "/.sbx-avant"
PAQUET_MAX = 64 * 1024 * 1024
CANARI = b"SecuBox canari ClamAV SBX #4722 - fichier de controle inoffensif\n"

RE_YARA = re.compile(r"sbx-[a-z0-9-]{1,40}\.yar")
RE_LIGNE_HSB = re.compile(r"[0-9a-f]{64}:[1-9][0-9]*:Sbx\.[A-Za-z0-9._-]{1,80}")
RE_IFACE = re.compile(r"[a-z][a-z0-9-]{0,14}")

DEFAUT = {"mode": "local", "client": "10.10.0.1", "interface": "wg-mesh", "adresse_locale": "10.10.0.11",
          "pont": "br-clamav", "reseau": "10.103.0.0/24", "port": 3310,
          "source_sbx": "http://10.10.0.1:8799/secubox/mail-clamav/sbx.bundle",
          "cle_publique": "/etc/secubox/clamav/sbx-signature.pub", "rss_max_mo": 1400, "sbx_age_max_jours": 7}
PONTS_INTERDITS = ("br-banc", "br-devlab", "br-lxc", "lxcbr0")


def maintenant() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(action: str, **champs) -> None:
    ligne = {"ts": maintenant(), "module": "clamav", "action": action, "acteur": "root", **champs}
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


def lire_conf(chemin: str | None = None) -> dict:
    brut = {}
    chemin = chemin or CONF
    if tomllib is not None and os.path.exists(chemin):
        with open(chemin, "rb") as f:
            t = tomllib.load(f)
        brut = {"mode": t.get("mode", "local"), **(t.get("maillage") or {})}
    c = {**DEFAUT, **{k: v for k, v in brut.items() if k in DEFAUT}}
    if c["mode"] not in ("local", "maillage"):
        raise ValueError("mode : local | maillage")
    for k in ("client", "adresse_locale"):
        ipaddress.IPv4Address(c[k])
    reseau = ipaddress.IPv4Network(c["reseau"])
    if reseau.prefixlen > 29 or not reseau.is_private:
        raise ValueError("reseau : sous-réseau privé /29 au moins")
    for k in ("interface", "pont"):
        if not RE_IFACE.fullmatch(str(c[k])):
            raise ValueError(f"{k} : nom d'interface invalide")
    if c["pont"] in PONTS_INTERDITS:
        raise ValueError(f"pont : {c['pont']} est partagé (banc, devlab ou autres LXC) — pont dédié exigé")
    if not isinstance(c["rss_max_mo"], int) or not 200 <= c["rss_max_mo"] <= 4096:
        raise ValueError("rss_max_mo : 200 à 4096")
    if not isinstance(c["sbx_age_max_jours"], int) or not 1 <= c["sbx_age_max_jours"] <= 90:
        raise ValueError("sbx_age_max_jours : 1 à 90")
    if not isinstance(c["port"], int) or not 1 <= c["port"] <= 65535:
        raise ValueError("port invalide")
    if not str(c["source_sbx"]).startswith("http://" + c["client"] + ":") and \
            not str(c["source_sbx"]).startswith("https://" + c["client"] + ":"):
        raise ValueError("source_sbx : doit viser le client du maillage (seule source de la base SBX)")
    hotes = list(reseau.hosts())
    c["ip_pont"], c["ip_lxc"], c["prefixe"] = str(hotes[0]), str(hotes[1]), reseau.prefixlen
    return c


def box_de_banc(sys_net: str | None = None) -> list:
    return [b for b in PONTS_BANC if os.path.exists(os.path.join(sys_net or SYS_NET, b))]


def mode_effectif(chemin: str | None = None, sys_net: str | None = None) -> dict:
    """Seule source de vérité du mode (postinst, install, status). Fichier présent mais illisible ou invalide ->
    ValueError : rien n'est créé. Mode local refusé sur une box de banc (br-banc / br-devlab présents)."""
    chemin = chemin or CONF
    if os.path.exists(chemin):
        try:
            c = lire_conf(chemin)
        except (OSError, ValueError) as e:      # tomllib.TOMLDecodeError est un ValueError
            raise ValueError(f"{chemin} illisible ou invalide ({e}) : rien n'est fait")
    else:
        c = {**DEFAUT, "mode": "local"}
    banc = box_de_banc(sys_net)
    if c["mode"] == "local" and banc:
        raise ValueError(f"box de banc ({', '.join(banc)}) : mode local refusé — poser {chemin} en mode maillage")
    return c


def ports_du_pont(pont: str, sys_net: str | None = None) -> list:
    try:
        return sorted(os.listdir(os.path.join(sys_net or SYS_NET, pont, "brif")))
    except OSError:
        return []


def verifier_pont(c: dict, sys_net: str | None = None) -> None:
    """Le pont dédié ne porte QUE le veth du LXC clamav : tout autre port est refusé (audit)."""
    autres = [x for x in ports_du_pont(c["pont"], sys_net) if x != VETH]
    if autres:
        audit("clamav_pont_refuse", ports=autres[:8])
        raise RuntimeError(f"{c['pont']} porte d'autres interfaces que {VETH} : {', '.join(autres[:8])}")


def avertissement_wg(c: dict, run=subprocess.run) -> str | None:
    """Le pair qui porte l'adresse du client doit l'avoir en /32 : sinon d'autres sources du maillage peuvent arriver
    par ce pair (gk2, moyeu du maillage, porte 10.10.0.0/24) et seul le filtrage de gk2 empêche l'usurpation."""
    r = run(["wg", "show", c["interface"], "allowed-ips"], capture_output=True, text=True)
    if r.returncode != 0:
        return "wg illisible"
    client = ipaddress.IPv4Address(c["client"])
    for ligne in (r.stdout or "").splitlines():
        for res in ligne.split()[1:]:
            try:
                n = ipaddress.ip_network(res, strict=False)
            except ValueError:
                continue
            if client in n and n.prefixlen != 32:
                return f"le pair du client porte {res} (pas {c['client']}/32) : l'origine repose aussi sur le filtrage de ce pair"
    return None


def regles_nft(c: dict) -> str:
    """Table entière, remplacée d'un bloc (nft -f) : DEFAULT DROP vers le pont, une seule source autorisée."""
    p, lx, cl, port = c["pont"], c["ip_lxc"], c["client"], c["port"]
    return f"""# Généré par clamavctl reseau (#4722 lot 3a) — NE PAS ÉDITER.
table inet secubox_clamav
delete table inet secubox_clamav
table inet secubox_clamav {{
  chain prerouting {{
    type nat hook prerouting priority dstnat - 5; policy accept;
    iifname "{c['interface']}" ip saddr {cl} ip daddr {c['adresse_locale']} tcp dport {port} dnat ip to {lx}:{port}
  }}
  chain forward {{
    type filter hook forward priority -210; policy accept;
    iifname {{ "br-banc", "br-devlab" }} oifname "{p}" counter drop comment "banc et emulateurs : jamais vers clamd"
    oifname "{p}" iifname "{c['interface']}" ip saddr {cl} ip daddr {lx} tcp dport {port} ct status dnat accept
    oifname "{p}" ct state established,related accept
    oifname "{p}" counter drop comment "tout le reste vers le LXC clamav"
    iifname "{p}" ct state established,related accept
    iifname "{p}" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }} counter drop
    iifname "{p}" ip saddr {lx} meta l4proto {{ tcp, udp }} th dport {{ 53, 80, 443 }} accept comment "freshclam"
    iifname "{p}" counter drop
  }}
  chain input {{
    type filter hook input priority -210; policy accept;
    iifname "{p}" ct state established,related accept
    iifname "{p}" counter drop comment "le LXC clamav ne parle pas a l hote"
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {lx} oifname != "{p}" ip daddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} masquerade
  }}
}}
"""


def reseau(c: dict, run=subprocess.run) -> None:
    """Table nftables (nft -c puis nft -f) AVANT que le pont soit levé : sans filtre, pas de pont (fail-closed)."""
    p = c["pont"]
    verifier_pont(c)
    os.makedirs(os.path.dirname(NFT_FICHIER), mode=0o755, exist_ok=True)
    tmp = NFT_FICHIER + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(regles_nft(c))
    if run(["nft", "-c", "-f", tmp], capture_output=True).returncode != 0:
        os.unlink(tmp)
        audit("clamav_reseau_refuse")
        raise RuntimeError("règles nftables refusées par nft -c — rien n'est chargé")
    os.replace(tmp, NFT_FICHIER)
    if run(["nft", "-f", NFT_FICHIER], capture_output=True).returncode != 0:
        if run(["ip", "link", "show", p], capture_output=True).returncode == 0:
            run(["ip", "link", "set", p, "down"], capture_output=True)
        audit("clamav_reseau_refuse", motif="nft_f")
        raise RuntimeError("nft -f a échoué — pont laissé baissé")
    if run(["ip", "link", "show", p], capture_output=True).returncode != 0:
        run(["ip", "link", "add", p, "type", "bridge"], check=True, capture_output=True)
    run(["ip", "addr", "replace", f"{c['ip_pont']}/{c['prefixe']}", "dev", p], check=True, capture_output=True)
    run(["ip", "link", "set", p, "up"], check=True, capture_output=True)
    audit("clamav_reseau_pose", client=c["client"], pont=p)


# ─── Base SBX tirée de gk2 ────────────────────────────────────────────────────
def verifier_paquet(donnees: bytes, pub_pem: bytes) -> dict:
    """Signature Ed25519 (clé épinglée), forme, noms de fichiers et lignes de signatures. ValueError sinon."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    try:
        p = json.loads(donnees)
        charge = base64.b64decode(p["charge"], validate=True)
        sig = base64.b64decode(p["signature"], validate=True)
        serialization.load_pem_public_key(pub_pem).verify(sig, charge)
        c = json.loads(charge)
    except InvalidSignature:
        raise ValueError("signature invalide")
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError(f"paquet illisible ({type(e).__name__})")
    if c.get("version") != 1 or not isinstance(c.get("serie"), int) or not isinstance(c.get("fichiers"), dict):
        raise ValueError("paquet : forme inattendue")
    for nom, texte in c["fichiers"].items():
        if nom != "sbx.hsb" and not RE_YARA.fullmatch(nom):
            raise ValueError(f"paquet : fichier {nom!r} refusé")
        if not isinstance(texte, str):
            raise ValueError("paquet : contenu non textuel")
        if nom == "sbx.hsb" and not all(RE_LIGNE_HSB.fullmatch(x) for x in texte.splitlines() if x):
            raise ValueError("paquet : ligne de signature invalide")
    if "sbx.hsb" not in c["fichiers"] or f"Sbx.Canari-s{c['serie']}" not in c["fichiers"]["sbx.hsb"]:
        raise ValueError("paquet : sbx.hsb ou canari de la série absent")
    return c


def telecharger(url: str, maxi: int = PAQUET_MAX) -> bytes:
    import urllib.request  # noqa: PLC0415
    with urllib.request.urlopen(url, timeout=30) as r:          # noqa: S310 — URL bornée au client (lire_conf)
        b = r.read(maxi + 1)
    if len(b) > maxi:
        raise ValueError("paquet trop grand")
    return b


S_PREPARER = 'set -eu; rm -rf "$1"; mkdir -m 0755 "$1"'
S_ECRIRE = 'set -eu; [ -L "$1/$2" ] && exit 6; umask 022; cat > "$1/$2"'
S_ESSAI = r'''set -u; t="$(mktemp)"; trap 'rm -f "$t"' EXIT; cat > "$t"; clamscan --no-summary --stdout -d "$1" "$t" 2>/dev/null'''
S_BASCULER = r'''set -eu; d="$1"; e="$2"; a="$3"; rm -rf "$a"; mkdir -m 0700 "$a"
for f in "$d"/sbx.hsb "$d"/sbx-*.yar; do [ -f "$f" ] && [ ! -L "$f" ] && cp -p "$f" "$a"/; done
rm -f "$d"/sbx-*.yar
for f in "$e"/*; do chown clamav:clamav "$f"; chmod 0644 "$f"; mv -f "$f" "$d"/; done'''
S_RESTAURER = r'''set -u; d="$1"; a="$2"; rm -f "$d"/sbx.hsb "$d"/sbx-*.yar
for f in "$a"/*; do [ -f "$f" ] && mv -f "$f" "$d"/; done; rm -rf "$a"'''
S_NETTOYER = 'rm -rf "$1"'
S_RSS = r'''p="$(pidof clamd 2>/dev/null | cut -d' ' -f1)"; [ -n "$p" ] || exit 4; sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB/\1/p' "/proc/$p/status"'''


def clamd(hote: str, port: int, commande: bytes, flux: bytes | None = None, delai: float = 10.0) -> str:
    with socket.create_connection((hote, port), timeout=delai) as s:
        s.settimeout(delai)
        s.sendall(commande)
        if flux is not None:
            s.sendall(struct.pack(">I", len(flux)) + flux + struct.pack(">I", 0))
        rep = b""
        while len(rep) < 65536:
            b = s.recv(4096)
            if not b:
                break
            rep += b
            if rep.endswith(b"\0"):
                break
    return rep.rstrip(b"\0\n ").decode("utf-8", "replace")


def serie_chargee(c: dict, client=clamd) -> int | None:
    try:
        m = re.search(r"Sbx\.Canari-s(\d+)(?:\.UNOFFICIAL)? FOUND", client(c["ip_lxc"], c["port"], b"zINSTREAM\0", CANARI))
    except OSError:
        return None
    return int(m.group(1)) if m else None


def tirer_sbx(c: dict, etat: dict, attacher, client=clamd, charger=telecharger, attendre=time.sleep) -> dict:
    """Tire, vérifie, essaie, bascule, recharge, vérifie le canari ; sinon retour arrière. Rend l'état « sbx »."""
    with open(c["cle_publique"], "rb") as f:
        pub = f.read()
    paquet = verifier_paquet(charger(c["source_sbx"]), pub)
    serie = paquet["serie"]
    try:
        emis = dt.datetime.strptime(str(paquet.get("emis")), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise ValueError("paquet : date d'émission illisible")
    age = (dt.datetime.now(dt.timezone.utc) - emis).total_seconds() / 86400
    if age > c["sbx_age_max_jours"] or age < -1:
        audit("clamav_sbx_refuse", motif="perime", serie=serie, age_jours=round(age, 1))
        raise ValueError(f"paquet émis il y a {age:.1f} j (au plus {c['sbx_age_max_jours']}) : refusé")
    prec = max(lire_serie_max(), (etat.get("sbx") or {}).get("serie") or 0)
    if serie < prec:
        audit("clamav_sbx_refuse", motif="serie_ancienne", serie=serie, courante=prec)
        raise ValueError(f"série {serie} plus ancienne que la série posée {prec} (rejeu refusé)")
    if serie == prec and serie_chargee(c, client) == serie:
        return etat.get("sbx") or {}
    try:
        if attacher("sh", "-c", S_PREPARER, "sh", ESSAI).returncode != 0:
            raise RuntimeError("répertoire d'essai non créé")
        for nom, texte in paquet["fichiers"].items():
            if attacher("sh", "-c", S_ECRIRE, "sh", ESSAI, nom, entree=texte.encode()).returncode != 0:
                raise RuntimeError(f"{nom} non écrit")
        essai = attacher("sh", "-c", S_ESSAI, "sh", ESSAI, entree=CANARI, timeout=300)
        sortie = essai.stdout.decode() if isinstance(essai.stdout, bytes) else (essai.stdout or "")
        if f"Sbx.Canari-s{serie}" not in sortie:
            audit("clamav_sbx_refuse", motif="essai", serie=serie)
            raise RuntimeError("base SBX refusée à l'essai (clamscan)")
        if attacher("sh", "-c", S_BASCULER, "sh", DB_DIR, ESSAI, AVANT).returncode != 0:
            attacher("sh", "-c", S_RESTAURER, "sh", DB_DIR, AVANT)
            raise RuntimeError("bascule impossible — base précédente remise")
        try:
            client(c["ip_lxc"], c["port"], b"zRELOAD\0")
        except OSError:
            pass
        charge = None
        for _ in range(30):
            attendre(2)
            charge = serie_chargee(c, client)
            if charge == serie:
                break
        if charge != serie:
            attacher("sh", "-c", S_RESTAURER, "sh", DB_DIR, AVANT)
            try:
                client(c["ip_lxc"], c["port"], b"zRELOAD\0")
                attendre(5)
                final = client(c["ip_lxc"], c["port"], b"zPING\0")
            except OSError:
                final = "injoignable"
            audit("clamav_sbx_retour_arriere", serie=serie, clamd_final=final[:16])
            raise RuntimeError("clamd n'a pas chargé la nouvelle base — base précédente remise")
        attacher("sh", "-c", S_NETTOYER, "sh", AVANT)
        ecrire_serie_max(serie)
    finally:
        attacher("sh", "-c", S_NETTOYER, "sh", ESSAI)
    n = paquet["fichiers"]["sbx.hsb"].count("\n")
    out = {"serie": serie, "nombre": n, "yara": sum(1 for k in paquet["fichiers"] if k.endswith(".yar")),
           "maj": maintenant(), "empreinte": hashlib.sha256(json.dumps(paquet["fichiers"], sort_keys=True).encode()).hexdigest()[:16]}
    audit("clamav_sbx_pose", serie=serie, signatures=n)
    return out


def lire_serie_max() -> int:
    """Plus haute série posée, dans un fichier À PART (l'état peut être réécrit) : anti-rejeu."""
    try:
        with open(SERIE_FICHIER, encoding="ascii") as f:
            v = f.read(32).strip()
        return int(v) if v.isdigit() else 0
    except OSError:
        return 0


def ecrire_serie_max(serie: int) -> None:
    if serie <= lire_serie_max():
        return
    os.makedirs(os.path.dirname(SERIE_FICHIER), mode=0o755, exist_ok=True)
    tmp = SERIE_FICHIER + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(str(int(serie)))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, SERIE_FICHIER)


def garde(c: dict, attacher) -> dict:
    r = attacher("sh", "-c", S_RSS, timeout=20)
    s = (r.stdout.decode() if isinstance(r.stdout, bytes) else (r.stdout or "")).strip()
    g = {"rss_max_mo": c["rss_max_mo"], "t": maintenant()}
    if r.returncode != 0 or not s.isdigit():
        return {**g, "rss_mo": None, "garde": "inconnu"}
    rss = round(int(s) / 1024, 1)
    g["rss_mo"] = rss
    if rss > c["rss_max_mo"]:
        attacher("systemctl", "stop", "clamav-daemon", timeout=120)
        audit("clamav_garde_memoire", rss_mo=rss, rss_max_mo=c["rss_max_mo"], decision="clamd_arrete")
        return {**g, "garde": "depasse"}
    return {**g, "garde": "ok"}
