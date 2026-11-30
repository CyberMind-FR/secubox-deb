# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SBX-SIEM :: collecteur N0 (#4119) — sessions SSH ouvertes, usage de sudo, installations de paquets.

Passage minuté (root, oneshot) : lit le journal système (sshd, sudo) depuis le dernier curseur et la suite de
/var/log/dpkg.log depuis le dernier décalage, puis ajoute une ligne JSON par événement dans /var/lib/secubox/siem/
(root:secubox 0640, lu par le SOC). Les règles auditd `-w` sont inertes sur le noyau de gk2 : on lit les journaux.
Les sudo des comptes de service `secubox*` sont seulement comptés (bruit de fond attendu).
Une session SSH ouverte depuis une adresse publique (hors LAN et maillage) est marquée `hors_confiance`.
"""
from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Iterable, List, Optional

try:
    from . import siem_tendances as T
except ImportError:                    # lancé comme script par l'unité root
    import siem_tendances as T  # type: ignore[no-redef]

DOSSIER = Path(os.environ.get("SECUBOX_SIEM_DOSSIER", "/var/lib/secubox/siem"))
DPKG_LOG = Path(os.environ.get("SECUBOX_SIEM_DPKG", "/var/log/dpkg.log"))
RACINE = os.environ.get("SECUBOX_SIEM_RACINE", "")
# Configuration surveillée par empreinte (#4131) : les règles auditd `-w` sont inertes sur gk2. Les secrets ne sont
# JAMAIS lus : tout chemin sous un dossier « secrets » est écarté avant ouverture.
CONFIG_SURVEILLEE = ("/etc/secubox/*.toml", "/etc/secubox/*/*.toml", "/etc/sudoers", "/etc/sudoers.d/*",
                     "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/etc/nftables.conf",
                     "/etc/haproxy/haproxy.cfg", "/root/.ssh/authorized_keys")
# Capteurs écrits dans des dossiers fermés au SOC (#4133) : seul l'horodatage est relevé, jamais le contenu.
SONDES_FERMEES = ("/var/lib/secubox/antirootkit/pouls.json", "/var/lib/secubox/sentinel/overlay")
TAILLE_CONFIG_MAX = 2 * 1024 * 1024
TAILLE_MAX = 4 * 1024 * 1024        # au-delà, on garde la seconde moitié du fichier
_SSH = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port \d+")
_SUDO = re.compile(r"^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$")
# httplog : « ip:port [date] front back/serv Tq/Tw/Tc/Tr/Ta statut octets - - ETAT … » ; tcplog : sans statut.
_HAPROXY = re.compile(r"^\[?([0-9a-fA-F:.]+?)\]?:\d+ \[[^]]+\] (\S+) (\S+) \S+ (?:(\d{3}) )?\d+ (?:\S+ \S+ )?([-A-Za-z]{2,4})")
_DPKG = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (status installed|remove|purge) (\S+?)(?::\S+)? (\S+)")


def hors_confiance(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def lire_ssh(message: str, ts: float) -> Optional[dict]:
    m = _SSH.match(message)
    if not m:
        return None
    return {"ts": ts, "quoi": "ssh_ouvert", "methode": m.group(1), "compte": m.group(2), "ip": m.group(3),
            "hors_confiance": hors_confiance(m.group(3))}


def lire_sudo(message: str, ts: float) -> Optional[dict]:
    m = _SUDO.match(message)
    if not m:
        return None
    return {"ts": ts, "quoi": "sudo", "compte": m.group(1), "cible": m.group(2), "commande": m.group(3)[:200]}


def lire_haproxy(message: str, ts: float) -> Optional[dict]:
    m = _HAPROXY.match(message)
    if not m:
        return None
    return {"ts": ts, "quoi": "haproxy", "ip": m.group(1), "frontal": m.group(2), "arriere": m.group(3),
            "statut": int(m.group(4)) if m.group(4) else None, "etat": m.group(5)}


def lire_dpkg(ligne: str) -> Optional[dict]:
    m = _DPKG.match(ligne)
    if not m:
        return None
    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp()
    action = "installe" if m.group(2) == "status installed" else m.group(2)
    return {"ts": ts, "quoi": action, "paquet": m.group(3), "version": m.group(4)}


def _secret(chemin: str) -> bool:
    return "secret" in chemin.lower() or "/private" in chemin


def empreintes() -> dict:
    out = {}
    for motif in CONFIG_SURVEILLEE:
        for vrai in sorted(glob.glob(RACINE + motif)):
            chemin = vrai[len(RACINE):] if RACINE else vrai
            if _secret(chemin):
                continue
            try:
                fd = os.open(vrai, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if not os.path.stat.S_ISREG(st.st_mode) or st.st_size > TAILLE_CONFIG_MAX:
                    continue
                h = hashlib.sha256()
                while True:
                    bloc = os.read(fd, 65536)
                    if not bloc:
                        break
                    h.update(bloc)
                out[chemin] = h.hexdigest()[:16]
            finally:
                os.close(fd)
    return out


def changements_config(avant: dict, apres: dict, ts: float) -> List[dict]:
    if not avant:
        return []                           # premier passage : référence, aucun événement
    evts = []
    for c in sorted(set(avant) | set(apres)):
        a, b = avant.get(c), apres.get(c)
        if a != b:
            quoi = "cree" if a is None else "supprime" if b is None else "modifie"
            evts.append({"ts": ts, "quoi": "config_" + quoi, "chemin": c, "avant": a, "apres": b})
    return evts


def compteurs_nft() -> dict:
    """Compteurs nft NOMMÉS (#4135) : {"table/nom": paquets}. Aucune règle n'est modifiée ; 0,15 s sur gk2."""
    try:
        sortie = subprocess.run(["nft", "-j", "list", "counters"], capture_output=True, text=True, timeout=60).stdout
        objets = json.loads(sortie).get("nftables", [])
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        return {}
    out = {}
    for o in objets:
        c = o.get("counter") if isinstance(o, dict) else None
        if isinstance(c, dict) and isinstance(c.get("packets"), int):
            out[f"{c.get('table')}/{c.get('name')}"] = c["packets"]
    return out


def deltas_nft(avant: dict, apres: dict, ts: float) -> List[dict]:
    if not avant:
        return []                           # premier passage : référence
    evts = []
    for k, v in sorted(apres.items()):
        d = v - avant.get(k, v)
        if d < 0:                           # règles rechargées : compteur remis à zéro
            d = v
        if d > 0:
            table, _, nom = k.partition("/")
            evts.append({"ts": ts, "quoi": "nft", "table": table, "compteur": nom, "paquets": d})
    return evts


def sondes() -> dict:
    out = {}
    for c in SONDES_FERMEES:
        try:
            st = os.stat(RACINE + c)
        except OSError:
            continue
        out[c] = {"mtime": st.st_mtime, "taille": st.st_size}
    return out


def _ajouter(nom: str, evts: Iterable[dict]) -> int:
    f = DOSSIER / nom
    lignes = [json.dumps(e, ensure_ascii=False) + "\n" for e in evts]
    with open(f, "a", encoding="utf-8") as h:
        h.writelines(lignes)
    try:
        if f.stat().st_size > TAILLE_MAX:
            garde = f.read_bytes()[-TAILLE_MAX // 2:]
            garde = garde[garde.find(b"\n") + 1:]
            tmp = f.with_suffix(".tmp")
            tmp.write_bytes(garde)
            os.chmod(tmp, 0o640)
            os.replace(tmp, f)
    except OSError:
        pass
    return len(lignes)


def _etat() -> dict:
    try:
        return json.loads((DOSSIER / "collecte-etat.json").read_text())
    except (OSError, ValueError):
        return {}


def _ecrire_etat(e: dict) -> None:
    tmp = DOSSIER / "collecte-etat.json.tmp"
    tmp.write_text(json.dumps(e))
    os.replace(tmp, DOSSIER / "collecte-etat.json")


def journal(curseur: Optional[str], stats: Optional[dict] = None) -> tuple[List[dict], List[dict], Optional[str], int, List[dict]]:
    """Tout le journal système depuis le curseur, champs réduits (#4139) : SSH, sudo et HAProxy deviennent des événements ;
    chaque ligne est COMPTÉE dans `stats` (par source et par gravité) pour les tendances, sans rien garder de son texte."""
    cmd = ["journalctl", "-o", "json", "--no-pager", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,PRIORITY"]
    cmd += ["--after-cursor", curseur] if curseur else ["--since", "-10min"]
    sortie = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    ssh, sudo, dernier, services, hap = [], [], curseur, 0, []
    for ligne in sortie.splitlines():
        try:
            d = json.loads(ligne)
        except ValueError:
            continue
        dernier = d.get("__CURSOR") or dernier
        if stats is not None:
            _compter(stats, d)
        if d.get("SYSLOG_IDENTIFIER") not in ("sshd", "sshd-session", "sudo", "haproxy"):
            continue
        msg = d.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        ts = int(d.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6
        if d.get("SYSLOG_IDENTIFIER") == "haproxy":
            e = lire_haproxy(msg, ts)
            if e:
                hap.append(e)
        elif d.get("SYSLOG_IDENTIFIER") == "sudo":
            e = lire_sudo(msg, ts)
            if e and e["compte"].startswith("secubox"):
                services += 1               # sudoers des services (~1 300/h sur gk2) : comptés, pas journalisés
            elif e:
                sudo.append(e)
        else:
            e = lire_ssh(msg, ts)
            if e:
                ssh.append(e)
    return ssh, sudo, dernier, services, hap


def _compter(stats: dict, d: dict) -> None:
    stats["journal"] = stats.get("journal", 0) + 1
    try:
        prio = int(d.get("PRIORITY", 6))
    except (TypeError, ValueError):
        prio = 6
    if prio <= 3:
        stats["erreurs"] = stats.get("erreurs", 0) + 1
    elif prio == 4:
        stats["avertissements"] = stats.get("avertissements", 0) + 1
    src = d.get("SYSLOG_IDENTIFIER")
    src = src if isinstance(src, str) and src else "?"
    sources = stats.setdefault("sources", {})
    sources[src[:40]] = sources.get(src[:40], 0) + 1


def requetes_dns(curseur: Optional[str]) -> tuple[int, Optional[str]]:
    """Lignes de l'espace de journal « dns » (Unbound, #4137) depuis le curseur : un compte, rien d'autre."""
    cmd = ["journalctl", "--namespace=dns", "-o", "cat", "-q", "--no-pager", "--show-cursor"]
    cmd += ["--after-cursor", curseur] if curseur else ["--since", "-5min"]
    try:
        sortie = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return 0, curseur
    n, nouveau = 0, curseur
    for ligne in sortie.splitlines():
        if ligne.startswith("-- cursor: "):
            nouveau = ligne[len("-- cursor: "):].strip()
        elif ligne:
            n += 1
    return n, nouveau


def charge_memoire() -> tuple[Optional[float], Optional[float]]:
    try:
        charge = float(Path(RACINE + "/proc/loadavg").read_text().split()[0])
        info = dict(x.split(":", 1) for x in Path(RACINE + "/proc/meminfo").read_text().splitlines() if ":" in x)
        total = int(info["MemTotal"].split()[0])
        dispo = int(info["MemAvailable"].split()[0])
        return charge, round(100.0 * (total - dispo) / total, 1)
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError):
        return None, None


def tendances(n: dict, stats: dict, dns: int, maintenant: float) -> None:
    f = DOSSIER / "tendances.json"
    try:
        tend = json.loads(f.read_text())
    except (OSError, ValueError):
        tend = {}
    charge, mem = charge_memoire()
    compteurs = {k: stats.get(k, 0) for k in ("journal", "erreurs", "avertissements")}
    compteurs.update({"dns": dns, "ssh": n["ssh"], "sudo": n["sudo"], "sudo_services": n["sudo_services"],
                      "paquets": n["paquets"], "haproxy": n["haproxy"], "config": n["config"], "drops": n["nft"]})
    T.cumuler(tend, maintenant, compteurs, stats.get("sources"), charge, mem)
    T.elaguer(tend, maintenant)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(tend, separators=(",", ":")))
    os.chmod(tmp, 0o640)
    os.replace(tmp, f)


def dpkg(etat: dict) -> List[dict]:
    try:
        st = DPKG_LOG.stat()
    except OSError:
        return []
    pos = etat.get("dpkg_pos", 0) if etat.get("dpkg_ino") == st.st_ino and etat.get("dpkg_pos", 0) <= st.st_size else 0
    if "dpkg_ino" not in etat:
        pos = st.st_size                    # premier passage : on part de maintenant, pas de tout l'historique
    with open(DPKG_LOG, "rb") as h:
        h.seek(pos)
        brut = h.read()
    fin = brut.rfind(b"\n") + 1
    etat["dpkg_ino"], etat["dpkg_pos"] = st.st_ino, pos + fin
    return [e for e in (lire_dpkg(x) for x in brut[:fin].decode("utf-8", "replace").splitlines()) if e]


def main() -> int:
    DOSSIER.mkdir(parents=True, exist_ok=True)
    etat = _etat()
    stats: dict = {}
    ssh, sudo, curseur, services, hap = journal(etat.get("curseur"), stats)
    dns, curseur_dns = requetes_dns(etat.get("curseur_dns"))
    paquets = dpkg(etat)
    emp = empreintes()
    config = changements_config(etat.get("config", {}), emp, time.time())
    etat["config"] = emp
    nft = compteurs_nft()
    drops = deltas_nft(etat.get("nft", {}), nft, time.time())
    if nft:
        etat["nft"] = nft
    n = {"sudo_services": services, "ssh": _ajouter("ssh-sessions.jsonl", ssh), "sudo": _ajouter("sudo.jsonl", sudo),
         "paquets": _ajouter("paquets.jsonl", paquets), "haproxy": _ajouter("haproxy.jsonl", hap),
         "config": _ajouter("config.jsonl", config), "nft": _ajouter("drops.jsonl", drops)}
    if curseur:
        etat["curseur"] = curseur
    if curseur_dns:
        etat["curseur_dns"] = curseur_dns
    try:
        tendances(n, stats, dns, time.time())
    except OSError:
        pass
    tmp = DOSSIER / "sondes.json.tmp"
    tmp.write_text(json.dumps(sondes()))
    os.chmod(tmp, 0o640)
    os.replace(tmp, DOSSIER / "sondes.json")
    etat["passage"] = time.time()
    etat["dernier"] = n
    _ecrire_etat(etat)
    print(json.dumps(n))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
