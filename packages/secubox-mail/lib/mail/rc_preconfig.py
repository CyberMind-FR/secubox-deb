# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""Préconfiguration du greffon Roundcube ident_switch (#4738).

Sans elle, chaque usager du webmail peut faire ouvrir au conteneur une connexion IMAP/SMTP vers n'importe quel
hôte:port (SSRF). On pose `ident_switch.preconfig` (domaine de l'adresse → serveurs, verrouillés) et
`ident_switch.preconfig_only = true` : seuls ces domaines sont acceptés.

Entrées : Gmail (toujours) + chaque boîte externe déclarée (#4729, sortie JSON de `externes.py list` sur stdin, vue
sans secret). Sortie : bloc PHP sur stdout. Toute valeur hors motif est écartée, jamais recopiée telle quelle.
"""
import json
import re
import sys

RE_DOMAINE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$")
GMAIL = {"imap_host": "imap.gmail.com", "imap_port": 993, "smtp_host": "smtp.gmail.com", "smtp_port": 465}
BASE = {"gmail.com": GMAIL, "googlemail.com": GMAIL}


def _port(v, defaut: int) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        return defaut
    return p if 0 < p < 65536 else defaut


def _url(hote: str, port: int, implicite: tuple) -> str:
    return f"{'ssl' if port in implicite else 'tls'}://{hote}:{port}"


def entrees(externes: list) -> dict:
    out = dict(BASE)
    for e in externes:
        adr = str(e.get("adresse") or "").lower()
        dom = adr.rsplit("@", 1)[-1] if "@" in adr else ""
        hote = str(e.get("host") or "").lower()
        if not RE_DOMAINE.match(dom) or not RE_DOMAINE.match(hote) or dom in BASE:
            continue
        smtp = str(e.get("smtp_host") or "").lower()
        out[dom] = {"imap_host": hote, "imap_port": _port(e.get("port"), 993),
                    "smtp_host": smtp if RE_DOMAINE.match(smtp) else hote, "smtp_port": _port(e.get("smtp_port"), 465)}
    return out


def php(conf: dict) -> str:
    lignes = ["$config['ident_switch.preconfig'] = ["]
    for dom in sorted(conf):
        c = conf[dom]
        lignes += [f"    '{dom}' => [",
                   f"        'imap_host' => '{_url(c['imap_host'], c['imap_port'], (993,))}',",
                   f"        'smtp_host' => '{_url(c['smtp_host'], c['smtp_port'], (465,))}',",
                   "        'user' => 'email',",
                   "        'readonly' => true,",
                   "    ],"]
    lignes += ["];", "$config['ident_switch.preconfig_only'] = true;"]
    return "\n".join(lignes) + "\n"


def main() -> int:
    try:
        donnees = json.load(sys.stdin)
    except ValueError:
        donnees = {}
    externes = donnees.get("externes") if isinstance(donnees, dict) else None
    sys.stdout.write(php(entrees(externes if isinstance(externes, list) else [])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
