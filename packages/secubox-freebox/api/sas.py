# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SecuBox-Deb :: freebox :: sas telnet (#4439)

Ce que le sas telnet (secubox-sas-telnet, #4393) demande au port 23 du WAN, lu dans SA configuration
(/etc/secubox/sas-telnet.toml, sans secret, lisible par le groupe secubox-sas-telnet dont secubox-freebox est membre).
Lecture seule : jamais d'écriture ni d'appel au sas. On suit la DEMANDE (redirection_wan, mode), pas l'état instantané
du battement : la preuve d'isolement coupe et repose la redirection nft toutes les heures, la Freebox ne doit pas suivre ce
battement (écritures inutiles). Sas coupé ou désinstallé ⇒ la redirection Freebox n'a plus lieu d'être.
"""
import os
import tomllib

CONF = "/etc/secubox/sas-telnet.toml"
BINAIRE = "/usr/sbin/sbx-sas-hote"            # présent ⇔ paquet installé (la conf, fichier de conf, survit à « apt remove »)
TAILLE_MAX = 64 * 1024


def etat(conf=CONF, binaire=BINAIRE):
    """{"installe", "lisible", "voulu", "mode"} ; voulu = None si la demande est illisible (aucune action n'en découle)."""
    if not os.path.exists(binaire):
        return {"installe": False, "lisible": True, "voulu": False, "mode": None}
    try:
        fd = os.open(conf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            brut = f.read(TAILLE_MAX + 1)
        if len(brut) > TAILLE_MAX:
            raise ValueError("trop grand")
        c = tomllib.loads(brut.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return {"installe": True, "lisible": False, "voulu": None, "mode": None}
    mode = c.get("mode") if c.get("mode") in ("arret", "observation", "actif") else None
    voulu = c.get("redirection_wan") is True and mode in ("observation", "actif")
    return {"installe": True, "lisible": True, "voulu": voulu, "mode": mode}
