# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4757 — trois échecs constatés sur gk2 (0.1.0, 15/12), un test par cause."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent
CYCLE = (ICI / "debian" / "secubox-sites-miroir.service").read_text()
POSER = (ICI / "debian" / "secubox-sites-miroir-poser.service").read_text()


def _directive(unite: str, cle: str) -> list:
    return [m.group(1).strip() for m in re.finditer(rf"^{cle}=(.*)$", unite, re.M)]


# (1) LoadCredential n'a pas de préfixe « - » : systemd 257 a créé un credential nommé « -signature » (constaté par
# systemd-run sur gk2), et 243/CREDENTIALS quand la clé manquait. Optionnel = SetCredential= vide en défaut.

def test_loadcredential_sans_prefixe_tiret_et_defaut_vide():
    lc = _directive(CYCLE, "LoadCredential")
    assert lc == ["signature:/etc/secubox/secrets/sites-miroir-signature.key"]
    # 0.1.2 : la valeur vide est rejetée dans un fichier d'unité (test_noeuds_4757.py) ; repli « absente ».
    assert _directive(CYCLE, "SetCredential") == ["signature:absente"]


def test_credential_vide_refus_clair(sm, tmp_path, monkeypatch):
    (tmp_path / "cred").mkdir()
    (tmp_path / "cred" / "signature").write_bytes(b"")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "cred"))
    with pytest.raises(sm.Refus, match="clé de signature absente"):
        sm.charger_cle()


# (2) nginx -t dans poser : il ouvre TOUS les access_log/error_log (/var/log/nginx -> /data/log/nginx sur gk2),
# le fichier pid, et crée un socket par `listen` (AF_INET/AF_INET6) : « Read-only file system » puis
# « socket() 10.10.0.1:8799 failed (97) » constatés sous les propriétés de l'unité.

def test_poser_nginx_t_peut_ouvrir_ses_journaux_et_ses_sockets():
    chemins = " ".join(_directive(POSER, "ReadWritePaths")).split()
    assert "-/var/log/nginx" in chemins and "-/run/nginx.pid" in chemins
    assert "-/var/log/nginx/error.log" not in chemins
    assert set(_directive(POSER, "RestrictAddressFamilies")[0].split()) == {"AF_UNIX", "AF_INET", "AF_INET6"}
    assert _directive(POSER, "IPAddressDeny") == ["any"]


def test_profil_poser_couvre_ce_que_nginx_t_ouvre_sur_gk2():
    p = (ICI / "apparmor" / "secubox-sites-miroir-poser").read_text()
    for regle in ("/{var/log,data/log}/nginx/{,**} rw,", "/run/nginx.pid rwk,", "/var/lib/secubox/** r,",
                  "@{PROC}/cmdline r,", "network inet stream,", "network inet6 stream,"):
        assert regle in p


# (3) audit.log : root:secubox… en fait secubox:secubox 0660 avec ACL « group::r-- », chaque compte écrivain a
# SA propre ACL u:<compte>:w (patron sas-telnet, sas-analyse). Le groupe secubox ne suffit pas.

def test_postinst_pose_l_acl_d_ecriture_d_audit():
    post = (ICI / "debian" / "postinst").read_text()
    assert "setfacl -m u:secubox-sites-miroir:w /var/log/secubox/audit.log" in post
    ctrl = (ICI / "debian" / "control").read_text()
    assert re.search(r"^\s*acl,?$", ctrl, re.M)
