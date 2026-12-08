# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4591 : un piège DNS (zone `redirect` d'un fichier de CONTEXTE) n'est jamais réémis dans le 92, même si une liste le bloque."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "common"))
from secubox_unbound import listes as L  # noqa: E402

PIEGE = """server:
    log-local-actions: yes
    local-zone: "ipv4update.st." redirect
    local-data: "ipv4update.st. 60 IN A 192.168.1.200"
"""
ADBLOCK = """server:
    local-zone: "ipv4update.st." always_nxdomain
    local-zone: "sub.ipv4update.st." always_nxdomain
    local-zone: "ads.example." always_nxdomain
"""
ACL = "server:\n    access-control: 192.168.0.0/16 allow\n"


def _ecrire(d: Path, fichiers: dict) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    for n, t in fichiers.items():
        (d / n).write_text(t)
    return d


def _zones(texte: str) -> set:
    return set(re.findall(r'^\s*local-zone: "([^"]+)" ', texte, re.M))


def test_piege_du_contexte_jamais_reemis(tmp_path):
    src = _ecrire(tmp_path / "s", {"95-secubox-adblock.conf": ADBLOCK})
    ctx = _ecrire(tmp_path / "c", {"10-acl.conf": ACL, "91-secubox-pieges.conf": PIEGE})
    texte, _ = L.compiler(sorted(src.glob("*.conf")), sorted(ctx.glob("*.conf")))
    z = _zones(texte)
    assert "ipv4update.st." not in z                # le piège garde la main : aucune déclaration en double
    assert "ads.example." in z                      # le reste de la liste est intact
    # Un sous-domaine listé à part reste bloqué (plus précis que le piège : NXDOMAIN, jamais résolu ailleurs).
    assert "sub.ipv4update.st." in z


def test_sans_piege_la_liste_reste_emise(tmp_path):
    src = _ecrire(tmp_path / "s", {"95-secubox-adblock.conf": ADBLOCK})
    ctx = _ecrire(tmp_path / "c", {"10-acl.conf": ACL})
    texte, _ = L.compiler(sorted(src.glob("*.conf")), sorted(ctx.glob("*.conf")))
    assert "ipv4update.st." in _zones(texte)
