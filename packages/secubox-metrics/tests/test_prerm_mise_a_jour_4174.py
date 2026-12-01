# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4174 — une mise à jour ne doit jamais désactiver secubox-metrics (service éteint au redémarrage de gk2 du 30/11)."""
import re
from pathlib import Path

DEB = Path(__file__).resolve().parents[1] / "debian"


def _blocs_case(texte):
    return re.findall(r'case "\$1" in\n(.*?)\nesac', texte, re.S)


def test_prerm_ne_desactive_que_sur_remove():
    prerm = (DEB / "prerm").read_text()
    for bloc in _blocs_case(prerm):
        for branche in re.split(r"\n\s*;;", bloc):
            if "disable" in branche:
                entete = branche.strip().splitlines()[0]
                assert entete.strip().rstrip(")") == "remove", entete


def test_postinst_reactive_par_systemctl():
    postinst = (DEB / "postinst").read_text()
    assert "systemctl enable secubox-metrics.service" in postinst


def test_composants_absorbes_lances_une_seule_fois():
    assert (DEB / "prerm").read_text().count("maintscripts/*.prerm") == 1
    assert (DEB / "postinst").read_text().count("maintscripts/*.postinst") == 1
