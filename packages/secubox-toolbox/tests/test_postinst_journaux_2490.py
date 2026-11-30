# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""#2490 puis #3916 — le parent partagé /var/log/secubox appartient à root:root 0755 ; la Toolbox ne le crée que s'il
manque et ne le réattribue JAMAIS (réattribuer faisait re-chowner récursivement tout /var/log/secubox par systemd)."""
import re
from pathlib import Path

POSTINST = (Path(__file__).resolve().parents[1] / "debian" / "postinst").read_text(encoding="utf-8")
_CODE = "\n".join(x for x in POSTINST.splitlines() if not x.lstrip().startswith("#"))


def test_le_parent_n_est_cree_que_s_il_manque_en_root_0755():
    m = re.findall(r"^\s*\[ -d /var/log/secubox \] \|\| install -d -m (\d+) -o (\S+) -g (\S+) /var/log/secubox\s*$", _CODE, re.M)
    assert m == [("0755", "root", "root")], m


def test_le_parent_n_est_jamais_reattribue_ni_ferme():
    """Régressions #511 (0750 cassait les tableaux de bord WAF et SOC) et #3916 (chown récursif par systemd)."""
    assert not re.search(r"\bch(own|grp|mod)\b[^\n]*\s/var/log/secubox/?(\s|$)", _CODE, re.M)
    assert not re.search(r"^\s*install -d[^\n]*-o secubox-toolbox[^\n]*\s/var/log/secubox\s*$", _CODE, re.M)
