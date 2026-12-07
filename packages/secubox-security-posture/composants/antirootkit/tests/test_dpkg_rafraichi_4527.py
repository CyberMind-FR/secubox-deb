# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4527 : un paquet installé après le démarrage du démon n'est plus signalé « non-dpkg »."""
import os

from api.dpkg_backing import DpkgIndex


def test_paquet_installe_apres_demarrage(tmp_path):
    info = tmp_path / "info"
    info.mkdir()
    (info / "a.list").write_text("/usr/bin/ancien\n")
    t = [0.0]
    idx = DpkgIndex(info_dir=str(info), recheck_s=30, clock=lambda: t[0])
    assert idx.is_backed("/usr/bin/ancien")
    (info / "b.list").write_text("/usr/sbin/sbx-sas-collecte\n")
    os.utime(info, ns=(1, 10**18))
    assert not idx.is_backed("/usr/sbin/sbx-sas-collecte")  # avant l'échéance : aucune relecture
    t[0] = 31.0
    assert idx.is_backed("/usr/sbin/sbx-sas-collecte")


def test_index_fourni_jamais_relu(tmp_path):
    idx = DpkgIndex(paths={"/bin/x"}, info_dir=str(tmp_path), recheck_s=0, clock=lambda: 99.0)
    assert idx.is_backed("/bin/x") and not idx.is_backed("/bin/y")
