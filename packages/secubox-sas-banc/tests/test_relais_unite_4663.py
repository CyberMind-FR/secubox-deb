# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4663 : l'unité du relais crée elle-même le dossier du résultat (sinon 226/NAMESPACE, relais jamais appliqué)."""
from pathlib import Path

UNITE = Path(__file__).resolve().parents[1] / "systemd" / "secubox-sas-banc-relais.service"


def _directives(nom: str) -> list[str]:
    return [ligne.split("=", 1)[1].strip() for ligne in UNITE.read_text().splitlines() if ligne.startswith(nom + "=")]


def test_dossier_resultat_cree_par_systemd_et_conserve():
    assert _directives("RuntimeDirectory") == ["secubox-sas-banc-reglage"]
    assert _directives("RuntimeDirectoryPreserve") == ["yes"]


def test_aucun_readwritepaths_vers_un_chemin_runtime_non_cree():
    for valeur in _directives("ReadWritePaths"):
        assert "/run/secubox-sas-banc-reglage" not in valeur.split()
