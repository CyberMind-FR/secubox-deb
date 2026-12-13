# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 Partie C : récupération des octets BRUTS d'une charge collectée (charges/<sha>.zip, WinZip-AES « infected »)
par son sha256, pour la détonation. Jamais d'exécution : octets rendus pour pose hors-ligne dans le clone."""
import hashlib

from devicelab import passage
from sas_banc import zipae

BANC_ID = "20261213113041-7b188544"
BRUT = b"\x7fELF" + b"mips-payload" * 50


def _banc(tmp_path, sha, octets):
    """Écrit un passage du banc avec charges/<sha>.zip = zip AES « infected », entrée nommée <sha>."""
    d = tmp_path / "passages" / BANC_ID / "charges"
    d.mkdir(parents=True)
    (d / (sha + ".zip")).write_bytes(zipae.ecrire([(sha, octets)]))
    return tmp_path / "passages"


def test_charge_collectee_rendue_et_verifiee(tmp_path):
    sha = hashlib.sha256(BRUT).hexdigest()
    banc = _banc(tmp_path, sha, BRUT)
    assert passage.charge_collectee(sha, banc=banc) == BRUT


def test_charge_collectee_sha_non_concordant_refuse(tmp_path):
    # le fichier est nommé par un sha qui NE correspond PAS au contenu : revérification du contenu => rien
    faux = "a" * 64
    banc = _banc(tmp_path, faux, BRUT)
    assert passage.charge_collectee(faux, banc=banc) is None


def test_charge_collectee_absente(tmp_path):
    (tmp_path / "passages").mkdir()
    assert passage.charge_collectee("b" * 64, banc=tmp_path / "passages") is None


def test_charge_collectee_sha_invalide():
    assert passage.charge_collectee("pas-un-sha") is None
    assert passage.charge_collectee("") is None
