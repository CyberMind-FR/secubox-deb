# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Isolation commune des suites de secubox-soc (#3723).

`defense_etat.publier_mode()` écrit `/run/secubox/sade-mode.json` après chaque changement de mode ou de liste
blanche : aucun test ne doit écrire ce fichier sur le poste qui lance la suite (un `/run/secubox` réel le lirait).
"""
import os
import tempfile

import pytest

# AVANT tout import de `api.main`, qui lit cette variable une fois (#3946) : les fichiers JSON et la base
# d'ingestion de l'API vont dans un dossier temporaire. `defense.db` n'en dépend pas : chaque suite la déplace par
# SECUBOX_SOC_DEFENSE_DB.
_ETAT = tempfile.TemporaryDirectory(prefix="soc-tests-")
os.environ["SECUBOX_SOC_DATA"] = _ETAT.name
# #4279 : le fil de fond des priorités ne tourne jamais pendant la suite (il lirait les vrais relevés de la machine)
os.environ["SECUBOX_SOC_PRIORITES_FOND"] = "0"
os.environ["SECUBOX_SOC_PRIORITES"] = os.path.join(_ETAT.name, "priorites.json")


@pytest.fixture(autouse=True)
def _fichier_sade_isole(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_SOC_SADE_MODE", str(tmp_path / "sade-mode.json"))
