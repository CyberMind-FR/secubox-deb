# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Voix fixes des émissions (#4079)."""
import json

import pytest

from emissions import reglages
from emissions.voix import VOIX, charge_voix


def test_voix_du_catalogue_conçue_et_figee():
    c = charge_voix("Bonjour.", "marc", "mp3")
    assert c["voice"] == "default" and c["language"] == "fr"
    assert c["instruct"] == VOIX["marc"]["instruct"] and c["seed"] == VOIX["marc"]["seed"]
    assert len({v["seed"] for v in VOIX.values()}) == len(VOIX)


def test_profil_hors_catalogue_tel_quel():
    assert charge_voix("x", "demo0001", "wav") == {"model": "tts-1", "input": "x", "voice": "demo0001",
                                                   "response_format": "wav"}


def test_ancien_nom_openai_remplace_par_defaut(tmp_path):
    (tmp_path / "reglages.json").write_text(json.dumps({"voix1": "nova", "voix2": "onyx"}))
    r = reglages.lire(tmp_path, tmp_path / "absent.toml")
    assert (r["voix1"], r["voix2"]) == ("claire", "marc")
    with pytest.raises(ValueError):
        reglages.modifier({"voix1": "nova"}, tmp_path)
