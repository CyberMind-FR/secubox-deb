# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX-SIEM intégrité (#4121) : lecture de debsums, angle mort refermé, écart signalé en gravité haute."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import siem as S  # noqa: E402
from api import siem_integrite as I  # noqa: E402


def test_analyser_modifies_et_manquants():
    e = I.analyser("/usr/lib/secubox/waf/api/main.py\n",
                   "debsums: missing file /usr/sbin/wafctl (from secubox-waf-ng package)\n")
    assert e == [{"fichier": "/usr/lib/secubox/waf/api/main.py", "motif": "modifie"},
                 {"fichier": "/usr/sbin/wafctl", "motif": "manquant"}]


def _poser(tmp_path, monkeypatch, d):
    monkeypatch.setattr(S, "RACINE", tmp_path)
    f = tmp_path / "var/lib/secubox/siem/integrite.json"
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps(d))
    return {a["id"]: a for a in S.angles_morts(S.etat_sources(time.time()))}


def test_propre_referme_l_angle_mort(tmp_path, monkeypatch):
    a = _poser(tmp_path, monkeypatch, {"ts": time.time(), "paquets": 209, "ecarts": [], "erreur": ""})
    assert not {"integrite", "integrite_ecart", "integrite_erreur"} & set(a)


def test_ecart_et_erreur_signales(tmp_path, monkeypatch):
    a = _poser(tmp_path, monkeypatch, {"ts": time.time(), "paquets": 3, "erreur": "debsums code 1",
                                       "ecarts": [{"fichier": "/usr/sbin/wafctl", "motif": "manquant"}]})
    assert a["integrite_ecart"]["gravite"] == "haute" and "/usr/sbin/wafctl" in a["integrite_ecart"]["preuve"]
    assert "integrite_erreur" in a and "integrite" not in a
