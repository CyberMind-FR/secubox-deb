# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Renvoi des rapports (#4666, 0.35.3). Constat gk6 13/12 : un rapport de session rejouée refusé en 404 par gk2
(session vieillie hors de sa file) faisait avorter tout le tour ; la file restait bloquée plus d'une heure."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import file as fb  # noqa: E402
from sas_banc import passage as ps  # noqa: E402
from sas_banc import zipae  # noqa: E402
from sas_banc.clone import Chemins  # noqa: E402
from test_file import ELF, SHA, FauxTransport, faux_passer  # noqa: E402

ID_A = "20261213090000-0000000a"
ID_B = "20261213090100-0000000b"
CTL = PKG / "sbin" / "secubox-sas-bancctl"


@pytest.fixture
def c(tmp_path):
    c = Chemins(tmp_path)
    c.passages.mkdir(parents=True)
    c.run.mkdir(parents=True)
    return c


@pytest.fixture
def vus(monkeypatch):
    v = []
    monkeypatch.setattr(ps, "audit", lambda ev, ident, raison: v.append((ev, ident, raison)))
    return v


def _en_attente(c, ident, session=None):
    d = c.passages / ident
    d.mkdir()
    r = {"id": ident, "arch": "arm", "sha256": None if session else "a" * 64}
    if session:
        r["rejeu"] = {"session": session}
    (d / "rapport.json").write_text(json.dumps(r))
    (d / "rapport.jsonl").write_text(json.dumps({"x": 1}))
    return d


def _transport(reponses):
    """Transport dont chaque POST de rapport consomme la réponse suivante (None = accepté)."""
    t = FauxTransport([SHA], {SHA: zipae.ecrire([(SHA, ELF)])})
    envois = t.envois

    def rapport(corps):
        r = reponses.pop(0)
        if r is not None:
            raise fb.Refus(f"/banc/rapport : {r}")
        envois.append(json.loads(corps))
    t.rapport = rapport
    return t


def test_404_abandonne_marque_audite_et_le_tour_tire(c, vus):
    a = _en_attente(c, ID_A, session="20261208T084240Z-82e97bf1b520")
    b = _en_attente(c, ID_B)
    appels = []
    t = _transport(["HTTP 404", None, None])  # A refusé 404, B accepté, puis rapport du passage tiré
    bilan = fb.tour(c, t, "gk6", faux_passer(c, appels))
    assert (a / "envoye").exists() and (a / "abandonne").exists()
    assert (b / "envoye").exists() and not (b / "abandonne").exists()
    assert ("banc_refus", ID_A, "rapport_404_abandonne") in vus
    assert bilan["renvoyes"] == 1
    assert bilan["etat"] == "passe" and appels == [ELF] and t.tires == [SHA]  # la file avance
    # Plus jamais renvoyé.
    assert fb.renvoyer(c, _transport([])) == 0


def test_erreur_reseau_suspend_le_renvoi_sans_avorter_le_tour(c, vus):
    a = _en_attente(c, ID_A)
    b = _en_attente(c, ID_B)
    appels = []
    t = _transport(["<urlopen error timed out>", None])  # A en échec réseau : B pas tenté ; le passage tiré envoie
    bilan = fb.tour(c, t, "gk6", faux_passer(c, appels))
    assert bilan["renvoyes"] == 0
    assert not (a / "envoye").exists() and not (b / "envoye").exists()  # gardés pour le tour suivant
    assert not (a / "abandonne").exists() and vus == []
    assert bilan["etat"] == "passe" and t.tires == [SHA]
    assert fb.renvoyer(c, _transport([None, None])) == 2


def test_5xx_suspend_aussi(c, vus):
    a = _en_attente(c, ID_A)
    assert fb.renvoyer(c, _transport(["HTTP 503"])) == 0
    assert not (a / "envoye").exists() and vus == []


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def test_ctl_accepte_la_raison_404(tmp_path):
    r = tmp_path / "essai"
    (r / "run/secubox-sas-banc").mkdir(parents=True)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(r))
    p = subprocess.run([str(CTL), "audit", "banc_refus", ID_A, "rapport_404_abandonne"],
                       capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    assert "rapport_404_abandonne" in (r / "var/log/secubox/audit.log").read_text()
    for mauvais in ("Rapport_404", "rapport 404", "x" * 41):
        p = subprocess.run([str(CTL), "audit", "banc_refus", ID_A, mauvais], capture_output=True, text=True, env=env)
        assert p.returncode == 2, mauvais
