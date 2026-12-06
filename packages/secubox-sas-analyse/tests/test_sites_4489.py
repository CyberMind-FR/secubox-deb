# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4489 : les charges remontées d'un site (gk1) sont analysées sur la box d'analyse comme les locales."""
import hashlib
import json

from sas_analyse import moteur, reputation

from test_analyse_4460 import box, zip_ae  # noqa: F401 (fixture réutilisée)


def test_charge_d_un_site_analysee_et_fiche_du_site(box, tmp_path, monkeypatch):
    sites = tmp_path / "sites"
    d = sites / "gk1" / "echantillons"
    d.mkdir(parents=True)
    clair = b"#!/bin/sh\necho gk1\n"
    sha = hashlib.sha256(clair).hexdigest()
    (d / f"{sha}.zip").write_bytes(zip_ae(sha, clair))
    (sites / "gk1" / "echantillons.json").write_text(json.dumps({"echantillons": {sha: {"urls": ["http://198.51.100.9/g.sh"], "src": "203.0.113.1", "evids": ["x"]}}}))
    (sites / "Mauvais nom").mkdir()
    monkeypatch.setattr(moteur, "SITES", sites)
    monkeypatch.setattr(reputation, "OUVRIR", lambda req, *a, **k: (404, b""))
    assert set(moteur.zips()) == {box["sha"], sha}
    assert moteur.index_sites()[sha] == {"urls": ["http://198.51.100.9/g.sh"], "site": "gk1"}  # liste fermée
    assert moteur.lire_echantillon(sha) == clair
    assert moteur.passage() == 0
    r = json.loads((box["ana"] / f"{sha}.json").read_text())
    assert r["local"]["sha256"] == sha


def test_le_local_prime_sur_le_site(box, tmp_path, monkeypatch):
    sites = tmp_path / "sites"
    d = sites / "gk1" / "echantillons"
    d.mkdir(parents=True)
    (d / f"{box['sha']}.zip").write_bytes(b"autre")
    monkeypatch.setattr(moteur, "SITES", sites)
    assert moteur.zips()[box["sha"]] == box["ech"] / f"{box['sha']}.zip"
