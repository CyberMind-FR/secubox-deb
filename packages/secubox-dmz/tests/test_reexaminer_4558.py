# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4558 : `secubox-dmzctl reexaminer <acteur> <nom>` remet un nom refusé en candidat, audité, examen lancé ;
route POST /reexaminer gardée ; page : bouton sur les noms refusés."""
import json
import os
import subprocess
import sys

import pytest

from test_dmzctl_4484 import CTL, _cmds, _racine

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

NOM = "www.atelier.example"


def _etat(racine, domaines):
    f = racine / "var/lib/secubox-dmz/etat.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"domaines": domaines, "emissions": []}), encoding="utf-8")
    return f


def _run(racine, *args):
    env = dict(os.environ, SBX_DMZ_ESSAI=str(racine), SBX_DMZ_CMD=str(racine / "cmd.log"))
    return subprocess.run([sys.executable, "-I", str(CTL), "reexaminer", *args], env=env, capture_output=True,
                          text=True, timeout=60)


def _audit(racine):
    f = racine / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_remet_en_candidat_audite_et_lance_l_examen(tmp_path):
    racine = _racine(tmp_path)
    f = _etat(racine, {NOM: {"etat": "refuse", "motif": "DNS public A = rien", "examine": 1700000000,
                             "dns": {"ok": False}, "source": "pre-declare", "depuis": "x"}})
    r = _run(racine, "admin", NOM)
    assert r.returncode == 0, r.stderr
    d = json.loads(f.read_text())["domaines"][NOM]
    assert d["etat"] == "candidat" and "examine" not in d and "dns" not in d and d["source"] == "pre-declare"
    a = [x for x in _audit(racine) if x["evenement"] == "dmz_reexamen"]
    assert len(a) == 1 and a[0]["nom"] == NOM and a[0]["ancien_etat"] == "refuse"
    assert a[0]["motif_precedent"] == "DNS public A = rien" and a[0]["acteur"] == "admin"
    assert ["systemctl", "start", "--no-block", "secubox-dmz-domaines.service"] in _cmds(racine)


def test_nom_inconnu_refuse(tmp_path):
    racine = _racine(tmp_path)
    f = _etat(racine, {NOM: {"etat": "refuse"}})
    avant = f.read_text()
    r = _run(racine, "admin", "autre.example")
    assert r.returncode == 1 and "inconnu" in r.stderr
    assert f.read_text() == avant and _cmds(racine) == []
    assert not [x for x in _audit(racine) if x["evenement"] == "dmz_reexamen"]


@pytest.mark.parametrize("nom", ["", "WWW.Atelier.example", "a b.example", "x;rm.example", "../etc", "nas.local", "a.onion"])
def test_nom_invalide_refuse(tmp_path, nom):
    racine = _racine(tmp_path)
    _etat(racine, {NOM: {"etat": "refuse"}})
    r = _run(racine, "admin", nom)
    assert r.returncode == 1 and "nom invalide" in r.stderr
    assert _cmds(racine) == []


def test_acteur_invalide_et_arguments(tmp_path):
    racine = _racine(tmp_path)
    _etat(racine, {NOM: {"etat": "refuse"}})
    assert _run(racine, "a;b", NOM).returncode == 1
    assert _run(racine, NOM).returncode == 1


def test_api_route_gardee_et_deleguee(monkeypatch):
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    from test_page_4482 import _api
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append(a) or subprocess.CompletedProcess(a, 0, "{}", ""))
    c = TestClient(main.app)
    assert c.post("/reexaminer", json={"nom": NOM}).status_code in (401, 403)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        assert c.post("/reexaminer", json={"nom": "x y"}).status_code == 422
        assert c.post("/reexaminer", json={}).status_code == 422
        assert appels == []
        assert c.post("/reexaminer", json={"nom": NOM}).status_code == 200
        assert appels == [("reexaminer", "admin", NOM)]
    finally:
        main.app.dependency_overrides.clear()


def test_sudoers_et_page():
    from pathlib import Path
    pkg = Path(__file__).resolve().parents[1]
    assert "/usr/sbin/secubox-dmzctl reexaminer * *" in (pkg / "sudoers.d/secubox-dmz").read_text()
    page = (pkg / "www/dmz/index.html").read_text()
    assert "dmz.b.reexaminer" in page and "'reexaminer'" in page and "backdrop-filter" not in page
