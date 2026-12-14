# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""API locale du banc (#4574) : gardes, lecture sans adresse, zip admin, demande de tour par geste."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)
ID = "20261208100000-0123abcd"


def test_api_gardes():
    gardes = {r.path: [d.call for d in r.dependant.dependencies] for r in main.app.routes if hasattr(r, "dependant")}
    assert require_lecture in gardes["/passages"] and require_lecture in gardes["/passages/{ident}"]
    assert require_jwt in gardes["/passages/{ident}.zip"] and require_jwt in gardes["/passer"] and require_jwt in gardes["/rejouer"]
    assert require_lecture in gardes["/passages/en-cours"] and require_lecture in gardes["/passages/{ident}/analyse"]
    assert require_lecture in gardes["/passages/{ident}/direct"] and require_jwt in gardes["/passages/{ident}/flux.pcap"]
    assert require_lecture in gardes["/pensionnaire/vivant"]  # #4677 : bandeau vivant, lecture seule
    assert require_lecture in gardes["/charges"]  # #4666 : collecteur visible, lecture seule
    assert set(gardes) - {"/health"} <= {"/passages", "/passages/{ident}", "/passages/{ident}.zip", "/passer",
                                         "/passages/en-cours", "/passages/{ident}/analyse", "/passages/{ident}/direct",
                                         "/passages/{ident}/flux.pcap", "/passages/{ident}/rapport.pdf", "/alertes", "/relais",
                                         "/propositions", "/pensionnaire", "/pensionnaire/vivant", "/charges",
                                         "/banc/charge-session/{ident}/{sha}.zip", "/rejouer",
                                         "/botnets", "/botnets/{cle}", "/botnets/{cle}/rapport.pdf", "/botnets/{cle}/reglage"}
    assert require_jwt in gardes["/passages/{ident}/rapport.pdf"] and require_lecture in gardes["/alertes"]
    # #4713 : registre des botnets — lecture, PDF et réglage administrateur
    assert require_lecture in gardes["/botnets"] and require_lecture in gardes["/botnets/{cle}"]
    assert require_jwt in gardes["/botnets/{cle}/rapport.pdf"] and require_jwt in gardes["/botnets/{cle}/reglage"]


def test_passer_sans_jeton_refuse():
    c = TestClient(main.app)
    assert c.post("/passer", headers={"X-SBX-Geste": "1"}).status_code == 401


@pytest.fixture
def client(tmp_path, monkeypatch):
    d = tmp_path / "passages" / ID
    d.mkdir(parents=True)
    (d / "rapport.json").write_text(json.dumps({"id": ID, "sha256": "e" * 64, "arch": "arm"}))
    (d / "rapport.jsonl").write_text(json.dumps({"session": "banc-" + ID, "empreinte": "f" * 64,
                                                "origine": {"format": "banc-zip/1", "empreinte": "c" * 64},
                                                "donnees": {"issue": "fin", "appels": 3, "fichiers": [], "charges": [],
                                                            "flux": [{"dest": "203.0.113.7", "port": 80}]}}))
    (d / f"passage-{ID}.zip").write_bytes(b"PKzip")
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(main, "PASSAGES", tmp_path / "passages")
    monkeypatch.setattr(main, "RUN", tmp_path / "run")
    main._CACHE_RESUME.clear()
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_lecture_sans_adresse(client):
    c, _ = client
    (p,) = c.get("/passages").json()["passages"]
    assert p["id"] == ID and p["n_flux"] == 1 and p["zip"] is True
    r = c.get(f"/passages/{ID}")
    assert "203.0.113.7" not in r.text and r.json()["zip_sha256"] == "c" * 64
    assert c.get("/passages/x").status_code == 400
    assert c.get("/passages/20261208100000-00000000").status_code == 404


def test_charges_collectees_listees(client):
    """#4666 : collecteur visible — GET /charges liste les charges collectées (charges/<sha256>.zip), noms masqués."""
    c, tmp = client
    sha = "a" * 64
    ch = tmp / "passages" / ID / "charges"
    ch.mkdir()
    (ch / f"{sha}.zip").write_bytes(b"PKcharge")
    j = c.get("/charges").json()["charges"]
    assert len(j) == 1
    e = j[0]
    assert e["sha256"] == sha and e["passage"] == ID and e["arch"] == "arm" and e["taille"] == 8


def test_vivant_expose_modele_du_pensionnaire(client, monkeypatch):
    c, tmp = client
    pens = tmp / "run" / "pensionnaire.json"
    pens.write_text(json.dumps({"passage": ID, "modele": "routeur-mips-openwrt"}))
    monkeypatch.setattr(main, "PENSIONNAIRE", pens)
    r = c.get("/pensionnaire/vivant").json()
    assert r.get("source") == "pensionnaire" and r.get("modele") == "routeur-mips-openwrt"


def test_vivant_sans_modele_invalide(client, monkeypatch):
    c, tmp = client
    pens = tmp / "run" / "pensionnaire.json"
    pens.write_text(json.dumps({"passage": ID, "modele": "pas valide!"}))
    monkeypatch.setattr(main, "PENSIONNAIRE", pens)
    assert "modele" not in c.get("/pensionnaire/vivant").json()


def test_zip_et_passer(client):
    c, tmp = client
    assert c.get(f"/passages/{ID}.zip").content == b"PKzip"
    assert c.post("/passer").status_code == 400
    assert c.post("/passer", headers={"X-SBX-Geste": "1"}).json() == {"etat": "demande"}
    assert json.loads((tmp / "run" / "demande-file").read_text()) == {"acteur": "admin"}


def test_analyse_passage_interrompu_sans_rapport(tmp_path, monkeypatch):
    """Un passage dont le service a été coupé avant le rapport rend un rapport « interrompu », pas un 404 vide."""
    import importlib.util as iu
    spec = iu.spec_from_file_location("sas_banc_api_interrompu", Path(__file__).resolve().parents[1] / "api" / "main.py")
    m = iu.module_from_spec(spec)
    spec.loader.exec_module(m)
    ident = "20261213064556-c530df38"
    (tmp_path / ident).mkdir()
    (tmp_path / ident / "flux.jsonl").write_text("")
    monkeypatch.setattr(m, "PASSAGES", tmp_path)
    monkeypatch.setattr(m, "_en_cours_id", lambda: None)
    a = m.analyse(ident)
    assert a["id"] == ident and a["en_cours"] is False and "interrompu" in a["erreur"]
    with pytest.raises(m.HTTPException) as e:
        m.analyse("20261213064556-aaaaaaaa")
    assert e.value.status_code == 404
