# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 : relance d'une charge collectée par le banc — tirage (jeton sas-analyse), vérification, admission."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from sas_analyse import banc_auto, moteur, relance
from secubox_core.auth import require_jwt

from aide import elf_mips_be, zip_ae

PASSAGE = "20261213041326-bdab3d2c"
CLAIR = elf_mips_be()
SHA = hashlib.sha256(CLAIR).hexdigest()
PEM = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())


@pytest.fixture
def box(tmp_path, monkeypatch):
    for n in ("ech", "sites/banc/echantillons", "etat/banc/relances", "etat/banc/relances-faites"):
        (tmp_path / n).mkdir(parents=True)
    (tmp_path / "audit.log").touch()
    (tmp_path / "conf.toml").write_text('[banc]\nnom = "gk6"\nadresse = "10.10.0.11"\n')
    monkeypatch.setattr(moteur, "ECHANTILLONS", tmp_path / "ech")
    monkeypatch.setattr(moteur, "SITES", tmp_path / "sites")
    monkeypatch.setattr(moteur, "AUDIT", tmp_path / "audit.log")
    monkeypatch.setattr(moteur, "CONF", tmp_path / "conf.toml")
    return tmp_path


def test_conf_banc_maillage_seulement(box):
    assert relance.conf_banc() == ("gk6", "10.10.0.11")
    (box / "conf.toml").write_text('[banc]\nnom = "gk6"\nadresse = "192.168.1.5"\n')
    with pytest.raises(relance.Refus, match="hors_maillage"):
        relance.conf_banc()


@pytest.mark.parametrize("p,s", [("x", SHA), (PASSAGE, "A" * 64), (PASSAGE + "/..", SHA)])
def test_identifiants_refuses(p, s):
    with pytest.raises(relance.Refus):
        relance.chemin_api(p, s)


def test_tirer_frappe_un_jeton_lie_au_chemin(box, monkeypatch):
    vu = {}

    class R:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"ZIP"

    def ouvrir(req, timeout):
        vu["url"], vu["auth"] = req.full_url, req.headers["Authorization"]
        return R()
    monkeypatch.setattr(relance._OUVREUR, "open", ouvrir)
    assert relance.tirer(PEM, "gk6", "10.10.0.11", PASSAGE, SHA) == b"ZIP"
    assert vu["url"] == f"http://10.10.0.11:8799/api/v1/sas-banc/banc/charge-session/{PASSAGE}/{SHA}.zip"
    seg = vu["auth"].split(" ", 1)[1].split(".")[1]
    charge = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    assert charge["aud"] == "gk6" and charge["sub"] == "sas-analyse"


def test_admission_puis_deja_connu_et_passable(box, monkeypatch):
    monkeypatch.setattr(relance.local, "type_file", lambda b: {"etat": "ok", "description": "ELF 32-bit MSB executable, MIPS"})
    z = zip_ae(SHA, CLAIR)
    assert relance.admettre(z, SHA, PASSAGE) == "admis"
    assert (box / "sites/banc/echantillons" / f"{SHA}.zip").read_bytes() == z
    assert SHA in moteur.zips()
    fiche = moteur.index_sites()[SHA]
    assert fiche["site"] == "banc" and fiche["type"] == "elf-mips"
    assert SHA in banc_auto.passables({SHA: fiche}, [SHA])
    assert relance.admettre(z, SHA, PASSAGE) == "deja_connu"


def test_empreinte_differente_refusee(box):
    with pytest.raises(relance.Refus, match="empreinte"):
        relance.admettre(zip_ae("x", CLAIR), "b" * 64, PASSAGE)
    assert not list((box / "sites/banc/echantillons").iterdir())


def test_zip_invalide_refuse(box):
    with pytest.raises(relance.Refus, match="zip_invalide"):
        relance.admettre(b"pas un zip", SHA, PASSAGE)


def test_demandes_traitees_et_auditees(box, monkeypatch):
    monkeypatch.setattr(relance, "tirer", lambda *a: zip_ae(SHA, CLAIR))
    monkeypatch.setattr(relance.local, "type_file", lambda b: {"etat": "ok", "description": "ELF MIPS"})
    etat = box / "etat"
    assert relance.demander(etat, PASSAGE, SHA) == "demande"
    assert relance.demander(etat, PASSAGE, SHA) == "deja_demande"
    assert relance.traiter_demandes(etat, PEM) == {f"{PASSAGE}_{SHA}": "admis"}
    assert not list((etat / "banc/relances").iterdir())
    assert json.loads((etat / "banc/relances-faites" / f"{PASSAGE}_{SHA}.json").read_text())["resultat"] == "admis"
    ev = [json.loads(ligne) for ligne in (box / "audit.log").read_text().splitlines()]
    assert ev[-1]["evenement"] == "sas_charge_relancee" and ev[-1]["resultat"] == "admis"


# --- API ---------------------------------------------------------------------------------------------------------------
_spec = importlib.util.spec_from_file_location("sas_analyse_api_relance",
                                               Path(__file__).resolve().parents[1] / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)


@pytest.fixture
def api(tmp_path, monkeypatch):
    for n in ("ech", "sites", "etat/banc/relances"):
        (tmp_path / n).mkdir(parents=True)
    (tmp_path / "audit.log").touch()
    monkeypatch.setattr(main, "ECHANTILLONS", tmp_path / "ech")
    monkeypatch.setattr(main, "SITES", tmp_path / "sites")
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat")
    monkeypatch.setattr(main, "AUDIT", tmp_path / "audit.log")
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


def test_route_gardee():
    g = {r.path: [d.call for d in r.dependant.dependencies] for r in main.app.routes if hasattr(r, "dependant")}
    assert require_jwt in g["/banc/relancer"]
    assert TestClient(main.app).post("/banc/relancer", json={"passage": PASSAGE, "sha256": SHA}).status_code == 401


def test_route_depose_une_demande(api):
    c, t = api
    corps = {"passage": PASSAGE, "sha256": SHA}
    assert c.post("/banc/relancer", json=corps).status_code == 400   # sans geste
    g = {"X-SBX-Geste": "1"}
    assert c.post("/banc/relancer", json={"passage": "x", "sha256": SHA}, headers=g).status_code == 400
    assert c.post("/banc/relancer", json=corps, headers=g).json() == {"etat": "demande"}
    assert (t / "etat/banc/relances" / f"{PASSAGE}_{SHA}").exists()
    assert c.post("/banc/relancer", json=corps, headers=g).json() == {"etat": "deja_demande"}
    (t / "ech" / f"{SHA}.zip").write_bytes(b"PK")
    assert c.post("/banc/relancer", json=corps, headers=g).json() == {"etat": "deja_connu"}
