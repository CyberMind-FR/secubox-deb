# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""File du banc (#4574) : tirée par le banc, un échantillon à la fois, rapport renvoyé ; faux transport, aucun réseau."""
import fcntl
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import file as fb  # noqa: E402
from sas_banc import honeyevent as h  # noqa: E402
from sas_banc import zipae  # noqa: E402
from sas_banc.clone import Chemins, ErreurBanc  # noqa: E402

ELF = b"\x7fELF" + b"\x01" * 60
SHA = hashlib.sha256(ELF).hexdigest()


class FauxTransport:
    def __init__(self, file, zips=None):
        self.f, self.zips, self.envois, self.tires = list(file), zips or {}, [], []

    def file(self):
        return list(self.f)

    def echantillon(self, sha):
        self.tires.append(sha)
        return self.zips[sha]

    def rapport(self, corps):
        assert len(corps) <= 16 * 1024
        self.envois.append(json.loads(corps))


def faux_passer(c: Chemins, appels: list):
    def passer(entrant, chemins=None):
        appels.append(Path(entrant).read_bytes())
        ident = "20261208100000-" + f"{len(appels):08x}"
        d = c.passages / ident
        (d / "charges").mkdir(parents=True)
        (d / "rapport.json").write_text(json.dumps({
            "id": ident, "arch": "arm", "sha256": hashlib.sha256(appels[-1]).hexdigest(), "debut": "2026-12-08T10:00:00Z",
            "fin": "2026-12-08T10:01:00Z", "echeance": False, "erreur": None, "fichiers": []}))
        return d
    return passer


@pytest.fixture
def c(tmp_path):
    c = Chemins(tmp_path)
    c.passages.mkdir(parents=True)
    c.run.mkdir(parents=True)
    return c


def test_file_vide_rien(c):
    appels = []
    t = FauxTransport([])
    assert fb.tour(c, t, "gk6", faux_passer(c, appels))["etat"] == "vide"
    assert appels == [] and t.envois == [] and t.tires == []


def test_file_traite_un_a_la_fois(c):
    autre = b"#!/bin/sh\necho x\n"
    sha2 = hashlib.sha256(autre).hexdigest()
    t = FauxTransport([SHA, sha2], {SHA: zipae.ecrire([(SHA, ELF)]), sha2: zipae.ecrire([(sha2, autre)])})
    appels = []
    (c.run / "demande-file").touch()
    b = fb.tour(c, t, "gk6", faux_passer(c, appels))
    assert b["etat"] == "passe" and b["sha256"] == SHA
    assert appels == [ELF] and t.tires == [SHA]           # UN seul échantillon par tour
    assert not (c.run / "demande-file").exists()
    (env,) = t.envois
    assert env["echantillon"] == SHA and h.valider(env["evenement"]) == []
    assert not list((c.passages.parent / "entrants").iterdir())  # échantillon clair retiré
    d = c.passages / b["passage"]
    assert (d / "envoye").exists() and (d / f"passage-{d.name}.zip").exists()
    # Un second tour concurrent (verrou de la file tenu) ne fait rien.
    fd = os.open(c.run / "file.verrou", os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert fb.tour(c, t, "gk6", faux_passer(c, appels))["etat"] == "occupe"
    finally:
        os.close(fd)
    assert len(appels) == 1


def test_passage_en_cours_reporte(c):
    t = FauxTransport([SHA], {SHA: zipae.ecrire([(SHA, ELF)])})

    def occupe(entrant, chemins=None):
        raise ErreurBanc("passage_en_cours")
    assert fb.tour(c, t, "gk6", occupe)["etat"] == "reporte"
    assert t.envois == [] and fb._refuses(c) == {}


def test_empreinte_ou_arch_refusees_ne_sont_plus_tirees(c):
    t = FauxTransport([SHA], {SHA: zipae.ecrire([(SHA, b"autre contenu")])})
    assert fb.tour(c, t, "gk6", faux_passer(c, []))["raison"] == "empreinte"
    assert fb.tour(c, t, "gk6", faux_passer(c, []))["etat"] == "vide"


def test_rapport_non_accepte_renvoye_au_tour_suivant(c):
    t = FauxTransport([SHA], {SHA: zipae.ecrire([(SHA, ELF)])})

    def echec(corps):
        raise fb.Refus("HTTP 503")
    t.rapport = echec
    with pytest.raises(fb.Refus):
        fb.tour(c, t, "gk6", faux_passer(c, []))
    t2 = FauxTransport([])
    assert fb.tour(c, t2, "gk6", faux_passer(c, []))["renvoyes"] == 1
    assert t2.envois[0]["echantillon"] == SHA


def test_transport_signe_chemin_exact(monkeypatch):
    """Le jeton porte la méthode et le chemin exacts vus par l'API de la box d'analyse."""
    import jwt
    cle = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption())
    vus = []

    class R:
        def __init__(self, b):
            self.b = b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return self.b

    def ouvrir(req, timeout):
        vus.append(req)
        return R(json.dumps({"file": ["a" * 64, "zz"]}).encode() if req.full_url.endswith("/file") else b"{}")
    t = fb.Transport({"nom": "gk2", "adresse": "10.10.0.1"}, cle, ouvrir)
    assert t.file() == ["a" * 64]
    t.rapport(b'{"x":1}')
    for req, (m, ch) in zip(vus, (("GET", "/banc/file"), ("POST", "/banc/rapport"))):
        p = jwt.decode(req.get_header("Authorization")[7:], options={"verify_signature": False})
        assert (req.get_method(), p["methode"], p["chemin"], p["aud"], p["sub"]) == (m, m, ch, "gk2", "sas-banc")
        assert req.full_url == f"http://10.10.0.1:8799/api/v1/sas-analyse{ch}"
    assert time.time() - p["iat"] < 5


def test_conf(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[analyse]\nnom = "gk2"\nadresse = "10.10.0.1"\n')
    assert fb.lire_conf(p) == {"nom": "gk2", "adresse": "10.10.0.1"}
    p.write_text('[analyse]\nnom = "gk2"\nadresse = "192.168.1.1"\n')
    assert fb.lire_conf(p) is None
    assert fb.lire_conf(tmp_path / "absent") is None
