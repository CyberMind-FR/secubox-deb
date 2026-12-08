# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4574 (revue finale) : secubox-sas-analysectl banc-autoriser — clé Ed25519 validée, écrite atomiquement, auditée."""
import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secubox_core.compte_service import empreinte

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-sas-analysectl"
PUB = serialization.PublicFormat.SubjectPublicKeyInfo


def _pem(cle):
    return cle.public_key().public_bytes(serialization.Encoding.PEM, PUB)


def _ctl(racine, entree, *args):
    env = dict(os.environ, SECUBOX_SAS_ANALYSE_ESSAI=str(racine),
               PYTHONPATH=os.pathsep.join([str(PKG), str(PKG.parents[1] / "common")]))
    # -I ignore PYTHONPATH : on lance le script par l'interpréteur sans -I, chemin du paquet en tête.
    return subprocess.run([sys.executable, "-c",
                           "import sys,runpy; sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')",
                           str(CTL), *args], input=entree, capture_output=True, env=env)


def _audit(racine):
    p = racine / "var/log/secubox/audit.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_autorise_ed25519_a_l_emplacement_de_compte_service(tmp_path):
    pem = _pem(Ed25519PrivateKey.generate())
    kid = empreinte(pem)
    r = _ctl(tmp_path, b"\n\n" + pem + b"commentaire en trop\n", "banc-autoriser", "-")
    assert r.returncode == 0, r.stderr
    f = tmp_path / "etc/secubox-comptes-service/sas-banc" / f"{kid}.pub"
    assert f.read_bytes() == pem and (f.stat().st_mode & 0o777) == 0o644
    assert not (f.parent.stat().st_mode & 0o022)
    assert not [p for p in f.parent.iterdir() if p.name.startswith(".")]  # aucun temporaire resté
    a = _audit(tmp_path)[-1]
    assert (a["module"], a["action"], a["resultat"], a["valeur"]) == ("sas-analyse", "banc-autoriser", "applique", kid)
    r = _ctl(tmp_path, pem, "banc-autoriser", "-")  # idempotent
    assert r.returncode == 0 and _audit(tmp_path)[-1]["resultat"] == "deja"


def test_refuse_autre_que_ed25519_ou_illisible(tmp_path):
    for entree, motif in ((_pem(generate_private_key(SECP256R1())), "non_ed25519"), (b"pas une cle", "illisible"),
                          (b"x" * 5000, "trop_grande")):
        r = _ctl(tmp_path, entree, "banc-autoriser", "-")
        assert r.returncode == 1
        assert _audit(tmp_path)[-1]["resultat"] == "refuse" and _audit(tmp_path)[-1]["valeur"] == motif
    assert not (tmp_path / "etc/secubox-comptes-service/sas-banc").exists()


def test_refuse_dossier_du_compte_en_lien(tmp_path):
    (tmp_path / "etc/secubox-comptes-service").mkdir(parents=True)
    ailleurs = tmp_path / "ailleurs"
    ailleurs.mkdir()
    (tmp_path / "etc/secubox-comptes-service/sas-banc").symlink_to(ailleurs)
    r = _ctl(tmp_path, _pem(Ed25519PrivateKey.generate()), "banc-autoriser", "-")
    assert r.returncode != 0 and not list(ailleurs.iterdir())


def test_borne_le_nombre_de_cles(tmp_path):
    for _ in range(4):
        assert _ctl(tmp_path, _pem(Ed25519PrivateKey.generate()), "banc-autoriser", "-").returncode == 0
    r = _ctl(tmp_path, _pem(Ed25519PrivateKey.generate()), "banc-autoriser", "-")
    assert r.returncode == 1 and _audit(tmp_path)[-1]["valeur"] == "trop_de_cles"


def test_usage(tmp_path):
    assert _ctl(tmp_path, b"", "autre", "-").returncode == 2
    assert _ctl(tmp_path, b"", "banc-autoriser").returncode == 2
