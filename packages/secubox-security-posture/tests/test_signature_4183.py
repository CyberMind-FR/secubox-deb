# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4183 : chaque sonde signe son GET (compte posture-lecture, chemin exact) ; sans clé, aucun jeton inventé."""
from __future__ import annotations

import sys
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

RACINE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(RACINE / "api"), str(RACINE.parents[1] / "common")]

from posture import sources  # noqa: E402


def test_jeton_lie_au_chemin(tmp_path, monkeypatch):
    k = tmp_path / "k.pem"
    k.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption()))
    monkeypatch.setattr(sources, "CLE_PRIVEE", k)
    import secubox_core.auth as a
    monkeypatch.setattr(a, "nom_box_locale", lambda: "gk2")
    h = sources._entetes("/api/v1/hardening/status")
    p = jwt.decode(h["Authorization"].split()[1], options={"verify_signature": False})
    assert p["sub"] == "posture-lecture" and p["methode"] == "GET" and p["chemin"] == "/api/v1/hardening/status"
    assert p["exp"] - p["iat"] <= 60 and p["aud"] == "gk2"


def test_sans_cle_pas_de_jeton(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, "CLE_PRIVEE", tmp_path / "absente.pem")
    assert sources._entetes("/status") == {}


def test_unite_utilisateur_dedie_et_cle_au_postinst():
    u = (RACINE / "debian" / "secubox-security-posture.service").read_text()
    assert "User=secubox-security-posture" in u and "SupplementaryGroups=secubox-security-posture" in u
    pi = (RACINE / "debian" / "postinst").read_text()
    assert "install -m 0640 -o root -g secubox-security-posture" in pi and "/etc/secubox-comptes-service/posture-lecture" in pi and "/etc/secubox-comptes-service-prive/posture-lecture" in pi
