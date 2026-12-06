# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Plan de ban sur malware livré (#4466) : seules les preuves comptent, adresses publiques seulement."""
from sas_analyse import bans

SHA = "a" * 64
DET = {"local": {"yara": {"etat": "detecte", "regles": [{"regle": "sbx_mozi"}]}, "clamav": {"etat": "propre"}}}
HOTE = {"sessions": [{"id": "s1", "src": "9.9.9.9"}, {"id": "s2", "src": "198.51.100.7", "test": True},
                     {"id": "s3", "src": "192.168.1.5"}]}


def ligne(**k):
    return {"session": "s1", "ip": "8.8.4.4", "url": "http://8.8.4.4:43689/i", "sha256": SHA, "nombre": 1, "evid": "EVID-20261206-0123456789ab"} | k


def test_detection_yara_bannit_source_et_chargeur():
    p = bans.plan([ligne()], {SHA: DET}, HOTE)
    assert {(e["ip"], e["role"]) for e in p} == {("9.9.9.9", "source"), ("8.8.4.4", "chargeur")}
    assert all(e["evid"] == "EVID-20261206-0123456789ab" and e["raisons"] == ["yara:sbx_mozi"] for e in p)


def test_rien_de_prouve_aucun_ban():
    assert bans.plan([ligne()], {SHA: {"local": {"yara": {"etat": "aucune"}}}}, HOTE) == []


def test_quarantaine_deja_vue_suffit():
    p = bans.plan([ligne(nombre=2)], {}, HOTE)
    assert p and p[0]["raisons"] == ["quarantaine:deja_vu"]


def test_clamav_et_famille_confirmee():
    r = {"local": {"clamav": {"etat": "detecte", "signature": "Unix.Trojan.Mirai-1"}}, "famille": {"statut": "confirmee", "nom": "Mozi"}}
    assert bans.raisons_malveillant(r) == ["clamav:Unix.Trojan.Mirai-1", "famille:Mozi"]
    assert bans.raisons_malveillant({"famille": {"statut": "a_confirmer", "nom": "Mozi"}}) == []


def test_sessions_essai_privees_et_evid_test_ecartees():
    assert bans.plan([ligne(session="s2", ip="10.0.0.1")], {SHA: DET}, HOTE) == []
    assert bans.plan([ligne(session="s3", ip="127.0.0.1")], {SHA: DET}, HOTE) == []
    assert bans.plan([ligne(evid="EVID-TEST-20261206-0123456789ab")], {SHA: DET}, HOTE) == []


def test_source_qui_est_aussi_chargeur():
    p = bans.plan([ligne(ip="9.9.9.9", url="http://9.9.9.9/i", session="s9"), ligne()], {SHA: DET}, HOTE)
    assert {e["ip"]: e["role"] for e in p}["9.9.9.9"] == "source+chargeur"


def test_sha_invalide_ignore():
    assert bans.plan([ligne(sha256="../x")], {SHA: DET}, HOTE) == []


def test_nom_de_domaine_resolu_jamais_banni_comme_chargeur():
    p = bans.plan([ligne(url="http://deb.debian.org/x")], {SHA: DET}, HOTE)
    assert [(e["ip"], e["role"]) for e in p] == [("9.9.9.9", "source")]


def test_detection_sur_le_decompresse_4468():
    r = {"local": {"yara": {"etat": "aucune"}, "decompresse": {"yara": {"etat": "detecte", "regles": [{"regle": "sbx_mozi_configuration"}]}}}}
    assert bans.raisons_malveillant(r) == ["yaradec:sbx_mozi_configuration"]
