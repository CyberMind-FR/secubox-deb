# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4259 — tout membre garde l'annonce publique du maître (jonction, migration)."""
from api import mesh

K = "yM8rIAE2MPiH1vpLI6eWsU+2ZryBXyFq69D0D6mG1yM="


def _st(**maitre):
    p = {"public_key": K, "name": "master", "endpoint": "192.168.1.200:51822"}
    p.update(maitre)
    return {"role": "peer", "peers": [p, {"public_key": "x", "name": "gk6", "direct": True}]}


def test_completer_pose_annonce_et_keepalive():
    st = _st()
    assert mesh.completer_annonce(st, "GK2.secubox.in:51822")
    assert st["peers"][0]["endpoint_public"] == "gk2.secubox.in:51822"
    assert st["peers"][0]["persistent_keepalive"] == 25
    assert st["peers"][0]["endpoint"] == "192.168.1.200:51822"                   # chemin LAN inchangé
    assert "endpoint_public" not in st["peers"][1]
    assert not mesh.completer_annonce(st, "gk2.secubox.in:51822")                # idempotent


def test_completer_refuse_valeur_douteuse():
    for v in ("gk2.secubox.in:51822\nPostUp = id", "gk2.secubox.in", "a b:1", None, 42):
        st = _st()
        assert not mesh.completer_annonce(st, v) and "endpoint_public" not in st["peers"][0]


def test_migration_seulement_maitre_connu():
    st = _st()
    assert mesh.migrer_annonce(st) and st["peers"][0]["endpoint_public"] == "gk2.secubox.in:51822"
    st = _st(public_key="MfbB17/IZthSsh91TWaIQaLRqGJcU/1REb8iEAWCNQw=")
    assert not mesh.migrer_annonce(st)
    st = _st(endpoint_public="autre.example.org:51822")
    assert not mesh.migrer_annonce(st) and st["peers"][0]["endpoint_public"] == "autre.example.org:51822"
    assert not mesh.migrer_annonce({"role": "master", "peers": [{"public_key": K, "name": "master"}]})


def test_rendu_ignore_endpoint_public():
    st = _st(endpoint_public="gk2.secubox.in:51822", persistent_keepalive=25)
    st.update(private_key="a" * 43 + "=", address="10.10.0.8/24")
    conf = mesh.render_wg_conf(st)
    assert "Endpoint = 192.168.1.200:51822" in conf and "gk2.secubox.in" not in conf
