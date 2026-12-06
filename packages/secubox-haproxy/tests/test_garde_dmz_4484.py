# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Garde publique de la DMZ (#4484) : hors LAN et maillage, seuls les noms de hotes-dmz.lst passent."""
from .test_relais_noeud_4213 import TOML_REF, _generer


def _bloc(cfg, nom):
    return cfg.split(f"\nfrontend {nom}\n", 1)[1].split("\nfrontend ", 1)[0]


def test_sans_fichier_aucune_garde(tmp_path):
    p, cfg = _generer(tmp_path, TOML_REF)
    assert p.returncode == 0, p.stderr
    assert "hote_dmz" not in cfg and "dmz_src_privee" not in cfg


def test_garde_posee_dans_les_deux_frontaux(tmp_path):
    (tmp_path / "cfg").mkdir(parents=True)
    lst = tmp_path / "cfg" / "hotes-dmz.lst"
    lst.write_text("lgm.kerma.eu\n")
    p, cfg = _generer(tmp_path, TOML_REF)
    assert p.returncode == 0, p.stderr
    http, https = _bloc(cfg, "http-in"), _bloc(cfg, "https-in")
    assert f"acl hote_dmz req.hdr(host),field(1,:),lower -m str -f {lst}" in http
    assert "http-request deny deny_status 403 if !dmz_src_privee !hote_dmz !is_acme_challenge" in http
    # Le défi ACME est défini AVANT son usage (haproxy -c refuserait sinon).
    assert http.index("acl is_acme_challenge") < http.index("!is_acme_challenge")
    assert "http-request deny deny_status 403 if !dmz_src_privee !hote_dmz\n" in https + "\n"
    assert "is_acme_challenge" not in https.split("dmz_src_privee", 1)[1].split("\n", 3)[2]
    for bloc in (http, https):
        # Avant tout routage vers l'administration.
        assert bloc.index("deny deny_status 403 if !dmz_src_privee") < bloc.index("default_backend")
        if "webui_direct" in bloc:
            assert bloc.index("deny deny_status 403 if !dmz_src_privee") < bloc.index("webui_direct")
        assert "10.0.0.0/8" in bloc.split("acl dmz_src_privee", 1)[1].split("\n", 1)[0]
        assert "http-request capture req.hdr(host),lower len 96" in bloc


def test_passerelle_jamais_de_confiance(tmp_path):
    (tmp_path / "cfg").mkdir(parents=True)
    (tmp_path / "cfg" / "hotes-dmz.lst").write_text("lgm.kerma.eu\n")
    (tmp_path / "cfg" / "passerelles-dmz.lst").write_text("10.6.2.1\n")
    p, cfg = _generer(tmp_path, TOML_REF)
    assert p.returncode == 0, p.stderr
    http = _bloc(cfg, "http-in")
    assert f"acl dmz_passerelle src -f {tmp_path / 'cfg' / 'passerelles-dmz.lst'}" in http
    assert ("http-request deny deny_status 403 if !dmz_src_privee !hote_dmz !is_acme_challenge "
            "or dmz_passerelle !hote_dmz !is_acme_challenge") in http
