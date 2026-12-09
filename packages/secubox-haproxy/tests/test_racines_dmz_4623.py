# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4623 : racine « / » d'un nom DMZ redirigée (302) vers le chemin de sa cible, par racines-dmz.map. Sans carte (absente
ou vide), la configuration reste identique à l'octet près."""
from .test_relais_noeud_4213 import TOML_REF, _generer


def _bloc(cfg, nom):
    return cfg.split(f"\nfrontend {nom}\n", 1)[1].split("\nfrontend ", 1)[0]


def test_sans_carte_cfg_identique(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    _, cfg_sans = _generer(a, TOML_REF)
    (b / "cfg").mkdir(parents=True)
    (b / "cfg" / "racines-dmz.map").write_text("")
    _, cfg_vide = _generer(b, TOML_REF)
    assert "racines-dmz" not in cfg_sans
    assert cfg_vide.replace(str(b), str(a)) == cfg_sans


def test_carte_redirige_la_racine_en_https_seulement(tmp_path):
    (tmp_path / "cfg").mkdir(parents=True)
    (tmp_path / "cfg" / "hotes-dmz.lst").write_text("kforum.exemple.fr\n")
    carte = tmp_path / "cfg" / "racines-dmz.map"
    carte.write_text("kforum.exemple.fr /kforum/\n")
    p, cfg = _generer(tmp_path, TOML_REF)
    assert p.returncode == 0, p.stderr
    regle = (f"    http-request redirect location %[req.hdr(host),field(1,:),lower,map({carte})] code 302 "
             f"if {{ path / }} {{ req.hdr(host),field(1,:),lower,map({carte}) -m found }}")
    https = _bloc(cfg, "https-in")
    assert regle in https
    # Après la garde publique (un nom refusé reste refusé), avant tout routage.
    assert https.index("deny deny_status 403 if !dmz_src_privee") < https.index(regle) < https.index("default_backend")
    assert "racines-dmz" not in _bloc(cfg, "http-in")
