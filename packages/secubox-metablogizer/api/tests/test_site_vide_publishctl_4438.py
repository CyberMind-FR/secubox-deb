# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4438 — la configuration GÉNÉRÉE passe le validateur RÉEL de secubox-publishctl.

Vécu sur gk2 le 06/12 : le bloc du site vide (#4378) portait `limit_except` et `alias`, hors de la liste
autorisée de l'aide root ; le republish-all a été refusé (« directive refusée : limit_except »). Les tests du
générateur simulaient l'aide : aucun ne passait le fichier produit par le vrai validateur. Celui-ci le fait,
pour un site vide ET un site publié, sans toucher à la liste autorisée.
"""
import json

from test_conflits_domaines import aide_simulee, prepare, site
from test_publishctl import _apply_env, _nginx, _run


def _genere(monkeypatch, tmp_path):
    vide = site(tmp_path, "vide", "vide.example.org")
    (tmp_path / "sites" / "vide" / "public" / "index.html").unlink()       # pas d'index : page d'accueil du site vide
    main, enabled = prepare(monkeypatch, tmp_path, [vide, site(tmp_path, "a", "a.example.org")])
    monkeypatch.setattr(main, "run_cmd", aide_simulee(main, enabled / "metablogizer"))
    ok, _, msg = main.regenerate_nginx_config()
    assert ok, msg
    return (enabled / "metablogizer").read_text()


def test_le_bloc_du_site_vide_est_bien_emis(monkeypatch, tmp_path):
    conf = _genere(monkeypatch, tmp_path)
    assert "error_page 404 /empty-site.html;" in conf
    assert "location = /shared/i18n.js { root /usr/share/secubox/www; }" in conf
    assert "limit_except" not in conf and "alias" not in conf


def test_la_configuration_generee_passe_publishctl(monkeypatch, tmp_path):
    gen = tmp_path / "gen"
    # Les sites de test vivent sous tmp_path ; sur la box, sous /srv (racine permise) : seul ce préfixe change.
    conf = _genere(monkeypatch, gen).replace(str(gen / "sites"), "/srv/metablogizer/sites")
    assert "/usr/share/secubox/www;" in conf
    env, _, cible = _apply_env(tmp_path, prepare=conf)
    _nginx(tmp_path, 0, "test is successful")
    r = _run(["nginx-apply"], env)
    res = json.loads(r.stdout)
    assert r.returncode == 0 and res["ok"] is True, res
    assert cible.read_text() == conf
