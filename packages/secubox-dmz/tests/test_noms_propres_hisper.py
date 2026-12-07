# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""HISPER phase 1, tâche 4 (#4536) : [general] noms_propres ajoute à hotes-dmz.lst les seuls noms de la box
(<un-label>.<domaine-de-la-box>) routés localement dans haproxy-routes.json. Racine substituée (SBX_DMZ_ESSAI)."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

CTL = Path(__file__).resolve().parents[1] / "sbin" / "secubox-dmzctl"
MODELE = Path(__file__).resolve().parents[1] / "conf" / "dmz-redirections.toml"

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

ROUTES = {
    "admin.gk1.secubox.in": ["127.0.0.1", 9080],
    "couture.gk1.secubox.in": ["127.0.0.1", 8123],
    "livekit.gk1.secubox.in": ["10.10.0.11", 9080],
    "peertube.gk1.secubox.in": ["10.10.0.11", 9080],
    "visio.gk1.secubox.in": ["10.10.0.11", 9080],
    "ssh.gk2.secubox.in": ["127.0.0.1", 9080],
    "admin.gk2.secubox.in": ["10.10.0.1", 9080],
    "a.b.gk1.secubox.in": ["127.0.0.1", 9080],
    "lan.gk1.secubox.in": ["192.168.1.50", 80],
    "gk1.secubox.in": ["127.0.0.1", 9080],
}


def _module(racine):
    os.environ["SBX_DMZ_ESSAI"] = str(racine)
    chargeur = importlib.machinery.SourceFileLoader("dmzctl_hisper", str(CTL))
    spec = importlib.util.spec_from_loader("dmzctl_hisper", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


def _hotes(tmp_path, noms_propres=None):
    conf = MODELE.read_text(encoding="utf-8").replace("\nactif = false", "\nactif = true", 1)
    assert "\nnoms_propres = false" in conf
    if noms_propres is not None:
        conf = conf.replace("\nnoms_propres = false", f"\nnoms_propres = {str(noms_propres).lower()}", 1)
    else:
        conf = conf.replace("\nnoms_propres = false", "\n# noms_propres absent : défaut", 1)
    (tmp_path / "etc/secubox/waf").mkdir(parents=True)
    (tmp_path / "etc/secubox/dmz-redirections.toml").write_text(conf, encoding="utf-8")
    (tmp_path / "etc/secubox/secubox.conf").write_text('[global]\ndomain = "gk1.secubox.in"\n')
    (tmp_path / "etc/secubox/waf/haproxy-routes.json").write_text(json.dumps(ROUTES))
    m = _module(tmp_path)
    reglage = m.charger_reglage()
    m.ecrire_listes_garde(reglage, m.etat_lire())
    hotes = (tmp_path / "etc/haproxy/hotes-dmz.lst").read_text().split()
    return m, reglage, hotes


def test_desactive_par_defaut_rien_ajoute(tmp_path):
    _, reglage, hotes = _hotes(tmp_path)
    assert reglage["noms_propres"] is False
    assert not any(h.endswith("secubox.in") for h in hotes)


def test_ajoute_les_seuls_noms_routes_localement(tmp_path):
    _, _, hotes = _hotes(tmp_path, True)
    propres = sorted(h for h in hotes if h.endswith("secubox.in"))
    assert propres == ["admin.gk1.secubox.in", "couture.gk1.secubox.in"]
    audit = [json.loads(x) for x in (tmp_path / "var/log/secubox/audit.log").read_text().splitlines()]
    assert any(a["evenement"] == "dmz_garde_modifiee" for a in audit)


def test_n_ajoute_pas_un_nom_d_un_autre_noeud(tmp_path):
    _, _, hotes = _hotes(tmp_path, True)
    assert "ssh.gk2.secubox.in" not in hotes and "admin.gk2.secubox.in" not in hotes


def test_n_ajoute_pas_une_route_vers_le_maillage(tmp_path):
    _, _, hotes = _hotes(tmp_path, True)
    for n in ("livekit", "peertube", "visio", "lan"):
        assert f"{n}.gk1.secubox.in" not in hotes


def test_n_ajoute_pas_un_nom_a_deux_niveaux(tmp_path):
    _, _, hotes = _hotes(tmp_path, True)
    assert "a.b.gk1.secubox.in" not in hotes and "gk1.secubox.in" not in hotes
