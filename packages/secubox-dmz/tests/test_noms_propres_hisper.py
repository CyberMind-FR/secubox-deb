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
    "ssh.gk1.secubox.in": ["127.0.0.1", 9080],
    "couture.gk1.secubox.in": ["127.0.0.1", 8123],
    "boutique.gk1.secubox.in": ["127.0.0.1", 9080],
    "hall.gk1.secubox.in": ["127.0.0.1", 9080],
    "livekit.gk1.secubox.in": ["10.10.0.11", 9080],
    "peertube.gk1.secubox.in": ["10.10.0.11", 9080],
    "visio.gk1.secubox.in": ["10.10.0.11", 9080],
    "boutique.gk2.secubox.in": ["127.0.0.1", 9080],
    "a.b.gk1.secubox.in": ["127.0.0.1", 9080],
    "lan.gk1.secubox.in": ["192.168.1.50", 80],
    "gk1.secubox.in": ["127.0.0.1", 9080],
    "Maj.gk1.secubox.in": ["127.0.0.1", 9080],
    "point.gk1.secubox.in.": ["127.0.0.1", 9080],
    "ligne.gk1.secubox.in\n": ["127.0.0.1", 9080],
    " espace.gk1.secubox.in": ["127.0.0.1", 9080],
    "caf\u00e9.gk1.secubox.in": ["127.0.0.1", 9080],
}
TOUS = ["admin", "ssh", "couture", "boutique", "livekit", "peertube", "visio", "a", "lan", "maj", "point", "ligne",
        "espace", "cafe"]


def _module(racine):
    os.environ["SBX_DMZ_ESSAI"] = str(racine)
    chargeur = importlib.machinery.SourceFileLoader("dmzctl_hisper", str(CTL))
    spec = importlib.util.spec_from_loader("dmzctl_hisper", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


def _hotes(tmp_path, noms_propres=None, domaine="gk1.secubox.in"):
    conf = MODELE.read_text(encoding="utf-8").replace("\nactif = false", "\nactif = true", 1)
    assert "\nnoms_propres = false" in conf
    if noms_propres is not None:
        conf = conf.replace("\nnoms_propres = false", "\nnoms_propres = " + json.dumps(noms_propres), 1)
    else:
        conf = conf.replace("\nnoms_propres = false", "\n# noms_propres absent : défaut", 1)
    (tmp_path / "etc/secubox/waf").mkdir(parents=True)
    (tmp_path / "etc/secubox/dmz-redirections.toml").write_text(conf, encoding="utf-8")
    sc = f'[global]\ndomain = "{domaine}"\n' if domaine is not None else ""
    (tmp_path / "etc/secubox/secubox.conf").write_text(sc + '[api]\nsso_cookie_domain = ".gk1.secubox.in"\n')
    (tmp_path / "etc/secubox/waf/haproxy-routes.json").write_text(json.dumps(ROUTES))
    m = _module(tmp_path)
    reglage = m.charger_reglage()
    m.ecrire_listes_garde(reglage, m.etat_lire())
    hotes = (tmp_path / "etc/haproxy/hotes-dmz.lst").read_text().split()
    return m, reglage, [h for h in hotes if "secubox.in" in h]


def _audit(tmp_path):
    f = tmp_path / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_desactive_par_defaut_rien_ajoute(tmp_path):
    _, reglage, hotes = _hotes(tmp_path)
    assert reglage["noms_propres"] == [] and hotes == []


def test_false_et_liste_vide_rien_ajoute(tmp_path):
    assert _hotes(tmp_path / "f", False)[2] == []
    assert _hotes(tmp_path / "v", [])[2] == []


def test_ajoute_les_seuls_noms_routes_localement(tmp_path):
    _, _, hotes = _hotes(tmp_path, ["boutique", "couture"])
    assert hotes == ["boutique.gk1.secubox.in", "couture.gk1.secubox.in"]
    assert any(a["evenement"] == "dmz_garde_modifiee" for a in _audit(tmp_path))


def test_seuls_les_labels_listes(tmp_path):
    _, _, hotes = _hotes(tmp_path, ["boutique"])
    assert hotes == ["boutique.gk1.secubox.in"]


def test_admin_et_ssh_exclus_meme_listes(tmp_path):
    _, _, hotes = _hotes(tmp_path, ["admin", "ssh", "boutique"])
    assert hotes == ["boutique.gk1.secubox.in"]
    refus = {a["label"] for a in _audit(tmp_path) if a["evenement"] == "dmz_nom_propre_refuse"}
    assert refus == {"admin", "ssh"}


def test_n_ajoute_pas_un_nom_d_un_autre_noeud(tmp_path):
    _, _, hotes = _hotes(tmp_path, TOUS)
    assert not any("gk2" in h for h in hotes)


def test_n_ajoute_pas_une_route_vers_le_maillage(tmp_path):
    _, _, hotes = _hotes(tmp_path, TOUS)
    for n in ("livekit", "peertube", "visio", "lan"):
        assert f"{n}.gk1.secubox.in" not in hotes


def test_n_ajoute_pas_un_nom_a_deux_niveaux(tmp_path):
    _, _, hotes = _hotes(tmp_path, TOUS)
    assert "a.b.gk1.secubox.in" not in hotes and "gk1.secubox.in" not in hotes


def test_cles_malformees_refusees(tmp_path):
    _, _, hotes = _hotes(tmp_path, TOUS)
    assert hotes == ["boutique.gk1.secubox.in", "couture.gk1.secubox.in"]


def test_label_invalide_refuse_au_reglage(tmp_path):
    import pytest as _pt
    for mauvais in (["Maj"], ["a.b"], ["caf\u00e9"], [" x"], True):
        with _pt.raises(Exception):
            _hotes(tmp_path / str(abs(hash(str(mauvais)))), mauvais)


def test_domaine_inconnu_rien_ajoute(tmp_path):
    assert _hotes(tmp_path / "n", ["boutique"], domaine=None)[2] == []   # pas de repli sso_cookie_domain
    assert _hotes(tmp_path / "v", ["boutique"], domaine="")[2] == []
    assert _hotes(tmp_path / "c", ["boutique"], domaine="secubox.in")[2] == []
