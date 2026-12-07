# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4562 — endpoint public prouvé, choix d'endpoint par pair, mode observation/actif.

Topologie réelle reprise : maître gk2 (10.10.0.1, WAN 82.67.100.75) ; gk3 et gk6 sur son LAN ; gk1 sur un autre
site (WAN 82.65.224.119, port vu traduit 59631 le 07/12)."""
import json

import pytest

from api import pairs_directs as pd
from tests.test_maillage_pairs_3133 import (K_A, K_B, K_MAITRE, K_MOI, _charger, _direct, _etat, _evenements,
                                            _pairs_ecrits, env)  # noqa: F401  (fixture)

WAN_GK1 = "82.65.224.119"


def _publie(nom, cle, ip, **extra):
    p = {"nom": nom, "cle_publique": cle, "mesh_ip": ip, "endpoint": "192.168.1.%d:51822" % int(ip.split(".")[-1])}
    p.update(extra)
    return p


# --- côté maître : la preuve --------------------------------------------------------------------------------------

def test_preuve_lan_publique_et_port_traduit():
    assert pd.preuve_site("192.168.1.9:51822", 51822) == {"site": "maitre", "endpoint_lan": "192.168.1.9:51822"}
    assert pd.preuve_site(WAN_GK1 + ":51822", 51822) == {"site": WAN_GK1, "endpoint_public": WAN_GK1 + ":51822"}
    # port traduit par le routeur : le site est connu, l'endpoint public n'est PAS prouvé
    assert pd.preuve_site(WAN_GK1 + ":59631", 51822) == {"site": WAN_GK1}


@pytest.mark.parametrize("vu", [None, 5, "(none)", "[fe80::1]:51822", "100.64.0.1:51822", "10.10.0.8:51822",
                                "224.0.0.1:51822", "82.65.224.119:51822\n", "82.65.224.119:0", "999.1.1.1:1"])
def test_preuve_entree_invalide_ne_prouve_rien(vu):
    assert pd.preuve_site(vu, 51822) == {}


def test_liste_publiable_porte_les_preuves(tmp_path):
    etat = {"role": "master", "peers": [
        {"public_key": K_A, "allowed_ips": "10.10.0.5/32", "mesh_ip": "10.10.0.5", "name": "gk3",
         "endpoint": "192.168.1.9:51822"},
        {"public_key": K_B, "allowed_ips": "10.10.0.8/32", "mesh_ip": "10.10.0.8", "name": "gk1",
         "endpoint": "192.168.1.94:51822"}]}
    f = tmp_path / "ep.json"
    f.write_text(json.dumps({"written_at": 1000, "endpoints": {K_A: "192.168.1.9:51822", K_B: WAN_GK1 + ":59631",
                                                                "pas-une-cle": "1.2.3.4:5"}}))
    eps = pd.charger_endpoints(f, maintenant=1010)
    assert eps == {K_A: "192.168.1.9:51822", K_B: WAN_GK1 + ":59631"}
    liste = pd.liste_publiable(etat, {K_A: 1000, K_B: 1000}, 1010, endpoints=eps)
    assert liste[0]["site"] == "maitre" and liste[0]["endpoint_lan"] == "192.168.1.9:51822"
    assert liste[1]["site"] == WAN_GK1 and "endpoint_public" not in liste[1]
    assert pd.charger_endpoints(f, maintenant=1000 + 121) is None          # mesure périmée
    # sans mesure : sortie #3133 inchangée
    assert all("site" not in p for p in pd.liste_publiable(etat, {K_A: 1000, K_B: 1000}, 1010))


# --- côté pair : le choix --------------------------------------------------------------------------------------------

def _etat_format(p):
    return {"name": p["nom"], "public_key": p["cle_publique"], "mesh_ip": p["mesh_ip"], "endpoint": p["endpoint"],
            "site": p.get("site"), "endpoint_lan": p.get("endpoint_lan"), "endpoint_public": p.get("endpoint_public")}


def test_meme_site_choisit_le_lan():
    liste = [_etat_format(p) for p in (
        _publie("moi", K_MOI, "10.10.0.5", site="maitre", endpoint_lan="192.168.1.9:51822"),
        _publie("gk6", K_A, "10.10.0.11", site="maitre", endpoint_lan="192.168.1.199:51822",
                endpoint_public="82.67.100.75:51822"))]
    c = pd.choisir_endpoints(liste, K_MOI)
    assert c["mon_site"] == "maitre"
    assert [(x["nom"], x["endpoint"], x["voie"]) for x in c["choix"]] == [("gk6", "192.168.1.199:51822", "lan")]


def test_autre_site_avec_public_prouve_choisit_le_public():
    liste = [_etat_format(p) for p in (
        _publie("moi", K_MOI, "10.10.0.8", site=WAN_GK1),
        _publie("gk3", K_A, "10.10.0.5", site="82.67.100.80", endpoint_lan="192.168.1.9:51822",
                endpoint_public="82.67.100.80:51822"))]
    c = pd.choisir_endpoints(liste, K_MOI)
    assert [(x["nom"], x["endpoint"], x["voie"]) for x in c["choix"]] == [("gk3", "82.67.100.80:51822", "public")]


def test_non_prouve_aucun_pair_direct():
    # gk1 (autre site) face aux pairs du LAN de gk2 : seul l'endpoint LAN existe -> rien (rebond par le maître)
    liste = [_etat_format(p) for p in (
        _publie("moi", K_MOI, "10.10.0.8", site=WAN_GK1),
        _publie("gk3", K_A, "10.10.0.5", site="maitre", endpoint_lan="192.168.1.9:51822"),
        _publie("gk6", K_B, "10.10.0.11", site="maitre", endpoint_lan="192.168.1.199:51822"))]
    c = pd.choisir_endpoints(liste, K_MOI)
    assert c["choix"] == [] and {e["nom"] for e in c["ecartes"]} == {"gk3", "gk6"}
    # mon site inconnu : rien non plus
    liste[0]["site"] = None
    assert pd.choisir_endpoints(liste, K_MOI)["choix"] == []


@pytest.mark.parametrize("champ,valeur", [
    ("site", "192.168.1.1"), ("site", "maitre "), ("site", 42), ("endpoint_public", "192.168.1.9:51822"),
    ("endpoint_public", "82.67.100.80:51822;rm"), ("endpoint_public", "82.67.100.80:70000"),
    ("mesh_ip", "10.10.1.5"), ("name", "GK3!"), ("public_key", "x")])
def test_entree_invalide_ecartee(champ, valeur):
    pair = _etat_format(_publie("gk3", K_A, "10.10.0.5", site="82.67.100.80", endpoint_public="82.67.100.80:51822"))
    pair[champ] = valeur
    liste = [_etat_format(_publie("moi", K_MOI, "10.10.0.8", site=WAN_GK1)), pair, "pas un objet", None]
    assert pd.choisir_endpoints(liste, K_MOI)["choix"] == []


# --- exécuteur : observation et actif ------------------------------------------------------------------------------

def _liste_gk1():
    return {"version": 1, "pairs": [
        _publie("gk3", K_A, "10.10.0.3", site="maitre", endpoint_lan="192.168.1.9:51822"),
        _publie("moi", K_MOI, "10.10.0.5", site=WAN_GK1),
        _publie("gk7", K_B, "10.10.0.4", site="82.67.100.80", endpoint_public="82.67.100.80:51822")]}


def _etat_gk1_pairs_morts():
    doc = _etat()
    doc["peers"].append(_direct("gk3", K_A, "10.10.0.3", "192.168.1.9:51822", etat_d="sonde"))
    return doc


@pytest.fixture
def obs(env, tmp_path, monkeypatch):  # noqa: F811
    env.observation = tmp_path / "automesh-observation.json"
    monkeypatch.setenv("SBX_PAIRS_OBSERVATION", str(env.observation))
    return env


def test_observation_rapporte_sans_rien_ecrire_de_plus_dans_wg(obs):
    obs.etat.write_text(json.dumps(_etat_gk1_pairs_morts()))
    obs.maitre(corps=_liste_gk1())
    cli = _charger()
    assert cli.synchroniser() == 0
    # comportement #3133 inchangé : la liste brute (endpoints LAN) est suivie, aucun lien public, sonde gk3 gardée
    eps = {p["name"]: p.get("endpoint") for p in _pairs_ecrits(obs) if p.get("direct")}
    assert eps == {"gk3": "192.168.1.9:51822", "gk7": "192.168.1.4:51822"}
    rapport = json.loads(obs.observation.read_text())["rapport"]
    assert rapport["mode"] == "observation" and rapport["mon_site"] == WAN_GK1
    assert rapport["retirerait"] == ["gk3"]
    assert [(a["nom"], a["endpoint"], a["voie"]) for a in rapport["ajouterait"]] == [
        ("gk7", "82.67.100.80:51822", "public")]
    ev = [e for e in _evenements(obs) if e["evenement"] == "automesh_observation"]
    assert len(ev) == 1 and ev[0]["retirerait"] == "gk3" and ev[0]["ajouterait"] == "gk7"
    assert not any(e["evenement"].startswith("automesh_pair") for e in _evenements(obs))
    # cycle 2 : la sonde gk7 posée par #3133 (endpoint LAN) serait retirée -> le rapport change, un audit de plus
    cli.synchroniser()
    n = len([e for e in _evenements(obs) if e["evenement"] == "automesh_observation"])
    assert n == 2
    # cycle 3 : rapport identique -> aucun nouvel audit d'observation
    cli.synchroniser()
    assert len([e for e in _evenements(obs) if e["evenement"] == "automesh_observation"]) == n


def test_observation_sans_changement_wg_quand_rien_a_faire(obs):
    obs.etat.write_text(json.dumps(_etat_gk1_pairs_morts()))
    liste = _liste_gk1()
    liste["pairs"] = [p for p in liste["pairs"] if p["nom"] != "gk7"]
    obs.maitre(corps=liste)
    avant = obs.etat.read_bytes()
    _charger().synchroniser()
    assert obs.etat.read_bytes() == avant                    # observation : wg_mesh.json intact
    assert json.loads(obs.observation.read_text())["rapport"]["retirerait"] == ["gk3"]


def test_actif_applique_et_audite(obs):
    obs.conf.write_text('[automesh]\nmode = "actif"\n')
    obs.etat.write_text(json.dumps(_etat_gk1_pairs_morts()))
    obs.maitre(corps=_liste_gk1())
    assert _charger().synchroniser() == 0
    pairs = _pairs_ecrits(obs)
    directs = {p["name"]: p for p in pairs if p.get("direct")}
    assert set(directs) == {"gk7"} and directs["gk7"]["endpoint"] == "82.67.100.80:51822"
    assert directs["gk7"]["direct_etat"] == "sonde" and "allowed_ips" not in directs["gk7"]
    # maître intouché
    assert pairs[0] == _etat()["peers"][0]
    ev = {e["evenement"]: e for e in _evenements(obs)}
    assert ev["automesh_pair_retire"]["nom"] == "gk3"
    assert ev["automesh_pair_ajoute"]["nom"] == "gk7" and ev["automesh_pair_ajoute"]["endpoint"] == "82.67.100.80:51822"
    assert "automesh_observation" not in ev and "pair_direct_ajoute" not in ev


def test_actif_endpoint_change_lan_vers_public_retire_puis_reajoute(obs):
    obs.conf.write_text('[automesh]\nmode = "actif"\n')
    doc = _etat()
    doc["peers"].append(_direct("gk7", K_B, "10.10.0.4", "192.168.1.4:51822", etat_d="sonde"))
    obs.etat.write_text(json.dumps(doc))
    obs.maitre(corps=_liste_gk1())
    cli = _charger()
    cli.synchroniser()
    assert "gk7" not in {p["name"] for p in _pairs_ecrits(obs) if p.get("direct")}
    cli.synchroniser()
    d = {p["name"]: p for p in _pairs_ecrits(obs) if p.get("direct")}
    assert d["gk7"]["endpoint"] == "82.67.100.80:51822"


def test_actif_site_inconnu_ne_retire_rien(obs):
    obs.conf.write_text('[automesh]\nmode = "actif"\n')
    obs.etat.write_text(json.dumps(_etat_gk1_pairs_morts()))
    liste = _liste_gk1()
    for p in liste["pairs"]:
        p.pop("site", None)                                 # maître ancien ou sans mesure des endpoints
    obs.maitre(corps=liste)
    avant = obs.etat.read_bytes()
    _charger().synchroniser()
    assert obs.etat.read_bytes() == avant


def test_maitre_jamais_dans_la_liste_choisie(obs):
    obs.conf.write_text('[automesh]\nmode = "actif"\n')
    liste = _liste_gk1()
    liste["pairs"].append(_publie("master", K_MAITRE, "10.10.0.1", site="82.67.100.75",
                                  endpoint_public="82.67.100.75:51822"))
    obs.maitre(corps=liste)
    _charger().synchroniser()
    pairs = _pairs_ecrits(obs)
    assert [p for p in pairs if p["public_key"] == K_MAITRE] == [_etat()["peers"][0]]


@pytest.mark.parametrize("valeur", ['"ACTIF"', '"actif "', "true", '"autre"'])
def test_mode_inconnu_vaut_observation(obs, valeur):
    obs.conf.write_text("[automesh]\nmode = %s\n" % valeur)
    assert _charger()._mode_automesh() == "observation"
    obs.conf.unlink()
    assert _charger()._mode_automesh() == "observation"


def test_liveness_ecrit_les_endpoints_a_part():
    from pathlib import Path
    script = (Path(__file__).resolve().parents[1] / "scripts" / "sbx-mesh-liveness").read_text()
    assert "wg-mesh-endpoints.json" in script and "chmod 0640" in script
    assert "down" not in script and "mtu" not in script.lower()

