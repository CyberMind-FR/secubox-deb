# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4663) : gestes d'armement de c2.json (sas_banc/vivarium.py)."""
import json
from pathlib import Path

import pytest

from sas_banc import vivarium

PASSAGE = "20261211120000-0123abcd"


def chemins(tmp_path: Path) -> vivarium.Chemins:
    c = vivarium.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    (c.run / "passage").write_text(PASSAGE + "\n")  # #4666 : c2.json n'est écrit que pour le passage qui tourne
    return c


def lire(c: vivarium.Chemins) -> dict:
    return json.loads(c.c2.read_text())


def audit(c: vivarium.Chemins) -> str:
    return c.audit.read_text() if c.audit.exists() else ""


def test_vivant_armer_ecrit_liste_et_active_le_relais(tmp_path):
    c = chemins(tmp_path)
    r = vivarium.appliquer(c, "vivant-armer", PASSAGE, "8.8.4.4:9111,1.1.1.1:443")
    assert r["ok"], r
    d = lire(c)
    assert d["vivant"] == ["8.8.4.4:9111", "1.1.1.1:443"]
    assert d["relais"]["actif"] is True and d["relais"]["socks"] == vivarium.SOCKS_DEFAUT
    assert "vivarium_vivant-armer" in audit(c)


def test_vivant_armer_refuse_adresse_privee_ou_nom(tmp_path):
    c = chemins(tmp_path)
    for mauvais in ["192.168.1.1:80", "10.0.0.1:1", "mal.example:80", "8.8.4.4:0", "8.8.4.4:99999", ""]:
        r = vivarium.appliquer(c, "vivant-armer", PASSAGE, mauvais)
        assert not r["ok"] and r["raison"] in ("destination_invalide", "liste_invalide"), (mauvais, r)
    assert not c.c2.exists()  # rien écrit sur refus


def test_liste_bornee_et_dedupliquee(tmp_path):
    c = chemins(tmp_path)
    trop = ",".join(f"8.8.4.{i}:9111" for i in range(1, vivarium.VIVANT_MAX + 2))
    assert not vivarium.appliquer(c, "vivant-armer", PASSAGE, trop)["ok"]
    vivarium.appliquer(c, "vivant-armer", PASSAGE, "8.8.4.4:9111,8.8.4.4:9111")
    assert lire(c)["vivant"] == ["8.8.4.4:9111"]


def test_vivant_desarmer_retire_la_liste_et_coupe_le_relais(tmp_path):
    c = chemins(tmp_path)
    vivarium.appliquer(c, "vivant-armer", PASSAGE, "8.8.4.4:9111")
    r = vivarium.appliquer(c, "vivant-desarmer", PASSAGE)
    assert r["ok"]
    d = lire(c)
    assert "vivant" not in d and d["relais"]["actif"] is False


def test_v4_armer_desarmer(tmp_path):
    c = chemins(tmp_path)
    vivarium.appliquer(c, "v4-armer", PASSAGE)
    assert lire(c)["v4"] is True
    vivarium.appliquer(c, "v4-desarmer", PASSAGE)
    assert "v4" not in lire(c)


def test_v5_adhesion_refuse_hors_banc(tmp_path):
    # gk2 (pas de marqueur de banc) : l'adhésion réelle à la DHT est refusée, rien n'est écrit.
    c = chemins(tmp_path)
    r = vivarium.appliquer(c, "v5-armer", PASSAGE)
    assert not r["ok"] and r["raison"] == "hors_banc"
    assert not c.c2.exists()  # rien n'est écrit : pas d'adhésion hors banc


def test_v5_adhesion_armer_desarmer_sur_banc(tmp_path):
    # gk6 : marqueur présent → armement/désarmement de l'adhésion.
    c = chemins(tmp_path)
    (tmp_path / vivarium.MARQUEUR_BANC).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / vivarium.MARQUEUR_BANC).write_text("1\n")
    assert vivarium.appliquer(c, "v5-armer", PASSAGE)["ok"]
    assert lire(c)["v5"] is True
    vivarium.appliquer(c, "v5-desarmer", PASSAGE)
    assert "v5" not in lire(c)


def test_collecte_armer_refuse_hors_banc(tmp_path):
    c = chemins(tmp_path)
    r = vivarium.appliquer(c, "collecte-armer", PASSAGE)
    assert not r["ok"] and r["raison"] == "hors_banc"
    assert not c.c2.exists()


def test_collecte_armer_desarmer_sur_banc(tmp_path):
    c = chemins(tmp_path)
    (tmp_path / vivarium.MARQUEUR_BANC).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / vivarium.MARQUEUR_BANC).write_text("1\n")
    assert vivarium.appliquer(c, "collecte-armer", PASSAGE)["ok"]
    rel = lire(c)["relais"]
    assert rel == {"actif": True, "mode": "transparent", "socks": vivarium.SOCKS_DEFAUT,
                    "duree_max": vivarium.RELAIS_DUREE_DEFAUT, "octets_max": vivarium.RELAIS_OCTETS_DEFAUT}
    vivarium.appliquer(c, "collecte-desarmer", PASSAGE)
    assert "relais" not in lire(c)


def test_collecte_armer_refuse_si_relais_operateur_actif(tmp_path):
    # Relais fixe posé par le TOML (réglage opérateur) : la collecte ne l'écrase jamais silencieusement.
    c = chemins(tmp_path)
    (tmp_path / vivarium.MARQUEUR_BANC).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / vivarium.MARQUEUR_BANC).write_text("1\n")
    c.c2.write_text(json.dumps({"reponse": "rien",
                                "relais": {"actif": True, "mode": "fixe", "destination": "176.2.121.106:5555",
                                           "socks": vivarium.SOCKS_DEFAUT}}))
    r = vivarium.appliquer(c, "collecte-armer", PASSAGE)
    assert not r["ok"] and r["raison"] == "relais_operateur_actif"
    assert lire(c)["relais"]["mode"] == "fixe"  # inchangé


def test_collecte_armer_refuse_si_relais_vivant_actif(tmp_path):
    # Le mode vivant (#4663) pose un relais actif sans `mode` explicite (destinations de la liste blanche) : la
    # collecte ne doit pas l'écraser silencieusement non plus.
    c = chemins(tmp_path)
    (tmp_path / vivarium.MARQUEUR_BANC).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / vivarium.MARQUEUR_BANC).write_text("1\n")
    vivarium.appliquer(c, "vivant-armer", PASSAGE, "8.8.4.4:9111")
    r = vivarium.appliquer(c, "collecte-armer", PASSAGE)
    assert not r["ok"] and r["raison"] == "relais_operateur_actif"
    assert lire(c)["vivant"] == ["8.8.4.4:9111"]  # inchangé


def test_passage_invalide_refuse(tmp_path):
    c = chemins(tmp_path)
    for mauvais in ["", "../x", "hors-passage", "20261211120000-XYZ"]:
        r = vivarium.appliquer(c, "v4-armer", mauvais)
        assert not r["ok"] and r["raison"] == "passage_invalide"


def test_geste_preserve_le_reglage_existant(tmp_path):
    c = chemins(tmp_path)
    c.c2.write_text(json.dumps({"reponse": "echo", "adaptateurs": True}))
    vivarium.appliquer(c, "v4-armer", PASSAGE)
    d = lire(c)
    assert d["reponse"] == "echo" and d["adaptateurs"] is True and d["v4"] is True


def test_c2_reste_un_json_valide(tmp_path):
    c = chemins(tmp_path)
    vivarium.appliquer(c, "vivant-armer", PASSAGE, "8.8.4.4:9111")
    json.loads(c.c2.read_text())  # ne lève pas
    assert not c.c2.with_name("c2.json.nouveau").exists()  # fantôme retiré


def test_main_rc(tmp_path):
    chemins(tmp_path)
    assert vivarium.main(["v4-armer", PASSAGE, "--racine", str(tmp_path)]) == 0
    assert vivarium.main(["vivant-armer", PASSAGE, "10.0.0.1:1", "--racine", str(tmp_path)]) == 1
    with pytest.raises(SystemExit):
        vivarium.main(["geste-bidon", PASSAGE, "--racine", str(tmp_path)])
