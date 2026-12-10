# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Niveaux d'alerte L0–L4 d'un passage DeviceLab (ref #4637)."""
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parent / "secubox-sas-banc"))

from devicelab import niveaux  # noqa: E402


def _niv(ev):
    return {e["niveau"] for e in ev}


def test_persistance_prouvee_est_L4():
    ev = niveaux.classer({"persistance": [{"chemin": "/etc/init.d/rcS", "persistance_prouvee": True}]})
    e = [x for x in ev if x["niveau"] == "L4"]
    assert e and e[0]["technique"] == "T1037.004" and e[0]["emoji"] == "🟥" and "/etc/init.d/rcS" in e[0]["preuve"]


def test_persistance_cron_est_T1053():
    ev = niveaux.classer({"persistance": [{"chemin": "/var/spool/cron/root", "persistance_prouvee": True}]})
    assert [e["technique"] for e in ev if e["niveau"] == "L4"] == ["T1053.003"]


def test_survit_seul_ne_monte_pas_a_L4():
    ev = niveaux.classer({"persistance": [{"chemin": "/etc/init.d/S99x", "survit": True}]})
    assert "L4" not in _niv(ev) and "L3" not in _niv(ev)


def test_non_evaluable_ne_monte_jamais():
    r = {"persistance_statut": "non_evaluable", "persistance_raison": "avant_echec",
         "persistance": [{"chemin": "/etc/init.d/x", "persistance_prouvee": True, "survit": True}]}
    assert niveaux.classer(r) == []
    assert niveaux.classer({"persistance_statut": "non_evaluable", "persistance": []}) == []


def test_attaque_captee_par_le_puits_est_L0():
    ev = niveaux.classer({"c2": [], "contacts_total": 3, "octets_sortis": 0, "scenario": {"etapes": [{"jouee": True}]}})
    assert any(e["niveau"] == "L0" for e in ev)


def test_L0_exige_zero_octet_prouve():
    sc = {"etapes": [{"jouee": True}]}
    assert "L0" not in _niv(niveaux.classer({"scenario": sc}))
    assert "L0" not in _niv(niveaux.classer({"scenario": sc, "octets_sortis": 12}))
    assert "L0" not in _niv(niveaux.classer({"scenario": {"etapes": [{"jouee": False}]}, "octets_sortis": 0}))


def test_execution_de_charge_L3():
    ev = niveaux.classer({"executions": [{"genre": "charge", "chemin": "/tmp/x", "appels": 4, "supprimes": []}]})
    assert "L3" in _niv(ev)
    assert "L3" not in _niv(niveaux.classer({"executions": [{"genre": "charge", "chemin": "/tmp/x", "appels": 0}]}))


def test_c2_actif_L4_seulement_si_charge_executee():
    c2 = [{"proto": "tcp", "port": 4444, "flux": 3}]
    ex = [{"genre": "charge", "chemin": "/tmp/x", "appels": 2}]
    assert "L4" in _niv(niveaux.classer({"c2_groupes": c2, "executions": ex}))
    assert "L4" not in _niv(niveaux.classer({"c2_groupes": c2}))


def test_identifiants_par_defaut_L3():
    assert "L3" in _niv(niveaux.classer({"identifiants_defaut": True}))


def test_L2_cache_efface_lateral():
    ex = [{"genre": "charge", "chemin": "/tmp/x", "appels": 1, "supprimes": ["/tmp/x"]}]
    ev = niveaux.classer({"executions": ex, "fichiers": [{"chemin": "/tmp/.hid"}], "fichiers_avant": [],
                          "contacts_groupes": [{"proto": "tcp", "port": 23, "destinations": 40}]})
    techs = {e["technique"] for e in ev if e["niveau"] == "L2"}
    assert {"T1070.004", "T1564.001"} <= techs and any(e["niveau"] == "L2" and e["phase"] == "lateral" for e in ev)


def test_L1_telechargement_et_decouverte():
    sc = {"etapes": [{"jouee": True, "commande": "wget http://x/y -O /tmp/y"},
                     {"jouee": True, "commande": "cat /proc/cpuinfo"}, {"jouee": False, "commande": "tftp -g x"}]}
    ev = niveaux.classer({"scenario": sc})
    t = {e["technique"] for e in ev if e["niveau"] == "L1"}
    assert t == {"T1105", "T1082"}


def test_rapport_vide_ou_deforme():
    assert niveaux.classer({}) == []
    assert niveaux.classer({"persistance": "x", "executions": [1], "scenario": 3, "c2": None}) == []


def test_compteurs():
    c = niveaux.compteurs([{"niveau": "L4"}, {"niveau": "L4"}, {"niveau": "L1"}])
    assert c["L4"] == 2 and c["L1"] == 1 and c["L0"] == 0 and set(c) == set(niveaux.EMOJIS)


def test_emojis_et_techniques_rouges():
    assert niveaux.EMOJIS == {"L4": "🟥", "L3": "🟧", "L2": "🟨", "L1": "🟦", "L0": "🟩"}
    from sas_banc.alerte import TECHNIQUES_ROUGES
    assert niveaux.TECH_PERSISTANCE <= set(TECHNIQUES_ROUGES)


def test_effacement_refuse_jamais_L2():
    ex = [{"genre": "charge", "chemin": "/tmp/x", "appels": 1, "supprimes": ["/etc/passwd (refusé)"]}]
    ev = niveaux.classer({"executions": ex})
    assert "L2" not in _niv(ev) and [e["phase"] for e in ev if e["niveau"] == "L1"] == ["tentative_effacement"]


def test_fichier_cache_exige_creation_par_l_attaque():
    f = [{"chemin": "/root/.ash_history"}, {"chemin": "/tmp/.vieux"}, {"chemin": "/tmp/.neuf"}]
    ev = niveaux.classer({"fichiers": f, "fichiers_avant": ["/tmp/.vieux"]})
    assert [e["preuve"] for e in ev if e["technique"] == "T1564.001"] == ["fichier caché : /tmp/.neuf"]
    assert "L2" not in _niv(niveaux.classer({"fichiers": f}))  # relevé d'avant absent : rien d'affirmé
    assert "L2" not in _niv(niveaux.classer({"fichiers": f, "fichiers_avant": [], "persistance_statut": "non_evaluable"}))


def test_technique_persistance_selon_chemin():
    def t(ch):
        return [e["technique"] for e in niveaux.classer({"persistance": [{"chemin": ch, "persistance_prouvee": True}]})]
    assert t("/etc/init.d/S99x") == ["T1037.004"] and t("/etc/inittab") == ["T1037.004"] and t("/etc/rc.local") == ["T1037.004"]
    assert t("/usr/bin/bot") == ["T1547"] and t("/etc/crontabs/root") == ["T1053.003"]


def test_c2_contacte_sans_charge_est_L1_informatif():
    ev = niveaux.classer({"c2_groupes": [{"proto": "tcp", "port": 4444}]})
    assert [(e["niveau"], e["phase"]) for e in ev] == [("L1", "c2_contacte")]


def test_ordre_attaque_liste_non_vide_L4_et_L0_seulement_si_zero_lu():
    ordre = [{"segment": {"echange": "c2/1-198.51.100.10_4444.echange.json", "index": 1}, "ts": 1.0,
              "comportement": "attaque", "preuves": {}}]
    assert _niv(niveaux.classer({"ordre_attaque": ordre, "octets_sortis": 0})) == {"L4", "L0"}
    assert _niv(niveaux.classer({"ordre_attaque": ordre})) == {"L4"}  # compteur non lu : pas de L0
    assert niveaux.classer({"ordre_attaque": [], "octets_sortis": 0}) == []
    assert niveaux.classer({"ordre_attaque": None, "octets_sortis": 0}) == []
