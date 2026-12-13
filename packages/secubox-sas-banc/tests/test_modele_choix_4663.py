# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4663 — modèle de device CHOISI / PROPOSÉ pour l'armement du pensionnaire :
  * proposer_modele (PUR) : arch d'abord, puis port de service ;
  * permanence.armer(modele=…) enregistre le modèle avec le pensionnaire (facultatif, motif strict) ;
  * la chaîne demande (page → ctl root) porte le modèle et le pont l'applique (cf. test_pont_ecriture_lot_b)."""
import json

import pytest

from sas_banc import devices
from sas_banc import permanence as pm

PASSAGE = "20261211120000-0123abcd"

ARM_TELNET = {"nom": "iot-telnet-busybox", "emoji": "📟", "type": "routeur", "arch": "arm", "services": [23]}
ARM_CAM = {"nom": "cam-arm-rtsp", "emoji": "📷", "type": "camera", "arch": "arm", "services": [554, 80]}
MIPS_TELNET = {"nom": "routeur-mips", "emoji": "📟", "type": "routeur", "arch": "mips", "services": [23]}
GENERIQUE = {"nom": "generique", "emoji": "🧪", "type": "box", "arch": "arm", "services": [8080]}


# ----------------------------------------------------------------- proposer_modele (pur)
def test_proposer_liste_vide_rend_none():
    assert devices.proposer_modele([], "arm", {23}) is None


def test_proposer_arch_donnee_sans_modele_de_cette_arch_rend_none():
    assert devices.proposer_modele([MIPS_TELNET], "arm", {23}) is None  # jamais un modèle d'une autre arch


def test_proposer_port_23_prefere_un_routeur_de_la_bonne_arch():
    assert devices.proposer_modele([GENERIQUE, ARM_CAM, ARM_TELNET], "arm", {23}) == "iot-telnet-busybox"


def test_proposer_ports_camera():
    assert devices.proposer_modele([GENERIQUE, ARM_TELNET, ARM_CAM], "arm", {554}) == "cam-arm-rtsp"
    assert devices.proposer_modele([GENERIQUE, ARM_TELNET, ARM_CAM], "arm", {80, 443}) == "cam-arm-rtsp"


def test_proposer_sans_port_connu_premier_de_la_bonne_arch():
    assert devices.proposer_modele([GENERIQUE, ARM_CAM], "arm", {9999}) == "generique"
    assert devices.proposer_modele([GENERIQUE, ARM_CAM], "arm", set()) == "generique"


def test_proposer_sans_arch_considere_tous_les_modeles():
    assert devices.proposer_modele([MIPS_TELNET, ARM_CAM], None, {23}) == "routeur-mips"


# ----------------------------------------------------------------- armer(modele=…)
def _c(tmp_path):
    c = pm.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    return c


def test_armer_enregistre_le_modele_avec_le_pensionnaire(tmp_path):
    c = _c(tmp_path)
    assert pm.armer(c, PASSAGE, "admin", "cam-arm-rtsp")["ok"]
    d = pm.lire_pensionnaire(c)
    assert d["passage"] == PASSAGE and d["modele"] == "cam-arm-rtsp"


def test_armer_sans_modele_n_ecrit_pas_la_cle(tmp_path):
    c = _c(tmp_path)
    assert pm.armer(c, PASSAGE)["ok"]
    assert "modele" not in pm.lire_pensionnaire(c)


def test_armer_modele_hors_motif_ignore_sans_echouer(tmp_path):
    c = _c(tmp_path)
    assert pm.armer(c, PASSAGE, "admin", "../evil")["ok"]
    assert "modele" not in pm.lire_pensionnaire(c)


# ----------------------------------------------------------------- chaîne demande (page → ctl root)
def test_demande_porte_le_modele_jusqu_au_pensionnaire(tmp_path):
    c = _c(tmp_path)
    (c.run / "propositions.jsonl").write_text(
        json.dumps({"t": "t", "passage": PASSAGE, "c2": [], "arme": False}) + "\n")
    pm.ecrire_demande(c.run, "admin", "armer", PASSAGE, "cam-arm-rtsp")
    assert json.loads(c.demande.read_text()) == {"acteur": "admin", "action": "armer",
                                                 "passage": PASSAGE, "modele": "cam-arm-rtsp"}
    assert pm.appliquer(c)["ok"]
    assert pm.lire_pensionnaire(c)["modele"] == "cam-arm-rtsp"


def test_demande_sans_modele_reste_trois_cles(tmp_path):
    c = _c(tmp_path)
    pm.ecrire_demande(c.run, "admin", "retirer", PASSAGE)
    assert set(json.loads(c.demande.read_text())) == {"acteur", "action", "passage"}


def test_demande_modele_invalide_refusee():
    with pytest.raises(pm.Refus):
        pm.demande_valide(json.dumps({"acteur": "admin", "action": "armer",
                                      "passage": PASSAGE, "modele": "../x"}).encode())
