# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX Vivarium (#4663) : permanence — propositions et pensionnaire unique (sas_banc/permanence.py)."""
import json
from pathlib import Path

from sas_banc import permanence

PASSAGE = "20261211120000-0123abcd"
AUTRE = "20261211130000-89abcdef"


def chemins(tmp_path: Path) -> permanence.Chemins:
    c = permanence.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    return c


def audit(c: permanence.Chemins) -> str:
    return c.audit.read_text() if c.audit.exists() else ""


# --- c2_vivant : échange établi vs SYN mort -------------------------------------------------------

def test_c2_vivant_detecte_un_echange_etabli():
    r = {"c2": [{"proto": "tcp", "port": 8081, "dest": "2.2.2.2", "paquets": 6, "syn": 1, "octets": 420}]}
    v = permanence.c2_vivant(r)
    assert v == [{"proto": "tcp", "port": 8081, "dest": "2.2.2.2"}]


def test_c2_vivant_ignore_un_syn_mort():
    # paquets == syn (que des SYN), octets 0 -> pas vivant
    r = {"c2": [{"proto": "tcp", "port": 23, "dest": "3.3.3.3", "paquets": 3, "syn": 3, "octets": 0}]}
    assert permanence.c2_vivant(r) == []


def test_c2_vivant_ignore_octets_nuls_meme_avec_paquets():
    r = {"contacts": [{"proto": "udp", "port": 53, "dest": "4.4.4.4", "paquets": 5, "syn": 0, "octets": 0}]}
    assert permanence.c2_vivant(r) == []


# --- proposer -------------------------------------------------------------------------------------

def test_proposer_ecrit_une_proposition_non_armee(tmp_path):
    c = chemins(tmp_path)
    r = {"id": PASSAGE, "sha256": "a" * 64, "arch": "arm",
         "c2": [{"proto": "tcp", "port": 8081, "dest": "2.2.2.2", "paquets": 6, "syn": 1, "octets": 420}]}
    p = permanence.proposer(c.run / "propositions.jsonl", r)
    assert p is not None and p["arme"] is False and p["c2"] == ["tcp/8081"]
    assert p["passage"] == PASSAGE and p["empreinte"] == "a" * 64


def test_proposer_rien_si_aucun_c2_vivant(tmp_path):
    c = chemins(tmp_path)
    r = {"id": PASSAGE, "sha256": "a" * 64,
         "c2": [{"proto": "tcp", "port": 23, "dest": "3.3.3.3", "paquets": 2, "syn": 2, "octets": 0}]}
    assert permanence.proposer(c.run / "propositions.jsonl", r) is None


def test_proposer_dedoublonne_par_empreinte(tmp_path):
    c = chemins(tmp_path)
    chemin = c.run / "propositions.jsonl"
    r = {"id": PASSAGE, "sha256": "a" * 64,
         "c2": [{"proto": "tcp", "port": 8081, "dest": "2.2.2.2", "paquets": 6, "syn": 1, "octets": 420}]}
    assert permanence.proposer(chemin, r) is not None
    assert permanence.proposer(chemin, r) is None  # même empreinte -> pas de doublon
    assert len(permanence.lire(chemin, 0)) == 1


# --- pensionnaire unique --------------------------------------------------------------------------

def test_armer_pose_le_pensionnaire_et_marque_la_proposition(tmp_path):
    c = chemins(tmp_path)
    # une proposition préexistante pour ce passage
    permanence.proposer(c.run / "propositions.jsonl",
                        {"id": PASSAGE, "sha256": "a" * 64,
                         "c2": [{"proto": "tcp", "port": 8081, "dest": "2.2.2.2", "paquets": 6, "syn": 1, "octets": 420}]})
    r = permanence.armer(c, PASSAGE)
    assert r["ok"], r
    etat = json.loads(c.pensionnaire.read_text())
    assert etat["passage"] == PASSAGE and etat["depuis"]
    assert permanence.lire(c.run / "propositions.jsonl", 0)[0]["arme"] is True
    assert "permanence_armer" in audit(c)


def test_armer_refuse_un_second_pensionnaire(tmp_path):
    c = chemins(tmp_path)
    assert permanence.armer(c, PASSAGE)["ok"]
    r = permanence.armer(c, AUTRE)
    assert not r["ok"] and r["raison"] == "pensionnaire_deja_pris"
    assert json.loads(c.pensionnaire.read_text())["passage"] == PASSAGE  # inchangé
    assert "permanence_refus_pensionnaire_deja_pris" in audit(c)


def test_armer_idempotent_sur_le_meme_passage(tmp_path):
    c = chemins(tmp_path)
    assert permanence.armer(c, PASSAGE)["ok"]
    assert permanence.armer(c, PASSAGE)["ok"]  # même passage -> accepté
    assert json.loads(c.pensionnaire.read_text())["passage"] == PASSAGE


def test_retirer_relache_le_pensionnaire(tmp_path):
    c = chemins(tmp_path)
    assert permanence.armer(c, PASSAGE)["ok"]
    r = permanence.retirer(c, PASSAGE)
    assert r["ok"], r
    assert not c.pensionnaire.exists()
    assert "permanence_retirer" in audit(c)


def test_retirer_refuse_un_autre_passage(tmp_path):
    c = chemins(tmp_path)
    assert permanence.armer(c, PASSAGE)["ok"]
    r = permanence.retirer(c, AUTRE)
    assert not r["ok"] and r["raison"] == "pas_ce_pensionnaire"
    assert c.pensionnaire.exists()  # toujours là


def test_passage_invalide_refuse(tmp_path):
    c = chemins(tmp_path)
    assert not permanence.armer(c, "pas-un-id")["ok"]
    assert not permanence.retirer(c, "")["ok"]


def test_meme_empreinte_le_passage_recent_remplace_la_proposition_non_armee(tmp_path):
    """#4666 : seul le clone du passage récent peut être en sursis ; une proposition armée n'est jamais remplacée."""
    c = chemins(tmp_path)
    ch = c.run / "propositions.jsonl"
    v = [{"proto": "tcp", "port": 25565, "dest": "2.2.2.2", "paquets": 6, "syn": 1, "octets": 4}]
    assert permanence.proposer(ch, {"id": PASSAGE, "sha256": "a" * 64, "c2": v})
    assert permanence.proposer(ch, {"id": AUTRE, "sha256": "a" * 64, "c2": v})
    assert [p["passage"] for p in permanence.lire(ch, 0)] == [AUTRE]
    assert permanence.proposer(ch, {"id": AUTRE, "sha256": "a" * 64, "c2": v}) is None   # même passage : rien
    tout = permanence.lire(ch, 0)
    tout[0]["arme"] = True
    ch.write_text("".join(json.dumps(x) + "\n" for x in tout))
    assert permanence.proposer(ch, {"id": PASSAGE, "sha256": "a" * 64, "c2": v}) is None  # armée : gardée
