# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4634 : simulateur de C2 du puits (réglage [c2], extraits des conversations) et réglage du relais Tor."""
import base64
import json
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import conversations as cv  # noqa: E402
from sas_banc.clone import lire_c2  # noqa: E402
from sas_banc import rapport_pdf  # noqa: E402


def _toml(tmp_path, texte):
    p = tmp_path / "sas-banc.toml"
    p.write_text(texte, encoding="utf-8")
    return p


def test_reglage_absent_rien_relais_coupe(tmp_path):
    assert lire_c2(tmp_path / "absent.toml") == {"reponse": "rien"}
    assert lire_c2(_toml(tmp_path, "[c2]\nreponse = \"autre\"\n")) == {"reponse": "rien"}
    assert lire_c2(_toml(tmp_path, "pas = du toml [")) == {"reponse": "rien"}


def test_reglage_reponse(tmp_path):
    for r in ("echo", "ligne", "rien"):
        assert lire_c2(_toml(tmp_path, f"[c2]\nreponse = \"{r}\"\n"))["reponse"] == r


def test_relais_tor_actif_seulement_explicite(tmp_path):
    assert "relais" not in lire_c2(_toml(tmp_path, "[c2.relais_tor]\nactif = false\ndestination = \"1.2.3.4:9111\"\n"))
    r = lire_c2(_toml(tmp_path, "[c2.relais_tor]\nactif = true\ndestination = \"1.2.3.4:9111\"\n"
                                "duree_max = 99999\noctets_max = 1000\n"))
    assert r["relais"] == {"actif": True, "mode": "fixe", "destination": "1.2.3.4:9111", "socks": "127.0.0.1:9058",
                           "duree_max": 120, "octets_max": 1000}
    # Destination ou SOCKS invalides (SOCKS public : ce serait une sortie en clair) : refus, jamais de relais.
    for t in ("destination = \"exemple.com:1\"", "destination = \"1.2.3.4:9111\"\nsocks = \"8.8.8.8:9050\"",
              "destination = \"1.2.3.4:9111\"\nsocks = \"10.10.0.11:9050\""):
        r = lire_c2(_toml(tmp_path, f"[c2.relais_tor]\nactif = true\n{t}\n"))
        assert "relais" not in r and r["relais_refus"] == "reglage_invalide"


def _echange(segs, **k):
    e = {"format": cv.FORMAT, "debut": "2026-12-10T10:00:00Z", "duree_ms": 1500, "port": 9111, "mode": "simulateur",
         "reponse": "echo", "recus": 40, "envoyes": 40,
         "segments": [{"t_ms": t, "sens": s, "octets": len(b), "donnees": base64.b64encode(b).decode()}
                      for t, s, b in segs]}
    e.update(k)
    return e


def test_extraits_assainis_et_masques(tmp_path):
    d = tmp_path / "c2"
    d.mkdir()
    reg = b"REGISTER linux arm64 4 7918 937795 full\n"
    (d / "001-203.0.113.7_9111.echange.json").write_text(json.dumps(_echange(
        [(0, "recu", reg), (2, "envoye", reg), (900, "recu", b"\x00\x01\x02\xff" * 10),
         (950, "recu", b"PING 198.51.100.9\x1b[31m\n")])))
    (d / "002-x_1.echange.json").write_text("{pas json")
    (d / "003-1.1.1.1_80.bin").write_bytes(b"ignore")
    out = cv.lire(tmp_path)
    assert len(out) == 1
    c = out[0]
    assert c["dest"] == "<ip>" and c["port"] == 9111 and c["mode"] == "simulateur" and c["recus"] == 40
    assert c["lignes"][0] == "+0.000s robot → 40 o : REGISTER linux arm64 4 7918 937795 full"
    assert c["lignes"][1].startswith("+0.002s → robot 40 o : REGISTER")
    assert c["lignes"][2].startswith("+0.900s robot → 40 o : hex 00 01 02 ff")
    assert "198.51" not in json.dumps(out) and "203.0" not in json.dumps(out) and "\x1b" not in c["lignes"][3]


def test_extraits_bornes(tmp_path):
    d = tmp_path / "c2"
    d.mkdir()
    for i in range(cv.CONVERSATIONS_MAX + 4):
        (d / f"{i:03d}-1.2.3.4_9111.echange.json").write_text(json.dumps(_echange(
            [(j, "recu", b"x") for j in range(20)], segments_omis=5)))
    out = cv.lire(tmp_path)
    assert len(out) == cv.CONVERSATIONS_MAX
    assert len(out[0]["lignes"]) == cv.SEGMENTS_AFFICHES + 1 and out[0]["segments"] == 25


def test_pdf_porte_les_conversations():
    r = {"id": "p", "c2_conversations": [{"fichier": "c2/001-x_9111.echange.json", "dest": "<ip>", "port": 9111,
                                          "mode": "simulateur", "reponse": "echo", "recus": 40, "envoyes": 40,
                                          "duree_ms": 10, "segments": 2,
                                          "lignes": ["+0.000s robot → 40 o : REGISTER linux arm64"]}]}
    texte = []
    rapport_pdf.generer(r, capture=texte)
    tout = "\n".join(map(str, texte))
    assert "REGISTER linux arm64" in tout and "Conversations avec le C2" in tout


def test_pdf_dit_le_refus_du_relais():
    r = {"id": "p", "c2_conversations": [{"fichier": "c2/x", "port": 9111, "mode": "simulateur", "reponse": "rien",
                                          "relais": "refus_tor_indisponible", "lignes": ["+0.000s robot → 4 o : A"]}]}
    texte = []
    rapport_pdf.generer(r, capture=texte)
    assert "relais Tor refusé (refus_tor_indisponible, rien n'est sorti)" in "\n".join(map(str, texte))
