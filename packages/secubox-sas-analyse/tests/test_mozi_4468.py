# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4468 : réparation UPX p_info (octets synthétiques, aucun vrai échantillon), YARA Mozi, statut de famille,
rapport SOC sans IP. Rien n'est exécuté : les octets ne sont jamais écrits avec un bit x."""
import struct
from pathlib import Path

import pytest

from sas_analyse import famille, local, rapport, upx

YARA = Path(__file__).resolve().parents[1] / "yara"


def elf_upx(p_filesize=0, u_file_size=386184) -> bytes:
    b = bytearray(200)
    b[:4] = b"\x7fELF"
    b[4], b[5], b[6] = 1, 2, 1
    struct.pack_into(">HH", b, 16, 2, 8)
    struct.pack_into(">I", b, 28, 52)          # e_phoff
    struct.pack_into(">HH", b, 42, 32, 2)      # e_phentsize, e_phnum
    b[120:124] = b"UPX!"                        # l_info.l_magic (l_info à 116)
    struct.pack_into(">III", b, 128, 0x0d, p_filesize, p_filesize)  # p_info
    fin = bytearray(b"UPX!" + b"\0" * 32)
    struct.pack_into(">I", fin, 24, u_file_size)
    return bytes(b) + bytes(fin)


def test_reparation_pinfo_nuls():
    b2, info = upx.reparer(elf_upx())
    assert info["pinfo_nul"] and info["repare"] and info["offset_pinfo"] == 128
    assert struct.unpack_from(">II", b2, 132) == (386184, 386184)
    assert b2[:128] == elf_upx()[:128] and len(b2) == len(elf_upx())


def test_pinfo_intacts_non_touches():
    b = elf_upx(p_filesize=5000)
    b2, info = upx.reparer(b)
    assert b2 == b and not info["pinfo_nul"] and not info["repare"]


@pytest.mark.parametrize("taille", [0, 64 * 1024 * 1024])
def test_taille_aberrante_refusee(taille):
    b2, info = upx.reparer(elf_upx(u_file_size=taille))
    assert not info["repare"] and b2 == elf_upx(u_file_size=taille)


def test_non_elf_ou_64_bits_ignore():
    assert upx.reparer(b"MZ" + b"\0" * 100)[1]["repare"] is False


def test_decompression_echec_propre_sans_reste(tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    clair, info = upx.decompresser(elf_upx())
    assert clair is None and info["etat"] in ("echec", "non_installe") and info["repare"]
    assert list(tmp_path.iterdir()) == []  # copie de travail effacée


def _corps_mozi() -> bytes:
    return (b"\x7fELF" + b"\0" * 60 + b"[atk]\0[cnc]\0[count]\0[cpu]\0[dip]\0[idp]\0[set]\0[ver]\0"
            b"dht.transmissionbt.com:6881\0Mozi.m\0Mozi.a\0acsMozi\0/boaform/admin/formPing\0/GponForm/diag_\0"
            b"CMCCAdmin\0CUAdmin\0")


def test_yara_mozi_maison(monkeypatch):
    pytest.importorskip("yara")
    monkeypatch.setattr(local, "REGLES_YARA", YARA)
    monkeypatch.setattr(local, "_REGLES", None)
    y = local.yara_(_corps_mozi())
    noms = {m["regle"] for m in y["regles"]}
    assert {"sbx_mozi_configuration", "sbx_mozi_propagation"} <= noms
    assert local.yara_(b"\x7fELF" + b"\0" * 60 + b"[atk]\0dht.transmissionbt.com")["etat"] == "aucune"


def _r(ext=None):
    r = {"local": {"upx": {"pinfo_nul": True}, "decompresse": {"yara": {"regles": [
        {"regle": "sbx_mozi_configuration", "famille": "Mozi"}, {"regle": "sbx_mozi_propagation", "famille": "Mozi"}]}}},
         "reputation": {}}
    if ext:
        r["reputation"]["malwarebazaar"] = {"etat": "connu", "signature": "Mozi", "tags": []}
    return r


def test_famille_a_confirmer_sans_source_externe():
    f = famille.statut(_r())
    assert f["nom"] == "Mozi" and f["statut"] == "a_confirmer" and len(f["indices_techniques"]) == 3


def test_famille_confirmee_avec_source_externe():
    assert famille.statut(_r(ext=True))["statut"] == "confirmee"


def test_un_seul_indice_technique_ne_confirme_pas():
    r = {"local": {"upx": {"pinfo_nul": True}}, "reputation": {"virustotal": {"etat": "connu", "famille": "trojan.mozi"}}}
    assert famille.statut(r)["statut"] == "a_confirmer"
    assert famille.statut({"local": {}}) is None


def test_rapport_sans_ip_reelle():
    fiche = {"urls": ["http://192.0.2.44:43689/i", "http://exemple.invalid/x.sh"], "nombre": 3,
             "evids": ["EVID-20261206-0123456789ab"], "md5": "0" * 32}
    hist = [{"sha256": "c" * 64, "outil": "wget", "ip": "192.0.2.44", "session": "s1"}]
    r = _r() | {"famille": famille.statut(_r())}
    texte = rapport.construire("c" * 64, r, fiche, hist)
    assert "192.0.2.44" not in texte and "<chargeur>:43689/i" in texte
    assert "EVID-20261206-0123456789ab" in texte and "à confirmer" in texte
    assert rapport.masquer("vu 2001:db8::1 et 10.0.0.1 v1.2.3") == "vu <IP> et <IP> v1.2.3"


@pytest.mark.parametrize("u", ["http://16843009/i", "http://0x01020304/i", "http://1.2.3/i", "http://010.001.002.003:81/i",
                               "http://[2001:db8::1]:8080/i"])
def test_hotes_numeriques_toujours_masques(u):
    m = rapport.url_masquee(u)
    assert m.startswith("http://<chargeur>") and not any(x in m for x in ("16843009", "0x0102", "1.2.3", "010.", "2001"))


def test_ip_en_fin_de_phrase_masquee():
    assert rapport.masquer("vu 192.0.2.4. puis 010.001.002.003") == "vu <IP>. puis <IP>"


def test_upx_borne_pinfo_hors_fichier():
    b = bytearray(elf_upx()[:60])
    struct.pack_into(">I", b, 28, 0)
    struct.pack_into(">HH", b, 42, 32, 0)
    assert upx.reparer(bytes(b))[1]["repare"] is False


def test_upx_sans_preservation_proprietaire(monkeypatch):
    vus = []
    monkeypatch.setattr(upx, "_upx_bin", lambda: "/usr/bin/upx-ucl")
    monkeypatch.setattr(upx.subprocess, "run", lambda cmd, **k: (vus.append(cmd), type("R", (), {"returncode": 1, "stderr": b"x", "stdout": b""})())[1])
    upx.decompresser(elf_upx())
    assert {"--no-owner", "--no-mode", "--no-time", "-d"} <= set(vus[0])
