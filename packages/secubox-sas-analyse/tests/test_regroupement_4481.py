# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4481 : zip de regroupement multi-architectures — manifeste, atomicité, architecture unique.

Les « échantillons » sont des octets inertes de test ; rien n'est extrait sur disque ni exécuté."""
import json
import os

import pytest

from sas_analyse import regroupement, zipae

CAMP = "0123456789abcdef"
A, B, C = "a" * 64, "b" * 64, "c" * 64
CLAIRS = {A: b"\x7fELF-test-mips", B: b"\x7fELF-test-arm7", C: b"\x7fELF-test-arm7-bis"}


def ligne(sha, arch, session="s1", **k):
    d = {"t": "2026-12-06T10:00:00Z", "session": session, "sha256": sha, "arch": arch, "taille": len(CLAIRS[sha]),
         "url": "http://198.51.100.9:8080/bins/x." + arch, "ip": "198.51.100.9",
         "evid": "EVID-20261206-0123456789ab"} | k
    return (json.dumps(d).encode(), d)


def camps(*shas):
    return [{"id": CAMP, "sha256": list(shas)}]


def lire(sha):
    return CLAIRS[sha]


def construire(tmp_path, hist, cs, res=None):
    return regroupement.construire(tmp_path / "reg", hist, cs, res or {}, lire)


def ouvrir(tmp_path, nom=f"campagne-{CAMP}"):
    return dict(zipae.lire_tout((tmp_path / "reg" / f"{nom}.zip").read_bytes()))


def test_manifeste_et_entrees(tmp_path):
    res = {A: {"famille": {"nom": "Mozi", "statut": "a_confirmer"},
               "local": {"yara": {"regles": [{"regle": "sbx_mozi"}]}}}}
    hist = [ligne(A, "mips"), ligne(B, "arm7"), ligne(A, "mips", session="s2")]  # doublon de sha256
    idx = construire(tmp_path, hist, camps(A, B), res)
    assert idx == {f"campagne-{CAMP}": {"archis": 2, "variantes": 2}}
    z = ouvrir(tmp_path)
    assert set(z) == {f"mips/{A}", f"arm7/{B}", "MANIFESTE.json"}
    assert z[f"mips/{A}"] == CLAIRS[A]
    m = json.loads(z["MANIFESTE.json"])
    v = {x["sha256"]: x for x in m["variantes"]}
    assert set(v) == {A, B}
    assert v[A]["arch"] == "mips" and v[A]["taille"] == len(CLAIRS[A]) and v[A]["collecte"] == "2026-12-06T10:00:00Z"
    assert v[A]["evid"] == "EVID-20261206-0123456789ab"
    assert v[A]["verdict"] == {"famille": "Mozi", "statut": "a_confirmer", "yara": ["sbx_mozi"]}
    assert "198.51.100.9" not in z["MANIFESTE.json"].decode() and "<chargeur>" in v[A]["url"]


def test_une_seule_architecture_aucun_zip(tmp_path):
    assert construire(tmp_path, [ligne(B, "arm7"), ligne(C, "arm7")], camps(B, C)) == {}
    assert not list((tmp_path / "reg").glob("*.zip"))


def test_regroupement_retire_si_plus_quune_architecture(tmp_path):
    construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7")], camps(A, B))
    assert (tmp_path / "reg" / f"campagne-{CAMP}.zip").exists()
    construire(tmp_path, [ligne(B, "arm7")], camps(B))
    assert not (tmp_path / "reg" / f"campagne-{CAMP}.zip").exists()


def test_reconstruit_au_nouvel_echantillon_seulement(tmp_path):
    construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7")], camps(A, B))
    zp = tmp_path / "reg" / f"campagne-{CAMP}.zip"
    ino = os.stat(zp).st_ino
    construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7")], camps(A, B))
    assert os.stat(zp).st_ino == ino  # rien de neuf : pas de réécriture
    construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7"), ligne(C, "arm7")], camps(A, B, C))
    assert os.stat(zp).st_ino != ino and f"arm7/{C}" in ouvrir(tmp_path)


def test_ecriture_atomique(tmp_path, monkeypatch):
    construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7")], camps(A, B))
    zp = tmp_path / "reg" / f"campagne-{CAMP}.zip"
    avant = zp.read_bytes()

    def casse(*_a, **_k):
        raise OSError("disque plein")
    monkeypatch.setattr(regroupement.os, "replace", casse)
    with pytest.raises(OSError):
        construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7"), ligne(C, "arm7")], camps(A, B, C))
    assert zp.read_bytes() == avant  # l'ancien zip reste entier
    assert not [p for p in (tmp_path / "reg").iterdir() if p.name.startswith(".regroupement-")]  # pas de reste


def test_par_chargeur_sans_campagne_nom_sans_adresse(tmp_path):
    idx = construire(tmp_path, [ligne(A, "mips"), ligne(B, "arm7")], [])
    (nom,) = idx
    assert nom.startswith("chargeur-") and "198" not in nom


def test_architecture_hostile_neutralisee(tmp_path):
    construire(tmp_path, [ligne(A, "../../etc"), ligne(B, "arm7")], camps(A, B))
    assert f"inconnue/{A}" in ouvrir(tmp_path)
