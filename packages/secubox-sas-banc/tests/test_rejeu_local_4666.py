# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rejeu LOCAL d'un passage du banc (#4666) : l'échantillon gardé est rejoué sans la box d'analyse."""
import hashlib
import json
import os
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG / "tests"))
from test_file import ELF, SHA, FauxTransport, c, faux_passer  # noqa: E402,F401
from test_api import ID, client  # noqa: E402,F401

from sas_banc import file as fb  # noqa: E402
from sas_banc import zipae  # noqa: E402

SRC = "20261201000000-00000001"


def _garder(c, ident=SRC, octets=ELF):
    d = c.passages / ident / "echantillon"
    d.mkdir(parents=True)
    (d / f"{hashlib.sha256(octets).hexdigest()}.zip").write_bytes(zipae.ecrire([("x", octets)]))


def test_rejeu_local_sans_la_box_d_analyse(c):
    _garder(c)
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    t, appels = FauxTransport([SHA], {}), []
    b = fb.tour(c, t, "gk6", faux_passer(c, appels))
    assert b["etat"] == "passe" and b["sha256"] == SHA and b["rejeu_local"] == SRC
    assert appels == [ELF] and t.tires == [] and t.envois == []  # rien tiré, rien renvoyé
    assert (c.passages / b["passage"] / "envoye").exists()
    assert not (c.run / "demande-file").exists()
    assert not list((c.passages.parent / "entrants").iterdir())


def test_rejeu_local_refuse_lien_absent_ou_id_invalide(c):
    (c.passages / SRC).mkdir()
    os.symlink("/etc", c.passages / SRC / "echantillon")
    (c.run / "demande-file").write_text(json.dumps({"rejouer": SRC}))
    appels = []
    assert fb.tour(c, FauxTransport([]), "gk6", faux_passer(c, appels))["raison"] == "echantillon_absent"
    # lien sur le DOSSIER du passage, puis FIFO : refusés sans suivre ni bloquer
    autre = c.passages / "ailleurs"
    _garder(c, "ailleurs")
    os.symlink(autre, c.passages / "20261201000000-00000002")
    (c.run / "demande-file").write_text(json.dumps({"rejouer": "20261201000000-00000002"}))
    assert fb.tour(c, FauxTransport([]), "gk6", faux_passer(c, appels))["raison"] == "echantillon_absent"
    (c.passages / "20261201000000-00000003" / "echantillon").mkdir(parents=True)
    os.mkfifo(c.passages / "20261201000000-00000003" / "echantillon" / (SHA + ".zip"))
    (c.run / "demande-file").write_text(json.dumps({"rejouer": "20261201000000-00000003"}))
    assert fb.tour(c, FauxTransport([]), "gk6", faux_passer(c, appels))["raison"] == "echantillon_absent"
    (c.run / "demande-file").write_text(json.dumps({"rejouer": "../../etc"}))
    assert fb.tour(c, FauxTransport([]), "gk6", faux_passer(c, appels))["etat"] == "vide"  # tour ordinaire
    assert appels == []


def test_rejeu_garde_si_banc_occupe(c):
    import fcntl
    _garder(c)
    (c.run / "demande-file").write_text(json.dumps({"rejouer": SRC}))
    fd = os.open(c.run / "file.verrou", os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert fb.tour(c, FauxTransport([]), "gk6", faux_passer(c, []))["etat"] == "occupe"
    finally:
        os.close(fd)
    assert (c.run / "demande-file").exists()


def test_route_rejouer(client):
    client, tmp_path = client
    hd = {"X-SBX-Geste": "1"}
    assert client.post("/rejouer", json={"passage": ID}, headers=hd).status_code == 409  # pas d'échantillon gardé
    (tmp_path / "passages" / ID / "echantillon").mkdir()
    (tmp_path / "passages" / ID / "echantillon" / (SHA + ".zip")).write_bytes(zipae.ecrire([("x", ELF)]))
    assert client.post("/rejouer", json={"passage": ID}).status_code == 400            # geste requis
    assert client.post("/rejouer", json={"passage": "x/../y"}, headers=hd).status_code == 422
    assert client.post("/rejouer", json={"passage": "20261201000000-0000000f"}, headers=hd).status_code == 404
    r = client.post("/rejouer", json={"passage": ID}, headers=hd)
    assert r.status_code == 200 and r.json()["rejouer"] == ID
    assert json.loads((tmp_path / "run" / "demande-file").read_text()) == {"acteur": "admin", "rejouer": ID}


def _passer_avec_catalogue(c, vus):
    def passer(entrant, chemins=None, catalogue=None):
        vus["catalogue"] = sorted((p.name, p.read_bytes()) for p in Path(catalogue).iterdir()) if catalogue else None
        d = c.passages / "20261214000000-0000cafe"
        (d / "charges").mkdir(parents=True)
        (d / "rapport.json").write_text(json.dumps({
            "id": d.name, "arch": "arm", "sha256": SHA, "debut": "2026-12-14T00:00:00Z", "fin": "2026-12-14T00:01:00Z",
            "echeance": False, "erreur": None, "fichiers": []}))
        return d
    return passer


def _rapport_catalogue(c, charges):
    (c.passages / SRC / "rapport.json").write_text(json.dumps({"catalogue": [
        {"nom": n, "taille": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in charges.items()]}))


def test_rejeu_local_reprend_le_catalogue_du_passage(c):
    """#4666 : chargeur rejoué → seules les charges INSCRITES au rapport du passage, à l'empreinte exacte, sont
    reprises ; remplacée, liée, FIFO, lien physique, non inscrite : ignorées ; le catalogue temporaire est retiré."""
    _garder(c)
    cat = c.passages / SRC / "catalogue"
    cat.mkdir()
    bon, vrai = b"\x7fELF robot", b"\x7fELF vrai"
    (cat / "pkgd.armv4l").write_bytes(bon)
    (cat / "net.arm").write_bytes(b"\x7fELF pose par le puits")   # inscrit avec une autre empreinte
    (cat / "ajout.x86").write_bytes(b"x")                          # jamais inscrit
    os.symlink("/etc/passwd", cat / "lien")
    os.mkfifo(cat / "fifo")
    (cat / "dur").write_bytes(b"dur")
    os.link(cat / "dur", cat / "dur2")
    _rapport_catalogue(c, {"pkgd.armv4l": bon, "net.arm": vrai, "lien": b"", "fifo": b"", "dur": b"dur",
                           "../x": b"x", "-opt": b"x"})
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    vus = {}
    b = fb.tour(c, FauxTransport([], {}), "gk6", _passer_avec_catalogue(c, vus))
    assert b["etat"] == "passe" and b["catalogue"] == 1
    assert vus["catalogue"] == [("pkgd.armv4l", bon)]
    assert not list((c.passages.parent / "entrants").iterdir())


def test_rejeu_local_catalogue_rapport_illisible(c):
    _garder(c)
    (c.passages / SRC / "rapport.json").write_text("{pas du json")
    (c.passages / SRC / "catalogue").mkdir()
    (c.passages / SRC / "catalogue" / "a.arm").write_bytes(b"a")
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    vus = {}
    assert fb.tour(c, FauxTransport([], {}), "gk6", _passer_avec_catalogue(c, vus))["catalogue"] == 0
    assert vus["catalogue"] is None


def test_rejeu_local_catalogue_lien_vers_repertoire_refuse(c, tmp_path):
    _garder(c)
    ailleurs = tmp_path / "ailleurs"
    ailleurs.mkdir()
    (ailleurs / "a.arm").write_bytes(b"a")
    os.symlink(ailleurs, c.passages / SRC / "catalogue")
    _rapport_catalogue(c, {"a.arm": b"a"})
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    vus = {}
    assert fb.tour(c, FauxTransport([], {}), "gk6", _passer_avec_catalogue(c, vus))["catalogue"] == 0


def test_rejeu_local_catalogue_retire_si_le_passage_echoue(c):
    _garder(c)
    (c.passages / SRC / "catalogue").mkdir()
    (c.passages / SRC / "catalogue" / "a.arm").write_bytes(b"a")
    _rapport_catalogue(c, {"a.arm": b"a"})
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))

    def passer(entrant, chemins=None, catalogue=None):
        assert catalogue is not None and (Path(catalogue) / "a.arm").exists()
        raise fb.ErreurBanc("banc_occupe")
    assert fb.tour(c, FauxTransport([], {}), "gk6", passer)["etat"] == "reporte"
    assert not list((c.passages.parent / "entrants").iterdir())


def test_rejeu_local_sans_catalogue_inchange(c):
    _garder(c)
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    vus = {}
    b = fb.tour(c, FauxTransport([], {}), "gk6", _passer_avec_catalogue(c, vus))
    assert b["etat"] == "passe" and b["catalogue"] == 0 and vus["catalogue"] is None


def test_rejeu_local_avec_botnet_remonte_au_tour_suivant(c, monkeypatch):
    """#4713 : le botnet prouvé par un rejeu local part vers la box d'analyse (renvoyer), jamais pendant le rejeu."""
    from sas_banc import rapport
    monkeypatch.setattr(rapport, "resume", lambda d: {"botnet": {"cle": "b-0123456789ab", "etat": "vivant"}})
    _garder(c)
    (c.run / "demande-file").write_text(json.dumps({"acteur": "admin", "rejouer": SRC}))
    t, appels = FauxTransport([SHA], {}), []
    b = fb.tour(c, t, "gk6", faux_passer(c, appels))
    assert b["etat"] == "passe" and t.envois == []
    assert not (c.passages / b["passage"] / "envoye").exists()
