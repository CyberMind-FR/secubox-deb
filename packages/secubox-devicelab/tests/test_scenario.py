# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Tâche 7 (#4650) : dialogue C2 capturé → scénario rejouable par le puits (mode « script »)."""
import base64
import json
import os
import stat

import pytest
from pathlib import Path

from devicelab import scenario

DEST = "203.0.113.7:4444"


def _seg(t, sens, x: bytes, origine=None, octets=None):
    s = {"t_ms": t, "sens": sens, "octets": len(x) if octets is None else octets,
         "donnees": base64.b64encode(x).decode()}
    if origine:
        s["origine"] = origine
    return s


def _echange(passage, nom, segments, **extra):
    c2 = passage / "c2"
    c2.mkdir(parents=True, exist_ok=True)
    e = {"format": "secubox-sas-banc/echange/1", "debut": "2026-12-10T10:00:00Z", "duree_ms": 9000, "port": 19998,
         "mode": "relais_tor", "segments": segments, **extra}
    (c2 / nom).write_text(json.dumps(e))
    return c2 / nom


def _dialogue(passage):
    return _echange(passage, "1-10.66.0.2_4444.echange.json", [
        _seg(0, "recu", b"HELLO bot=12345678 v1\n"),
        _seg(120, "envoye", b"WELCOME\n", "relais"),
        _seg(500, "recu", b"PING\n"),
        _seg(800, "envoye", b"PONG\n", "relais"),
        _seg(810, "envoye", b"CMD attack\n", "relais"),
    ])


def _segs(sc):
    return sc["segments"]


# --- règles du chargeur Go (packages/secubox-sas-banc/internal/puits/script.go), portées à l'identique ---
def _valide_comme_go(chemin):
    b = chemin.read_bytes()
    assert len(b) <= 1 << 20
    sc = json.loads(b)
    assert sc["format"] == "secubox-devicelab/c2-scenario/1"
    assert len(sc["segments"]) <= 4096
    for g in sc["segments"]:
        assert g.get("delai_ms", 0) >= 0
        base64.b64decode(g.get("donnees") or "", validate=True)
        assert g["sens"] in ("haut", "bas")
        if g["sens"] == "bas":
            continue
        rep = g.get("repere", "")
        assert rep in ("", "prefixe", "longueur")
        if rep in ("", "prefixe"):
            assert base64.b64decode(g.get("donnees") or "")
        else:
            assert g.get("octets", 0) > 0
    return sc


def test_construire_segments_ordonnes_avec_delais(tmp_path):
    p = tmp_path / "passages" / "P1"
    _dialogue(p)
    out = scenario.construire(p, "camera-x", "abc123", DEST, racine=tmp_path)
    assert out == tmp_path / "scenarios" / "camera-x" / "abc123.json"
    sc = _valide_comme_go(out)
    assert [g["sens"] for g in _segs(sc)] == ["haut", "bas", "haut", "bas", "bas"]
    assert [g.get("delai_ms", 0) for g in _segs(sc)] == [0, 120, 380, 300, 10]
    assert base64.b64decode(_segs(sc)[4]["donnees"]) == b"CMD attack\n"
    assert sc["destination"] == DEST and sc["incomplet"] is False
    assert stat.S_IMODE(out.stat().st_mode) == 0o640
    assert scenario.charger(out)["segments"] == sc["segments"]


def test_reperes_amont_par_prefixe_pas_egalite(tmp_path):
    p = tmp_path / "P"
    _dialogue(p)
    sc = json.loads(scenario.construire(p, "m", "e", DEST, racine=tmp_path).read_text())
    h = _segs(sc)[0]
    assert h["repere"] == "prefixe"
    assert base64.b64decode(h["donnees"]) == b"HELLO bot="  # coupé avant l'identifiant variable


@pytest.mark.parametrize("msg,attendu", [
    (b"GET /a HTTP/1.1\r\nHost: x\r\n", b"GET /a HTTP/1.1\r"),  # 16 premiers octets
    (b"id=deadbeefcafe;x", b""),  # « id= » < 4 octets
    (b"tok aZ93kQ7pLm2x end", b"tok "),
    (b"PING\n", b"PING\n"),
])
def test_prefixe_stable(msg, attendu):
    assert scenario.prefixe_stable(msg) == attendu


def test_sans_prefixe_stable_repere_longueur(tmp_path):
    p = tmp_path / "P"
    _echange(p, "1-10.66.0.2_4444.echange.json", [
        _seg(0, "recu", bytes(range(0x80, 0xa8))),
        _seg(10, "envoye", b"OK", "relais")])
    sc = _valide_comme_go(scenario.construire(p, "m", "e", DEST, racine=tmp_path))
    h = _segs(sc)[0]
    assert h["repere"] == "longueur" and h["octets"] == 40 


def test_dialogue_tronque_marque_incomplet(tmp_path):
    p = tmp_path / "P"
    _echange(p, "1-10.66.0.2_4444.echange.json", [
        _seg(0, "recu", b"HELLO\n"), _seg(5, "envoye", b"x" * 512, "relais", octets=2000)], segments_omis=3)
    sc = _valide_comme_go(scenario.construire(p, "m", "e", DEST, racine=tmp_path))
    assert sc["incomplet"] is True


def test_canal_complete_un_segment_tronque(tmp_path):
    p = tmp_path / "P"
    long = b"A\\B\n" + b"z" * 600 + b"\x01"
    _echange(p, "1-10.66.0.2_4444.echange.json", [
        _seg(0, "recu", b"HELLO\n"), _seg(5, "envoye", long[:512], "relais", octets=len(long))])
    esc = long.replace(b"\\", b"\\\\").replace(b"\n", b"\\n\n< ").replace(b"\x01", b"\\x01").decode()
    (p / "c2" / "1-10.66.0.2_4444.canal.txt").write_text(
        "# secubox-sas-banc canal C2 port=19998 debut=x\n# t=0ms recu 6 octets\n> HELLO\\n\n> \n"
        f"# t=5ms envoye {len(long)} octets\n< {esc}\n")
    sc = _valide_comme_go(scenario.construire(p, "m", "e", DEST, racine=tmp_path))
    assert base64.b64decode(_segs(sc)[1]["donnees"]) == long and sc["incomplet"] is False


def test_reponses_puits_ignorees_et_origine_absente_refusee(tmp_path):
    p = tmp_path / "P"
    _echange(p, "1-a_1.echange.json", [_seg(0, "recu", b"HI\n"), _seg(1, "envoye", b"HI\n", "puits")])
    with pytest.raises(scenario.ScenarioRefuse):  # aucune réponse relais : rien à rejouer
        scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    _echange(p, "2-a_1.echange.json", [_seg(0, "recu", b"HI\n"), _seg(1, "envoye", b"YO\n")])
    with pytest.raises(scenario.ScenarioRefuse, match="origine"):
        scenario.construire(p, "m", "e", DEST, racine=tmp_path)


def test_une_entree_par_connexion(tmp_path):
    p = tmp_path / "P"
    _dialogue(p)
    _echange(p, "2-10.66.0.2_4444.echange.json", [_seg(0, "recu", b"AGAIN\n"), _seg(3, "envoye", b"OK\n", "relais")])
    sc = json.loads(scenario.construire(p, "m", "e", DEST, racine=tmp_path).read_text())
    assert [c["echange"] for c in sc["connexions"]] == ["c2/1-10.66.0.2_4444.echange.json",
                                                       "c2/2-10.66.0.2_4444.echange.json"]
    assert sc["segments"] == sc["connexions"][0]["segments"]


def test_scenario_immuable_creation_exclusive(tmp_path):
    p = tmp_path / "P"
    _dialogue(p)
    out = scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    avant = out.read_bytes()
    with pytest.raises(FileExistsError):
        scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    assert out.read_bytes() == avant


def test_scenario_source_lien_refuse(tmp_path):
    p = tmp_path / "P"
    vrai = _dialogue(tmp_path / "ailleurs")
    (p / "c2").mkdir(parents=True)
    os.symlink(vrai, p / "c2" / "1-10.66.0.2_4444.echange.json")
    with pytest.raises(scenario.ScenarioRefuse):
        scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    q = tmp_path / "Q"
    _dialogue(q)
    os.symlink("/etc/hostname", q / "c2" / "1-10.66.0.2_4444.canal.txt")
    with pytest.raises(scenario.ScenarioRefuse):
        scenario.construire(q, "m", "e2", DEST, racine=tmp_path)
    assert not (tmp_path / "scenarios" / "m" / "e2.json").exists()


@pytest.mark.parametrize("modele,empreinte", [("../x", "e"), ("m", "a/b"), ("m", ""), ("m", "e\n")])
def test_noms_refuses(tmp_path, modele, empreinte):
    p = tmp_path / "P"
    _dialogue(p)
    with pytest.raises(ValueError):
        scenario.construire(p, modele, empreinte, DEST, racine=tmp_path)


def test_charger_revalide(tmp_path):
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"format": "secubox-devicelab/c2-scenario/1",
                             "segments": [{"sens": "haut", "repere": "prefixe", "donnees": ""}]}))
    with pytest.raises(scenario.ScenarioRefuse):
        scenario.charger(f)
    f.write_bytes(b" " * ((1 << 20) + 1))
    with pytest.raises(scenario.ScenarioRefuse):
        scenario.charger(f)
    os.symlink(f, tmp_path / "l.json")
    with pytest.raises(scenario.ScenarioRefuse):
        scenario.charger(tmp_path / "l.json")


# --- Fix round 1 (#4650) ---
def test_120_connexions_scenario_produit_incomplet(tmp_path):
    p = tmp_path / "P"
    for i in range(120):
        _echange(p, f"{i + 1}-10.66.0.2_4444.echange.json",
                 [_seg(0, "recu", b"HELLO\n"), _seg(5, "envoye", b"y" * 400 + str(i).encode(), "relais")])
    sc = _valide_comme_go(scenario.construire(p, "m", "e", DEST, racine=tmp_path))
    assert sc["incomplet"] is True and len(sc["connexions"]) == scenario.CONNEXIONS_MAX
    assert sc["connexions_omises"] == scenario.ECHANGES_MAX - scenario.CONNEXIONS_MAX
    assert sc["echanges_non_lus"] == 120 - scenario.ECHANGES_MAX


def test_prefixe_trop_court_repere_longueur():
    assert scenario.prefixe_stable(b"{1234567,") == b""
    assert scenario.prefixe_stable(b"GET 12345") == b"GET "  # « GET  » = 4 octets : gardé
    assert scenario.prefixe_stable(b"GET /12345") == b"GET /"


def test_mode_et_groupe_independants_du_umask(tmp_path):
    import grp
    p = tmp_path / "P"
    _dialogue(p)
    ancien = os.umask(0o077)
    try:
        out = scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    finally:
        os.umask(ancien)
    assert stat.S_IMODE(out.stat().st_mode) == 0o640
    assert stat.S_IMODE(out.parent.stat().st_mode) == 0o750
    assert stat.S_IMODE(out.parent.parent.stat().st_mode) == 0o750
    try:
        gid = grp.getgrnam(scenario.GROUPE).gr_gid
    except KeyError:
        return
    assert out.stat().st_gid == gid


FIXTURE = (Path(__file__).resolve().parents[2] / "secubox-sas-banc" / "internal" / "puits" / "testdata"
           / "scenario-python.json")


def _fixture(racine):
    p = racine / "passages" / "P-fixture"
    _dialogue(p)
    _echange(p, "2-10.66.0.2_4444.echange.json", [_seg(0, "recu", b"AGAIN 99999\n"), _seg(3, "envoye", b"B2\n", "relais")])
    _echange(p, "3-10.66.0.2_4444.echange.json", [_seg(0, "recu", b"THIRD\n"), _seg(7, "envoye", b"C3\n", "relais")])
    return scenario.construire(p, "m", "e", DEST, racine=racine)


def test_fixture_go_a_jour(tmp_path):
    """Le chargeur Go réel lit testdata/scenario-python.json (TestScriptFixturePython) : ce fichier doit rester ce
    que construire() produit. Régénérer : DEVICELAB_REGENERER=1 pytest -k fixture_go."""
    b = _fixture(tmp_path).read_bytes()
    if os.environ.get("DEVICELAB_REGENERER"):
        FIXTURE.write_bytes(b)
    assert FIXTURE.read_bytes() == b


def test_un_mio_applique_a_l_ecrit(tmp_path):
    p = tmp_path / "P"
    segs = [_seg(0, "recu", b"HELLO\n")] + [_seg(i, "envoye", bytes([65 + i % 26]) * 512, "relais") for i in range(1500)]
    _echange(p, "1-10.66.0.2_4444.echange.json", segs)
    _echange(p, "2-10.66.0.2_4444.echange.json", segs)
    out = scenario.construire(p, "m", "e", DEST, racine=tmp_path)
    sc = _valide_comme_go(out)
    assert out.stat().st_size <= 1 << 20 and sc["incomplet"] is True
    assert len(sc["connexions"]) == 1 and 0 < len(sc["segments"]) < 1501
