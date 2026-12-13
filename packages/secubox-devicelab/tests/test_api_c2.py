# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""API C2 de DeviceLab (#4650, tâche 12) : gardes, armement de la capture vivante, rejeu, émulation, coupure, état
du bouton « Relais C2 », vue vivante réservée à l'administrateur, masquage de toute lecture non administrateur."""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parent / "secubox-sas-banc"))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from devicelab import autorise, geste  # noqa: E402
from devicelab.clone import ErreurDevicelab  # noqa: E402

_spec = importlib.util.spec_from_file_location("devicelab_api_c2", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)
GESTE = {"X-SBX-Geste": "1"}
SOURCE = "20261209000000-0badc0de"
C2 = "45.33.32.156:6667"
MODELE = "camera-arm-openipc"


@pytest.fixture
def env(tmp_path, monkeypatch):
    for n in ("passages", "run", "modeles.d", "scenarios", "grammaires", "sessions"):
        (tmp_path / n).mkdir()
    (tmp_path / "sessions" / "s1.jsonl").write_text('{"type":"debut"}\n')
    monkeypatch.setattr(main, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "modeles.d" / f"{MODELE}.toml").write_text((PKG / "modeles.d" / f"{MODELE}.toml").read_text())
    monkeypatch.setattr(main, "PASSAGES", tmp_path / "passages")
    monkeypatch.setattr(main, "RUN", tmp_path / "run")
    monkeypatch.setattr(main, "MODELES", tmp_path / "modeles.d")
    monkeypatch.setattr(main, "SCENARIOS", tmp_path / "scenarios")
    monkeypatch.setattr(main, "GRAMMAIRES", tmp_path / "grammaires")
    # passage lot 1 de la session « s1 » : le robot a contacté C2 (tcp) et 8.8.8.8 en udp
    d = tmp_path / "passages" / SOURCE
    d.mkdir()
    (d / "rapport.json").write_text(json.dumps({
        "id": SOURCE, "modele": MODELE, "session": "s1", "debut": "2026-12-09T00:00:00Z",
        "contacts": [{"proto": "tcp", "dest": "45.33.32.156", "port": 6667},
                     {"proto": "udp", "dest": "8.8.8.8", "port": 53},
                     {"proto": "tcp", "dest": "192.168.1.10", "port": 23}]}))
    yield tmp_path
    main.app.dependency_overrides.clear()


def _refus():
    raise HTTPException(401, "jeton requis")


@pytest.fixture
def admin(env):
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "admin"}
    return TestClient(main.app)


@pytest.fixture
def lecteur(env):
    main.app.dependency_overrides[require_jwt] = _refus
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    return TestClient(main.app)


def _capture(c, **kw):
    corps = {"modele": MODELE, "session": "s1", "destination": C2, "confirmation": True, **kw}
    return c.post("/c2/capture", headers=GESTE, json=corps)


def test_gardes_des_routes_c2():
    gardes = {(r.path, tuple(sorted(r.methods))): [d.call for d in r.dependant.dependencies]
              for r in main.app.routes if hasattr(r, "dependant")}
    assert require_lecture in gardes[("/c2", ("GET",))] and require_jwt not in gardes[("/c2", ("GET",))]
    for p, m in (("/c2/vivant", "GET"), ("/c2/scenarios", "GET"), ("/c2/capture", "POST"), ("/c2/rejeu", "POST"),
                 ("/c2/couper", "POST"), ("/c2/emuler", "POST"), ("/c2/scenarios/{modele}/{empreinte}", "DELETE")):
        assert require_jwt in gardes[(p, (m,))], p


def test_capture_sans_jwt_ou_sans_geste_refuse(env):
    c = TestClient(main.app)  # aucun jeton : vraie garde
    assert _capture(c).status_code == 401
    for chemin in ("/c2/couper", "/c2/emuler", "/c2/rejeu"):
        assert c.post(chemin, headers=GESTE, json={}).status_code == 401
    assert c.get("/c2/vivant").status_code == 401
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    c = TestClient(main.app)
    corps = {"modele": MODELE, "session": "s1", "destination": C2, "confirmation": True}
    assert c.post("/c2/capture", json=corps).status_code == 400  # sans X-SBX-Geste
    assert _capture(c, confirmation=False).status_code == 400
    assert not list((env / "run").iterdir())


def test_capture_pose_autorisation_et_demande(admin, env):
    r = _capture(admin)
    assert r.status_code == 200, r.text
    ident = r.json()["passage"]
    d = json.loads((env / "run" / "demande-file").read_text())
    assert d == {"acteur": "admin", "modele": MODELE, "session": "s1", "mode": "capture", "passage": ident}
    a = json.loads((env / "run" / autorise.FICHIER).read_text())
    assert a["passage"] == ident and a["destination"] == C2  # même identifiant de bout en bout
    assert autorise.consommer(env / "run", ident)["destination"] == C2
    assert admin.get("/c2").json()["etat"] == "arme"


@pytest.mark.parametrize("dest", ["[2001:db8::1]:6667", "2001:db8::1", "c2.evil.ru:6667", "evil.ru",
                                  "192.168.1.10:23", "10.0.0.1:80", "127.0.0.1:9059", "100.64.0.1:80",
                                  "224.0.0.1:80", "0.0.0.0:1", "45.33.32.156", "45.33.32.156:0",
                                  "45.33.32.156:70000", "045.33.32.156:6667", "45.33.32.156:6667\n",
                                  "45.33.32.156:6667;id", "udp://8.8.8.8:53", "8.8.8.8:53"])
def test_armer_refuse_ipv6_domaine_prive(admin, env, dest):
    assert _capture(admin, destination=dest).status_code in (400, 422)
    assert not (env / "run" / "demande-file").exists() and not (env / "run" / autorise.FICHIER).exists()


def test_armer_refuse_destination_non_contactee(admin, env):
    assert _capture(admin, destination="45.33.32.157:6667").status_code == 400   # jamais contactée
    assert _capture(admin, session="s2").status_code == 400                      # autre session : rien de contacté
    assert not (env / "run" / "demande-file").exists() and not (env / "run" / autorise.FICHIER).exists()


def test_armer_refuse_expire_rejoue_et_concurrent(admin, env):
    run = env / "run"
    # expirée : la demande ne vaut plus rien, même pour son passage
    autorise.poser(run, "20261210000000-00000001", C2, maintenant=time.time() - autorise.EXPIRATION - 1)
    with pytest.raises(ErreurDevicelab, match="autorisation_expiree"):
        autorise.consommer(run, "20261210000000-00000001")
    # armement normal, puis rejouée : usage unique
    r = _capture(admin)
    ident = r.json()["passage"]
    # second armement pendant que le premier attend : refus 409, rien d'écrasé
    assert _capture(admin).status_code == 409
    assert json.loads((run / autorise.FICHIER).read_text())["passage"] == ident
    autorise.consommer(run, ident)
    with pytest.raises(ErreurDevicelab, match="autorisation_absente"):
        autorise.consommer(run, ident)
    # demande consommée, passage EN COURS : toujours 409 (un seul passage à la fois)
    (run / "demande-file").unlink()
    (run / "passage").write_text(ident + "\n")
    assert admin.get("/c2").json()["etat"] == "en_cours"
    assert _capture(admin).status_code == 409
    assert admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1"}).status_code == 409
    assert admin.post("/passer", headers=GESTE, json={"modele": MODELE, "session": "s1"}).status_code == 409


def test_bouton_quatre_etats_transitions(admin, env, monkeypatch):
    run = env / "run"
    assert admin.get("/c2").json()["etat"] == "eteint"
    ident = _capture(admin).json()["passage"]
    assert admin.get("/c2").json()["etat"] == "arme"
    (run / "demande-file").unlink()
    (run / "passage").write_text(ident + "\n")
    assert admin.get("/c2").json()["etat"] == "en_cours"
    (run / "passage").unlink()
    d = env / "passages" / ident
    d.mkdir()
    (d / "rapport.json").write_text(json.dumps({"id": ident, "modele": MODELE, "mode": "capture_vivante",
                                                "c2_destination": C2, "fin": "2026-12-10T00:05:00Z"}))
    assert admin.get("/c2").json()["etat"] == "termine"
    # consultation faite : retour à « éteint » passé le délai d'affichage
    monkeypatch.setattr(main, "TERMINE_AFFICHE", -1)
    assert admin.get("/c2").json()["etat"] == "eteint"


def test_arme_expire_redevient_eteint(admin, env):
    geste.poser_suivi(env / "run", "20261210000000-00000002", "capture", C2, "admin",
                      maintenant=time.time() - autorise.EXPIRATION - 1)
    assert admin.get("/c2").json()["etat"] == "eteint"


def test_refus_du_passage_termine(admin, env):
    ident = _capture(admin).json()["passage"]
    (env / "run" / "demande-file").unlink()
    geste.ecrire_fin(env / "run", ident, "preuve_tor")
    j = admin.get("/c2").json()
    assert j["etat"] == "termine" and j["erreur"] == "preuve_tor"


def test_c2_vivant_anonyme_401_et_c2_masque(env):
    ident = "20261210000000-cafe0001"
    geste.poser_suivi(env / "run", ident, "capture", C2, "admin")
    (env / "run" / "passage").write_text(ident + "\n")
    d = env / "passages" / ident / "c2"
    d.mkdir(parents=True)
    (d / "1-45.33.32.156_6667.echange.json").write_text(json.dumps({
        "format": "secubox-sas-banc/c2-echange/1", "debut": "2026-12-10T00:00:01Z", "port": 6667,
        "mode": "relais_tor", "relais": "ok", "recus": 9, "envoyes": 22, "segments": [
            {"t_ms": 1, "sens": "recu", "octets": 9, "donnees": "TklDSyBib3Q="},
            {"t_ms": 40, "sens": "envoye", "octets": 22, "donnees": "LmF0dGFjayBldmlsLnJ1IDgw",
             "origine": "relais"}]}))
    anonyme = TestClient(main.app)
    assert anonyme.get("/c2/vivant").status_code == 401
    main.app.dependency_overrides[require_jwt] = _refus
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    lec = TestClient(main.app)
    assert lec.get("/c2/vivant").status_code == 401
    r = lec.get("/c2")
    assert r.status_code == 200
    j = r.json()
    assert j["etat"] == "en_cours" and j["destination_masquee"] == "45.x.x.x:6667"
    for interdit in ("45.33.32.156", "evil", "NICK", "attack", "TklD", "LmF0", "admin"):
        assert interdit not in r.text, interdit
    assert j["dialogue"] == {"connexions": 1, "segments_haut": 1, "segments_bas": 1, "octets_haut": 9,
                             "octets_bas": 22}
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    v = TestClient(main.app).get("/c2/vivant")
    assert v.status_code == 200
    vj = v.json()
    assert vj["destination"] == C2
    segs = vj["dialogue"][0]["segments"]
    assert [s["sens"] for s in segs] == ["haut", "bas"] and segs[1]["texte"] == ".attack evil.ru 80"
    assert segs[1]["origine"] == "relais"


def test_lecture_lot1_masque_les_champs_c2(lecteur, env):
    ident = "20261210000000-cafe0002"
    d = env / "passages" / ident
    d.mkdir()
    (d / "rapport.json").write_text(json.dumps({
        "id": ident, "modele": MODELE, "mode": "rejeu_simule", "c2_destination": C2,
        "c2_scenario": "scenarios/camera-arm-openipc/s-evil.json", "rejeu_source": "20261208000000-feedface", "session": "s1",
        "erreur": "rejeu_sans_scenario", "emulations": [{"commande_id": "attack_udp"}],
        "c2_dialogue": "relaye", "alarme": "emule_fuite"}))
    for url in ("/passages", f"/passages/{ident}", "/c2"):
        t = lecteur.get(url).text
        for interdit in ("45.33.32.156", "s-evil", "feedface", "c2_scenario", "rejeu_source", '"c2_destination"',
                         "attack_udp", '"session"'):
            assert interdit not in t, (url, interdit)
    j = lecteur.get(f"/passages/{ident}").json()
    assert j["mode"] == "rejeu_simule" and j["c2_destination_masquee"] == "45.x.x.x:6667"
    assert j["erreur"] == "rejeu_sans_scenario"


def test_rejeu_et_emule_deposent_la_demande(admin, env):
    r = admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1", "scenario": "s-0123"})
    assert r.status_code == 200, r.text
    d = json.loads((env / "run" / "demande-file").read_text())
    assert d["mode"] == "rejeu" and d["scenario"] == "s-0123" and d["passage"] == r.json()["passage"]
    (env / "run" / "demande-file").unlink()
    (env / "run" / geste.SUIVI).unlink()
    r = admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1",
                                                     "catalogue": "mirai/f-01"})
    assert r.status_code == 200, r.text
    d = json.loads((env / "run" / "demande-file").read_text())
    assert d["mode"] == "emule" and d["catalogue"] == "mirai/f-01" and "scenario" not in d
    for mauvais in ({"catalogue": "../x/y"}, {"scenario": "../../etc"}, {"catalogue": "a/b/c"}, {"duree": 3}):
        (env / "run" / "demande-file").unlink(missing_ok=True)
        (env / "run" / geste.SUIVI).unlink(missing_ok=True)
        assert admin.post("/c2/rejeu", headers=GESTE,
                          json={"modele": MODELE, "session": "s1", **mauvais}).status_code in (400, 422), mauvais


def test_detoner_depose_la_demande(admin, env):
    sha = "a" * 64
    r = admin.post("/detoner", headers=GESTE, json={"modele": MODELE, "charge": sha})
    assert r.status_code == 200, r.text
    assert r.json()["mode"] == "detonation"
    d = json.loads((env / "run" / "demande-file").read_text())
    assert d["mode"] == "detonation" and d["charge"] == sha and d["passage"] == r.json()["passage"]
    assert "session" not in d
    # un second armement est refusé tant que le premier n'est pas consommé
    assert admin.post("/detoner", headers=GESTE, json={"modele": MODELE, "charge": sha}).status_code == 409
    (env / "run" / "demande-file").unlink()
    (env / "run" / geste.SUIVI).unlink()
    # charge non-sha ou champ en trop : 422
    for mauvais in ({"charge": "pas-un-sha"}, {"charge": sha, "session": "s1"}):
        assert admin.post("/detoner", headers=GESTE, json={"modele": MODELE, **mauvais}).status_code in (400, 422)
    # sans X-SBX-Geste : refusé
    assert admin.post("/detoner", json={"modele": MODELE, "charge": sha}).status_code == 400


def test_emuler_pendant_un_passage_emule(admin, env):
    run = env / "run"
    corps = {"commande": "attack_udp", "arguments": {"ip": "203.0.113.5", "port": 80, "duree": 30}}
    assert admin.post("/c2/emuler", headers=GESTE, json=corps).status_code == 409  # aucun passage émulé
    ident = "20261210000000-cafe0003"
    geste.poser_suivi(run, ident, "emule", None, "admin")
    (run / "passage").write_text(ident + "\n")
    assert admin.post("/c2/emuler", headers=GESTE, json=corps).status_code == 200
    assert admin.post("/c2/emuler", headers=GESTE, json=corps).status_code == 409  # un geste à la fois
    assert geste.prendre_geste(run, "20261210000000-cafe0009") is None  # autre passage : retiré, jamais rendu
    assert admin.post("/c2/emuler", headers=GESTE, json=corps).status_code == 200
    assert geste.prendre_geste(run, ident) == ("attack_udp", {"cible": "203.0.113.5", "port": 80, "duree": 30})
    assert geste.prendre_geste(run, ident) is None  # consommé une fois


@pytest.mark.parametrize("corps", [
    {"commande": "attack_udp", "arguments": {"ip": "8.8.8.8"}},          # hors plages autorisées
    {"commande": "attack_udp", "arguments": {"ip": "evil.ru"}},
    {"commande": "attack_udp", "arguments": {"ip": "2001:db8::1"}},
    {"commande": "attack_udp", "arguments": {"duree": 61}},
    {"commande": "attack_udp", "arguments": {"port": 0}},
    {"commande": "attack_udp", "arguments": {"port": True}},
    {"commande": "attack_udp", "arguments": {"texte": "rm -rf /"}},
    {"commande": "rm -rf /", "arguments": {}},
    {"commande": "ATTACK", "arguments": {}},
])
def test_emuler_refuse_le_texte_libre(admin, env, corps):
    ident = "20261210000000-cafe0004"
    geste.poser_suivi(env / "run", ident, "emule", None, "admin")
    (env / "run" / "passage").write_text(ident + "\n")
    assert admin.post("/c2/emuler", headers=GESTE, json=corps).status_code in (400, 422)
    assert not (env / "run" / geste.GESTE).exists()


def test_couper(admin, env):
    run = env / "run"
    assert admin.post("/c2/couper", headers=GESTE).status_code == 409  # rien d'armé
    ident = _capture(admin).json()["passage"]
    r = admin.post("/c2/couper", headers=GESTE)
    assert r.status_code == 200 and geste.coupe(run, ident)
    # armé, pas encore démarré : la demande d'autorisation et la demande de passage C2 sont retirées
    assert not (run / autorise.FICHIER).exists() and not (run / "demande-file").exists()
    assert admin.get("/c2").json()["etat"] == "termine"


def test_couper_ne_retire_pas_une_demande_lot1(admin, env):
    run = env / "run"
    ident = "20261210000000-cafe0005"
    geste.poser_suivi(run, ident, "rejeu", None, "admin")
    (run / "passage").write_text(ident + "\n")
    (run / "demande-file").write_text(json.dumps({"acteur": "a", "modele": MODELE, "session": "s9"}))
    assert admin.post("/c2/couper", headers=GESTE).status_code == 200
    assert (run / "demande-file").exists() and geste.coupe(run, ident)


def _scenario(env, modele=MODELE, nom="s-0123"):
    d = env / "scenarios" / modele
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{nom}.json").write_text(json.dumps({"format": "secubox-devicelab/c2-scenario/1", "modele": modele,
                                               "destination": C2, "passage": SOURCE, "connexions": []}))


def _catalogue(env, lignes_cassees=0):
    d = env / "grammaires" / "mirai"
    d.mkdir()
    lignes = [json.dumps({"format": "secubox-devicelab/c2-grammaire/1", "famille": "mirai", "empreinte": "f-01"})]
    lignes.append(json.dumps({"commande": "attack udp", "effet": "attaque",
                              "reponse_attendue": None, "source": "statique", "etat": "hypothese", "preuves": {}}))
    lignes += ["{casse"] * lignes_cassees
    (d / "f-01.jsonl").write_text("\n".join(lignes) + "\n")


def test_scenarios_et_catalogues_admin_seulement(admin, lecteur, env):
    _scenario(env)
    _catalogue(env, lignes_cassees=2)
    main.app.dependency_overrides[require_jwt] = _refus
    assert TestClient(main.app).get("/c2/scenarios").status_code == 401
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    j = TestClient(main.app).get("/c2/scenarios").json()
    assert j["scenarios"] == [{"modele": MODELE, "empreinte": "s-0123", "destination": C2, "passage": SOURCE,
                               "taille": (env / "scenarios" / MODELE / "s-0123.json").stat().st_size}]
    (cat,) = j["catalogues"]
    assert cat["famille"] == "mirai" and cat["empreinte"] == "f-01" and cat["lignes_ignorees"] == 2
    assert cat["entrees"] == 1 and cat["observees"] == 0
    from devicelab.grammaire import id_commande
    assert cat["commandes"] == [{"id": id_commande("attack udp"), "etat": "hypothese", "effet": "attaque"}]


def test_retirer_un_scenario_par_demande_root(admin, env):
    _scenario(env)
    r = admin.delete(f"/c2/scenarios/{MODELE}/s-0123")
    assert r.status_code == 400  # sans le geste
    r = admin.delete(f"/c2/scenarios/{MODELE}/s-0123", headers=GESTE)
    assert r.status_code == 200
    d = json.loads((env / "run" / "demande-file").read_text())
    assert d == {"acteur": "admin", "mode": "scenario_retirer", "modele": MODELE, "empreinte": "s-0123"}
    assert (env / "scenarios" / MODELE / "s-0123.json").exists()  # l'API ne supprime rien elle-même
    (env / "run" / "demande-file").unlink()
    for m, e in ((MODELE, "absent"), ("..", "x"), (MODELE, ".cache"), ("inconnu", "s-0123")):
        assert admin.delete(f"/c2/scenarios/{m}/{e}", headers=GESTE).status_code in (400, 404), (m, e)
    assert not (env / "run" / "demande-file").exists()


def test_retirer_un_scenario_refuse_pendant_un_passage(admin, env):
    """M3 (#4650) : même verrou d'armement que /passer, /c2/capture et /c2/rejeu ; un passage tourne ⇒ 409, aucune
    demande déposée (le rejeu en cours lit peut-être ce scénario)."""
    _scenario(env)
    (env / "run" / "passage").write_text("20261210000000-cafe0003")
    r = admin.delete(f"/c2/scenarios/{MODELE}/s-0123", headers=GESTE)
    assert r.status_code == 409
    assert not (env / "run" / "demande-file").exists()
    (env / "run" / "passage").unlink()
    assert admin.delete(f"/c2/scenarios/{MODELE}/s-0123", headers=GESTE).status_code == 200


def test_scenario_lien_jamais_suivi(admin, env, tmp_path):
    (env / "scenarios" / MODELE).mkdir(parents=True)
    secret = tmp_path / "secret.json"
    secret.write_text(json.dumps({"destination": "1.2.3.4:5"}))
    os.symlink(secret, env / "scenarios" / MODELE / "s-lien.json")
    j = admin.get("/c2/scenarios").json()
    assert j["scenarios"] == [] and "1.2.3.4" not in json.dumps(j)


# --- Fix round 1 (revue T12) ---

def test_deux_armements_concurrents_un_seul_passe(admin, env):
    """I-1 : verrou d'armement — deux gestes simultanés, exactement un succès et un 409."""
    import threading
    codes, barriere = [], threading.Barrier(2)

    def armer(i):
        barriere.wait()
        if i == 0:
            codes.append(_capture(admin).status_code)
        else:
            codes.append(admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1"}).status_code)
    for _ in range(5):
        for f in ("demande-file", geste.SUIVI, autorise.FICHIER):
            (env / "run" / f).unlink(missing_ok=True)
        codes.clear()
        fils = [threading.Thread(target=armer, args=(i,)) for i in range(2)]
        [f.start() for f in fils]
        [f.join() for f in fils]
        assert sorted(codes) == [200, 409], codes
        d = json.loads((env / "run" / "demande-file").read_text())
        assert geste.lire_suivi(env / "run")["passage"] == d["passage"]  # suivi et demande du MÊME geste


def test_depot_en_echec_retire_le_suivi(admin, env):
    (env / "run" / "demande-file").write_text("{}")  # posée hors API (course) : dépôt refusé
    main_occupe = main._occupe
    try:
        main._occupe = lambda: False
        assert admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1"}).status_code == 409
    finally:
        main._occupe = main_occupe
    assert geste.lire_suivi(env / "run") is None


def test_rejeu_session_absente_refuse(admin, env):
    for corps in ({"session": "absente"}, {"session": "absente", "catalogue": "mirai/f-01"}):
        r = admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, **corps})
        assert r.status_code == 404
    os.symlink(env / "sessions" / "s1.jsonl", env / "sessions" / "lien.jsonl")
    assert admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "lien"}).status_code == 404
    assert not (env / "run" / "demande-file").exists() and geste.lire_suivi(env / "run") is None


def test_rejeu_refuse_par_le_consommateur_termine_puis_eteint(admin, env, monkeypatch):
    """I-2 : le refus root (c2-fin.json) fait passer « armé » à « terminé », puis « éteint » ; réarmement libre."""
    r = admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1"})
    ident = r.json()["passage"]
    (env / "run" / "demande-file").unlink()      # prise par le consommateur…
    geste.ecrire_fin(env / "run", ident, "session_absente")   # …qui refuse (noter_refus_c2)
    j = admin.get("/c2").json()
    assert j["etat"] == "termine" and j["erreur"] == "autre"  # code hors liste fermée de l'API ⇒ « autre »
    assert admin.post("/c2/rejeu", headers=GESTE, json={"modele": MODELE, "session": "s1"}).status_code == 200
    (env / "run" / "demande-file").unlink()
    geste.ecrire_fin(env / "run", admin.get("/c2").json()["passage"], "preuve_tor")
    monkeypatch.setattr(main, "TERMINE_AFFICHE", -1)
    assert admin.get("/c2").json()["etat"] == "eteint"


def test_profil_apparmor_sessions_en_lecture_seule():
    """N-1 : _session_presente atteint <dir>/<s>.jsonl ; lecture seule, jamais d'écriture."""
    aa = (PKG / "apparmor" / "secubox-devicelab-api").read_text()
    assert "  /var/lib/secubox-devicelab-sessions/ r,\n" in aa
    assert "  /var/lib/secubox-devicelab-sessions/*.jsonl r,\n" in aa
    assert not [x for x in aa.splitlines() if "secubox-devicelab-sessions" in x and " r," not in x]


def test_motif_id_de_geste_egal_a_clone():
    from devicelab import clone
    assert geste.MOTIF_ID.pattern == clone.MOTIF_ID.pattern
