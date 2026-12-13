# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4674 : armer/retirer le pensionnaire du Vivarium depuis la page. L'API (NoNewPrivileges) dépose une demande ;
l'unité .path lance en root `secubox-sas-bancctl permanence-appliquer` (patron du relais, #4634/#4663)."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

from sas_banc import permanence as pm  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_pensionnaire_4674", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)

ID1, ID2 = "20261211080000-0123abcd", "20261211090000-89abcdef"
GESTE = {"X-SBX-Geste": "1"}
CTL = PKG / "sbin" / "secubox-sas-bancctl"
SYSTEMD = PKG / "systemd"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "RUN", tmp_path)
    monkeypatch.setattr(main, "PROPOSITIONS", tmp_path / "propositions.jsonl")
    monkeypatch.setattr(main, "PENSIONNAIRE", tmp_path / "pensionnaire.json")
    monkeypatch.setattr(main, "RESULTAT_PENSIONNAIRE", tmp_path / "resultat-pensionnaire.json")
    (tmp_path / "propositions.jsonl").write_text(json.dumps({"t": "t", "passage": ID1, "c2": [], "arme": False}) + "\n")
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


# ------------------------------------------------------------------ API
def test_post_garde_jwt():
    posts = [r for r in main.app.routes if getattr(r, "path", "") == "/pensionnaire" and r.methods == {"POST"}]
    assert len(posts) == 1 and require_jwt in [d.call for d in posts[0].dependant.dependencies]
    assert TestClient(main.app).post("/pensionnaire", json={"action": "armer", "id": ID1},
                                     headers=GESTE).status_code == 401


def test_armer_depose_la_demande(api):
    c, tmp = api
    r = c.post("/pensionnaire", json={"action": "armer", "id": ID1}, headers=GESTE)
    assert r.status_code == 200 and r.json() == {"etat": "demande"}
    assert json.loads((tmp / "demande-pensionnaire").read_text()) == {"acteur": "admin", "action": "armer",
                                                                      "passage": ID1}
    assert c.get("/pensionnaire").json()["demande_en_attente"] is True


def test_armer_avec_modele_depose_le_modele(api):
    c, tmp = api
    r = c.post("/pensionnaire", json={"action": "armer", "id": ID1, "modele": "cam-arm-rtsp"}, headers=GESTE)
    assert r.status_code == 200 and r.json() == {"etat": "demande"}
    assert json.loads((tmp / "demande-pensionnaire").read_text()) == {
        "acteur": "admin", "action": "armer", "passage": ID1, "modele": "cam-arm-rtsp"}


def test_modele_invalide_refuse_sans_rien_deposer(api):
    c, tmp = api
    assert c.post("/pensionnaire", json={"action": "armer", "id": ID1, "modele": "../x"},
                  headers=GESTE).status_code == 400
    assert not (tmp / "demande-pensionnaire").exists()


def test_retirer_ignore_le_modele(api):
    c, tmp = api
    r = c.post("/pensionnaire", json={"action": "retirer", "id": ID1, "modele": "cam-arm-rtsp"}, headers=GESTE)
    assert r.status_code == 200
    assert set(json.loads((tmp / "demande-pensionnaire").read_text())) == {"acteur", "action", "passage"}


def test_geste_sans_en_tete_refuse(api):
    c, tmp = api
    assert c.post("/pensionnaire", json={"action": "armer", "id": ID1}).status_code == 400
    assert not (tmp / "demande-pensionnaire").exists()


@pytest.mark.parametrize("corps", ({"action": "armer", "id": "../../etc"}, {"action": "tuer", "id": ID1},
                                   {"action": "armer", "id": ID1 + "\n"}, {"action": "armer", "id": ID1, "x": 1},
                                   {"action": "armer"}))
def test_corps_invalides(api, corps):
    c, tmp = api
    assert c.post("/pensionnaire", json=corps, headers=GESTE).status_code in (400, 422)
    assert not (tmp / "demande-pensionnaire").exists()


def test_armer_hors_propositions_refuse_retirer_permis(api):
    c, tmp = api
    assert c.post("/pensionnaire", json={"action": "armer", "id": ID2}, headers=GESTE).status_code == 404
    assert not (tmp / "demande-pensionnaire").exists()
    assert c.post("/pensionnaire", json={"action": "retirer", "id": ID2}, headers=GESTE).status_code == 200


def test_get_expose_le_dernier_resultat(api):
    c, tmp = api
    (tmp / "resultat-pensionnaire.json").write_text(json.dumps(
        {"t": "t", "ok": False, "raison": "pensionnaire_deja_pris", "acteur": "admin", "action": "armer",
         "passage": "../x", "autre": "y"}))
    d = c.get("/pensionnaire").json()
    assert d["demande_en_attente"] is False and d["pensionnaire"] is None
    assert d["dernier"] == {"t": "t", "ok": False, "raison": "pensionnaire_deja_pris", "acteur": "admin",
                            "action": "armer", "passage": None}


# ------------------------------------------------------------------ application root (permanence.appliquer)
def _c(tmp_path):
    c = pm.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    (c.run / "propositions.jsonl").write_text(
        "".join(json.dumps({"t": "t", "passage": i, "c2": [], "arme": False}) + "\n" for i in (ID1, ID2)))
    return c


def test_appliquer_armer_puis_quota_puis_retirer(tmp_path):
    c = _c(tmp_path)
    pm.ecrire_demande(c.run, "admin", "armer", ID1)
    assert pm.appliquer(c)["ok"] is True and not c.demande.exists()
    assert pm.lire_pensionnaire(c)["passage"] == ID1
    assert json.loads(c.resultat.read_text())["raison"] == "armer"
    pm.ecrire_demande(c.run, "admin", "armer", ID2)
    assert pm.appliquer(c)["raison"] == "pensionnaire_deja_pris"
    pm.ecrire_demande(c.run, "admin", "retirer", ID2)
    assert pm.appliquer(c)["raison"] == "pas_ce_pensionnaire"
    pm.ecrire_demande(c.run, "admin", "retirer", ID1)
    assert pm.appliquer(c)["ok"] is True and pm.lire_pensionnaire(c) is None
    lignes = [json.loads(x) for x in c.audit.read_text().splitlines()]
    assert [x["raison"] for x in lignes] == ["permanence_armer", "permanence_refus_pensionnaire_deja_pris",
                                              "permanence_refus_pas_ce_pensionnaire", "permanence_retirer"]
    assert all(x["acteur"] == "admin" and x["event"] == "banc_passage" for x in lignes)


def test_appliquer_refuse_sans_proposition_et_demande_invalide(tmp_path):
    c = _c(tmp_path)
    (c.run / "propositions.jsonl").write_text("")
    pm.ecrire_demande(c.run, "admin", "armer", ID1)
    assert pm.appliquer(c)["raison"] == "sans_proposition" and pm.lire_pensionnaire(c) is None
    c.demande.write_text('{"acteur": "admin", "action": "armer", "passage": "../x"}')
    assert pm.appliquer(c)["raison"] == "demande_invalide" and not c.demande.exists()
    assert pm.appliquer(c)["raison"] == "demande_absente"


def test_appliquer_refuse_un_lien_symbolique(tmp_path):
    c = _c(tmp_path)
    vrai = tmp_path / "ailleurs"
    vrai.write_text(json.dumps({"acteur": "admin", "action": "armer", "passage": ID1}))
    os.symlink(vrai, c.demande)
    assert pm.appliquer(c)["raison"] == "demande_absente" and pm.lire_pensionnaire(c) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")
def _armable(racine, ident):
    """#4666 : clone gardé en sursis et présent (essai : dossier du clone sous la racine), sur le banc (marqueur)."""
    (racine / "etc/secubox/devicelab").mkdir(parents=True, exist_ok=True)
    (racine / "etc/secubox/devicelab/banc").write_text("1\n")
    (racine / "data/lxc/sas-banc-clones" / f"banc-{ident}").mkdir(parents=True, exist_ok=True)
    d = racine / "run/secubox-sas-banc/sursis"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{ident}.json").write_text(json.dumps({"passage": ident, "jusqu": 4102444800}))


def test_ctl_permanence_appliquer(tmp_path):
    c = _c(tmp_path)
    _armable(tmp_path, ID1)
    pm.ecrire_demande(c.run, "admin", "armer", ID1)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(tmp_path), SBX_SAS_BANC_LIB=str(PKG))
    r = subprocess.run([str(CTL), "permanence-appliquer"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == {"ok": True, "raison": "armer"} and pm.lire_pensionnaire(c)["passage"] == ID1
    assert subprocess.run([str(CTL), "permanence-appliquer", ID1], capture_output=True, env=env).returncode == 2


# ------------------------------------------------------------------ unités, paquet, AppArmor
def _directives(nom: str, cle: str) -> list[str]:
    return [x.split("=", 1)[1].strip() for x in (SYSTEMD / nom).read_text().splitlines() if x.startswith(cle + "=")]


def test_unites_pensionnaire():
    s = "secubox-sas-banc-pensionnaire.service"
    assert _directives(s, "ExecStart") == ["/usr/sbin/secubox-sas-bancctl permanence-appliquer"]
    assert _directives(s, "RuntimeDirectory") == ["secubox-sas-banc-reglage"]
    assert _directives(s, "RuntimeDirectoryPreserve") == ["yes"]
    for cle, val in (("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"), ("IPAddressDeny", "any"),
                     ("RestrictAddressFamilies", "AF_UNIX"), ("PrivateDevices", "yes")):
        assert _directives(s, cle) == [val], cle
    for v in _directives(s, "ReadWritePaths"):
        assert "/etc" not in v and "/run/secubox-sas-banc-reglage" not in v.split()
    p = "secubox-sas-banc-pensionnaire.path"
    assert _directives(p, "PathExists") == ["/run/secubox-sas-banc/demande-pensionnaire"]
    assert _directives(p, "Unit") == [s]


def test_paquet_installe_active_et_arrete():
    rules = (PKG / "debian/rules").read_text()
    assert "systemd/secubox-sas-banc-pensionnaire.path" in rules and "systemd/secubox-sas-banc-pensionnaire.service" in rules
    post = (PKG / "debian/postinst").read_text()
    assert "enable --now secubox-sas-banc-pensionnaire.path" in post and "restart secubox-sas-banc-pensionnaire.path" in post
    assert "reset-failed secubox-sas-banc-pensionnaire.path" in post
    assert "stop secubox-sas-banc-pensionnaire.path" in (PKG / "debian/prerm").read_text()
    sudoers = (PKG / "debian/secubox-sas-banc.sudoers").read_text()
    assert "permanence-appliquer" not in sudoers  # hors sudoers : seule l'unité root le lance


def test_apparmor_api_depose_et_lit_seulement():
    aa = (PKG / "apparmor/secubox-sas-banc-api").read_text(encoding="utf-8")
    assert "/run/secubox-sas-banc/demande-pensionnaire rw," in aa
    assert "/run/secubox-sas-banc-reglage/resultat-pensionnaire.json r," in aa
    assert "pensionnaire.json w" not in aa and "resultat-pensionnaire.json w" not in aa


# ------------------------------------------------------------------ #4666 Partie B : adhésion DHT depuis la page
def test_dht_refuse_si_pas_le_pensionnaire(api):
    c, tmp = api
    r = c.post("/pensionnaire", json={"action": "dht-armer", "id": ID1}, headers=GESTE)
    assert r.status_code == 409 and not (tmp / "demande-pensionnaire").exists()


def test_dht_depose_la_demande_pour_le_pensionnaire(api):
    c, tmp = api
    (tmp / "pensionnaire.json").write_text(json.dumps({"passage": ID1, "depuis": "t"}))
    r = c.post("/pensionnaire", json={"action": "dht-armer", "id": ID1}, headers=GESTE)
    assert r.status_code == 200
    assert json.loads((tmp / "demande-pensionnaire").read_text())["action"] == "dht-armer"
    assert c.get("/pensionnaire").json()["dht_arme"] is False
    (tmp / "pensionnaire-c2.json").write_text(json.dumps({"passage": ID1, "v5": True}))
    assert c.get("/pensionnaire").json()["dht_arme"] is True


def test_dht_appliquer_refuse_hors_banc_puis_arme_sur_banc(tmp_path):
    c = _c(tmp_path)
    pm.ecrire_demande(c.run, "admin", "armer", ID1)
    assert pm.appliquer(c)["ok"] is True
    (c.run / "passage").write_text(ID1 + "\n")  # #4666 : la vie du pensionnaire tient <run>/passage
    pm.ecrire_demande(c.run, "admin", "dht-armer", ID1)
    assert pm.appliquer(c)["raison"] == "hors_banc"  # gk2 : jamais la vraie DHT
    assert not (c.run / "c2.json").exists()
    (tmp_path / "etc/secubox/devicelab").mkdir(parents=True)
    (tmp_path / "etc/secubox/devicelab/banc").write_text("1\n")
    pm.ecrire_demande(c.run, "admin", "dht-armer", ID1)
    assert pm.appliquer(c)["ok"] is True
    assert json.loads((c.run / "c2.json").read_text())["v5"] is True
    pm.ecrire_demande(c.run, "admin", "dht-retirer", ID1)
    assert pm.appliquer(c)["ok"] is True
    assert "v5" not in json.loads((c.run / "c2.json").read_text())
    pm.ecrire_demande(c.run, "admin", "dht-armer", ID2)
    assert pm.appliquer(c)["raison"] == "pas_ce_pensionnaire"


# ------------------------------------------------------------- #4666 Partie A restante : collecte (relais Tor) depuis la page
def test_collecte_refuse_si_pas_le_pensionnaire(api):
    c, tmp = api
    r = c.post("/pensionnaire", json={"action": "collecte-armer", "id": ID1}, headers=GESTE)
    assert r.status_code == 409 and not (tmp / "demande-pensionnaire").exists()


def test_collecte_depose_la_demande_pour_le_pensionnaire(api):
    c, tmp = api
    (tmp / "pensionnaire.json").write_text(json.dumps({"passage": ID1, "depuis": "t"}))
    r = c.post("/pensionnaire", json={"action": "collecte-armer", "id": ID1}, headers=GESTE)
    assert r.status_code == 200
    assert json.loads((tmp / "demande-pensionnaire").read_text())["action"] == "collecte-armer"
    assert c.get("/pensionnaire").json()["collecte_armee"] is False
    (tmp / "pensionnaire-c2.json").write_text(json.dumps({"passage": ID1,
                                                           "relais": {"actif": True, "mode": "transparent"}}))
    assert c.get("/pensionnaire").json()["collecte_armee"] is True


def test_collecte_appliquer_refuse_hors_banc_puis_arme_sur_banc(tmp_path):
    c = _c(tmp_path)
    pm.ecrire_demande(c.run, "admin", "armer", ID1)
    assert pm.appliquer(c)["ok"] is True
    (c.run / "passage").write_text(ID1 + "\n")  # #4666 : la vie du pensionnaire tient <run>/passage
    pm.ecrire_demande(c.run, "admin", "collecte-armer", ID1)
    assert pm.appliquer(c)["raison"] == "hors_banc"  # gk2 : jamais de relais de collecte réel
    assert not (c.run / "c2.json").exists()
    (tmp_path / "etc/secubox/devicelab").mkdir(parents=True)
    (tmp_path / "etc/secubox/devicelab/banc").write_text("1\n")
    pm.ecrire_demande(c.run, "admin", "collecte-armer", ID1)
    assert pm.appliquer(c)["ok"] is True
    assert json.loads((c.run / "c2.json").read_text())["relais"]["mode"] == "transparent"
    pm.ecrire_demande(c.run, "admin", "collecte-retirer", ID1)
    assert pm.appliquer(c)["ok"] is True
    assert "relais" not in json.loads((c.run / "c2.json").read_text())
    pm.ecrire_demande(c.run, "admin", "collecte-armer", ID2)
    assert pm.appliquer(c)["raison"] == "pas_ce_pensionnaire"
