# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4597 : geste « editer » : modifier une redirection existante (API gardée et validée, ctl par double tampon,
état et portée gardés, type inchangeable, refus sans toucher au réglage, audit avant/après, bouton et formulaire)."""
import json
import re
import subprocess

import pytest
from test_page_4482 import PAGE, _api, _audit, _ctl, _racine, hors_root

NOM = '''
[[redirection]]
id = "boutique"
type = "nom"
description = "boutique"
portee = ["lan", "maillage"]
noms = ["boutique.exemple.fr"]
protocole = "https"
port = 443
cible = "https://10.6.2.51:443"
verifier_certificat = true
actif = false
'''


def _conf(racine):
    return racine / "etc/secubox/dmz-redirections.toml"


def _editer(racine, **champs):
    return _ctl(racine, "modifier", "admin", entree=json.dumps({"geste": "editer", **champs}))


def _entree(racine, rid):
    import tomllib
    return next(x for x in tomllib.loads(_conf(racine).read_text())["redirection"] if x["id"] == rid)


# ───────────── ctl ─────────────

@hors_root
def test_editer_dnat(tmp_path):
    racine = _racine(tmp_path)
    avant = _conf(racine).read_text()
    p = _editer(racine, id="courrier-lgm2", ports=[25, 587], destination="10.6.2.42", description="courrier v2")
    assert p.returncode == 0, p.stderr
    e = _entree(racine, "courrier-lgm2")
    assert e["ports"] == [25, 587] and e["destination"] == "10.6.2.42" and e["description"] == "courrier v2"
    assert e["actif"] is True and e["type"] == "dnat"
    assert "# JAMAIS bannis" in _conf(racine).read_text()                    # commentaires gardés
    assert len(list((racine / "var/lib/secubox-dmz/precedents").glob("*.toml"))) == 1
    a = _audit(racine)[-1]
    assert a["evenement"] == "dmz_modifie" and a["geste"] == "editer" and a["id"] == "courrier-lgm2"
    assert a["champs_avant"]["ports"] == [25, 465, 993, 995, 4190] and a["champs_apres"]["ports"] == [25, 587]
    assert a["champs_avant"]["destination"] == "10.6.2.41" and "actif" not in a["champs_apres"]
    assert _ctl(racine, "revenir", "admin").returncode == 0 and _conf(racine).read_text() == avant


@hors_root
def test_editer_http_port(tmp_path):
    racine = _racine(tmp_path)
    p = _editer(racine, id="web-8080", port=8081, port_destination=80, destination="10.6.2.31")
    assert p.returncode == 0, p.stderr
    e = _entree(racine, "web-8080")
    assert (e["port"], e["port_destination"], e["destination"], e["actif"]) == (8081, 80, "10.6.2.31", True)


@hors_root
def test_editer_nom_garde_etat_et_portee(tmp_path):
    racine = _racine(tmp_path)
    _conf(racine).write_text(_conf(racine).read_text() + NOM)
    p = _editer(racine, id="boutique", noms=["Boutique.exemple.fr", "shop.exemple.fr"], cible="https://10.6.2.52:8443",
                verifier_certificat=False, description="nouvelle")
    assert p.returncode == 0, p.stderr
    e = _entree(racine, "boutique")
    assert e["noms"] == ["boutique.exemple.fr", "shop.exemple.fr"] and e["cible"] == "https://10.6.2.52:8443"
    assert e["verifier_certificat"] is False and e["description"] == "nouvelle"
    assert e["actif"] is False and e["portee"] == ["lan", "maillage"] and e["type"] == "nom"   # coupée reste coupée
    a = _audit(racine)[-1]
    assert a["champs_apres"]["cible"] == "https://10.6.2.52:8443" and a["champs_avant"]["cible"] == "https://10.6.2.51:443"


@hors_root
def test_editer_nom_passage_http_et_protocole(tmp_path):
    racine = _racine(tmp_path)
    _conf(racine).write_text(_conf(racine).read_text() + NOM)
    p = _editer(racine, id="boutique", protocole="http", cible="http://10.6.2.52:8000")
    assert p.returncode == 0, p.stderr
    e = _entree(racine, "boutique")
    assert e["protocole"] == "http" and e["port"] == 80 and e["cible"] == "http://10.6.2.52:8000"
    assert "verifier_certificat" not in e                                       # sans objet en http
    assert _audit(racine)[-1]["champs_apres"]["verifier_certificat"] is None


@hors_root
def test_editer_etat_actif_garde(tmp_path):
    racine = _racine(tmp_path)
    _conf(racine).write_text(_conf(racine).read_text() + NOM.replace("actif = false", "actif = true"))
    assert _editer(racine, id="boutique", description="x").returncode == 0
    assert _entree(racine, "boutique")["actif"] is True


@hors_root
def test_editer_id_inconnu_refuse(tmp_path):
    racine = _racine(tmp_path)
    avant = _conf(racine).read_text()
    p = _editer(racine, id="inconnue", description="x")
    assert p.returncode == 1 and "absente du réglage" in p.stderr and _conf(racine).read_text() == avant


@hors_root
@pytest.mark.parametrize("champs,motif", [
    ({"id": "courrier-lgm2", "destination": "999.1.1.1"}, "IPv4"),
    ({"id": "courrier-lgm2", "ports": [25, 70000]}, "port invalide"),
    ({"id": "courrier-lgm2", "ports": [80]}, "80 et 443|déjà pris"),
    ({"id": "courrier-lgm2", "ports": []}, "1 à 16"),
    ({"id": "courrier-lgm2", "ports": [8080]}, "déjà pris"),
    ({"id": "courrier-lgm2", "port": 25}, "non modifiable"),
    ({"id": "courrier-lgm2", "type": "nom"}, "ne se change pas"),
    ({"id": "courrier-lgm2"}, "au moins un champ"),
    ({"id": "web-8080", "ports": [1]}, "non modifiable"),
    ({"id": "web-8080", "port": 443}, "80 et 443"),
    ({"id": "web-8080", "destination": "127.0.0.1"}, "refusée"),
    ({"id": "web-lgm2", "description": "x"}, "entrée web"),
    ({"id": "boutique", "noms": ["pas un nom"]}, "noms"),
    ({"id": "boutique", "cible": "ftp://10.6.2.1"}, "cible"),
    ({"id": "boutique", "protocole": "ftp"}, "protocole"),
    ({"id": "boutique", "protocole": "http", "port": 443}, "le port 443 en https"),
    ({"id": "boutique", "port": 25}, "occupé par un autre service"),
    ({"id": "boutique", "verifier_certificat": "oui"}, "true ou false"),
    ({"id": "boutique", "cible": "http://10.6.2.9:80", "verifier_certificat": True}, "https"),
    ({"id": "boutique", "destination": "10.6.2.9"}, "non modifiable"),
])
def test_editer_valeur_refusee_config_inchangee(tmp_path, champs, motif):
    racine = _racine(tmp_path)
    _conf(racine).write_text(_conf(racine).read_text() + NOM)
    avant = _conf(racine).read_text()
    nb = len(_audit(racine))
    p = _editer(racine, **champs)
    assert p.returncode == 1, p.stdout
    assert re.search(motif, p.stderr), p.stderr
    assert _conf(racine).read_text() == avant                                   # rien écrit à moitié
    assert not (racine / "var/lib/secubox-dmz/ombre.toml").exists()
    assert not (racine / "var/lib/secubox-dmz/precedents").exists() or not list(
        (racine / "var/lib/secubox-dmz/precedents").glob("*.toml"))
    assert [a["evenement"] for a in _audit(racine)[nb:]] == ["dmz_refus"]          # refus audité, rien d'autre


@hors_root
def test_editer_sans_changement_refuse(tmp_path):
    racine = _racine(tmp_path)
    p = _editer(racine, id="web-8080", port=8080)
    assert p.returncode == 1 and "aucun changement" in p.stderr


@hors_root
def test_editer_conflit_de_nom_refuse_par_validation_globale(tmp_path):
    racine = _racine(tmp_path)
    autre = NOM.replace('"boutique"', '"autre"').replace("boutique.exemple.fr", "autre.exemple.fr")
    _conf(racine).write_text(_conf(racine).read_text() + NOM + autre)
    avant = _conf(racine).read_text()
    p = _editer(racine, id="autre", noms=["boutique.exemple.fr"])
    assert p.returncode == 1 and "déjà déclaré" in p.stderr and _conf(racine).read_text() == avant


# ───────────── API ─────────────

def _client(monkeypatch, retour=None):
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append((a, k)) or retour or subprocess.CompletedProcess(a, 0, "{}", ""))
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    return main, TestClient(main.app), appels


def test_api_editer_garde_jwt():
    from secubox_core.auth import require_jwt
    main = _api()
    garde = {r.path: {d.call for d in r.dependant.dependencies} for r in main.app.routes if hasattr(r, "methods")}
    assert require_jwt in garde["/modifier"]


def test_api_editer_sans_jeton_refuse(monkeypatch):
    from fastapi.testclient import TestClient
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append(a))
    r = TestClient(main.app).post("/modifier", json={"geste": "editer", "id": "x", "description": "y"})
    assert r.status_code in (401, 403) and appels == []


def test_api_editer_transmis_au_ctl(monkeypatch):
    main, c, appels = _client(monkeypatch)
    try:
        corps = {"geste": "editer", "id": "courrier-lgm2", "ports": [25, 587], "destination": "10.6.2.42",
                 "description": "ok"}
        r = c.post("/modifier", json=corps)
        assert r.status_code == 200 and r.json()["ok"] is True
        (verbe, acteur), k = appels[0][0], appels[0][1]
        assert verbe == "modifier" and acteur == "admin" and json.loads(k["entree"]) == corps
    finally:
        main.app.dependency_overrides.clear()


def test_api_editer_validation(monkeypatch):
    main, c, appels = _client(monkeypatch)
    try:
        base = {"geste": "editer", "id": "x"}
        assert c.post("/modifier", json={"geste": "editer", "description": "y"}).status_code == 400      # id requis
        assert c.post("/modifier", json=base).status_code == 400                                         # aucun champ
        assert c.post("/modifier", json=dict(base, type="nom", description="y")).status_code == 400      # type fixe
        assert c.post("/modifier", json=dict(base, portee=["lan"], description="y")).status_code == 400
        assert c.post("/modifier", json=dict(base, id="A B", description="y")).status_code == 422
        assert c.post("/modifier", json=dict(base, destination="pas-une-ip")).status_code == 422
        assert c.post("/modifier", json=dict(base, port=70000)).status_code == 422
        assert c.post("/modifier", json=dict(base, ports=[])).status_code == 422
        assert c.post("/modifier", json=dict(base, noms=["a b"])).status_code == 422
        assert c.post("/modifier", json=dict(base, cible="ftp://10.0.0.1")).status_code == 422
        assert c.post("/modifier", json=dict(base, protocole="ftp")).status_code == 422
        assert c.post("/modifier", json=dict(base, description="x" * 201)).status_code == 422
        assert appels == []                                                                              # jamais de sudo
    finally:
        main.app.dependency_overrides.clear()


def test_api_editer_refus_du_ctl_rendu(monkeypatch):
    refus = subprocess.CompletedProcess([], 1, "", "[dmz] ERREUR : redirection « x » absente du réglage\n")
    main, c, _ = _client(monkeypatch, refus)
    try:
        r = c.post("/modifier", json={"geste": "editer", "id": "x", "description": "y"})
        assert r.status_code == 409 and "absente du réglage" in r.json()["detail"]
    finally:
        main.app.dependency_overrides.clear()


# ───────────── page ─────────────

def test_page_bouton_et_formulaire_modifier():
    page = PAGE.read_text(encoding="utf-8")
    assert 'id="fEdit"' in page and "dmz.b.modifier" in page and "ouvrirEdition" in page
    assert "geste:'editer'" in page
    for i in ("eNoms", "eProto", "ePortSrc", "eCible", "eVerif", "ePorts", "ePort", "ePortDest", "eDest", "eDesc"):
        assert f'id="{i}"' in page
    assert "r.type!=='web'" in page            # pas de bouton sur l'entrée web (réglée dans le fichier)
