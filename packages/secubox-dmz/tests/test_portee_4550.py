# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Portée d'un vhost (#4550) : wan (défaut, inchangé), lan (hors garde publique, servi aux sources privées),
maillage (déclaré). Validation stricte, geste de la page, audit. Racine substituée, aucune commande réelle."""
import json
import os

import pytest

from test_dmzctl_4484 import _module, _racine

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

BLOC = '''
[[redirection]]
id = "{id}"
type = "nom"
noms = ["{nom}"]
cible = "{cible}"
verifier_certificat = false
{portee}actif = true
'''
FBX = BLOC.format(id="fbx-gk1", nom="fbx.exemple.fr", cible="https://10.6.2.41:443", portee="")
DOMO = BLOC.format(id="domo-gk1", nom="domo.exemple.fr", cible="http://10.6.2.30:8080", portee="").replace(
    "verifier_certificat = false\n", "")


def _servi(m, *noms):
    return {"domaines": {n: {"etat": "servi"} for n in noms}, "emissions": []}


def _audit(tmp_path):
    f = tmp_path / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def _garde(tmp_path, extra, *noms):
    m = _module(_racine(tmp_path, extra=extra))
    r = m.charger_reglage()
    m.ecrire_listes_garde(r, _servi(m, *noms))
    return m, r, (tmp_path / "etc/haproxy/hotes-dmz.lst").read_text().split()


def test_defaut_inchange_wan(tmp_path):
    """Sans champ : portée ["wan"], nom dans la garde publique (comportement d'avant)."""
    m, r, hotes = _garde(tmp_path, FBX, "fbx.exemple.fr")
    assert next(x for x in r["redirections"] if x["id"] == "fbx-gk1")["portee"] == ["wan"]
    assert "fbx.exemple.fr" in hotes


def test_lan_seul_absent_de_la_garde_publique_mais_servi(tmp_path):
    extra = BLOC.format(id="fbx-gk1", nom="fbx.exemple.fr", cible="https://10.6.2.41:443", portee='portee = ["lan"]\n')
    m, r, hotes = _garde(tmp_path, extra + DOMO, "fbx.exemple.fr", "domo.exemple.fr")
    assert "fbx.exemple.fr" not in hotes and "domo.exemple.fr" in hotes     # lan seul : refusé depuis le WAN
    etat = _servi(m, "fbx.exemple.fr", "domo.exemple.fr")
    assert "fbx.exemple.fr" in m.servis_effectifs(r, etat)                  # ... mais toujours servi (route, vhost)


def test_nom_propre_ne_contourne_pas_lan(tmp_path):
    """Un nom déclaré lan seul n'entre pas dans la garde par le chemin « noms_propres »."""
    racine = _racine(tmp_path, extra=BLOC.format(id="fbx", nom="fbx.gk1.secubox.in", cible="https://10.6.2.41:443",
                                                  portee='portee = ["lan"]\n'))
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace("\nnoms_propres = false", '\nnoms_propres = ["fbx"]', 1))
    (racine / "etc/secubox/waf").mkdir(parents=True)
    (racine / "etc/secubox/waf/haproxy-routes.json").write_text(json.dumps({"fbx.gk1.secubox.in": ["127.0.0.1", 9080]}))
    (racine / "etc/secubox/secubox.conf").write_text('[global]\ndomain = "gk1.secubox.in"\n')
    m = _module(racine)
    r = m.charger_reglage()
    m.ecrire_listes_garde(r, _servi(m, "fbx.gk1.secubox.in"))
    assert "fbx.gk1.secubox.in" not in (racine / "etc/haproxy/hotes-dmz.lst").read_text().split()


@pytest.mark.parametrize("valeur", ['[]', '["wan", "wan"]', '["internet"]', '"wan"', '["WAN"]', '[1]', '["wan", ""]', 'true'])
def test_valeur_invalide_refusee(tmp_path, valeur):
    extra = BLOC.format(id="x", nom="x.exemple.fr", cible="http://10.6.2.9:80", portee=f"portee = {valeur}\n").replace(
        "verifier_certificat = false\n", "")
    m = _module(_racine(tmp_path, extra=extra))
    with pytest.raises(m.Erreur, match="portee"):
        m.charger_reglage()


def test_portee_refusee_hors_type_nom(tmp_path):
    m = _module(_racine(tmp_path, extra='\n[[redirection]]\nid = "p"\ntype = "dnat"\nports = [2525]\n'
                                        'destination = "10.6.2.9"\nportee = ["lan"]\n'))
    with pytest.raises(m.Erreur, match="réservée aux redirections par nom"):
        m.charger_reglage()


def test_ordre_canonique(tmp_path):
    extra = BLOC.format(id="x", nom="x.exemple.fr", cible="https://10.6.2.9:443",
                        portee='portee = ["maillage", "wan"]\n')
    m = _module(_racine(tmp_path, extra=extra))
    assert m.charger_reglage()["redirections"][-1]["portee"] == ["wan", "maillage"]


def test_port_dedie_nft_seulement_si_wan(tmp_path):
    lan = ('\n[[redirection]]\nid = "a"\ntype = "nom"\nprotocole = "http"\nport = 8081\nnoms = ["a.exemple.fr"]\n'
           'cible = "http://10.6.2.9:80"\nportee = ["lan"]\n')
    m = _module(_racine(tmp_path, extra=lan))
    r, etat = m.charger_reglage(), _servi(m, "a.exemple.fr")
    assert m.ports_ouverts_wan(r, etat) == []                      # rien d'ouvert côté WAN
    cfg = m.rendu_cfgd(r, etat)
    assert "frontend dmz-noms-8081" in cfg                           # mais servi (LAN)
    assert "http-request deny deny_status 403 if !dmz_src_privee" in cfg
    assert "acl dmz_passerelle src 10.6.2.1" in cfg and "403 if dmz_passerelle" in cfg


def test_port_dedie_mixte(tmp_path):
    extra = ('\n[[redirection]]\nid = "a"\ntype = "nom"\nprotocole = "http"\nport = 8081\nnoms = ["a.exemple.fr"]\n'
             'cible = "http://10.6.2.9:80"\nportee = ["lan"]\n'
             '\n[[redirection]]\nid = "b"\ntype = "nom"\nprotocole = "http"\nport = 8081\nnoms = ["b.exemple.fr"]\n'
             'cible = "http://10.6.2.8:80"\n')
    m = _module(_racine(tmp_path, extra=extra))
    r, etat = m.charger_reglage(), _servi(m, "a.exemple.fr", "b.exemple.fr")
    assert m.ports_ouverts_wan(r, etat) == [8081]
    cfg = m.rendu_cfgd(r, etat)
    assert "acl dmz_nom_wan var(txn.dmz_hote) -m str b.exemple.fr" in cfg
    assert "403 if !dmz_nom_wan !dmz_src_privee" in cfg


def test_wan_seul_frontal_sans_regle_de_portee(tmp_path):
    extra = ('\n[[redirection]]\nid = "b"\ntype = "nom"\nprotocole = "http"\nport = 8081\nnoms = ["b.exemple.fr"]\n'
             'cible = "http://10.6.2.8:80"\n')
    m = _module(_racine(tmp_path, extra=extra))
    cfg = m.rendu_cfgd(m.charger_reglage(), _servi(m, "b.exemple.fr"))
    assert "dmz_src_privee" not in cfg and "dmz_nom_wan" not in cfg


def test_maillage_declare_et_audite(tmp_path):
    extra = BLOC.format(id="domo-gk1", nom="domo.exemple.fr", cible="http://10.6.2.30:8080",
                        portee='portee = ["lan", "maillage"]\n').replace("verifier_certificat = false\n", "")
    m = _module(_racine(tmp_path, extra=extra))
    r = m.charger_reglage()
    m.ecrire_services_maillage(r)
    d = json.loads((tmp_path / "var/lib/secubox-dmz/services-maillage.json").read_text())
    assert d["publication"] == "a_faire"
    assert d["services"] == [{"nom": "domo.exemple.fr", "protocole": "https", "redirection": "domo-gk1"}]
    assert "10.6.2.30" not in json.dumps(d)
    assert any(a["evenement"] == "dmz_maillage_declare" for a in _audit(tmp_path))


def test_maillage_rien_si_aucun_service(tmp_path):
    m = _module(_racine(tmp_path, extra=FBX))
    m.ecrire_services_maillage(m.charger_reglage())
    assert not (tmp_path / "var/lib/secubox-dmz/services-maillage.json").exists()


def test_audit_changement_de_portee(tmp_path):
    m = _module(_racine(tmp_path, extra=FBX))
    r = m.charger_reglage()
    etat = {"domaines": {}, "emissions": []}
    m.audit_portees(r, etat)                       # première passe, défaut : rien à noter
    assert not [a for a in _audit(tmp_path) if a["evenement"] == "dmz_portee_modifiee"]
    for x in r["redirections"]:
        if x["id"] == "fbx-gk1":
            x["portee"] = ["lan"]
    m.audit_portees(r, etat)
    ev = [a for a in _audit(tmp_path) if a["evenement"] == "dmz_portee_modifiee"]
    assert ev == [dict(ev[0], id="fbx-gk1", avant=["wan"], apres=["lan"])]


def test_geste_portee_double_tampon(tmp_path):
    racine = _racine(tmp_path, extra=FBX)
    m = _module(racine)
    texte = (racine / "etc/secubox/dmz-redirections.toml").read_text()
    nouveau = m.appliquer_geste(texte, {"geste": "portee", "id": "fbx-gk1", "portee": ["lan", "maillage"]})
    assert 'portee = ["lan", "maillage"]' in nouveau
    m._remplacer_reglage(nouveau, "admin", "dmz_modifie", geste="portee", id="fbx-gk1")
    assert m.charger_reglage()["redirections"][-1]["portee"] == ["lan", "maillage"]
    assert list((racine / "var/lib/secubox-dmz/precedents").glob("*.toml"))      # ancien gardé (retour arrière)
    assert any(a["evenement"] == "dmz_modifie" and a["geste"] == "portee" for a in _audit(racine))


@pytest.mark.parametrize("geste", [
    {"geste": "portee", "id": "fbx-gk1", "portee": []},
    {"geste": "portee", "id": "fbx-gk1", "portee": ["monde"]},
    {"geste": "portee", "id": "fbx-gk1"},
    {"geste": "portee", "id": "web-8080", "portee": ["lan"]},
    {"geste": "portee", "id": "inconnu", "portee": ["lan"]},
    {"geste": "portee", "id": "fbx-gk1", "portee": ["wan", "wan"]},
])
def test_geste_portee_invalide_refuse(tmp_path, geste):
    racine = _racine(tmp_path, extra=FBX)
    m = _module(racine)
    with pytest.raises(m.Erreur):
        m.appliquer_geste((racine / "etc/secubox/dmz-redirections.toml").read_text(), geste)


def test_ajouter_avec_portee(tmp_path):
    racine = _racine(tmp_path)
    m = _module(racine)
    t = m.appliquer_geste((racine / "etc/secubox/dmz-redirections.toml").read_text(),
                          {"geste": "ajouter", "id": "domo", "type": "nom", "noms": ["domo.exemple.fr"],
                           "cible": "http://10.6.2.30:8080", "protocole": "https", "portee": ["lan"]})
    (racine / "etc/secubox/essai.toml").write_text(t)
    assert m.charger_reglage(racine / "etc/secubox/essai.toml")["redirections"][-1]["portee"] == ["lan"]


def test_api_geste_portee(monkeypatch):
    import subprocess

    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    from test_page_4482 import _api
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append((a, k)) or subprocess.CompletedProcess(a, 0, "{}", ""))
    c = TestClient(main.app)
    assert c.post("/modifier", json={"geste": "portee", "id": "x", "portee": ["lan"]}).status_code in (401, 403)  # garde
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        assert c.post("/modifier", json={"geste": "portee", "id": "x", "portee": ["monde"]}).status_code == 422
        assert c.post("/modifier", json={"geste": "portee", "id": "x", "portee": []}).status_code == 422
        assert c.post("/modifier", json={"geste": "portee", "id": "x"}).status_code == 400
        assert appels == []
        assert c.post("/modifier", json={"geste": "portee", "id": "x", "portee": ["lan", "maillage"]}).status_code == 200
        assert json.loads(appels[0][1]["entree"]) == {"geste": "portee", "id": "x", "portee": ["lan", "maillage"]}
    finally:
        main.app.dependency_overrides.clear()
