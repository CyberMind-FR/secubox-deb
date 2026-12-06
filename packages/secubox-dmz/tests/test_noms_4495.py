# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Redirections PAR NOM (#4495) : noms (vhost) → cible sur un port source partagé, DNS, certificats, frontal dédié,
routes sbxwaf, compatibilité du réglage existant (gk1). Racine substituée, aucune commande système réelle."""
import json
import os

import pytest

from test_dmzctl_4484 import _cmds, _lancer, _module, _racine

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

IP = "82.65.224.119"
DEUX_NOMS = '''
[[redirection]]
id = "atelier"
type = "nom"
noms = ["atelier.exemple.fr", "www.atelier.exemple.fr"]
port = 8444
cible = "https://10.6.2.50"
verifier_certificat = false

[[redirection]]
id = "boutique"
type = "nom"
noms = ["boutique.exemple.fr"]
port = 8444
cible = "http://10.6.2.51:8000"

[[redirection]]
id = "vitrine"
type = "nom"
noms = ["vitrine.exemple.fr"]
cible = "https://10.6.2.52:443"

[[redirection]]
id = "clair"
type = "nom"
protocole = "http"
port = 8081
noms = ["clair.exemple.fr"]
cible = "http://10.6.2.53:80"
'''


def _ip_fixe(racine):
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace('ip_publique = ""', f'ip_publique = "{IP}"', 1))
    return racine


def _certs(racine, *noms):
    d = racine / "data/haproxy/certs"
    d.mkdir(parents=True, exist_ok=True)
    for n in noms:
        (d / f"{n}.pem").write_text("PEM")


def test_reglage_existant_inchange(tmp_path):
    """Le réglage de gk1 (web, http_port, dnat) se charge tel quel ; aucune redirection par nom, aucun port de plus."""
    m = _module(_racine(tmp_path))
    r = m.charger_reglage()
    assert [x["type"] for x in r["redirections"]] == ["web", "http_port", "dnat"]
    nft = m.rendu_nft(r, au_demarrage=False)
    assert "dmz:noms:" not in nft
    assert "frontend dmz-noms" not in m.rendu_cfgd(r, {"domaines": {"lgm.kerma.eu": {"etat": "servi"}}})


def test_noms_partagent_un_port(tmp_path):
    m = _module(_racine(tmp_path, extra=DEUX_NOMS))
    r = m.charger_reglage()
    at = next(x for x in r["redirections"] if x["id"] == "atelier")
    assert at["protocole"] == "https" and at["port"] == 8444 and at["cible"] == "https://10.6.2.50:443"
    assert at["tls_amont"] and at["verifier_certificat"] is False
    cl = next(x for x in r["redirections"] if x["id"] == "clair")
    assert cl["tls_amont"] is False and cl["verifier_certificat"] is False
    vi = next(x for x in r["redirections"] if x["id"] == "vitrine")
    assert vi["port"] == 443


@pytest.mark.parametrize("bloc, attendu", [
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["lgm.kerma.eu"]\ncible = "https://10.6.2.9"\n', "déjà déclaré"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 23\ncible = "http://10.6.2.9"\n', "occupé"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 993\ncible = "http://10.6.2.9"\n', "occupé"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 8080\ncible = "http://10.6.2.9"\n', "occupé"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 8404\ncible = "http://10.6.2.9"\n', "réservé"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 80\ncible = "http://10.6.2.9"\n', "80 est en http"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\ncible = "https://8.8.8.8"\n', "adresse privée"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\ncible = "ftp://10.6.2.9"\n', "attendu http"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = []\ncible = "https://10.6.2.9"\n', "noms"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\ncible = "http://10.6.2.9"\nverifier_certificat = true\n',
     "cible https"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 9000\ncible = "http://10.6.2.9"\n'
     '[[redirection]]\nid = "b"\ntype = "nom"\nprotocole = "http"\nnoms = ["b.exemple.fr"]\nport = 9000\ncible = "http://10.6.2.9"\n',
     "un port source = un protocole"),
    ('[[redirection]]\nid = "a"\ntype = "nom"\nnoms = ["a.exemple.fr"]\nport = 2525\ncible = "http://10.6.2.9"\n'
     '[[redirection]]\nid = "b"\ntype = "dnat"\nports = [2525]\ndestination = "10.6.2.9"\n', "tous deux"),
])
def test_noms_refuses(tmp_path, bloc, attendu):
    m = _module(_racine(tmp_path, extra="\n" + bloc))
    with pytest.raises(m.Erreur, match=attendu):
        m.charger_reglage()


def test_domaines_par_nom_dns_certificats_routes(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=DEUX_NOMS))
    # Certificats « obtenus » (certbot est simulé) : le frontal du port 8444 ne se rend qu'avec eux.
    _certs(racine, "atelier.exemple.fr", "www.atelier.exemple.fr", "boutique.exemple.fr", "vitrine.exemple.fr")
    p = _lancer(racine, "domaines", dig=IP + "\n", journalctl="", postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    etat = json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())
    for n in ("atelier.exemple.fr", "boutique.exemple.fr", "vitrine.exemple.fr", "clair.exemple.fr"):
        assert etat["domaines"][n]["etat"] == "servi", n
    assert etat["domaines"]["atelier.exemple.fr"]["dns"]["ok"] is True
    assert etat["domaines"]["atelier.exemple.fr"]["dns"]["a_creer"] == f"atelier.exemple.fr. 300 IN A {IP}"
    routes = json.loads((racine / "etc/secubox/waf/haproxy-routes.json").read_text())
    amonts = json.loads((racine / "etc/secubox/waf/amonts-tls.json").read_text())
    assert routes["atelier.exemple.fr"] == ["10.6.2.50", 443] and routes["boutique.exemple.fr"] == ["10.6.2.51", 8000]
    assert amonts["atelier.exemple.fr"] == {"verifier": False, "sni": "atelier.exemple.fr"}
    assert "boutique.exemple.fr" not in amonts
    # Garde des frontaux principaux : noms de 80/443 seulement ; ceux de 8444 et 8081 n'y sont pas.
    hotes = (racine / "etc/haproxy/hotes-dmz.lst").read_text().split()
    assert "vitrine.exemple.fr" in hotes and "lgm.kerma.eu" in hotes
    assert "atelier.exemple.fr" not in hotes and "clair.exemple.fr" not in hotes
    cfg = (racine / "etc/haproxy/cfg.d/40-secubox-dmz.cfg").read_text()
    assert "frontend dmz-noms-8444" in cfg and "strict-sni ssl-min-ver TLSv1.3" in cfg
    assert "acl dmz_nom_port var(txn.dmz_hote) -m str atelier.exemple.fr boutique.exemple.fr www.atelier.exemple.fr" in cfg
    assert "deny deny_status 403 unless dmz_nom_port" in cfg and "strcmp(txn.dmz_hote)" in cfg
    assert "frontend dmz-noms-8081" in cfg and "bind *:8081\n" in cfg
    assert "vitrine" not in cfg   # 443 : frontal principal
    nft = (racine / "etc/nftables.d/secubox-dmz.nft").read_text()
    assert 'tcp dport 8444 accept comment "dmz:noms:8444"' in nft and 'tcp dport 8081 accept' in nft
    cmds = _cmds(racine)
    assert ["haproxyctl", "vhost", "add", "vitrine.exemple.fr", "sbxwaf_inspector", "true"] in cmds
    assert not any(c[:3] == ["haproxyctl", "vhost", "add"] and c[3] in ("atelier.exemple.fr", "clair.exemple.fr")
                   for c in cmds)
    # HTTP en clair : aucun certificat demandé.
    assert not any("clair.exemple.fr" in c and "certonly" in c for c in cmds)


def test_port_https_sans_certificat_reste_ferme(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=DEUX_NOMS))
    p = _lancer(racine, "domaines", dig=IP + "\n", journalctl="", postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    cfg = (racine / "etc/haproxy/cfg.d/40-secubox-dmz.cfg").read_text()
    assert "dmz-noms-8444" not in cfg
    assert "dmz:noms:8444" not in (racine / "etc/nftables.d/secubox-dmz.nft").read_text()


def test_dns_ailleurs_pas_de_certificat(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=DEUX_NOMS))
    p = _lancer(racine, "domaines", dig="198.51.100.7\n", journalctl="")
    assert p.returncode == 0, p.stderr
    etat = json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())
    d = etat["domaines"]["atelier.exemple.fr"]
    assert d["etat"] == "refuse" and d["dns"]["ok"] is False and "198.51.100.7" in d["motif"]
    assert not any("certonly" in c for c in _cmds(racine))


def test_nom_coupe_plus_servi(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=DEUX_NOMS.replace('id = "vitrine"', 'id = "vitrine"\nactif = false')))
    m = _module(racine)
    r = m.charger_reglage()
    etat = {"domaines": {"vitrine.exemple.fr": {"etat": "servi"}, "lgm.kerma.eu": {"etat": "servi"}}}
    assert set(m.servis_effectifs(r, etat)) == {"lgm.kerma.eu"}


def test_port_ecoute_par_un_autre_service_refuse(tmp_path):
    racine = _racine(tmp_path, extra=DEUX_NOMS)
    ss = 'LISTEN 0 4096 0.0.0.0:8444 0.0.0.0:* users:(("nginx",pid=1,fd=5))\n'
    p = _lancer(racine, "verifier", ss=ss)
    assert p.returncode == 1 and "8444 (nginx)" in p.stderr
    ss_ok = 'LISTEN 0 4096 0.0.0.0:8444 0.0.0.0:* users:(("haproxy",pid=1,fd=5))\n'
    assert _lancer(racine, "verifier", ss=ss_ok).returncode == 0


def test_releve_regroupe_par_port(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=DEUX_NOMS))
    p = _lancer(racine, "releve")
    assert p.returncode == 0, p.stderr
    d = json.loads(p.stdout)
    g = d["ports_source"]["8444"]
    assert g["protocole"] == "https"
    assert {x["nom"] for x in g["noms"]} == {"atelier.exemple.fr", "www.atelier.exemple.fr", "boutique.exemple.fr"}
    assert {x["nom"] for x in d["ports_source"]["443"]["noms"]} == {"lgm.kerma.eu", "vitrine.exemple.fr"}


def test_geste_ajouter_par_nom(tmp_path):
    m = _module(_racine(tmp_path))
    texte = (tmp_path / "etc/secubox/dmz-redirections.toml").read_text()
    nouveau = m.appliquer_geste(texte, {"geste": "ajouter", "id": "atelier", "type": "nom",
                                        "noms": ["Atelier.Exemple.fr"], "port": 8444, "protocole": "https",
                                        "cible": "https://10.6.2.50:443", "verifier_certificat": False})
    (tmp_path / "x.toml").write_text(nouveau)
    r = m.charger_reglage(tmp_path / "x.toml")
    at = next(x for x in r["redirections"] if x["id"] == "atelier")
    assert at["actif"] is False and at["noms"] == ["atelier.exemple.fr"] and at["port"] == 8444
    with pytest.raises(m.Erreur):
        m.appliquer_geste(texte, {"geste": "ajouter", "id": "x", "type": "nom", "noms": ["a.exemple.fr\"\nx"],
                                  "cible": "https://10.6.2.50"})


def test_api_geste_par_nom(monkeypatch):
    import subprocess

    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    from test_page_4482 import _api
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append((a, k)) or subprocess.CompletedProcess(a, 0, "{}", ""))
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        c = TestClient(main.app)
        base = {"geste": "ajouter", "id": "atelier", "type": "nom"}
        assert c.post("/modifier", json=dict(base, noms=["a b"], cible="https://10.0.0.1")).status_code == 422
        assert c.post("/modifier", json=dict(base, noms=["a.exemple.fr"], cible="ftp://10.0.0.1")).status_code == 422
        assert c.post("/modifier", json=dict(base, noms=["a.exemple.fr"])).status_code == 400
        assert appels == []
        corps = dict(base, noms=["a.exemple.fr"], cible="https://10.6.2.50:443", port=8444, protocole="https",
                     verifier_certificat=False)
        assert c.post("/modifier", json=corps).status_code == 200
        assert json.loads(appels[0][1]["entree"]) == corps
    finally:
        main.app.dependency_overrides.clear()


def test_nom_deja_servi_par_la_box_refuse(tmp_path):
    racine = _racine(tmp_path, extra=DEUX_NOMS)
    (racine / "etc/secubox/haproxy.toml").write_text('[vhosts.v]\ndomain = "vitrine.exemple.fr"\n')
    p = _lancer(racine, "verifier")
    assert p.returncode == 1 and "déjà servi par la box" in p.stderr


def test_nom_avec_saut_de_ligne_refuse(tmp_path):
    m = _module(_racine(tmp_path))
    assert not m.nom_valide("a.exemple.fr\n")
