# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4623 : chemin facultatif dans la cible d'une redirection par nom. La racine « / » du nom est redirigée (302) vers
ce chemin ; tout autre chemin passe tel quel. racines-dmz.map pour les frontaux principaux, règle en ligne dans les
frontaux dédiés. Racine substituée, aucune commande système réelle."""
import json
import os

import pytest

from test_dmzctl_4484 import _lancer, _module, _racine
from test_noms_4495 import IP, _certs, _ip_fixe

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

AVEC_CHEMIN = '''
[[redirection]]
id = "forum"
type = "nom"
noms = ["kforum.exemple.fr"]
cible = "https://10.6.2.41:443/kforum/"
verifier_certificat = false

[[redirection]]
id = "atelier"
type = "nom"
noms = ["atelier.exemple.fr"]
port = 8444
cible = "https://10.6.2.50/atelier"
verifier_certificat = false

[[redirection]]
id = "vitrine"
type = "nom"
noms = ["vitrine.exemple.fr"]
cible = "https://10.6.2.52:443/"
'''


def _entree(r, rid):
    return next(x for x in r["redirections"] if x["id"] == rid)


def test_cible_avec_chemin_normalisee(tmp_path):
    m = _module(_racine(tmp_path, extra=AVEC_CHEMIN))
    r = m.charger_reglage()
    fo = _entree(r, "forum")
    assert fo["cible"] == "https://10.6.2.41:443/kforum/" and fo["chemin"] == "/kforum/"
    assert fo["destination"] == "10.6.2.41" and fo["port_destination"] == 443
    at = _entree(r, "atelier")
    assert at["cible"] == "https://10.6.2.50:443/atelier" and at["chemin"] == "/atelier"
    vi = _entree(r, "vitrine")   # « / » seul : aucun chemin, forme d'avant
    assert vi["cible"] == "https://10.6.2.52:443" and vi["chemin"] == ""


@pytest.mark.parametrize("cible", [
    "https://10.6.2.41/../etc", "https://10.6.2.41/a/../b", "https://10.6.2.41//kforum",
    "https://10.6.2.41/a//b", "https://10.6.2.41/kforum?x=1", "https://10.6.2.41/kforum#x",
    "https://10.6.2.41/k forum", "https://10.6.2.41/./k", "https://10.6.2.41/" + "a" * 129,
    "https://10.6.2.41/k%2e%2e",
])
def test_chemin_invalide_refuse(tmp_path, cible):
    m = _module(_racine(tmp_path))
    with pytest.raises(m.Erreur, match="attendu http"):
        m._cible(cible, "cible")


def test_racines_map_et_frontal_dedie(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=AVEC_CHEMIN))
    _certs(racine, "kforum.exemple.fr", "atelier.exemple.fr", "vitrine.exemple.fr")
    p = _lancer(racine, "domaines", dig=IP + "\n", journalctl="", postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    carte = racine / "etc/haproxy/racines-dmz.map"
    assert carte.read_text() == "atelier.exemple.fr /atelier\nkforum.exemple.fr /kforum/\n"
    cfg = (racine / "etc/haproxy/cfg.d/40-secubox-dmz.cfg").read_text()
    regle = ("    http-request redirect location /atelier code 302 if { path / } "
             "{ var(txn.dmz_hote) -m str atelier.exemple.fr }")
    assert regle in cfg
    # Après les refus (nom inconnu, portée, SNI) et avant le passage au WAF.
    assert cfg.index("strcmp(txn.dmz_hote)") < cfg.index(regle) < cfg.index("default_backend sbxwaf_inspector")
    # Le relevé porte le chemin.
    d = json.loads(_lancer(racine, "releve").stdout)
    noms = {x["nom"]: x for g in d["ports_source"].values() for x in g["noms"]}
    assert noms["kforum.exemple.fr"]["chemin"] == "/kforum/"
    assert noms["kforum.exemple.fr"]["cible"] == "https://10.6.2.41:443/kforum/"
    # Retirer la DMZ retire la carte : le frontal principal redevient celui d'origine.
    assert _lancer(racine, "retirer").returncode == 0
    assert not carte.exists()


def test_sans_chemin_aucune_carte(tmp_path):
    racine = _ip_fixe(_racine(tmp_path))
    p = _lancer(racine, "domaines", dig=IP + "\n", journalctl="", postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    assert not (racine / "etc/haproxy/racines-dmz.map").exists()


def test_geste_ajouter_et_editer_gardent_le_chemin(tmp_path):
    m = _module(_racine(tmp_path))
    texte = (tmp_path / "etc/secubox/dmz-redirections.toml").read_text()
    nouveau = m.appliquer_geste(texte, {"geste": "ajouter", "id": "forum", "type": "nom", "noms": ["kforum.exemple.fr"],
                                        "cible": "https://10.6.2.41/kforum/", "verifier_certificat": False})
    assert 'cible = "https://10.6.2.41:443/kforum/"' in nouveau
    edite, avant, apres = m.editer_redirection(nouveau, {"geste": "editer", "id": "forum",
                                                         "cible": "https://10.6.2.41:8443/forum"})
    assert apres["cible"] == "https://10.6.2.41:8443/forum" and avant["cible"] == "https://10.6.2.41:443/kforum/"
    with pytest.raises(m.Erreur):
        m.editer_redirection(nouveau, {"geste": "editer", "id": "forum", "cible": "https://10.6.2.41/../x"})


def test_api_accepte_le_chemin(monkeypatch):
    import subprocess

    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    from test_page_4482 import _api
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append(a) or subprocess.CompletedProcess(a, 0, "{}", ""))
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        c = TestClient(main.app)
        base = {"geste": "ajouter", "id": "forum", "type": "nom", "noms": ["kforum.exemple.fr"]}
        assert c.post("/modifier", json=dict(base, cible="https://10.6.2.41:443/kforum/")).status_code == 200
        assert c.post("/modifier", json=dict(base, cible="https://10.6.2.41/k?x=1")).status_code == 422
        assert c.post("/modifier", json=dict(base, cible="https://10.6.2.41/k forum")).status_code == 422
        assert len(appels) == 1
    finally:
        main.app.dependency_overrides.clear()
