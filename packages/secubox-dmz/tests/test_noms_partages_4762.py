# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4762 — noms PARTAGÉS avec le maître (secubox.in, live.secubox.in) servis par la DMZ de gk1 : le DNS public pointe
vers le maître (actif/passif), le certificat se prouve par la sonde HTTP-01 relayée, jamais par « A = mon IP »."""
import json
import os

import pytest

from test_dmzctl_4484 import _cmds, _lancer, _module, _racine
from test_noms_4495 import IP, _certs, _ip_fixe

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")

GK2 = "82.67.100.75"
PARTAGE = '''
[[redirection]]
id = "sites-partages"
type = "nom"
noms = ["secubox.in", "live.secubox.in"]
cible = "http://127.0.0.1:9080"
partage = true
'''


def _etat(racine):
    return json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())


def test_reglage_partage(tmp_path):
    r = _module(_racine(tmp_path, extra=PARTAGE)).charger_reglage()
    e = [x for x in r["redirections"] if x["id"] == "sites-partages"][0]
    assert e["partage"] is True and e["destination"] == "127.0.0.1" and e["port"] == 443
    autres = [x for x in r["redirections"] if x["type"] == "nom" and x["id"] != "sites-partages"]
    assert all(x["partage"] is False for x in autres)


def test_partage_http_refuse(tmp_path):
    bloc = PARTAGE.replace('partage = true', 'partage = true\nprotocole = "http"\nport = 80')
    m = _module(_racine(tmp_path, extra=bloc))
    with pytest.raises(m.Erreur, match="partage"):
        m.charger_reglage()


def test_partage_servi_quand_le_dns_nomme_le_maitre(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=PARTAGE))
    _certs(racine, "secubox.in", "live.secubox.in")
    p = _lancer(racine, "domaines", dig=GK2 + "\n", journalctl="", postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    etat = _etat(racine)
    for n in ("secubox.in", "live.secubox.in"):
        assert etat["domaines"][n]["etat"] == "servi", etat["domaines"][n]
    routes = json.loads((racine / "etc/secubox/waf/haproxy-routes.json").read_text())
    assert routes["secubox.in"] == ["127.0.0.1", 9080]
    hotes = (racine / "etc/haproxy/hotes-dmz.lst").read_text().split()
    assert "secubox.in" in hotes and "live.secubox.in" in hotes


def test_boucle_locale_refusee_hors_partage(tmp_path):
    """Sans partage = true, la cible 127.0.0.1 reste refusée ; avec, seul le vhost du miroir (:9080) est admis."""
    m = _module(_racine(tmp_path, extra=PARTAGE.replace("partage = true\n", "")))
    with pytest.raises(m.Erreur, match="adresse refusée"):
        m.charger_reglage()
    m = _module(_racine(tmp_path / "b", extra=PARTAGE.replace(":9080", ":22")))
    with pytest.raises(m.Erreur, match="partage"):
        m.charger_reglage()


def test_un_nom_ordinaire_reste_exige_a_mon_ip(tmp_path):
    bloc = PARTAGE.replace("partage = true\n", "").replace("http://127.0.0.1:9080", "http://10.6.2.9:9080")
    racine = _ip_fixe(_racine(tmp_path, extra=bloc))
    _certs(racine, "secubox.in", "live.secubox.in")
    p = _lancer(racine, "domaines", dig=GK2 + "\n", journalctl="")
    assert p.returncode == 0, p.stderr
    assert _etat(racine)["domaines"]["secubox.in"]["etat"] == "refuse"


def test_partage_sans_certificat_exige_la_sonde(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=PARTAGE))
    p = _lancer(racine, "domaines", dig=GK2 + "\n", journalctl="", curl="autre")
    assert p.returncode == 0, p.stderr
    d = _etat(racine)["domaines"]["secubox.in"]
    assert d["etat"] == "refuse" and "sonde" in d["motif"]
    assert not any("certonly" in c for c in _cmds(racine))


def test_partage_avec_aaaa_refuse(tmp_path):
    racine = _ip_fixe(_racine(tmp_path, extra=PARTAGE))
    _certs(racine, "secubox.in")
    p = _lancer(racine, "domaines", dig=f"{IP}\n2001:db8::1\n", journalctl="")
    assert p.returncode == 0, p.stderr
    assert _etat(racine)["domaines"]["secubox.in"]["etat"] == "refuse"


@pytest.mark.parametrize("remplace", [
    ('["secubox.in", "live.secubox.in"]', '["autre.exemple.fr"]'),
    ('["secubox.in", "live.secubox.in"]', '["secubox.in", "admin.secubox.in"]'),
    ('"http://127.0.0.1:9080"', '"http://10.6.2.9:9080"'),
])
def test_partage_limite_aux_noms_et_a_la_cible_du_miroir(tmp_path, remplace):
    m = _module(_racine(tmp_path, extra=PARTAGE.replace(*remplace)))
    with pytest.raises(m.Erreur, match="partage"):
        m.charger_reglage()
