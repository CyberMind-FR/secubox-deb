# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4762 — noms PARTAGÉS (secubox.in à l'apex, live.secubox.in) : rrset A remplacé seul, TTL 300, IP du parc
seulement, noms listés dans hisper.toml seulement, jamais une liste vide, jamais un rrset étranger écrasé."""
import asyncio
import json

import pytest

from test_publier_hisper import GK1, GK2, Faux, _lancer, a, ecrire, effacer
from api import joker

PARTAGES = ("secubox.in", "live.secubox.in")
HORS = "93.184.216.34"
PARC = (f'[parc]\nips_wan = ["{GK1}", "{GK2}"]\nzones = ["secubox.in"]\n'
        'noms_partages = ["secubox.in", "live.secubox.in"]\n')


def mx(nom="@"):
    return {"name": nom, "type": "MX", "value": "10 mail.secubox.in."}


def pub(g, nom, ips, connues=(GK1, GK2), partages=PARTAGES):
    return asyncio.run(joker.publier_partage([("df97", g)], nom, list(ips), set(connues), partages, ecrire,
                                             ["secubox.in"], effacer=effacer))


def test_apex_ecrit_le_seul_rrset_a_arobase():
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2), mx()]})
    r = pub(g, "secubox.in", [GK2, GK1])
    assert r["etat"] == "modifie" and r["noms"] == ["@"] and r["avant"] == [GK2]
    assert g.ecrits == [("secubox.in", "@", "A", sorted([GK1, GK2]), 300)]
    assert mx() in g.enregistrements["secubox.in"]                  # MX de l'apex intact


def test_libelle_sous_la_zone():
    g = Faux(["secubox.in"], {"secubox.in": [a("live", GK2)]})
    assert pub(g, "live.secubox.in", [GK2])["etat"] == "inchange" and g.ecrits == []
    r = pub(g, "live.secubox.in", [GK1])
    assert r["etat"] == "modifie" and g.ecrits[-1][1] == "live"


def test_ip_hors_parc_refusee():
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2)]})
    with pytest.raises(joker.Refus, match="hors du parc"):
        pub(g, "secubox.in", [GK2, HORS], connues=(GK1, GK2, ))
    assert g.ecrits == []


def test_rrset_etranger_jamais_ecrase():
    g = Faux(["secubox.in"], {"secubox.in": [a("@", HORS)]})
    with pytest.raises(joker.Refus, match="jamais écrasé"):
        pub(g, "secubox.in", [GK2])
    assert g.ecrits == []


def test_liste_vide_refusee():
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2)]})
    with pytest.raises(joker.Refus, match="dernier nœud"):
        pub(g, "secubox.in", [])


@pytest.mark.parametrize("nom", ["gk1.secubox.in", "x.live.secubox.in", "autre.fr"])
def test_nom_non_liste_refuse(nom):
    g = Faux(["secubox.in"], {"secubox.in": []})
    with pytest.raises(joker.Refus):
        pub(g, nom, [GK2])
    assert g.ecrits == []


def test_cname_refuse():
    g = Faux(["secubox.in"], {"secubox.in": [{"name": "live", "type": "CNAME", "value": "x.secubox.in."}]})
    with pytest.raises(joker.Refus, match="CNAME"):
        pub(g, "live.secubox.in", [GK2])


def test_relecture_fausse_retablit():
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2)]}, ttl_relu=3600)
    with pytest.raises(joker.Echec, match="rétabli"):
        pub(g, "secubox.in", [GK1, GK2])
    assert joker._a(g.enregistrements["secubox.in"], "@") == {GK2}


def test_lire_partage():
    g = Faux(["secubox.in"], {"secubox.in": [{**a("@", GK2), "ttl": 300}, mx()]})
    r = asyncio.run(joker.lire_partage([("df97", g)], "secubox.in", PARTAGES))
    assert r["ips"] == [GK2] and r["ttl"] == 300 and r["rrset"] == "@"


def test_cli_partage_et_lire(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2)]})
    code, sortie, audits = _lancer(capsys, ["publier", "--partage", "secubox.in", f"{GK2},{GK1}", "secubox.in"], g,
                                   tmp_path, monkeypatch, PARC)
    assert code == 0 and sortie["etat"] == "modifie"
    assert audits[0][0] == "dns_publier" and audits[0][1]["avant"] == [GK2]
    code, sortie, audits = _lancer(capsys, ["lire", "--partage", "secubox.in", "secubox.in"], g, tmp_path, monkeypatch,
                                   PARC)
    assert code == 0 and sortie["ips"] == sorted([GK1, GK2]) and audits == []


def test_cli_partage_sans_noms_partages_refuse(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("@", GK2)]})
    sans = PARC.replace('noms_partages = ["secubox.in", "live.secubox.in"]\n', "")
    code, sortie, _ = _lancer(capsys, ["publier", "--partage", "secubox.in", GK2, "secubox.in"], g, tmp_path,
                              monkeypatch, sans)
    assert code == 3 and "noms_partages" in sortie["erreur"] and g.ecrits == []
    assert json.dumps(sortie)


def test_cli_lire_exception_imprevue_rend_du_json(capsys, tmp_path, monkeypatch):
    class Casse(Faux):
        async def list_records(self, zone):
            raise KeyError("rrset_name")
    code, sortie, _ = _lancer(capsys, ["lire", "--partage", "secubox.in", "secubox.in"], Casse(["secubox.in"]),
                              tmp_path, monkeypatch, PARC)
    assert code == 1 and "inattendu" in sortie["erreur"]
