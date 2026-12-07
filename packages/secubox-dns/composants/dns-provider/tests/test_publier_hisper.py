# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4536 — HISPER phase 1 : « secubox-dns-joker publier » écrit des rrsets A à plusieurs valeurs (gk1 en direct, gk2
en secours). Une valeur déjà là n'est adoptée que si elle est une IP connue du parc ; sinon, jamais écrasée."""
import asyncio
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

import pytest

COMP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMP))

from api import joker  # noqa: E402

GK1, GK2 = "88.170.1.2", "82.67.100.75"


class Faux:
    """Adaptateur simulé : rrsets par zone, écritures notées (nom, valeurs, ttl)."""

    def __init__(self, domaines, enregistrements=None, muet=False):
        self.domaines = domaines
        self.enregistrements = enregistrements or {}
        self.ecrits = []
        self.muet = muet

    async def list_domains(self):
        return [{"name": d, "id": d, "status": "active"} for d in self.domaines]

    async def list_records(self, zone):
        return list(self.enregistrements.get(zone, []))

    async def set_rrset(self, zone, nom, rtype, valeurs, ttl):
        self.ecrits.append((zone, nom, rtype, sorted(valeurs), ttl))
        if self.muet:
            return {"success": True}
        reste = [r for r in self.enregistrements.get(zone, []) if not (r["name"] == nom and r["type"] == rtype)]
        self.enregistrements[zone] = reste + [{"name": nom, "type": rtype, "value": v, "ttl": ttl} for v in valeurs]
        return {"success": True}


async def ecrire(adaptateur, zone, nom, valeurs, ttl):
    return await adaptateur.set_rrset(zone, nom, "A", valeurs, ttl)


def a(nom, ip):
    return {"name": nom, "type": "A", "value": ip}


def publier(g, domaine="gk1.secubox.in", ips=(GK1, GK2), connues=(GK1, GK2), zones=("secubox.in",), exact=False):
    return asyncio.run(joker.publier([("df97", g)], domaine, list(ips), set(connues), ecrire, zones, exact=exact))


def test_adopte_l_existant_connu():
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2), a("*.gk1", GK2)]})
    r = publier(g)
    assert r["etat"] == "modifie" and r["ips"] == sorted([GK1, GK2]) and r["noms"] == ["gk1", "*.gk1"]
    assert {(e[1], tuple(e[3])) for e in g.ecrits} == {("gk1", tuple(sorted([GK1, GK2]))),
                                                         ("*.gk1", tuple(sorted([GK1, GK2])))}


def test_refuse_valeur_inconnue():
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2), a("*.gk1", "203.0.113.9")]})
    with pytest.raises(joker.Refus, match="203.0.113.9"):
        publier(g)
    assert g.ecrits == []


def test_inchange_si_deja_juste():
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK1), a("gk1", GK2), a("*.gk1", GK1), a("*.gk1", GK2)]})
    assert publier(g)["etat"] == "inchange" and g.ecrits == []


@pytest.mark.parametrize("ips", [[], ["192.168.1.200"], [GK1, "10.10.0.8"], ["pas-une-ip"], ["2001:db8::1"]])
def test_refuse_liste_vide_ou_ip_privee(ips):
    g = Faux(["secubox.in"], {"secubox.in": []})
    with pytest.raises(joker.Refus):
        publier(g, ips=ips)
    assert g.ecrits == []


def test_zone_non_autorisee():
    g = Faux(["secubox.in", "exemple.org"], {})
    with pytest.raises(joker.Refus):
        publier(g, domaine="gk1.exemple.org")
    assert g.ecrits == []


def test_ttl_300_et_deux_noms():
    g = Faux(["secubox.in"], {"secubox.in": []})
    r = publier(g)
    assert r["etat"] == "cree"
    assert sorted(e[1] for e in g.ecrits) == ["*.gk1", "gk1"] and all(e[4] == 300 for e in g.ecrits)


def test_nom_etranger_sous_le_libelle_refuse():
    g = Faux(["secubox.in"], {"secubox.in": [{"name": "_dmarc.gk1", "type": "TXT", "value": "x"}]})
    with pytest.raises(joker.Refus, match="déjà utilisé"):
        publier(g)
    assert g.ecrits == []


def test_verifie_apres_ecriture():
    g = Faux(["secubox.in"], {"secubox.in": []}, muet=True)
    with pytest.raises(joker.Echec):
        publier(g)


def test_nom_exact_sous_joker():
    """livekit.gk1 → gk2 seul (servi par gk6 derrière gk2), sous le joker *.gk1 qui est à nous."""
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK1), a("*.gk1", GK1), a("*.gk1", GK2),
                                             a("livekit.gk1", GK1)]})
    r = publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)
    assert r["etat"] == "modifie" and r["noms"] == ["livekit.gk1"]
    assert g.ecrits == [("secubox.in", "livekit.gk1", "A", [GK2], 300)]


def test_nom_exact_refuse_valeur_inconnue():
    g = Faux(["secubox.in"], {"secubox.in": [a("livekit.gk1", "203.0.113.9")]})
    with pytest.raises(joker.Refus, match="jamais écrasé"):
        publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)
    assert g.ecrits == []


@pytest.mark.parametrize("domaine", ["secubox.in", "*.gk1.secubox.in", "autre.fr"])
def test_nom_exact_hors_forme(domaine):
    g = Faux(["secubox.in"], {"secubox.in": []})
    with pytest.raises(joker.Refus):
        publier(g, domaine=domaine, ips=[GK2], exact=True)
    assert g.ecrits == []


def test_nom_exact_d_un_autre_type_refuse():
    g = Faux(["secubox.in"], {"secubox.in": [{"name": "livekit.gk1", "type": "CNAME", "value": "x.example."}]})
    with pytest.raises(joker.Refus, match="déjà utilisé"):
        publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)


# --- verbe CLI -------------------------------------------------------------------------------------------------------

CLI = COMP / "sbin" / "secubox-dns-joker"


def _lancer(capsys, argv, faux):
    chargeur = importlib.machinery.SourceFileLoader("secubox_dns_joker", str(CLI))
    spec = importlib.util.spec_from_loader("secubox_dns_joker", chargeur)
    mod = importlib.util.module_from_spec(spec)
    chargeur.exec_module(mod)
    audits = []

    def charger():
        return ([("df97", faux)], lambda nom, ip: (nom, ip), lambda action, d: audits.append((action, d)),
                (RuntimeError,))

    code = mod.main(argv, charger=charger)
    return code, json.loads(capsys.readouterr().out), audits


def test_cli_publier_et_audit(capsys):
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2), a("*.gk1", GK2)]})
    code, sortie, audits = _lancer(capsys, ["publier", "gk1.secubox.in", f"{GK1},{GK2}", "secubox.in",
                                            "--connues", f"{GK2}"], g)
    assert code == 0 and sortie["etat"] == "modifie"
    assert audits[0][0] == "dns_publier" and "api_key" not in json.dumps(audits)


def test_cli_nom_exact(capsys):
    g = Faux(["secubox.in"], {"secubox.in": []})
    code, sortie, _ = _lancer(capsys, ["publier", "--nom", "livekit.gk1.secubox.in", GK2, "secubox.in",
                                       "--connues", GK2], g)
    assert code == 0 and sortie["noms"] == ["livekit.gk1"] and len(g.ecrits) == 1


def test_cli_refus_code_3(capsys):
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", "203.0.113.9")]})
    code, _, audits = _lancer(capsys, ["publier", "gk1.secubox.in", GK2, "secubox.in", "--connues", GK2], g)
    assert code == 3 and g.ecrits == [] and audits[0][0] == "dns_publier_refuse"


@pytest.mark.parametrize("argv", [["publier", "gk1.secubox.in", GK2], ["publier", "gk1.secubox.in", GK2, "secubox.in",
                                                                         "--connues"],
                                  ["publier", "--nom", "gk1.secubox.in", GK2, "secubox.in", "--x", GK2]])
def test_cli_usage(capsys, argv):
    code, sortie, _ = _lancer(capsys, argv, Faux(["secubox.in"]))
    assert code == 2 and "usage" in sortie["erreur"]
