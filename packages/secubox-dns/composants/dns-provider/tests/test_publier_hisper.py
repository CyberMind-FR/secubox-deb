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

    def __init__(self, domaines, enregistrements=None, muet=False, casse_a=None, ttl_relu=None):
        self.domaines = domaines
        self.enregistrements = enregistrements or {}
        self.ecrits = []
        self.effaces = []
        self.muet = muet
        self.casse_a = casse_a                              # n° d'écriture (1, 2…) qui lève
        self.ttl_relu = ttl_relu

    async def list_domains(self):
        return [{"name": d, "id": d, "status": "active"} for d in self.domaines]

    async def list_records(self, zone):
        return list(self.enregistrements.get(zone, []))

    async def set_rrset(self, zone, nom, rtype, valeurs, ttl):
        self.ecrits.append((zone, nom, rtype, sorted(valeurs), ttl))
        if self.casse_a == len(self.ecrits):
            raise RuntimeError("Gandi API 500 : panne")
        ttl = self.ttl_relu or ttl
        if self.muet:
            return {"success": True}
        reste = [r for r in self.enregistrements.get(zone, []) if not (r["name"] == nom and r["type"] == rtype)]
        self.enregistrements[zone] = reste + [{"name": nom, "type": rtype, "value": v, "ttl": ttl} for v in valeurs]
        return {"success": True}

    async def delete_record(self, zone, record_id):
        nom, rtype = record_id.rsplit("_", 1)
        self.effaces.append((zone, nom))
        self.enregistrements[zone] = [r for r in self.enregistrements.get(zone, [])
                                      if not (r["name"] == nom and r["type"] == rtype)]
        return True


async def ecrire(adaptateur, zone, nom, valeurs, ttl):
    return await adaptateur.set_rrset(zone, nom, "A", valeurs, ttl)


async def effacer(adaptateur, zone, nom):
    return await adaptateur.delete_record(zone, f"{nom}_A")


def a(nom, ip):
    return {"name": nom, "type": "A", "value": ip}


def publier(g, domaine="gk1.secubox.in", ips=(GK1, GK2), connues=(GK1, GK2), zones=("secubox.in",), exact=False):
    return asyncio.run(joker.publier([("df97", g)], domaine, list(ips), set(connues), ecrire, zones, exact=exact,
                                     effacer=effacer))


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
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", GK2), a("livekit.gk1", "203.0.113.9")]})
    with pytest.raises(joker.Refus, match="jamais écrasé"):
        publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)
    assert g.ecrits == []


@pytest.mark.parametrize("domaine", ["secubox.in", "*.gk1.secubox.in", "autre.fr", "www.secubox.in",
                                     "mail.secubox.in", "gk2.secubox.in", "a.livekit.gk1.secubox.in"])
def test_nom_exact_hors_forme(domaine):
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", GK2), a("*.gk2", GK2), a("*", GK2)]})
    with pytest.raises(joker.Refus):
        publier(g, domaine=domaine, ips=[GK2], exact=True)
    assert g.ecrits == []


def test_nom_exact_d_un_autre_type_refuse():
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", GK2),
                                             {"name": "livekit.gk1", "type": "CNAME", "value": "x.example."}]})
    with pytest.raises(joker.Refus, match="déjà utilisé"):
        publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)


@pytest.mark.parametrize("joker_", [[], [a("*.gk1", "203.0.113.9")], [a("*.gk1", GK2), a("*.gk1", "203.0.113.9")]])
def test_nom_exact_exige_un_joker_du_parc(joker_):
    g = Faux(["secubox.in"], {"secubox.in": list(joker_)})
    with pytest.raises(joker.Refus, match="pas à nous"):
        publier(g, domaine="livekit.gk1.secubox.in", ips=[GK2], exact=True)
    assert g.ecrits == []


def test_les_ip_publiees_ne_comptent_pas_comme_connues():
    """Revue : publier [X] avec X déjà en place hors parc ne doit pas « adopter » X en l'ajoutant à la liste."""
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", "93.184.216.34")]})
    with pytest.raises(joker.Refus, match="jamais écrasé"):
        publier(g, ips=[GK2, "93.184.216.34"], connues=())
    assert g.ecrits == []


def test_sans_ip_connue_seuls_des_noms_neufs():
    assert publier(Faux(["secubox.in"], {"secubox.in": []}), connues=())["etat"] == "cree"
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2)]})
    with pytest.raises(joker.Refus):
        publier(g, connues=())
    assert g.ecrits == []


def test_retour_arriere_si_la_seconde_ecriture_echoue():
    """1re écriture « gk1 » (existait vers gk2) faite, 2e « *.gk1 » (neuf) en panne : gk1 rétabli, *.gk1 effacé."""
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2)]}, casse_a=2)
    with pytest.raises(joker.Echec, match="rétabli"):
        publier(g)
    assert g.ecrits[2] == ("secubox.in", "gk1", "A", [GK2], 300)
    assert ("secubox.in", "*.gk1") in g.effaces
    assert joker._a(g.enregistrements["secubox.in"], "gk1") == {GK2}
    assert joker._a(g.enregistrements["secubox.in"], "*.gk1") == set()


def test_ttl_relu_different_echoue():
    g = Faux(["secubox.in"], {"secubox.in": []}, ttl_relu=3600)
    with pytest.raises(joker.Echec):
        publier(g)


# --- verbe CLI -------------------------------------------------------------------------------------------------------

CLI = COMP / "sbin" / "secubox-dns-joker"


def _lancer(capsys, argv, faux, tmp_path=None, monkeypatch=None, toml=None):
    if monkeypatch is not None:
        f = tmp_path / "hisper.toml"
        if toml is not None:
            f.write_text(toml)
        monkeypatch.setenv("SECUBOX_HISPER_TOML", str(f))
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


PARC = f'[parc]\nips_wan = ["{GK1}", "{GK2}"]\nzones = ["secubox.in"]\n'


def test_cli_publier_et_audit(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2), a("*.gk1", GK2)]})
    code, sortie, audits = _lancer(capsys, ["publier", "gk1.secubox.in", f"{GK1},{GK2}", "secubox.in"], g,
                                   tmp_path, monkeypatch, PARC)
    assert code == 0 and sortie["etat"] == "modifie"
    assert audits[0][0] == "dns_publier" and "api_key" not in json.dumps(audits)


def test_cli_nom_exact(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", GK1)]})
    code, sortie, _ = _lancer(capsys, ["publier", "--nom", "livekit.gk1.secubox.in", GK2, "secubox.in"], g,
                              tmp_path, monkeypatch, PARC)
    assert code == 0 and sortie["noms"] == ["livekit.gk1"] and len(g.ecrits) == 1


def test_cli_refus_code_3(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("*.gk1", "203.0.113.9")]})
    code, _, audits = _lancer(capsys, ["publier", "gk1.secubox.in", GK2, "secubox.in"], g, tmp_path, monkeypatch, PARC)
    assert code == 3 and g.ecrits == [] and audits[0][0] == "dns_publier_refuse"


def test_cli_toml_absent_aucune_ip_connue(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in"], {"secubox.in": [a("gk1", GK2)]})
    code, _, _ = _lancer(capsys, ["publier", "gk1.secubox.in", GK1, "secubox.in"], g, tmp_path, monkeypatch)
    assert code == 3 and g.ecrits == []


def test_cli_zone_hors_toml_refusee(capsys, tmp_path, monkeypatch):
    g = Faux(["secubox.in", "maegia.tv"], {"maegia.tv": []})
    code, sortie, _ = _lancer(capsys, ["publier", "gk1.maegia.tv", GK2, "maegia.tv"], g, tmp_path, monkeypatch, PARC)
    assert code == 3 and "hisper.toml" in sortie["erreur"] and g.ecrits == []


def test_cli_audit_normalise(capsys, tmp_path, monkeypatch):
    code, _, audits = _lancer(capsys, ["publier", "gk1.secubox.in", "x" * 500 + "," + GK2, "secubox.in"],
                              Faux(["secubox.in"], {"secubox.in": []}), tmp_path, monkeypatch, PARC)
    assert code == 3 and audits[0][1]["ips"] == ["invalide", GK2]


@pytest.mark.parametrize("argv", [["publier", "gk1.secubox.in", GK2], ["publier", "gk1.secubox.in", GK2, "secubox.in",
                                                                         "--connues", GK2],
                                  ["publier", "--nom", "gk1.secubox.in", GK2, "secubox.in", "--x", GK2]])
def test_cli_usage(capsys, argv):
    code, sortie, _ = _lancer(capsys, argv, Faux(["secubox.in"]))
    assert code == 2 and "usage" in sortie["erreur"]


def test_retour_arriere_sur_interruption():
    """Une annulation (CancelledError) pendant la 2e écriture rétablit l'état puis se propage telle quelle."""
    class Annule(Faux):
        async def set_rrset(self, zone, nom, rtype, valeurs, ttl):
            if len(self.ecrits) == 1:
                self.ecrits.append((zone, nom, rtype, sorted(valeurs), ttl))
                raise asyncio.CancelledError()
            return await super().set_rrset(zone, nom, rtype, valeurs, ttl)

    g = Annule(["secubox.in"], {"secubox.in": [a("gk1", GK2)]})
    with pytest.raises(asyncio.CancelledError):
        publier(g)
    assert joker._a(g.enregistrements["secubox.in"], "gk1") == {GK2}
    assert ("secubox.in", "*.gk1") in g.effaces


def test_variable_d_essai_ignoree_hors_essai(tmp_path, monkeypatch):
    """Hors essai (charger absent), SECUBOX_HISPER_TOML n'est jamais lu : seul /etc/secubox/hisper.toml compte."""
    f = tmp_path / "hisper.toml"
    f.write_text(f'[parc]\nips_wan = ["{GK1}"]\nzones = ["exemple.org"]\n')
    monkeypatch.setenv("SECUBOX_HISPER_TOML", str(f))
    chargeur = importlib.machinery.SourceFileLoader("secubox_dns_joker", str(CLI))
    spec = importlib.util.spec_from_loader("secubox_dns_joker", chargeur)
    mod = importlib.util.module_from_spec(spec)
    chargeur.exec_module(mod)
    monkeypatch.setattr(mod, "HISPER_TOML", str(tmp_path / "absent.toml"))
    assert mod.lire_parc(essai=False) == (set(), ["secubox.in"])
    assert mod.lire_parc(essai=True) == ({GK1}, ["exemple.org"])


def test_chemin_systeme_et_garde_du_dossier(tmp_path, monkeypatch):
    """Terrain gk2 : /etc/secubox appartient à secubox ; la garde porte sur /etc/secubox/hisper (root, sans g+w/o+w)."""
    chargeur = importlib.machinery.SourceFileLoader("secubox_dns_joker", str(CLI))
    spec = importlib.util.spec_from_loader("secubox_dns_joker", chargeur)
    mod = importlib.util.module_from_spec(spec)
    chargeur.exec_module(mod)
    assert mod.HISPER_TOML == "/etc/secubox/hisper/hisper.toml"
    dossier = tmp_path / "hisper"
    dossier.mkdir(mode=0o755)
    (dossier / "hisper.toml").write_text(f'[parc]\nips_wan = ["{GK1}"]\n')
    monkeypatch.setattr(mod, "HISPER_TOML", str(dossier / "hisper.toml"))
    assert mod.lire_parc() == (set(), ["secubox.in"])       # dossier d'un utilisateur, pas de root : ignoré


def test_postinst_migre_une_fois():
    texte = (COMP.parents[1] / "debian" / "postinst").read_text()
    assert "install -d -o root -g root -m 0755 /etc/secubox/hisper" in texte
    assert '[ ! -L "$_vieux" ]' in texte and ".migre" in texte and "audit.log" in texte
