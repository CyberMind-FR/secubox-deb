# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4570 (HG-01) : contrat HoneyEvent v1 — validation, empreinte chaînée, adaptateurs des anciens formats.

Vecteurs partagés avec le jumeau Go (packages/secubox-sas-telnet/honeyevent) : tests/honeyevent/. Adresses de
documentation seulement (192.0.2.x, 198.51.100.x, 203.0.113.x, 2001:db8::/32) ; aucune donnée relevée sur une box."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

from sas_analyse import campagnes
from sas_analyse import honeyevent as h

V = Path(__file__).parent / "honeyevent"
SCHEMA = Path(__file__).parents[1] / "schema" / "honeyevent-1.schema.json"


def _attendu(nom):
    return [json.loads(x) for x in (V / nom).read_bytes().splitlines() if x]


def _brutes(nom):
    return (V / nom).read_bytes().splitlines()


def _identiques(evs, nom):
    att = (V / nom).read_bytes().splitlines()
    assert [h.canonique(e) for e in evs] == att
    assert all(h.valider(e) == [] for e in evs)
    assert h.verifier_chaine(evs) == []


def test_sas_telnet_adapte():
    evs = h.depuis_sas_jsonl(_brutes("sas-telnet.jsonl"), "gk2")
    _identiques(evs, "sas-telnet.attendu.jsonl")
    assert [e["type"] for e in evs] == ["connexion", "authentification", "commande", "commande", "commande", "fin"]
    assert all(e["source"] == {"ip": "203.0.113.45", "port": 51234} for e in evs)  # reportée depuis « debut »
    assert evs[0]["t"] == "2026-12-06T21:14:02.118734512Z"  # précision gardée
    assert evs[4]["donnees"]["commande"].endswith("\\x07")  # BEL échappé
    assert evs[3]["donnees"]["ioc"][0] == {"genre": "url", "valeur": "http://198.51.100.7:8080/bins/x.mips",
                                         "outil": "wget", "port": 8080}


def test_sas_ssh_adapte():
    evs = h.depuis_sas_jsonl(_brutes("sas-ssh.jsonl"), "gk2")
    _identiques(evs, "sas-ssh.attendu.jsonl")
    assert evs[0]["capteur"] == {"nom": "sas-ssh", "protocole": "ssh", "port": 22, "site": "gk2"}
    assert evs[1]["donnees"]["accepte"] is False and evs[1]["donnees"]["methode"] == "publickey"
    assert evs[3]["type"] == "refus" and evs[3]["donnees"] == {"quoi": "direct-tcpip", "detail": "192.0.2.80:25"}
    assert evs[-1]["type"] == "troncature"


def test_authwatch_adapte():
    evs = [e for x in _brutes("authwatch.log") for e in h.depuis_authwatch(x, "gk2")]
    _identiques(evs, "authwatch.attendu.jsonl")
    # 1re ligne : connexion + 2 essais ; 2e : balayeur « local » ; 3e (sshd réel) et 4e (WAF web) ignorées.
    assert [(e["capteur"]["protocole"], e["type"]) for e in evs] == [
        ("mysql", "connexion"), ("mysql", "authentification"), ("mysql", "authentification"), ("vnc", "connexion")]
    assert evs[0]["capteur"]["port"] == 3306 and evs[3]["capteur"]["port"] == 5900
    assert evs[0]["t"] == "2026-12-07T09:00:00Z"  # converti en UTC
    assert evs[3]["source"] == {"ip": "local"}
    assert evs[2]["donnees"] == {"accepte": False, "utilisateur": "admin"}
    assert len({e["session"] for e in evs[:3]}) == 1


def test_preuve_adaptee():
    evs = h.depuis_preuve((V / "preuve.json").read_bytes(), "gk2")
    _identiques(evs, "preuve.attendu.jsonl")
    assert evs[0]["donnees"] == {"prouve": True, "essais": 8, "fuites": 0} and "source" not in evs[0]


def test_origine_est_le_maillon_evid():
    """origine.empreinte de la ligne qui porte l'EVID = Session.evid_empreinte (maillon 1 de #4463)."""
    brutes = _brutes("sas-telnet.jsonl")
    evs = h.depuis_sas_jsonl(brutes, "gk2")
    premier = next(e for e in evs if "evid" in e)
    assert premier["origine"]["empreinte"] == hashlib.sha256(brutes[3]).hexdigest()
    assert h.canonique({"b": 1, "a": "é"}) == campagnes.canonique({"b": 1, "a": "é"})  # même forme canonique


def test_rejeu_ne_change_rien():
    """Adapter deux fois rend les mêmes octets (id et empreintes déterministes)."""
    a = h.depuis_sas_jsonl(_brutes("sas-telnet.jsonl"), "gk2")
    b = h.depuis_sas_jsonl(_brutes("sas-telnet.jsonl"), "gk2")
    assert [h.canonique(x) for x in a] == [h.canonique(x) for x in b]


def _minimal():
    return h.sceller([{"version": 1, "id": h.nouvel_id(), "t": "2026-12-07T08:00:00Z",
                       "capteur": {"nom": "sas-telnet", "protocole": "telnet", "port": 23, "site": "gk2"},
                       "source": {"ip": "192.0.2.1", "port": 40000}, "session": "s1", "type": "connexion",
                       "donnees": {}}])[0]


@pytest.mark.parametrize("modif", [
    lambda e: e.update(type="exec"),
    lambda e: e.update(extra=1),
    lambda e: e.update(t="2026-12-07T09:00:00+01:00"),
    lambda e: e.pop("source"),
    lambda e: e.update(source={"ip": "fe80::1%eth0"}),
    lambda e: e.update(source={"ip": "pas-une-ip"}),
    lambda e: e.update(donnees={"decor": "a\x1bb"}),
    lambda e: e.update(donnees={"decor": "a b"}),
    lambda e: e.update(donnees={"shell": "x"}),
    lambda e: e.update(donnees={"decor": "é" * 33}),  # 66 octets > 64
    lambda e: e.update(session="s2"),  # empreinte falsifiée
    lambda e: e.update(version=2),
    lambda e: e.update(version=1.0),
    lambda e: e.update(version=True),
    lambda e: e.update(evid="EVID-1"),
    lambda e: e.update(type="commande"),  # commande requise
    lambda e: e["capteur"].update(port=70000),
    lambda e: e.update(session="../x"),
])
def test_refus(modif):
    e = _minimal()
    assert h.valider(e) == []
    modif(e)
    assert h.valider(e)


def test_taille_max():
    e = _minimal()
    e["type"] = "commande"
    e["donnees"] = {"commande": "c" * 4096, "reponse": "r" * 2048,
                    "ioc": [{"genre": "url", "valeur": "u" * 512} for _ in range(h.IOC_MAX)]}
    h.sceller([e])
    err = h.valider(e)
    assert len(err) == 1 and "16384" in err[0]


def test_valider_ne_leve_jamais():
    for x in (None, [], "x", {"donnees": None}, {"capteur": [], "source": 3, "donnees": {"ioc": 5}}):
        assert h.valider(x)


def test_chaine_rompue_signalee():
    evs = h.depuis_sas_jsonl(_brutes("sas-telnet.jsonl"), "gk2")
    del evs[2]
    assert h.verifier_chaine(evs) == ["#2 : precedent rompu"]
    evs = h.depuis_sas_jsonl(_brutes("sas-telnet.jsonl"), "gk2")
    evs[1]["donnees"]["mot_de_passe"] = "autre"
    assert "#1 : empreinte incorrecte" in h.verifier_chaine(evs)


def test_assainir():
    assert h.assainir("a\x07b \ud800c", 64) == "a\\x07b\\x2028�c"
    assert h.assainir("é" * 10, 9) == "ééé…"
    assert h.assainir("court", 5) == "court"


def test_hostile_reste_borne():
    """Lignes forgées (champs énormes, types faux, contrôles, UTF-8 invalide, demi-codet) : chaque événement adapté
    est conforme et tient sous 16384 octets ; mêmes octets qu'en Go (vecteur partagé sas-hostile)."""
    evs = h.depuis_sas_jsonl(_brutes("sas-hostile.jsonl"), "site/invalide")
    _identiques(evs, "sas-hostile.attendu.jsonl")
    assert [e["type"] for e in evs] == ["connexion", "commande", "authentification", "fin"]
    assert evs[0]["capteur"]["site"] == "inconnu" and len(evs[0]["donnees"]["decor"].encode()) <= 64
    assert 0 < len(evs[1]["donnees"]["ioc"]) < h.IOC_MAX and "port" not in evs[1]["donnees"]["ioc"][0]
    assert all(len(h.canonique(e)) <= h.TAILLE_MAX for e in evs)
    assert evs[2]["donnees"] == {"utilisateur": "r\\x00oo\\x2028t\ufffd", "accepte": False}
    assert evs[3]["donnees"] == {"motif": "\ufffd( utf8 invalide"}


def test_schema_coherent():
    s = json.loads(SCHEMA.read_text())
    assert s["properties"]["type"]["enum"] == list(h.TYPES)
    par_type = {r["if"]["properties"]["type"]["const"]: r["then"] for r in s["allOf"]}
    assert set(par_type) == set(h.TYPES)
    for t, then in par_type.items():
        d = then["properties"]["donnees"]
        assert set(d["properties"]) == set(h.DONNEES[t])
        assert d.get("required", []) == list(h.REQUIS.get(t, ()))
        assert ("source" in then.get("required", [])) == (t in h.SOURCE_REQUISE)


def test_vecteurs_conformes_au_schema():
    jsonschema = pytest.importorskip("jsonschema")
    s = json.loads(SCHEMA.read_text())
    for nom in ("sas-telnet", "sas-ssh", "authwatch", "preuve"):
        for e in _attendu(f"{nom}.attendu.jsonl"):
            jsonschema.validate(e, s)
    bad = copy.deepcopy(_attendu("preuve.attendu.jsonl")[0])
    bad["type"] = "exec"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, s)


def test_ligne_de_commande(tmp_path, capsys):
    f = tmp_path / "s.jsonl"
    f.write_bytes((V / "sas-telnet.jsonl").read_bytes())
    assert h.main(["sas", str(f), "gk2"]) == 0
    sortie = capsys.readouterr().out.encode().splitlines()
    assert sortie == (V / "sas-telnet.attendu.jsonl").read_bytes().splitlines()
    g = tmp_path / "v.jsonl"
    g.write_bytes(b"\n".join(sortie) + b"\n")
    assert h.main(["valider", str(g)]) == 0
    g.write_bytes(b'{"version":2}\n')
    assert h.main(["valider", str(g)]) == 1
