import pytest
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Registre des botnets (#4713) : constats d'un passage, état prouvé, registre borné."""
import base64
import json
from datetime import datetime, timedelta, timezone

from sas_banc import botnets as bt

T0 = datetime(2026, 12, 14, 7, 0, tzinfo=timezone.utc)


def _seg(sens, n, t):
    return {"t_ms": t, "sens": sens, "octets": n, "donnees": base64.b64encode(b"x" * n).decode()}


def _passage(tmp_path, lignes, echanges=None):
    d = tmp_path / "p"
    (d / "c2").mkdir(parents=True)
    (d / "flux.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lignes))
    for nom, segs in (echanges or {}).items():
        (d / "c2" / nom).write_text(json.dumps({"segments": segs}))
    return d


def _tcp(dest, port, verdict, raison, envoyes=0, echange=None, t="2026-12-14T07:00:00Z"):
    x = {"t": t, "proto": "tcp", "dest": dest, "port": port, "verdict": verdict, "raison": raison, "envoyes": envoyes}
    if echange:
        x["echange"] = "c2/" + echange
    return x


def test_hors_rythme_battements_seuls():
    segs = [_seg("envoye", 49, i * 7200) for i in range(8)]
    assert bt.hors_rythme(segs) == []


def test_hors_rythme_un_ordre():
    segs = [_seg("envoye", 49, i * 7200) for i in range(8)]
    segs.insert(4, _seg("envoye", 120, 4 * 7200 + 100))
    o = bt.hors_rythme(segs)
    assert len(o) == 1 and o[0]["octets"] == 120


def test_hors_rythme_vide():
    assert bt.hors_rythme([]) == []


def test_constats_sans_c2(tmp_path):
    d = _passage(tmp_path, [{"proto": "dns", "dest": "t.me", "verdict": "relaye", "raison": "dns_tor"}])
    c = bt.constats_passage(d)
    assert c["c2"] == {} and c["noms"] == ["t.me"]


def test_constats_reponse_et_plafond(tmp_path):
    segs = [_seg("recu", 68, 0), _seg("envoye", 63, 300)] + [_seg("envoye", 49, 3000 + i * 7200) for i in range(5)]
    d = _passage(tmp_path, [
        _tcp("196.251.69.197", 443, "relaye", "c2_tor_transparent_67s", envoyes=504, echange="e.json"),
        _tcp("196.251.69.197", 443, "puits", "c2_transparent_plafond_tentatives"),
        _tcp("85.11.167.109", 25565, "puits", "c2_transparent_plafond_tentatives")], {"e.json": segs})
    c = bt.constats_passage(d)
    assert c["c2"]["196.251.69.197:443"]["reponse"] is True
    assert "85.11.167.109:25565" not in c["c2"] and c["pairs"] == 1  # contact unique et muet : un pair
    assert c["ordres"] == []


def test_constats_orphelin(tmp_path):
    d = _passage(tmp_path, [{"proto": "udp", "dest": "1.2.3.4", "port": 6881, "verdict": "puits", "krpc": "q_ping"}])
    assert bt.constats_passage(d)["orphelin"] is True


def _c(c2, reponse=False, ordres=()):
    return {"c2": {k: {"essais": 1, "reponse": reponse, "t": "x"} for k in c2}, "ordres": list(ordres), "noms": [], "orphelin": False}


def test_fusion_par_c2_commun():
    reg = bt.charger_vide()
    k1 = bt.integrer(reg, "p1", "a" * 64, _c(["1.2.3.4:443"]), T0)
    k2 = bt.integrer(reg, "p2", "b" * 64, _c(["1.2.3.4:443", "5.6.7.8:80"]), T0)
    assert k1 == k2 and len(reg["botnets"]) == 1 and k1.startswith("b-") and len(k1) == 14


def test_sans_c2_aucun_botnet():
    reg = bt.charger_vide()
    assert bt.integrer(reg, "p", "a" * 64, _c([]), T0) is None


def test_mort_apres_sept_jours_et_deux_essais():
    reg = bt.charger_vide()
    k = bt.integrer(reg, "p1", "a" * 64, _c(["1.2.3.4:25565"]), T0)
    bt.integrer(reg, "p2", "a" * 64, _c(["1.2.3.4:25565"]), T0 + timedelta(days=8))
    assert bt.etat(reg["botnets"][k], T0 + timedelta(days=8)) == "mort"


def test_pas_mort_essais_rapproches():
    reg = bt.charger_vide()
    k = bt.integrer(reg, "p1", "a" * 64, _c(["1.2.3.4:25565"]), T0)
    bt.integrer(reg, "p2", "a" * 64, _c(["1.2.3.4:25565"]), T0 + timedelta(hours=12))
    assert bt.etat(reg["botnets"][k], T0 + timedelta(days=8)) == "inconnu"


def test_vivant_puis_attaquant():
    reg = bt.charger_vide()
    k = bt.integrer(reg, "p1", "a" * 64, _c(["1.2.3.4:443"], reponse=True), T0)
    assert bt.etat(reg["botnets"][k], T0) == "vivant"
    bt.integrer(reg, "p2", "a" * 64, _c(["1.2.3.4:443"], True, [{"t": "y", "c2": "1.2.3.4:443", "octets": 120, "donnees": ""}]), T0)
    assert bt.etat(reg["botnets"][k], T0) == "attaquant"


def test_force_survit():
    reg = bt.charger_vide()
    k = bt.integrer(reg, "p1", "a" * 64, _c(["1.2.3.4:443"], reponse=True), T0)
    regs = bt.charger_vide()
    bt.regler(regs, k, force="mort", surveillance=False, pensionnaire=None, acteur="admin")
    bt.integrer(reg, "p2", "a" * 64, _c(["1.2.3.4:443"], reponse=True), T0)
    rg = bt.reglage_de(regs, k)
    assert bt.etat(reg["botnets"][k], T0, rg) == "mort" and rg["surveillance"] is False
    bt.regler(regs, k, force="", surveillance=None, pensionnaire=None, acteur="admin")
    assert bt.etat(reg["botnets"][k], T0, bt.reglage_de(regs, k)) == "vivant"


def test_charger_corrompu(tmp_path):
    p = tmp_path / "botnets.json"
    p.write_text("{pas du json")
    with pytest.raises(bt.RegistreIllisible):  # jamais rechargé vide puis écrasé
        bt.charger(p)
    assert bt.charger_ou_vide(p)["botnets"] == {}
    reg = bt.charger_vide()
    bt.integrer(reg, "p", "a" * 64, _c(["1.2.3.4:443"]), T0)
    bt.enregistrer(p, reg)
    assert bt.charger(p)["botnets"].keys() == reg["botnets"].keys()


def test_borne_botnets(monkeypatch):
    monkeypatch.setattr(bt, "BOTNETS_MAX", 3)
    reg = bt.charger_vide()
    for i in range(4):
        bt.integrer(reg, f"p{i}", "a" * 64, _c([f"1.2.3.{i}:443"]), T0 + timedelta(minutes=i))
    assert len(reg["botnets"]) == 3
    assert all("1.2.3.0:443" not in b["c2"] for b in reg["botnets"].values())


def test_mettre_a_jour_passage_et_resume(tmp_path):
    segs = [_seg("envoye", 63, 300)] + [_seg("envoye", 49, 3000 + i * 7200) for i in range(5)]
    d = _passage(tmp_path, [_tcp("196.251.69.197", 443, "relaye", "c2_tor_transparent_67s", envoyes=504, echange="e.json")],
                 {"e.json": segs})
    reg = tmp_path / "botnets"
    reg.mkdir()
    r = bt.mettre_a_jour_passage(reg, d, {"id": "p1", "sha256": "a" * 64}, T0)
    assert r["etat"] == "vivant" and r["cle"].startswith("b-") and r["c2"] == ["196.251.69.197:443"]
    assert bt.charger(reg / bt.REGISTRE)["botnets"][r["cle"]]["echantillons"] == ["a" * 64]
    assert bt.mettre_a_jour_reglage(reg, "b-000000000000", "mort", None, None, "x") is None
    assert bt.mettre_a_jour_reglage(reg, r["cle"], "mort", None, True, "x")["pensionnaire"] is True


def test_mettre_a_jour_passage_sans_c2(tmp_path):
    d = _passage(tmp_path, [])
    assert bt.mettre_a_jour_passage(tmp_path, d, {"id": "p", "sha256": "a" * 64}, T0) is None


def test_resume_enveloppe_porte_botnet(tmp_path):
    from sas_banc import rapport
    d = tmp_path / "p"
    d.mkdir()
    (d / "rapport.json").write_text(json.dumps({"botnet": {"cle": "b-0123456789ab", "etat": "vivant", "c2": ["1.2.3.4:443"],
                                                           "noms": [], "ordres": []}}))
    res = rapport.resume(d)
    assert res["botnet"]["cle"] == "b-0123456789ab"
    corps = json.loads(rapport.enveloppe("a" * 64, {"x": 1}, res))
    assert corps["resume"]["botnet"]["etat"] == "vivant"


def test_contacts_uniques_sont_des_pairs(tmp_path):
    lignes = [_tcp(f"8.8.{i}.1", 40000 + i, "puits", "c2_transparent_premier_contact_0s") for i in range(5)]
    lignes += [_tcp("1.2.3.4", 25565, "puits", "c2_transparent_premier_contact_0s")] * 2
    c = bt.constats_passage(_passage(tmp_path, lignes))
    assert list(c["c2"]) == ["1.2.3.4:25565"] and c["pairs"] == 5


def test_resolveurs_pas_des_c2(tmp_path):
    lignes = [_tcp("9.9.9.9", 853, "relaye", "c2_tor_transparent_1s", envoyes=40)] * 2
    assert bt.constats_passage(_passage(tmp_path, lignes))["c2"] == {}


def test_trop_grand_jamais_ecrase(tmp_path, monkeypatch):
    p = tmp_path / bt.REGISTRE
    p.write_text('{"version":1,"botnets":{}}' + " " * 64)
    monkeypatch.setattr(bt, "FICHIER_MAX", 16)
    with pytest.raises(bt.RegistreIllisible):
        bt.charger(p)


def test_entree_invalide_filtree(tmp_path):
    p = tmp_path / bt.REGISTRE
    p.write_text('{"version":1,"botnets":{"b-x":{"c2":[]},"b-y":{"c2":{}}}}')
    assert list(bt.charger(p)["botnets"]) == ["b-y"]


def test_audit_refuse_si_plein(tmp_path, monkeypatch):
    monkeypatch.setattr(bt, "AUDITS_MAX", 1)
    assert bt.deposer_audit(tmp_path / "a", "b-x", "admin", {"surveillance": True})
    assert not bt.deposer_audit(tmp_path / "a", "b-x", "admin", {"surveillance": True})
