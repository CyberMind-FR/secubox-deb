# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rapport d'un passage (#4574, HG-06 tâche 5) : HoneyEvent banc_rapport scellé, troncature sous 16 Kio, zip complet."""
import hashlib
import json
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
from sas_banc import honeyevent as h  # noqa: E402
from sas_banc import rapport, zipae  # noqa: E402

ANALYSE = PKG.parent / "secubox-sas-analyse" / "sas_analyse"
ID = "20261208100000-0123abcd"


def passage(tmp_path, **r) -> Path:
    d = tmp_path / ID
    (d / "charges").mkdir(parents=True)
    base = {"id": ID, "arch": "mipsel", "sha256": "e" * 64, "taille": 10, "duree": 90,
            "debut": "2026-12-08T10:00:00Z", "fin": "2026-12-08T10:01:30Z", "echeance": False, "code_sortie": 0,
            "strace": None, "pcap": False, "fichiers": [], "couche_haute_tronquee": False, "erreur": None}
    base.update(r)
    (d / "rapport.json").write_text(json.dumps(base))
    return d


def test_rapport_sans_reseau_ni_fichier_valide(tmp_path):
    d = passage(tmp_path)
    ev = rapport.ecrire(d, "gk6")
    assert h.valider(ev) == []
    assert h.verifier_chaine([ev]) == []
    don = ev["donnees"]
    assert (don["fichiers"], don["flux"], don["charges"], don["appels"]) == ([], [], [], 0)
    assert don["issue"] == "fin" and don["duree_s"] == 90 and ev["session"] == "banc-" + ID
    assert json.loads((d / "rapport.jsonl").read_text()) == ev
    z = (d / f"passage-{ID}.zip").read_bytes()
    assert ev["origine"] == {"format": "banc-zip/1", "empreinte": hashlib.sha256(z).hexdigest()}
    noms = dict(zipae.lire_tout(z))
    assert json.loads(noms["rapport.json"])["couche_haute_tronquee"] is False


def test_rapport_compte_appels_et_flux(tmp_path):
    d = passage(tmp_path, echeance=True, fichiers=[{"zone": "tmpfs", "chemin": "/tmp/.x", "taille": 3,
                                                    "sha256": "a" * 64}])
    (d / "strace.txt").write_bytes(b"12 open(\"/etc/passwd\",O_RDONLY) = 3\n12 read(3,0x1,4096) = 10\n"
                                   b"bruit sans appel\n13 socket(2,1,0) = 4\n --- SIGCHLD ---\n")
    lignes = [{"t": "x", "proto": "http", "dest": "203.0.113.7", "port": 80, "octets": 512, "verdict": "relaye"},
              {"t": "x", "proto": "tcp", "dest": "198.51.100.9", "port": 23, "octets": 60, "verdict": "puits"},
              {"t": "x", "proto": "gopher", "dest": "x", "port": 70, "octets": 1, "verdict": "puits"}]
    (d / "flux.jsonl").write_text("\n".join(json.dumps(x) for x in lignes) + "\nillisible\n")
    (d / "charges" / ("b" * 64 + ".zip")).write_bytes(zipae.ecrire([("b", b"charge")]))
    (d / "charges" / ".tmp-zip-1").write_bytes(b"x")
    ev = rapport.ecrire(d, "gk6")
    don = ev["donnees"]
    assert h.valider(ev) == []
    assert don["appels"] == 3 and don["issue"] == "echeance"
    assert [f["verdict"] for f in don["flux"]] == ["relaye", "puits"]
    assert don["charges"] == [{"sha256": "b" * 64, "evid": "EVID-20261208-bbbbbbbbbbbb", "url_assainie": ""}]
    assert don["fichiers"] == [{"chemin": "/tmp/.x", "sha256": "a" * 64, "taille": 3}]
    noms = dict(zipae.lire_tout((d / f"passage-{ID}.zip").read_bytes()))
    assert set(noms) == {"rapport.json", "strace.txt", "flux.jsonl", f"charges/{'b' * 64}.zip"}


def test_troncature_sous_16_kio_pire_cas(tmp_path):
    """3 × 256 éléments aux chaînes maximales : événement valide, enveloppe ≤ 16 Kio (borne du compte de service),
    le plus significatif gardé d'abord ; le zip porte tout."""
    fichiers = [{"zone": "tmpfs", "chemin": "/" + "é" * 255, "taille": 2**40, "sha256": f"{i:064x}"}
                for i in range(256)]
    d = passage(tmp_path, erreur="interne:X", fichiers=fichiers)
    flux = [{"proto": "https", "dest": "d" * 512, "port": 65535, "octets": 2**40,
             "verdict": "relaye" if i % 2 else "puits"} for i in range(256)]
    (d / "flux.jsonl").write_text("\n".join(json.dumps(x) for x in flux))
    for i in range(256):
        (d / "charges" / f"{i:064x}.zip").write_bytes(b"PK")
    ev, z, complet = rapport.construire(d, "gk6")
    assert h.valider(ev) == []
    corps = rapport.enveloppe("e" * 64, ev)
    assert len(corps) <= 16 * 1024 and len(h.canonique(ev)) <= h.TAILLE_MAX
    don = ev["donnees"]
    assert len(don["charges"]) > 0 and len(don["charges"]) < 256
    assert all(f["verdict"] == "relaye" for f in don["flux"])  # charges et relayés passent avant le reste
    t = complet["banc"]["troncature"]
    assert t["charges"]["total"] == 256 and t["flux"]["total"] == 256 and t["fichiers"]["total"] == 256
    inner = json.loads(dict(zipae.lire_tout(z, maxi=1024))["rapport.json"])
    assert len(inner["banc"]["charges"]) == 256 and len(inner["banc"]["flux"]) == 256
    assert len(inner["banc"]["fichiers"]) == 256


def test_copies_identiques_a_sas_analyse():
    """honeyevent.py et zipae.py sont des COPIES de secubox-sas-analyse (le banc tourne sans lui sur gk6) :
    octet pour octet, toute divergence fait échouer ce test."""
    for n in ("honeyevent.py", "zipae.py"):
        assert (PKG / "sas_banc" / n).read_bytes() == (ANALYSE / n).read_bytes(), n


def test_zip_lisible_par_l_analyse():
    sys.path.insert(0, str(ANALYSE.parent))
    import importlib.util
    spec = importlib.util.spec_from_file_location("zipae_analyse", ANALYSE / "zipae.py")
    za = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(za)
    assert za.lire(zipae.ecrire([("x", b"abc")])) == ("x", b"abc")
    assert zipae.lire(za.ecrire([("y", b"def")])) == ("y", b"def")


# #4574 (terrain 08/12) : le résumé envoyé à gk2 porte les totaux réels et les types d'attaque (sans adresse).
def test_resume_totaux_reels_et_attaques(tmp_path):
    from sas_banc import rapport as rp
    groupes = [{"proto": "tcp", "port": 8080 + i, "signature": f"GET /a{i} HTTP/1.1 203.0.113.{i}", "flux": i}
               for i in range(15)]
    groupes.append({"proto": "tcp", "port": 37215, "signature": "POST /ctrlt/DeviceUpgrade_1", "flux": 900})
    (tmp_path / "rapport.json").write_text(json.dumps({
        "contacts": [{}] * 500, "contacts_total": 12345, "c2": [{}] * 200, "c2_total": 4321,
        "c2_groupes": groupes, "catalogue": []}))
    r = rp.resume(tmp_path)
    assert r["contacts"] == 12345 and r["c2"] == 4321
    att = r["attaques"]
    assert len(att) == 10 and att[0] == {"proto": "tcp", "port": 37215, "signature": "POST /ctrlt/DeviceUpgrade_1",
                                         "flux": 900}
    assert all(set(a) == {"proto", "port", "signature", "flux"} and "203.0.113" not in a["signature"] for a in att)
    assert [a["flux"] for a in att] == sorted((a["flux"] for a in att), reverse=True)
    corps = json.loads(rp.enveloppe("0" * 64, {}, r))
    assert corps["resume"]["attaques"] == att and corps["resume"]["c2"] == 4321
    # Ancien rapport (sans totaux) : longueur des listes, pas de clé attaques.
    (tmp_path / "rapport.json").write_text(json.dumps({"contacts": [{}] * 3, "c2": [{}]}))
    assert rp.resume(tmp_path) == {"contacts": 3, "c2": 1, "catalogue": 0, "sortie_octets": 0}


def test_flux_emule_c2_catcher_compte_comme_puits(tmp_path):
    """#4661 : une ligne « emule » (adaptateur iothunt) reste dans banc_rapport comme « puits » : vocabulaire inchangé,
    rien n'a été relayé ; les champs propres à l'adaptateur ne passent pas dans l'événement."""
    f = tmp_path / "flux.jsonl"
    f.write_text(json.dumps({"proto": "http", "dest": "203.0.113.7/agent/poll", "port": 80, "octets": 0,
                             "verdict": "emule", "raison": "c2_iothunt_poll", "agent_id": "00ff"}) + "\n")
    assert rapport.lire_flux(f) == [{"proto": "http", "dest": "203.0.113.7/agent/poll", "port": 80, "octets": 0,
                                     "verdict": "puits"}]
