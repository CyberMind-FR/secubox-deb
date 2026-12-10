# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Chaînage des trois modes C2 aux vrais passages (#4650, tâche 12) : demande root étendue par `mode`, passer
(capture/rejeu/emule), guichet des gestes, coupure, verbe root scenario-retirer."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from devicelab import geste
from devicelab.clone import ErreurDevicelab

PKG = Path(__file__).resolve().parents[1]
DEMANDE = PKG / "sbin" / "secubox-devicelab-demande"
CTL = PKG / "sbin" / "secubox-devicelabctl"
SESSION = "20261210T040509Z-190906777123"
IDENT = "20261210120000-0123abcd"
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="mode essai refusé sous root")


@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "r"
    (r / "run/secubox-devicelab").mkdir(parents=True)
    m = r / "etc/secubox/devicelab/modeles.d"
    m.mkdir(parents=True)
    shutil.copy(PKG / "modeles.d/camera-arm-openipc.toml", m)
    s = r / "var/lib/secubox-devicelab-sessions"
    s.mkdir(parents=True)
    (s / f"{SESSION}.jsonl").write_text('{"type":"debut","session":"x","decor":"arm6"}\n')
    for nom in ("faux-passer", "faux-ctl"):
        f = tmp_path / nom
        f.write_text("#!/bin/sh\n{ echo \"$@\"; cat \"$FAUX_AUDIT\" 2>/dev/null; } > \"$FAUX_SORTIE\"\nexit 0\n")
        f.chmod(0o755)
    return r


def _lancer(r, demande):
    (r / "run/secubox-devicelab/demande-file").write_text(json.dumps(demande))
    sortie = r.parent / "sortie"
    env = {"PATH": "/usr/bin:/bin", "SBX_DEVICELAB_ESSAI": str(r),
           "SBX_DEVICELAB_ESSAI_PASSER": str(r.parent / "faux-passer"),
           "SBX_DEVICELAB_ESSAI_CTL": str(r.parent / "faux-ctl"),
           "FAUX_SORTIE": str(sortie), "FAUX_AUDIT": str(r / "var/log/secubox/audit.log")}
    p = subprocess.run([sys.executable, "-I", str(DEMANDE)], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    ev = [json.loads(x) for x in audit.read_text().splitlines()] if audit.exists() else []
    return p, (sortie.read_text().splitlines() if sortie.exists() else None), ev


BASE = {"acteur": "admin", "modele": "camera-arm-openipc", "session": SESSION}


@pytest.mark.parametrize("sup,queue", [
    ({"mode": "capture", "passage": IDENT}, f"capture {IDENT} - -"),
    ({"mode": "rejeu", "passage": IDENT}, f"rejeu {IDENT} - -"),
    ({"mode": "rejeu", "passage": IDENT, "scenario": "s-0123"}, f"rejeu {IDENT} s-0123 -"),
    ({"mode": "emule", "passage": IDENT, "catalogue": "mirai/f-01"}, f"emule {IDENT} - mirai/f-01"),
])
def test_demande_c2_lance_le_bon_passage_apres_audit(racine, sup, queue):
    p, sortie, ev = _lancer(racine, {**BASE, **sup})
    assert p.returncode == 0, p.stderr
    assert sortie[0] == f"camera-arm-openipc {racine}/var/lib/secubox-devicelab-sessions/{SESSION}.jsonl {queue}"
    vu = json.loads(sortie[1])  # audit écrit AVANT le lancement, avec le mode et l'identifiant
    assert vu["event"] == "devicelab_demande" and vu["mode"] == sup["mode"] and vu["passage"] == IDENT


@pytest.mark.parametrize("sup,raison", [
    ({"mode": "relais"}, "demande_illisible"),
    ({"mode": "capture"}, "demande_illisible"),                                      # identifiant manquant
    ({"mode": "capture", "passage": IDENT, "destination": "1.2.3.4:5"}, "demande_illisible"),  # clé en trop
    ({"mode": "capture", "passage": "../x"}, "passage_invalide"),
    ({"mode": "capture", "passage": IDENT + "\n"}, "passage_invalide"),
    ({"mode": "rejeu", "passage": IDENT, "scenario": "../../etc"}, "scenario_invalide"),
    ({"mode": "emule", "passage": IDENT, "catalogue": "../x/y"}, "catalogue_invalide"),
    ({"mode": "emule", "passage": IDENT, "catalogue": "mirai"}, "catalogue_invalide"),
    ({"mode": "emule", "passage": IDENT}, "demande_illisible"),                      # catalogue manquant
])
def test_demande_c2_douteuse_refusee(racine, sup, raison):
    p, sortie, ev = _lancer(racine, {**BASE, **sup})
    assert p.returncode == 1 and sortie is None
    assert ev[-1]["event"] == "devicelab_refus" and ev[-1]["raison"] == raison


def test_demande_retrait_de_scenario_appelle_le_verbe_root(racine):
    p, sortie, ev = _lancer(racine, {"acteur": "admin", "mode": "scenario_retirer", "modele": "camera-arm-openipc",
                                     "empreinte": "s-0123"})
    assert p.returncode == 0, p.stderr
    assert sortie[0] == "scenario-retirer camera-arm-openipc s-0123"
    vu = json.loads(sortie[1])
    assert vu["event"] == "devicelab_demande" and vu["mode"] == "scenario_retirer" and vu["empreinte"] == "s-0123"
    (racine.parent / "sortie").unlink()
    p, sortie, ev = _lancer(racine, {"acteur": "admin", "mode": "scenario_retirer", "modele": "camera-arm-openipc",
                                     "empreinte": ".."})
    assert p.returncode == 1 and sortie is None and ev[-1]["raison"] == "empreinte_invalide"


# --- secubox-devicelab-passer : aiguillage ---

def _passer_module():
    chargeur = importlib.machinery.SourceFileLoader("devicelab_passer", str(PKG / "sbin" / "secubox-devicelab-passer"))
    spec = importlib.util.spec_from_loader("devicelab_passer", chargeur)
    m = importlib.util.module_from_spec(spec)
    avant, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # jamais de sbin/__pycache__ (paquet complet)
    try:
        chargeur.exec_module(m)
    finally:
        sys.dont_write_bytecode = avant
    return m


def test_passer_aiguille_les_trois_modes(tmp_path, monkeypatch):
    m = _passer_module()
    vus = []
    monkeypatch.setattr(m, "passer_capture", lambda *a, **k: vus.append(("capture", a, k)) or tmp_path)
    monkeypatch.setattr(m, "passer_rejeu", lambda *a, **k: vus.append(("rejeu", a, k)) or tmp_path)
    monkeypatch.setattr(m, "passer_emule", lambda *a, **k: vus.append(("emule", a, k)) or tmp_path)
    m.lancer(["cam", "/s.jsonl", "capture", IDENT, "-", "-"], run=tmp_path)
    m.lancer(["cam", "/s.jsonl", "rejeu", IDENT, "s-1", "-"], run=tmp_path)
    m.lancer(["cam", "/s.jsonl", "emule", IDENT, "-", "mirai/f-01"], run=tmp_path, racine=tmp_path)
    assert vus[0][:2] == ("capture", ("cam", Path("/s.jsonl"), IDENT))
    assert vus[1][2] == {"scenario_nom": "s-1"}
    mode, a, k = vus[2]
    assert a[3] == tmp_path / "grammaires/mirai/f-01.jsonl" and callable(a[4]) and k == {"scenario_nom": None}
    with pytest.raises(ValueError):
        m.lancer(["cam", "/s.jsonl", "relais", IDENT, "-", "-"], run=tmp_path)


def test_passer_refus_note_la_fin(tmp_path, monkeypatch):
    m = _passer_module()

    def refus(*a, **k):
        raise ErreurDevicelab("preuve_tor")
    monkeypatch.setattr(m, "passer_capture", refus)
    with pytest.raises(ErreurDevicelab):
        m.lancer(["cam", "/s.jsonl", "capture", IDENT, "-", "-"], run=tmp_path)
    assert geste.lire_fin(tmp_path, IDENT)["erreur"] == "preuve_tor"


# --- guichet des gestes ---

def test_guichet_un_geste_une_fois_lie_au_passage(tmp_path, monkeypatch):
    monkeypatch.setattr(geste, "PAS", 0.01)
    g = geste.guichet(tmp_path, IDENT, "fin")
    assert g(0.05) is None
    geste.deposer_geste(tmp_path, "20261210120000-ffffffff", "attack_udp", {"port": 80})
    assert g(0.05) is None and not (tmp_path / geste.GESTE).exists()  # autre passage : retiré, jamais rendu
    geste.deposer_geste(tmp_path, IDENT, "attack_udp", {"cible": "203.0.113.5", "duree": 5},
                        maintenant=time.time() - geste.GESTE_EXPIRATION - 1)
    assert g(0.05) is None  # expiré
    geste.deposer_geste(tmp_path, IDENT, "attack_udp", {"cible": "203.0.113.5", "duree": 5})
    with pytest.raises(FileExistsError):
        geste.deposer_geste(tmp_path, IDENT, "scan", {})
    assert g(0.05) == ("attack_udp", {"cible": "203.0.113.5", "duree": 5})
    assert g(0.05) is None
    geste.deposer_coupe(tmp_path, IDENT)
    assert g(0.05) == "fin"


def test_guichet_lien_jamais_suivi(tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text(json.dumps({"passage": IDENT, "commande_id": "x", "params": {}, "pose_a": int(time.time())}))
    os.symlink(secret, tmp_path / geste.GESTE)
    assert geste.prendre_geste(tmp_path, IDENT) is None and secret.exists()
    with pytest.raises(ValueError):
        geste.deposer_geste(tmp_path, IDENT, "rm -rf", {})
    with pytest.raises(ValueError):
        geste.deposer_geste(tmp_path, IDENT, "scan", {"texte": "x"})


# --- verbe root scenario-retirer ---

def _ctl(tmp_path, *args):
    r = tmp_path / "essai"
    r.mkdir(exist_ok=True)
    env = {"SECUBOX_DEVICELAB_ESSAI": str(r), "PATH": "/usr/bin:/bin"}
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)
    audit = r / "var/log/secubox/audit.log"
    return p, ([json.loads(x) for x in audit.read_text().splitlines()] if audit.exists() else []), r


def test_ctl_scenario_retirer(tmp_path):
    d = tmp_path / "essai/data/devicelab/scenarios/camera-arm-openipc"
    d.mkdir(parents=True)
    (d / "s-0123.json").write_text("{}")
    p, ev, _ = _ctl(tmp_path, "scenario-retirer", "camera-arm-openipc", "s-0123")
    assert p.returncode == 0, p.stderr
    assert not (d / "s-0123.json").exists()
    assert ev[-1]["event"] == "devicelab_c2_scenario_retire" and ev[-1]["raison"] == "camera-arm-openipc/s-0123"
    p, ev, _ = _ctl(tmp_path, "scenario-retirer", "camera-arm-openipc", "s-0123")
    assert p.returncode == 1 and ev[-1]["raison"] == "scenario_absent"


@pytest.mark.parametrize("args", [("camera-arm-openipc", "../x"), ("camera-arm-openipc", ".."), ("../m", "s"),
                                  ("camera-arm-openipc", "s\nx"), ("camera-arm-openipc",)])
def test_ctl_scenario_retirer_arguments_douteux(tmp_path, args):
    p, ev, _ = _ctl(tmp_path, "scenario-retirer", *args)
    assert p.returncode == 2 and ev == []


def test_ctl_scenario_retirer_lien_jamais_suivi(tmp_path):
    d = tmp_path / "essai/data/devicelab/scenarios/camera-arm-openipc"
    d.mkdir(parents=True)
    cible = tmp_path / "precieux.json"
    cible.write_text("{}")
    (d / "s-lien.json").symlink_to(cible)
    p, ev, _ = _ctl(tmp_path, "scenario-retirer", "camera-arm-openipc", "s-lien")
    assert p.returncode == 1 and cible.exists() and ev[-1]["raison"] == "scenario_absent"


def test_refus_c2_note_la_fin_et_retire_l_autorisation(racine):
    """I-2 : refus root d'une demande C2 dont l'identifiant est valide ⇒ c2-fin.json (code fermé) et demande
    d'autorisation de CE passage retirée ; celle d'un autre passage est gardée."""
    run = racine / "run/secubox-devicelab"
    (run / "c2-demande.json").write_text(json.dumps({"passage": IDENT, "destination": "1.2.3.4:5", "pose_a": 1}))
    p, sortie, ev = _lancer(racine, {**BASE, "session": "absente-1", "mode": "rejeu", "passage": IDENT})
    assert p.returncode == 1 and sortie is None
    assert ev[-1]["raison"] == "session_absente" and ev[-1]["passage"] == IDENT
    assert geste.lire_fin(run, IDENT)["erreur"] == "session_absente"
    assert not (run / "c2-demande.json").exists()
    autre = "20261210120000-ffffffff"
    (run / "c2-demande.json").write_text(json.dumps({"passage": autre}))
    p, _, _ = _lancer(racine, {**BASE, "modele": "inconnu-x", "mode": "capture", "passage": IDENT})
    assert p.returncode == 1 and (run / "c2-demande.json").exists()
    # identifiant invalide : rien n'est noté (jamais un fichier pour un identifiant non validé)
    (run / geste.FIN).unlink()
    _lancer(racine, {**BASE, "mode": "capture", "passage": "../x"})
    assert not (run / geste.FIN).exists()
