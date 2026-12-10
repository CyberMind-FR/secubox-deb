# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Consommateur root de /run/secubox-devicelab/demande-file (garde bloquante T12, ref #4637) : revalidation du JSON
écrit par l'API (utilisateur non root), audit « devicelab_demande » AVANT tout lancement du passage."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
OUTIL = PKG / "sbin" / "secubox-devicelab-demande"
PASSER = PKG / "sbin" / "secubox-devicelab-passer"
SESSION = "20261210T040509Z-190906777123"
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
    # Faux passage : note ses arguments et ce que contenait audit.log au moment du lancement.
    faux = tmp_path / "faux-passer"
    faux.write_text("#!/bin/sh\n{ echo \"$@\"; cat \"$FAUX_AUDIT\" 2>/dev/null; } > \"$FAUX_SORTIE\"\nexit 0\n")
    faux.chmod(0o755)
    return r


def _deposer(r, contenu, nom="demande-file"):
    f = r / "run/secubox-devicelab" / nom
    f.write_bytes(contenu if isinstance(contenu, bytes) else json.dumps(contenu).encode())
    return f


def _lancer(r):
    sortie = r.parent / "sortie"
    env = {"PATH": "/usr/bin:/bin", "SBX_DEVICELAB_ESSAI": str(r),
           "SBX_DEVICELAB_ESSAI_PASSER": str(r.parent / "faux-passer"),
           "FAUX_SORTIE": str(sortie), "FAUX_AUDIT": str(r / "var/log/secubox/audit.log")}
    p = subprocess.run([sys.executable, "-I", str(OUTIL)], capture_output=True, text=True, env=env)
    return p, sortie


def _audit(r):
    f = r / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


BONNE = {"acteur": "admin", "modele": "camera-arm-openipc", "session": SESSION}


def test_demande_valide_auditee_avant_passage(racine):
    _deposer(racine, BONNE)
    p, sortie = _lancer(racine)
    assert p.returncode == 0, p.stderr
    assert not (racine / "run/secubox-devicelab/demande-file").exists()  # consommée une seule fois
    lignes = sortie.read_text().splitlines()
    assert lignes[0] == f"camera-arm-openipc {racine}/var/lib/secubox-devicelab-sessions/{SESSION}.jsonl"
    # La ligne d'audit existait AVANT le lancement du passage.
    ev = json.loads(lignes[1])
    assert ev["event"] == "devicelab_demande" and ev["module"] == "devicelab"
    assert ev["acteur"] == "admin" and ev["modele"] == "camera-arm-openipc" and ev["session"] == SESSION


@pytest.mark.parametrize("contenu,raison", [
    (b"{pas du json", "demande_illisible"),
    (b"[]", "demande_illisible"),
    ({**BONNE, "duree": 9}, "demande_illisible"),                       # clé inconnue
    ({"acteur": "admin", "modele": "camera-arm-openipc"}, "demande_illisible"),
    ({**BONNE, "acteur": "ad min\n{}"}, "acteur_invalide"),
    ({**BONNE, "acteur": 3}, "acteur_invalide"),
    ({**BONNE, "modele": "../x"}, "modele_invalide"),
    ({**BONNE, "modele": "routeur-inconnu"}, "modele_inconnu"),
    ({**BONNE, "session": "../../etc/shadow"}, "session_invalide"),
    ({**BONNE, "session": ".cache"}, "session_invalide"),
    ({**BONNE, "session": "absente-123"}, "session_absente"),
    (b"{" + b" " * 9000 + b"}", "demande_trop_grande"),
])
def test_demande_refusee_auditee_sans_passage(racine, contenu, raison):
    _deposer(racine, contenu)
    p, sortie = _lancer(racine)
    assert p.returncode == 1
    assert not sortie.exists()  # aucun passage lancé
    assert not (racine / "run/secubox-devicelab/demande-file").exists()  # retirée : pas de boucle du .path
    ev = _audit(racine)
    assert [e["event"] for e in ev] == ["devicelab_refus"] and ev[-1]["raison"] == raison
    assert "shadow" not in json.dumps(ev) and "ad min" not in json.dumps(ev)  # le contenu refusé n'est jamais recopié


def test_refus_tardif_porte_l_acteur(racine):
    """Une demande dont l'acteur est valide mais la session absente : le refus nomme l'acteur (traçabilité)."""
    _deposer(racine, {**BONNE, "acteur": "alice", "session": "absente-123"})
    p, sortie = _lancer(racine)
    assert p.returncode == 1 and not sortie.exists()
    ev = _audit(racine)[-1]
    assert ev["event"] == "devicelab_refus" and ev["raison"] == "session_absente" and ev["acteur"] == "alice"


def test_refus_precoce_sans_acteur(racine):
    """Un acteur non validé n'est jamais recopié dans l'audit (ni comme acteur, ni ailleurs)."""
    _deposer(racine, {**BONNE, "acteur": "ad min\n{}"})
    p, _ = _lancer(racine)
    assert p.returncode == 1
    ev = _audit(racine)[-1]
    assert ev["raison"] == "acteur_invalide" and ev.get("acteur", "-") == "-"
    assert "ad min" not in json.dumps(ev)


def test_demande_lien_symbolique_refuse(racine, tmp_path):
    cible = tmp_path / "ailleurs.json"
    cible.write_text(json.dumps(BONNE))
    (racine / "run/secubox-devicelab/demande-file").symlink_to(cible)
    p, sortie = _lancer(racine)
    assert p.returncode == 1 and not sortie.exists()
    assert _audit(racine)[-1]["raison"] == "demande_lien"
    assert cible.exists()  # jamais suivi


def test_session_lien_refusee(racine, tmp_path):
    s = racine / f"var/lib/secubox-devicelab-sessions/{SESSION}.jsonl"
    s.unlink()
    autre = tmp_path / "secret"
    autre.write_text("x")
    s.symlink_to(autre)
    _deposer(racine, BONNE)
    p, sortie = _lancer(racine)
    assert p.returncode == 1 and not sortie.exists()
    assert _audit(racine)[-1]["raison"] == "session_absente"


def test_aucune_demande_rien(racine):
    p, sortie = _lancer(racine)
    assert p.returncode == 0 and not sortie.exists() and _audit(racine) == []


def test_essai_refuse_sous_root_et_passer_refuse_root():
    t = OUTIL.read_text()
    assert t.startswith("#!/usr/bin/python3 -I\n")
    assert "geteuid() == 0" in t and "runuser" in t and "O_NOFOLLOW" in t
    p = PASSER.read_text()
    assert p.startswith("#!/usr/bin/python3 -I\n") and "geteuid() == 0" in p


def test_unites_path_et_service():
    pth = (PKG / "systemd/secubox-devicelab-demande.path").read_text()
    assert "PathExists=/run/secubox-devicelab/demande-file" in pth
    assert "Unit=secubox-devicelab-demande.service" in pth
    svc = (PKG / "systemd/secubox-devicelab-demande.service").read_text()
    assert "ExecStart=/usr/sbin/secubox-devicelab-demande" in svc
    assert "ConditionPathExists=/run/secubox-devicelab/demande-file" in svc
    assert "Type=oneshot" in svc
