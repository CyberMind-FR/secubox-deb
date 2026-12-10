# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Cycle de vie du clone victime : création, démarrage, redémarrage, destruction (ref #4637)."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

from devicelab import clone, modeles

PKG = Path(__file__).resolve().parents[1]
NOM = "devlab-20261210000000-deadbeef"


def test_creer_puis_detruire(faux_ctl, chemins):
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    assert faux_ctl.verbes[0] == ["creer", NOM, "camera-arm-openipc"]
    assert (c.delta / "etc/trace").exists()
    assert c.detruire() is True
    assert faux_ctl.verbes[-1] == ["detruire", NOM]
    assert not (chemins.clones / NOM).exists()


def test_appel_par_sudo_n_et_ctl_fixe(faux_ctl, chemins):
    clone.Clone(chemins, NOM).arreter()
    a = faux_ctl.appels()[0]["args"]
    assert a[:2] == ["-n", "/usr/sbin/secubox-devicelabctl"]


@pytest.mark.parametrize("nom", ["pas-un-nom", "banc-20261210000000-deadbeef", NOM + "\n", "devlab-../x",
                                 "devlab-20261210000000-DEADBEEF", NOM + "x"])
def test_nom_invalide_refuse(chemins, nom):
    with pytest.raises(clone.ErreurDevicelab) as e:
        clone.Clone(chemins, nom)
    assert e.value.raison == "nom_invalide"


@pytest.mark.parametrize("modele", ["", "A", "x\ny", "../x", "-x", "x" * 70, "x y"])
def test_modele_invalide_refuse_sans_appel(faux_ctl, chemins, modele):
    with pytest.raises(clone.ErreurDevicelab) as e:
        clone.Clone(chemins, NOM).creer(modele)
    assert e.value.raison == "modele_invalide"
    assert faux_ctl.verbes == []


def test_creer_echec_remonte(faux_ctl, chemins, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "creer")
    with pytest.raises(clone.ErreurDevicelab) as e:
        clone.Clone(chemins, NOM).creer("camera-arm-openipc")
    assert e.value.raison == "clone_echec"


def test_redemarrer_un_seul_verbe_et_conserve_le_delta(faux_ctl, chemins):
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    c.demarrer(attente=2)
    n = len(faux_ctl.verbes)
    c.redemarrer(attente=2)
    envoyes = faux_ctl.verbes[n:]
    assert [v for v in envoyes if v[0] != "etat"] == [["redemarrer", NOM]]
    assert not any(v[0] in ("arreter", "demarrer", "detruire") for v in envoyes)
    assert (c.delta / "etc/trace").read_bytes() == b"ecrit-par-la-victime"


def test_redemarrer_avant_demarrage_refuse(faux_ctl, chemins):
    with pytest.raises(clone.ErreurDevicelab) as e:
        clone.Clone(chemins, NOM).redemarrer()
    assert e.value.raison == "non_demarre" and faux_ctl.verbes == []


def test_duree_de_vie_totale_alignee_et_non_remise_a_zero(faux_ctl, chemins, monkeypatch):
    assert clone.DUREE_VIE_MAX == modeles.DUREE_PLAFOND == 300
    t = [1000.0]
    monkeypatch.setattr(clone.time, "monotonic", lambda: t[0])
    c = clone.Clone(chemins, NOM)
    assert c.debut is None and c.restant() == 300
    c.demarrer(attente=2)
    assert c.debut == 1000.0
    t[0] = 1200.0
    c.redemarrer(attente=2)
    assert c.debut == 1000.0 and c.restant() == 100  # le redémarrage ne remet rien à zéro
    c.demarrer(attente=2)
    assert c.debut == 1000.0
    t[0] = 1300.0
    n = len(faux_ctl.verbes)
    with pytest.raises(clone.ErreurDevicelab) as e:
        c.redemarrer(attente=2)
    assert e.value.raison == "duree_max"
    assert faux_ctl.verbes[n:] == [["arreter", NOM]]  # arrêtée, jamais redémarrée


def test_demarrage_echoue_compte_dans_la_duree(faux_ctl, chemins, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "demarrer")
    c = clone.Clone(chemins, NOM)
    with pytest.raises(clone.ErreurDevicelab):
        c.demarrer()
    assert c.debut is not None


def test_demarrer_attend_running(faux_ctl, chemins):
    clone.Clone(chemins, NOM).demarrer(attente=2)
    assert [v[0] for v in faux_ctl.verbes] == ["demarrer", "etat"]


def test_demarrer_non_running_echoue(faux_ctl, chemins, monkeypatch):
    monkeypatch.setenv("FAUX_ETAT", "STOPPED")
    monkeypatch.setattr(clone.time, "sleep", lambda s: None)
    with pytest.raises(clone.ErreurDevicelab) as e:
        clone.Clone(chemins, NOM).demarrer(attente=0.05)
    assert e.value.raison == "demarrage_echec"


def test_veth_motif(faux_ctl, chemins, monkeypatch):
    assert clone.Clone(chemins, NOM).veth() == "vethab12cd"


def test_couche_haute_relevee(faux_ctl, chemins):
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    fichiers, tronquee = c.couche_haute()
    assert [f["chemin"] for f in fichiers] == ["/etc/trace"] and tronquee is None
    assert c.textes_haute == [{"chemin": "/etc/trace", "contenu": b"ecrit-par-la-victime"}]
    assert faux_ctl.verbes[-1] == ["couche-haute", NOM]


def test_couche_haute_echec_net(faux_ctl, chemins, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "couche-haute")
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    assert c.couche_haute() == ([], "releve_echec")


def test_chemins_devicelab(chemins):
    r = chemins.racine
    assert chemins.clones == r / "data/lxc/devicelab-clones"
    assert chemins.run == r / "run/secubox-devicelab"
    assert chemins.passages == r / "var/lib/secubox-devicelab/passages"
    assert chemins.puits_pret == chemins.run / "puits-pret"
    assert chemins.passage_courant == chemins.run / "passage"
    assert chemins.verrou == chemins.run / "passage.verrou"


def test_orphelins(chemins):
    (chemins.clones / NOM).mkdir()
    (chemins.clones / "autre").mkdir()
    assert clone.orphelins(chemins) == [NOM]


def test_ctl_flux_et_ctl_sont_en_sudo_n():
    import inspect
    assert '"sudo", "-n", CTL' in inspect.getsource(clone.ctl)
    assert '"sudo", "-n", CTL' in inspect.getsource(clone.ctl_flux)
    assert clone.CTL == "/usr/sbin/secubox-devicelabctl"


# --- unité systemd et outil de destruction ------------------------------------------------------------------------

UNITE = PKG / "systemd" / "secubox-devicelab@.service"


def test_unite_garde_et_bornes():
    t = UNITE.read_text()
    assert "AssertPathExists=/run/secubox-devicelab/puits-pret" in t
    assert "Requisite=secubox-devicelab-puits.service" in t and "BindsTo=secubox-devicelab-puits.service" in t
    assert "ExecStartPre=+/usr/sbin/secubox-devicelab-verifie /data/lxc/devicelab-clones/%i/config --copie " \
           "/run/secubox-devicelab-verifie/%i.conf" in t
    assert "ExecStart=/usr/bin/lxc-start -F -P /data/lxc/devicelab-clones -n %i -f /run/secubox-devicelab-verifie/%i.conf" in t
    assert "-e " not in re.sub(r"^#.*$", "", t, flags=re.M)  # jamais lxc-copy -e ni lxc-execute
    assert "sas-banc" not in re.sub(r"^#.*$", "", t, flags=re.M) and "br-banc" not in t


def test_unite_duree_alignee_sur_le_plafond_des_modeles():
    m = re.search(r"^RuntimeMaxSec=([0-9]+)$", UNITE.read_text(), re.M)
    assert m and int(m.group(1)) == modeles.DUREE_PLAFOND == 300


def test_unite_nom_aligne_sur_la_garde_de_prep():
    assert UNITE.name == "secubox-devicelab@.service"
    assert "secubox-devicelab@*.service" in (PKG / "sbin/secubox-devicelab-prep").read_text()


def test_detruire_outil(tmp_path):
    bib = tmp_path / "usr/lib/secubox"
    bib.mkdir(parents=True)
    d = tmp_path / "clones"
    (d / NOM / "overlay/delta").mkdir(parents=True)
    (d / NOM / "overlay/delta/f").write_text("x")
    (d / "devlab-20261210000001-cafecafe").mkdir()
    outil = PKG / "sbin/secubox-devicelab-detruire"
    txt = outil.read_text()
    assert txt.startswith("#!/usr/bin/python3 -I\n")
    # Exécuté avec le chemin de la bibliothèque du banc du dépôt et un répertoire de clones de test.
    r = subprocess.run([sys.executable, "-I", str(outil)], capture_output=True, text=True,
                       env={"SBX_DEVICELAB_ESSAI": f"{d}:{PKG.parent / 'secubox-sas-banc'}:{PKG}"})
    assert r.returncode == 2  # sans argument : usage
    r = subprocess.run([sys.executable, "-I", str(outil), NOM], capture_output=True, text=True,
                       env={"SBX_DEVICELAB_ESSAI": f"{d}:{PKG.parent / 'secubox-sas-banc'}:{PKG}"})
    assert r.returncode == 0, r.stderr
    assert not (d / NOM).exists() and (d / "devlab-20261210000001-cafecafe").exists()


@pytest.mark.parametrize("nom", ["banc-20261210000000-deadbeef", "devlab-../x", NOM + "\n", "x"])
def test_detruire_outil_refuse_nom(tmp_path, nom):
    outil = PKG / "sbin/secubox-devicelab-detruire"
    r = subprocess.run([sys.executable, "-I", str(outil), nom], capture_output=True, text=True,
                       env={"SBX_DEVICELAB_ESSAI": f"{tmp_path}:{PKG.parent / 'secubox-sas-banc'}:{PKG}"})
    assert r.returncode == 1 and "refus" in r.stderr


def test_redemarrage_et_destruction_serialises(faux_ctl, chemins, monkeypatch):
    import threading
    monkeypatch.setenv("FAUX_SUDO_LENT", "redemarrer")
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    c.demarrer(attente=2)
    a = threading.Thread(target=c.redemarrer, kwargs={"attente": 2})
    a.start()
    import time
    time.sleep(0.1)  # le redémarrage (lent) est en vol
    assert c.detruire() is True
    a.join()
    j = [(x["cmd"], x["args"][2]) for x in faux_ctl.appels() if x["args"][2:3] and x["args"][2] != "etat"]
    i = j.index(("sudo", "redemarrer"))
    assert j[i + 1] == ("fin", "redemarrer") and j[i + 2] == ("sudo", "detruire")  # jamais entrelacés


def test_apres_destruction_ou_echeance_plus_aucun_demarrage(faux_ctl, chemins, monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(clone.time, "monotonic", lambda: t[0])
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    c.demarrer(attente=2)
    t[0] = 1300.0
    for f in (c.demarrer, c.redemarrer):
        with pytest.raises(clone.ErreurDevicelab) as e:
            f(attente=2)
        assert e.value.raison == "duree_max"
    assert c.detruire() is True
    n = len(faux_ctl.verbes)
    for f in (c.demarrer, c.redemarrer):
        with pytest.raises(clone.ErreurDevicelab) as e:
            f(attente=2)
        assert e.value.raison == "clone_detruit"
    assert c.detruire() is True and len(faux_ctl.verbes) == n  # confirmée : plus aucun verbe


def test_echec_de_destruction_jamais_mis_en_cache(faux_ctl, chemins, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC_UNE", "detruire")
    c = clone.Clone(chemins, NOM)
    c.creer("camera-arm-openipc")
    assert c.detruire() is False and c.detruire() is True
