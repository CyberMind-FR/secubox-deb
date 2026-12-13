# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 — survie réelle du clone pensionnaire : sursis, armer clone_absent, retirer, réglage persistant, un seul clone
vivant (vie qui tient le verrou et écrit <run>/passage)."""
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))

from sas_banc import passage as ps  # noqa: E402
from sas_banc import permanence as pm  # noqa: E402
from sas_banc import sursis as su  # noqa: E402
from sas_banc import vie  # noqa: E402
from sas_banc import vivarium as vv  # noqa: E402
from sas_banc import zipae  # noqa: E402
from sas_banc.clone import Chemins  # noqa: E402

ID1 = "20261213100000-0000aaaa"
ID2 = "20261213110000-0000bbbb"
pytestmark = pytest.mark.sursis_reel


def _run(tmp_path):
    r = tmp_path / "run/secubox-sas-banc"
    r.mkdir(parents=True, exist_ok=True)
    return r


# ------------------------------------------------------------------ sursis
def test_poser_remplace_l_ancien_sursis_et_le_detruit(tmp_path):
    run = _run(tmp_path)
    detruits = []
    su.poser(run, ID1, lambda n: detruits.append(n) or True, maintenant=1000)
    su.poser(run, ID2, lambda n: detruits.append(n) or True, maintenant=1100)
    assert detruits == ["banc-" + ID1]
    assert [e["passage"] for e in su.entrees(run)] == [ID2]
    assert su.valide(run, ID2, 1100 + su.SURSIS_S - 1) and not su.valide(run, ID2, 1100 + su.SURSIS_S + 1)


def test_poser_epargne_le_pensionnaire(tmp_path):
    run = _run(tmp_path)
    su.poser(run, ID1, lambda n: True, maintenant=1000)
    (run / "pensionnaire.json").write_text(json.dumps({"passage": ID1}))
    detruits = []
    su.poser(run, ID2, lambda n: detruits.append(n) or True, maintenant=1100)
    assert detruits == []
    assert su.garder(run, 1100) == {"banc-" + ID1, "banc-" + ID2}


def test_expirer_detruit_l_echu_jamais_le_pensionnaire(tmp_path):
    run = _run(tmp_path)
    su.poser(run, ID1, lambda n: True, maintenant=0)
    assert su.expirer(run, lambda n: True, maintenant=10) == []  # pas échu
    detruits = []
    assert su.expirer(run, lambda n: detruits.append(n) or True, maintenant=su.SURSIS_S + 1) == [ID1]
    assert detruits == ["banc-" + ID1] and su.entrees(run) == []
    su.poser(run, ID2, lambda n: True, maintenant=0)
    (run / "pensionnaire.json").write_text(json.dumps({"passage": ID2}))
    assert su.expirer(run, lambda n: pytest.fail("pensionnaire détruit"), maintenant=su.SURSIS_S + 1) == []
    assert su.entrees(run) == []  # sursis levé : la vie a pris le relais


def test_expirer_garde_l_entree_si_la_destruction_echoue(tmp_path):
    run = _run(tmp_path)
    su.poser(run, ID1, lambda n: True, maintenant=0)
    assert su.expirer(run, lambda n: False, maintenant=su.SURSIS_S + 1) == []
    assert [e["passage"] for e in su.entrees(run)] == [ID1]


def test_entree_falsifiee_ignoree(tmp_path):
    run = _run(tmp_path)
    (run / "sursis").mkdir()
    (run / "sursis" / f"{ID1}.json").write_text(json.dumps({"passage": ID2, "jusqu": 9e12}))
    os.symlink(run / "sursis" / f"{ID1}.json", run / "sursis" / f"{ID2}.json")
    assert su.entrees(run) == [] and not su.valide(run, ID1) and not su.valide(run, ID2)


def test_nettoyer_epargne_le_sursis_et_detruit_les_orphelins(tmp_path, monkeypatch):
    c = Chemins(tmp_path)
    c.run.mkdir(parents=True)
    for i in (ID1, ID2):
        (c.clones / f"banc-{i}").mkdir(parents=True)
    su.poser(c.run, ID2, lambda n: True)
    detruits = []
    monkeypatch.setattr(ps, "ctl", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(ps.Clone, "arreter", lambda self: None)
    monkeypatch.setattr(ps.Clone, "detruire", lambda self: detruits.append(self.nom) or True)
    assert ps.nettoyer(c) == ["banc-" + ID1] and detruits == ["banc-" + ID1]


# ------------------------------------------------------------------ armer / retirer
def _marqueur(tmp_path):
    (tmp_path / "etc/secubox/devicelab").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/secubox/devicelab/banc").write_text("1\n")


def _pm(tmp_path):
    _marqueur(tmp_path)
    c = pm.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    return c


def test_armer_refuse_clone_absent_sans_sursis(tmp_path):
    c = _pm(tmp_path)
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    assert pm.armer(c, ID1) == {"ok": False, "raison": "clone_absent"}
    assert pm.lire_pensionnaire(c) is None


def test_armer_refuse_clone_absent_si_detruit(tmp_path):
    c = _pm(tmp_path)
    su.poser(c.run, ID1, lambda n: True)
    assert pm.armer(c, ID1)["raison"] == "clone_absent"


def test_armer_accepte_le_clone_en_sursis(tmp_path):
    c = _pm(tmp_path)
    su.poser(c.run, ID1, lambda n: True)
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    assert pm.armer(c, ID1)["ok"] and pm.lire_pensionnaire(c)["passage"] == ID1


def test_retirer_rend_le_clone_a_la_destruction(tmp_path):
    c = _pm(tmp_path)
    su.poser(c.run, ID1, lambda n: True)
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    assert pm.armer(c, ID1)["ok"]
    su.lever(c.run, ID1)  # la vie a levé le sursis
    (c.run / "pensionnaire-c2.json").write_text(json.dumps({"passage": ID1, "v5": True}))
    assert pm.retirer(c, ID1)["ok"]
    assert not (c.run / "pensionnaire-c2.json").exists()
    detruits = []
    assert su.expirer(c.run, lambda n: detruits.append(n) or True) == [ID1] and detruits == ["banc-" + ID1]


# ------------------------------------------------------------------ réglage persistant
def _banc(tmp_path):
    _marqueur(tmp_path)
    c = vv.Chemins(tmp_path)
    c.run.mkdir(parents=True, exist_ok=True)
    (c.run / "pensionnaire.json").write_text(json.dumps({"passage": ID1}))
    return c


def test_geste_du_pensionnaire_en_attente_n_arme_pas_le_passage_courant(tmp_path):
    c = _banc(tmp_path)
    (c.run / "passage").write_text(ID2 + "\n")  # un passage de la file tourne encore
    (c.run / "c2.json").write_text(json.dumps({"reponse": "rien"}))
    assert vv.appliquer(c, "v5-armer", ID1)["ok"]
    assert vv.appliquer(c, "collecte-armer", ID1)["ok"]
    assert json.loads((c.run / "c2.json").read_text()) == {"reponse": "rien"}
    reg = vie.lire_reglage(c.run, ID1)
    assert reg["v5"] is True and reg["relais"]["mode"] == "transparent"


def test_geste_du_pensionnaire_vivant_ecrit_aussi_c2(tmp_path):
    c = _banc(tmp_path)
    (c.run / "passage").write_text(ID1 + "\n")
    (c.run / "c2.json").write_text(json.dumps({"reponse": "echo"}))
    assert vv.appliquer(c, "v5-armer", ID1)["ok"]
    assert json.loads((c.run / "c2.json").read_text())["v5"] is True
    assert vie.lire_reglage(c.run, ID1) == {"v5": True}
    assert vv.appliquer(c, "v5-desarmer", ID1)["ok"]
    assert vie.lire_reglage(c.run, ID1) == {}


def test_reglage_d_un_autre_passage_ignore(tmp_path):
    run = _run(tmp_path)
    (run / "pensionnaire-c2.json").write_text(json.dumps({"passage": ID2, "v5": True}))
    assert vie.lire_reglage(run, ID1) == {}


def test_c2_pensionnaire_retire_le_relais_du_toml_et_reapplique_le_sien(tmp_path):
    run = _run(tmp_path)
    base = {"reponse": "echo", "relais": {"actif": True, "mode": "fixe", "destination": "<ip>:5555"}}
    assert vie.c2_pensionnaire(run, ID1, base) == {"reponse": "echo"}
    (run / "pensionnaire-c2.json").write_text(json.dumps(
        {"passage": ID1, "v5": True, "relais": {"actif": True, "mode": "transparent"}, "autre": 1}))
    assert vie.c2_pensionnaire(run, ID1, base) == {"reponse": "echo", "v5": True,
                                                  "relais": {"actif": True, "mode": "transparent"}}


# ------------------------------------------------------------------ vie : un seul clone vivant, journal sous SON passage
class _FauxCtl:
    def __init__(self, c, mort_apres=3, allume=False):
        self.c, self.appels, self.n, self.mort_apres, self.verrou_tenu = c, [], 0, mort_apres, None
        self.demarre = allume  # 0.35.0 : clone resté allumé en sursis = déjà RUNNING avant la vie

    def __call__(self, verbe, *args, delai=60):
        self.appels.append((verbe, *args))
        if verbe == "demarrer-pensionnaire":
            self.demarre = True
            fd = os.open(self.c.verrou, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.verrou_tenu = False
            except BlockingIOError:
                self.verrou_tenu = True
            finally:
                os.close(fd)
            assert self.c.passage_courant.read_text().strip() == ID1
        out = ""
        if verbe == "etat" and not self.demarre:
            out = "STOPPED\n"
        elif verbe == "etat":
            self.n += 1
            out = "RUNNING\n" if self.n <= self.mort_apres else "STOPPED\n"
        return subprocess.CompletedProcess(args, 0, out, "")


def _vie(tmp_path, monkeypatch, mort_apres=3, allume=False):
    _marqueur(tmp_path)
    c = Chemins(tmp_path)
    c.run.mkdir(parents=True)
    (c.run / "pensionnaire.json").write_text(json.dumps({"passage": ID1}))
    (c.run / "pensionnaire-c2.json").write_text(json.dumps({"passage": ID1, "v5": True}))
    su.poser(c.run, ID1, lambda n: True)
    d = c.passages / ID1 / "echantillon"
    d.mkdir(parents=True)
    sha = "a" * 64
    (d / f"{sha}.zip").write_bytes(zipae.ecrire([(sha, b"\x7fELF-faux")]))
    (c.passages / ID1 / "rapport.json").write_text(json.dumps({"arch": "arm", "sha256": sha, "compte": "invite"}))
    f = _FauxCtl(c, mort_apres, allume)
    monkeypatch.setattr(vie, "ctl", f)
    monkeypatch.setattr(vie, "lire_c2", lambda: {"reponse": "echo", "relais": {"actif": True, "mode": "fixe"}})
    copies, execs = [], []
    import sas_banc.passage as P
    monkeypatch.setattr(P, "_copier", lambda clone, o: copies.append(o))
    monkeypatch.setattr(vie.Clone, "executer", lambda self, arch, compte, **k: execs.append((arch, compte)))
    monkeypatch.setattr(vie.Clone, "detruire", lambda self: f.appels.append(("detruire", self.nom)) or True)
    return c, f, copies, execs


def test_vie_tient_le_verrou_ecrit_son_passage_et_detruit_a_la_mort(tmp_path, monkeypatch):
    c, f, copies, execs = _vie(tmp_path, monkeypatch)
    vus = {}

    def dormir(_):
        vus.setdefault("c2", json.loads((c.run / "c2.json").read_text()))
    assert vie.vivre(c, dormir=dormir, racine=tmp_path, essai=True) == "clone_mort"
    assert f.verrou_tenu is True  # aucun passage ne peut démarrer un second clone
    assert vus["c2"] == {"reponse": "echo", "v5": True}  # relais du TOML retiré, réglage du pensionnaire réappliqué
    assert copies == [b"\x7fELF-faux"] and execs == [("arm", "invite")]
    assert ("arreter-pensionnaire", "banc-" + ID1) in f.appels and ("detruire", "banc-" + ID1) in f.appels
    assert not c.passage_courant.exists() and not (c.run / "c2.json").exists()
    assert not (c.run / "pensionnaire.json").exists() and su.entrees(c.run) == []
    assert ("audit", "banc_passage", ID1, "pensionnaire_fin_clone_mort") in f.appels


def test_vie_s_arrete_au_retrait(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch, mort_apres=10**6)

    def dormir(_):
        (c.run / "pensionnaire.json").unlink(missing_ok=True)
    assert vie.vivre(c, dormir=dormir, racine=tmp_path, essai=True) == "retire"
    assert ("detruire", "banc-" + ID1) in f.appels and not c.passage_courant.exists()


def test_vie_clone_absent_sans_demarrage(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch)
    monkeypatch.setattr(vie, "clone_present", lambda nom: False)
    assert vie.vivre(c, racine=tmp_path, essai=True) == "clone_absent"
    assert not any(a[0] == "demarrer-pensionnaire" for a in f.appels)
    assert not (c.run / "pensionnaire.json").exists()


def test_expirer_ne_touche_rien_pendant_un_passage(tmp_path, monkeypatch):
    c = Chemins(tmp_path)
    c.run.mkdir(parents=True)
    su.poser(c.run, ID1, lambda n: True, maintenant=0)
    fd = os.open(c.verrou, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert vie.expirer(c) is None
    finally:
        os.close(fd)
    monkeypatch.setattr(vie, "ctl", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(vie.Clone, "detruire", lambda self: True)
    assert vie.expirer(c) == [ID1]


# ------------------------------------------------------------------ ctl, unités, paquet
CTL = PKG / "sbin/secubox-sas-bancctl"


def test_ctl_un_seul_clone_vivant():
    s = CTL.read_text()
    assert "pensionnaire vivant : refus" in s and "clone de passage actif : refus" in s
    assert 'systemctl stop "secubox-sas-banc-pensionnaire@$1.service"' in s


def test_unite_pensionnaire_bornee():
    u = (PKG / "systemd/secubox-sas-banc-pensionnaire@.service").read_text()
    for x in ("RuntimeMaxSec=21600", "MemoryMax=", "CPUQuota=", "TasksMax=", "Delegate=yes", "BindsTo=secubox-sas-banc-puits"):
        assert x in u
    assert "User=secubox-sas-banc" in (PKG / "systemd/secubox-sas-banc-vie.service").read_text()


def test_paquet_installe_la_vie_et_le_sudoers():
    r = (PKG / "debian/rules").read_text()
    for x in ("secubox-sas-banc-pensionnaire@.service", "secubox-sas-banc-vie.service",
              "secubox-sas-banc-sursis.timer", "sbin/sbx-banc-vie"):
        assert x in r
    assert "demarrer-pensionnaire banc-*" in (PKG / "debian/secubox-sas-banc.sudoers").read_text()
    assert "secubox-sas-banc-sursis.timer" in (PKG / "debian/postinst").read_text()


# ------------------------------------------------------------------ relecture sécurité 263c61e9b
def test_marqueur_lien_ou_absent_refuse(tmp_path):
    from sas_banc.marqueur import marqueur_ok

    assert not marqueur_ok(tmp_path, True)
    (tmp_path / "ailleurs").write_text("1\n")
    (tmp_path / "etc/secubox/devicelab").mkdir(parents=True)
    os.symlink(tmp_path / "ailleurs", tmp_path / "etc/secubox/devicelab/banc")
    assert not marqueur_ok(tmp_path, True)
    os.unlink(tmp_path / "etc/secubox/devicelab/banc")
    (tmp_path / "etc/secubox/devicelab/banc").mkdir()
    assert not marqueur_ok(tmp_path, True)
    os.rmdir(tmp_path / "etc/secubox/devicelab/banc")
    _marqueur(tmp_path)
    assert marqueur_ok(tmp_path, True) and not marqueur_ok(tmp_path, False)  # hors essai : root exigé


def test_armer_refuse_hors_banc(tmp_path):
    c = pm.Chemins(tmp_path)
    c.run.mkdir(parents=True)
    su.poser(c.run, ID1, lambda n: True)
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    assert pm.armer(c, ID1)["raison"] == "hors_banc"


def test_v5_et_collecte_refuses_pour_un_autre_passage_quand_le_pensionnaire_vit(tmp_path):
    c = _banc(tmp_path)
    (c.run / "passage").write_text(ID1 + "\n")
    for g in ("v5-armer", "collecte-armer"):
        assert vv.appliquer(c, g, ID2) == {"ok": False, "raison": "pensionnaire_vivant"}
    assert not (c.run / "c2.json").exists()


def test_vie_hors_banc_purge_v5_et_relais(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch)
    (c.run / "pensionnaire-c2.json").write_text(json.dumps(
        {"passage": ID1, "v5": True, "v4": True, "relais": {"actif": True, "mode": "transparent"}}))
    os.unlink(tmp_path / "etc/secubox/devicelab/banc")
    assert vie.vivre(c, racine=tmp_path, essai=True) == "hors_banc"
    assert vie.lire_reglage(c.run, ID1) == {"v4": True}
    assert not any(a[0] == "demarrer-pensionnaire" for a in f.appels)


def test_terminer_rend_le_clone_au_sursis_avant_detruire(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch)
    vus = {}

    def detruire(self):
        vus["pens"] = (c.run / "pensionnaire.json").exists()
        vus["sursis"] = [e["passage"] for e in su.entrees(c.run)]
        return False  # destruction ratée : le sursis échu reste pour la passe suivante
    monkeypatch.setattr(vie.Clone, "detruire", detruire)
    assert vie.vivre(c, dormir=lambda _: None, racine=tmp_path, essai=True) == "clone_mort"
    assert vus == {"pens": False, "sursis": [ID1]}
    assert [e["passage"] for e in su.entrees(c.run)] == [ID1]


def _ctl(racine, *args):
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(racine))
    return subprocess.run([str(CTL), *args], capture_output=True, text=True, env=env)


def test_ctl_demarrer_pensionnaire_exige_marqueur_et_nom(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    run = _run(tmp_path)
    r = _ctl(tmp_path, "demarrer-pensionnaire", f"banc-{ID1}")
    assert r.returncode == 1 and "hors banc" in r.stderr
    _marqueur(tmp_path)
    (run / "pensionnaire.json").write_text(json.dumps({"passage": ID2}))
    r = _ctl(tmp_path, "demarrer-pensionnaire", f"banc-{ID1}")
    assert r.returncode == 1 and "pas le pensionnaire" in r.stderr
    audit = (tmp_path / "var/log/secubox/audit.log").read_text()
    assert "pensionnaire_hors_banc" in audit and "pensionnaire_non_enregistre" in audit


def test_unites_et_prerm_relecture():
    assert "TimeoutStopSec=200" in (PKG / "systemd/secubox-sas-banc-vie.service").read_text()
    s = CTL.read_text()
    assert "verrou_clone" in s and "flock -w 60 9" in s
    assert '[ "$1" = remove ]' in (PKG / "debian/prerm").read_text()
