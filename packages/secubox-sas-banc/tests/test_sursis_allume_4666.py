# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666, sas-banc 0.35.0 — sursis ALLUMÉ : le clone d'un passage à C2 vivant n'est plus arrêté, la vie le reprend
tel quel ; un seul clone vivant (passage et file refusés pendant le sursis) ; fin de vie sans kill du Popen sudo."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sas_banc import file as fi  # noqa: E402
from sas_banc import passage as ps  # noqa: E402
from sas_banc import sursis as su  # noqa: E402
from sas_banc import vie  # noqa: E402
from sas_banc.clone import Chemins, ErreurBanc  # noqa: E402
from test_pensionnaire_vivant_4666 import ID1, ID2, _ctl, _vie  # noqa: E402

pytestmark = pytest.mark.sursis_reel
CTL = PKG / "sbin/secubox-sas-bancctl"


def _c(tmp_path):
    c = Chemins(tmp_path)
    c.run.mkdir(parents=True)
    return c


# ------------------------------------------------------------------ sursis.py
def test_sursis_dix_minutes_et_allume(tmp_path):
    c = _c(tmp_path)
    assert su.SURSIS_S == 600
    e = su.poser(c.run, ID1, lambda n: True, maintenant=1000, allume=True)
    assert e == {"passage": ID1, "jusqu": 1600, "allume": True}
    assert su.allume(c.run, maintenant=1599) == ID1
    assert su.allume(c.run, maintenant=1600) is None
    su.poser(c.run, ID2, lambda n: True, maintenant=1000)  # éteint (repli) : ne bloque rien
    assert su.allume(c.run, maintenant=1001) is None


def test_liberer_courant_seulement_pour_ce_passage(tmp_path):
    c = _c(tmp_path)
    c.passage_courant.write_text(ID2 + "\n")
    (c.run / "c2.json").write_text("{}")
    assert su.liberer_courant(c.passage_courant, c.run, ID1) is False
    assert c.passage_courant.exists() and (c.run / "c2.json").exists()
    assert su.liberer_courant(c.passage_courant, c.run, ID2) is True
    assert not c.passage_courant.exists() and not (c.run / "c2.json").exists()


# ------------------------------------------------------------------ passage.py
def _ctl_faux(appels, rc=0):
    def f(*a, **k):
        appels.append(a)
        return subprocess.CompletedProcess(a, rc, "", "")
    return f


def test_passer_refuse_pendant_un_sursis_allume_sans_toucher_au_courant(tmp_path, monkeypatch):
    c = _c(tmp_path)
    su.poser(c.run, ID1, lambda n: True, allume=True)
    c.passage_courant.write_text(ID1 + "\n")
    (c.run / "c2.json").write_text("{}")
    appels = []
    monkeypatch.setattr(ps, "ctl", _ctl_faux(appels))
    monkeypatch.setattr(ps, "_lire_echantillon", lambda p: b"\x7fELF")
    monkeypatch.setattr(ps, "detecter_arch", lambda b: "arm")
    with pytest.raises(ErreurBanc) as e:
        ps.passer(tmp_path / "x", chemins=c, compte="invite")
    assert e.value.raison == "sursis_allume"
    assert c.passage_courant.read_text().strip() == ID1 and (c.run / "c2.json").exists()
    assert not any(a and a[0] in ("demarrer", "detruire") for a in appels)


def test_expirer_sursis_allume_detruit_libere_et_audite(tmp_path, monkeypatch):
    c = _c(tmp_path)
    su.poser(c.run, ID1, lambda n: True, maintenant=0, allume=True)
    c.passage_courant.write_text(ID1 + "\n")
    (c.run / "c2.json").write_text("{}")
    appels, detruits = [], []
    monkeypatch.setattr(ps, "ctl", _ctl_faux(appels))
    monkeypatch.setattr(ps.Clone, "detruire", lambda self: detruits.append(self.nom) or True)
    assert ps.expirer_sursis(c) == [ID1]
    assert detruits == ["banc-" + ID1] and su.entrees(c.run) == []
    assert not c.passage_courant.exists() and not (c.run / "c2.json").exists()
    assert ("audit", "banc_passage", ID1, "sursis_echu") in appels


def test_vie_expirer_libere_aussi_le_courant(tmp_path, monkeypatch):
    c = _c(tmp_path)
    su.poser(c.run, ID1, lambda n: True, maintenant=0, allume=True)
    c.passage_courant.write_text(ID1 + "\n")
    appels = []
    monkeypatch.setattr(vie, "ctl", _ctl_faux(appels))
    monkeypatch.setattr(vie.Clone, "detruire", lambda self: True)
    assert vie.expirer(c) == [ID1]
    assert not c.passage_courant.exists()
    assert ("audit", "banc_passage", ID1, "sursis_echu") in appels


def test_garder_allume_prolonge_puis_relance(tmp_path, monkeypatch):
    c = _c(tmp_path)
    appels, execs, copies = [], [], []
    monkeypatch.setattr(ps, "ctl", _ctl_faux(appels))
    monkeypatch.setattr(ps, "_copier", lambda cl, o: copies.append(o))
    monkeypatch.setattr(ps.Clone, "executer", lambda self, a, cpt, **k: execs.append((a, cpt)))
    r: dict = {}
    assert ps._garder_allume(c, ps.Clone(c, "banc-" + ID1), ID1, b"ELF", "arm", "invite", r) is True
    assert ("prolonger", "banc-" + ID1, "sursis") in appels and copies == [b"ELF"] and execs == [("arm", "invite")]
    assert r["relance_sursis"] is True


def test_garder_allume_refus_de_prolongation_rend_le_repli(tmp_path, monkeypatch):
    c = _c(tmp_path)
    execs = []
    monkeypatch.setattr(ps, "ctl", _ctl_faux([], rc=1))
    monkeypatch.setattr(ps.Clone, "executer", lambda self, *a, **k: execs.append(a))
    r: dict = {}
    assert ps._garder_allume(c, ps.Clone(c, "banc-" + ID1), ID1, b"ELF", "arm", "invite", r) is False
    assert execs == [] and r["sursis_allume_refus"] == "prolongation"


def test_c2_vivant_en_cours_sans_capture(tmp_path):
    assert ps._c2_vivant_en_cours(tmp_path) is False


def test_fin_de_passage_ne_stoppe_pas_le_clone_allume():
    s = (PKG / "sas_banc/passage.py").read_text()
    assert "if not allume:  # clone allumé" in s and "raise _Allume" in s
    assert "allume=allume)" in s  # sursis posé avec l'état allumé


# ------------------------------------------------------------------ file.py
def test_tour_attend_pendant_le_sursis_sans_perdre_la_demande(tmp_path):
    c = _c(tmp_path)
    su.poser(c.run, ID1, lambda n: True, allume=True)
    (c.run / "demande-file").write_text(json.dumps({"rejouer": ID2}))

    def passer(*a, **k):
        raise AssertionError("aucun passage pendant le sursis")
    assert fi.tour(c, None, "gk6", passer=passer) == {"etat": "sursis"}
    assert json.loads((c.run / "demande-file").read_text()) == {"rejouer": ID2}


# ------------------------------------------------------------------ vie.py
def test_vie_adopte_le_clone_allume_sans_redemarrer_ni_relancer(tmp_path, monkeypatch):
    c, f, copies, execs = _vie(tmp_path, monkeypatch, allume=True)
    assert vie.vivre(c, dormir=lambda _: None, racine=tmp_path, essai=True) == "clone_mort"
    assert not any(a[0] == "demarrer-pensionnaire" for a in f.appels)
    assert copies == [] and execs == []
    assert ("prolonger", "banc-" + ID1, "vie") in f.appels
    assert ("audit", "banc_passage", ID1, "pensionnaire_adopte") in f.appels
    assert ("arreter", "banc-" + ID1) in f.appels and ("detruire", "banc-" + ID1) in f.appels
    assert not c.passage_courant.exists()


def test_vie_prolongation_refusee_tracee(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch, allume=True)
    orig = f.__call__

    def ctl(verbe, *a, delai=60):
        r = orig(verbe, *a, delai=delai)
        return subprocess.CompletedProcess(a, 1, "", "") if verbe == "prolonger" else r
    monkeypatch.setattr(vie, "ctl", ctl)
    vie.vivre(c, dormir=lambda _: None, racine=tmp_path, essai=True)
    assert ("audit", "banc_passage", ID1, "pensionnaire_prolongation_refus") in f.appels


class _ProcRoot:
    """Popen de sudo (root) : kill() refusé comme sur gk6 le 13/12 à 09:30."""
    def __init__(self):
        self.kills = 0

    def poll(self):
        return None

    def kill(self):
        self.kills += 1
        raise PermissionError(1, "Operation not permitted")

    def wait(self, timeout=None):
        return 0


def test_fin_de_vie_sans_kill_du_popen_sudo_detruit_le_clone(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch, mort_apres=10**6)
    p = _ProcRoot()
    monkeypatch.setattr(vie, "_relancer", lambda *a: p)

    def dormir(_):
        (c.run / "pensionnaire.json").unlink(missing_ok=True)
    assert vie.vivre(c, dormir=dormir, racine=tmp_path, essai=True) == "retire"
    assert p.kills == 0
    assert ("detruire", "banc-" + ID1) in f.appels and not c.passage_courant.exists()


def test_fin_de_vie_wait_en_echec_audite_apres_terminer(tmp_path, monkeypatch):
    c, f, _, _ = _vie(tmp_path, monkeypatch)

    class P(_ProcRoot):
        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("sudo", timeout)
    monkeypatch.setattr(vie, "_relancer", lambda *a: P())
    assert vie.vivre(c, dormir=lambda _: None, racine=tmp_path, essai=True) == "clone_mort"
    i_det = f.appels.index(("detruire", "banc-" + ID1))
    i_aud = f.appels.index(("audit", "banc_passage", ID1, "pensionnaire_processus_timeoutexpired"))
    assert i_det < i_aud


# ------------------------------------------------------------------ ctl, sudoers, unité
def test_ctl_prolonger_et_un_seul_clone():
    s = CTL.read_text()
    assert "clone en sursis allumé actif : refus" in s
    assert "set-property" not in s.split("jamais utilisé")[1]  # 0.35.1 : refusé par le systemd de trixie
    assert 'systemd-run --quiet --unit="sbx-banc-borne-$1" --on-active="$2"' in s
    assert "sursis) s=1200 ;; vie) s=22800 ;;" in s
    sud = (PKG / "debian/secubox-sas-banc.sudoers").read_text()
    assert "secubox-sas-bancctl prolonger banc-* sursis" in sud and "secubox-sas-bancctl prolonger banc-* vie" in sud
    assert "RuntimeMaxSec=22800" in (PKG / "systemd/secubox-sas-banc@.service").read_text()


def test_ctl_prolonger_refus(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    (tmp_path / "run/secubox-sas-banc").mkdir(parents=True)
    assert _ctl(tmp_path, "prolonger", f"banc-{ID1}", "toujours").returncode == 2
    r = _ctl(tmp_path, "prolonger", f"banc-{ID1}", "vie")
    assert r.returncode == 1 and "hors banc" in r.stderr
    assert "pensionnaire_hors_banc" in (tmp_path / "var/log/secubox/audit.log").read_text()


def _systemctl_factice(tmp_path, actifs: str):
    """`systemctl is-active` répond 0 pour les motifs listés (sinon 1) ; tout autre appel est noté et réussit."""
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "systemd-run").write_text("#!/bin/sh\necho \"run $*\" >> \"" + str(tmp_path / "systemctl.log") + "\"\n"
                                   "exit ${BORNE_RC:-0}\n")
    (b / "systemd-run").chmod(0o755)
    s = b / "systemctl"
    s.write_text("#!/bin/sh\necho \"$*\" >> \"" + str(tmp_path / "systemctl.log") + "\"\n"
                 "if [ \"$1\" = is-active ]; then for a in " + actifs + "; do\n"
                 "  [ \"$3\" = \"$a\" ] && exit 0; done; exit 1; fi\nexit 0\n")
    s.chmod(0o755)
    return dict(os.environ, PATH=f"{b}:{os.environ['PATH']}", SECUBOX_SAS_BANC_ESSAI=str(tmp_path))


def test_ctl_demarrer_refuse_un_second_clone_avec_systemctl_factice(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID2}").mkdir(parents=True)
    env = _systemctl_factice(tmp_path, "'secubox-sas-banc@*.service'")
    r = subprocess.run([str(CTL), "demarrer", f"banc-{ID2}"], capture_output=True, text=True, env=env)
    assert r.returncode == 1 and "clone en sursis allumé actif : refus" in r.stderr
    assert "start" not in (tmp_path / "systemctl.log").read_text()
    assert "clone_actif" in (tmp_path / "var/log/secubox/audit.log").read_text()
    env = _systemctl_factice(tmp_path, "aucun")
    r = subprocess.run([str(CTL), "demarrer", f"banc-{ID2}"], capture_output=True, text=True, env=env)
    log = (tmp_path / "systemctl.log").read_text()
    assert r.returncode == 0 and f"start secubox-sas-banc@banc-{ID2}.service" in log
    assert log.index("--on-active=600 ") < log.index(f"start secubox-sas-banc@banc-{ID2}")  # borne AVANT le clone


def test_ctl_prolonger_vie_exige_un_sursis_allume_non_echu(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    run = tmp_path / "run/secubox-sas-banc"
    run.mkdir(parents=True)
    m = tmp_path / "etc/secubox/devicelab"
    m.mkdir(parents=True)
    (m / "banc").write_text("")
    (run / "pensionnaire.json").write_text(json.dumps({"passage": ID1}))
    env = _systemctl_factice(tmp_path, f"secubox-sas-banc@banc-{ID1}.service")

    def prolonger():
        return subprocess.run([str(CTL), "prolonger", f"banc-{ID1}", "vie"], capture_output=True, text=True, env=env)
    r = prolonger()
    assert r.returncode == 1 and "pas de sursis allumé" in r.stderr
    su.poser(run, ID1, lambda n: True, allume=False)
    assert prolonger().returncode == 1
    su.poser(run, ID1, lambda n: True, maintenant=0, allume=True)  # échu
    assert prolonger().returncode == 1
    assert "prolonger_vie_sans_sursis_allume" in (tmp_path / "var/log/secubox/audit.log").read_text()
    log = tmp_path / "systemctl.log"
    assert not log.exists() or "set-property" not in log.read_text()
    su.poser(run, ID1, lambda n: True, allume=True)
    assert prolonger().returncode == 0
    log = (tmp_path / "systemctl.log").read_text()
    assert f"run --quiet --unit=sbx-banc-borne-banc-{ID1} --on-active=22800" in log
    assert log.index(f"stop sbx-banc-borne-banc-{ID1}.timer") < log.index("--on-active=22800")


def test_ctl_demarrer_sans_borne_pas_de_clone(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID2}").mkdir(parents=True)
    env = dict(_systemctl_factice(tmp_path, "aucun"), BORNE_RC="1")
    r = subprocess.run([str(CTL), "demarrer", f"banc-{ID2}"], capture_output=True, text=True, env=env)
    assert r.returncode == 1 and "borne du clone impossible" in r.stderr
    assert "start secubox-sas-banc@" not in (tmp_path / "systemctl.log").read_text()
    assert "borne_echec" in (tmp_path / "var/log/secubox/audit.log").read_text()


def test_ctl_prolonger_echec_arrete_le_clone(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    env = dict(_systemctl_factice(tmp_path, f"secubox-sas-banc@banc-{ID1}.service"), BORNE_RC="1")
    r = subprocess.run([str(CTL), "prolonger", f"banc-{ID1}", "sursis"], capture_output=True, text=True, env=env)
    assert r.returncode == 1
    assert f"stop secubox-sas-banc@banc-{ID1}.service" in (tmp_path / "systemctl.log").read_text()
    assert "prolonger_sursis_echec_clone_arrete" in (tmp_path / "var/log/secubox/audit.log").read_text()


def test_ctl_arreter_et_detruire_retirent_la_borne(tmp_path):
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID1}").mkdir(parents=True)
    env = _systemctl_factice(tmp_path, "aucun")
    subprocess.run([str(CTL), "arreter", f"banc-{ID1}"], capture_output=True, text=True, env=env)
    assert f"stop sbx-banc-borne-banc-{ID1}.timer" in (tmp_path / "systemctl.log").read_text()
    s = CTL.read_text()
    i = s.index("  detruire)")
    assert 'borne_retirer "$1"' in s[i:i + 600]
