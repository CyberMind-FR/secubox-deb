# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4139 : tendances quotidiennes gardées 2 ans, journal sobre."""
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from api import siem_collecte as C
from api import siem_tendances as T

RACINE = Path(__file__).resolve().parents[1]
JOUR = 86400
T0 = time.mktime((2026, 11, 30, 12, 0, 0, 0, 0, -1))


def test_un_jour_cumule_ses_passages_et_sa_charge():
    t = {}
    T.cumuler(t, T0, {"journal": 100, "erreurs": 2, "ssh": 1, "inconnu": 9}, {"haproxy": 60, "sudo": 40}, 10.0, 70.0)
    T.cumuler(t, T0 + 300, {"journal": 50, "ssh": 0}, {"haproxy": 5}, 20.0, 80.0)
    j = t["jours"]["2026-11-30"]
    assert j["journal"] == 150 and j["erreurs"] == 2 and j["ssh"] == 1 and "inconnu" not in j
    assert j["sources"] == {"haproxy": 65, "sudo": 40}
    r = T.resume(t, T0 + 600)["jours"][0]
    assert r["charge_moy"] == 15.0 and r["charge_max"] == 20.0 and r["mem_moy"] == 75.0 and r["mem_max"] == 80.0


def test_deux_ans_au_plus_et_jours_clos_resumes_a_leurs_sources_principales():
    t = {}
    T.cumuler(t, T0 - 800 * JOUR, {"journal": 1})
    T.cumuler(t, T0 - JOUR, {"journal": 1}, {f"s{i}": i + 1 for i in range(20)})
    T.cumuler(t, T0, {"journal": 1}, {f"s{i}": 1 for i in range(20)})
    T.elaguer(t, T0)
    assert len(t["jours"]) == 2, "le jour de plus de 730 jours est retiré"
    hier = t["jours"]["2026-11-29"]["sources"]
    assert len(hier) == T.TOP_SOURCES + 1 and hier["autres"] == sum(range(1, 9)), "le reste tient dans « autres »"
    assert len(t["jours"]["2026-11-30"]["sources"]) == 20, "le jour en cours garde tout jusqu'à sa clôture"


def test_resume_30_jours_et_cumul_mensuel():
    t = {}
    for i in range(45):
        T.cumuler(t, T0 - i * JOUR, {"journal": 10, "dns": 100}, None, 2.0, 50.0)
    r = T.resume(t, T0)
    assert len(r["jours"]) == 30 and r["jours"][-1]["periode"] == "2026-11-30"
    assert [m["periode"] for m in r["mois"]] == ["2026-10", "2026-11"]
    nov = r["mois"][-1]
    assert nov["jours"] == 30 and nov["journal"] == 300 and nov["charge_moy"] == 2.0
    assert r["depuis"] == "2026-10-17"


def test_un_resume_ne_garde_ni_adresse_ni_message():
    t = {}
    T.cumuler(t, T0, {"ssh": 1}, {"sshd": 3})
    assert set(t["jours"]["2026-11-30"]) == set(T.COMPTEURS) | {"sources", "passages", "charge_somme", "charge_max",
                                                                "mem_somme", "mem_max"}


def test_le_collecteur_compte_tout_le_journal_par_source_et_gravite(monkeypatch):
    lignes = [{"__CURSOR": "c1", "__REALTIME_TIMESTAMP": "1000000", "SYSLOG_IDENTIFIER": "systemd", "PRIORITY": "6",
               "MESSAGE": "Started x"},
              {"__CURSOR": "c2", "__REALTIME_TIMESTAMP": "2000000", "SYSLOG_IDENTIFIER": "kernel", "PRIORITY": "3",
               "MESSAGE": "oops"},
              {"__CURSOR": "c3", "__REALTIME_TIMESTAMP": "3000000", "SYSLOG_IDENTIFIER": "sshd-session", "PRIORITY": "4",
               "MESSAGE": "Accepted publickey for root from 192.168.1.10 port 5 ssh2"}]
    appels = []

    class R:
        stdout = "\n".join(json.dumps(x) for x in lignes)

    def run(cmd, **k):
        appels.append(cmd)
        return R()
    monkeypatch.setattr(C.subprocess, "run", run)
    stats = {}
    ssh, _sudo, curseur, _s, _h = C.journal("c0", stats)
    assert len(ssh) == 1 and curseur == "c3"
    assert stats == {"journal": 3, "erreurs": 1, "avertissements": 1, "sources": {"systemd": 1, "kernel": 1, "sshd-session": 1}}
    assert "-t" not in appels[0] and "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,PRIORITY" in appels[0]


def test_requetes_dns_comptees_par_curseur(monkeypatch):
    class R:
        stdout = "[1:0] query: a\n[1:0] reply: a\n-- cursor: s=abc;i=2\n"
    vu = []
    monkeypatch.setattr(C.subprocess, "run", lambda cmd, **k: vu.append(cmd) or R())
    assert C.requetes_dns("s=abc;i=1") == (2, "s=abc;i=2")
    assert "--namespace=dns" in vu[0] and vu[0][-2:] == ["--after-cursor", "s=abc;i=1"]


def test_tendances_ecrites_par_le_collecteur(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "DOSSIER", tmp_path)
    monkeypatch.setattr(C, "charge_memoire", lambda: (3.0, 60.0))
    n = {"ssh": 1, "sudo": 0, "sudo_services": 4, "paquets": 0, "haproxy": 2, "config": 0, "nft": 1}
    C.tendances(n, {"journal": 9, "erreurs": 1, "sources": {"haproxy": 9}}, 7, T0)
    d = json.loads((tmp_path / "tendances.json").read_text())["jours"]["2026-11-30"]
    assert (d["journal"], d["dns"], d["sudo_services"], d["haproxy"], d["drops"], d["passages"]) == (9, 7, 4, 2, 1, 1)
    assert oct((tmp_path / "tendances.json").stat().st_mode & 0o777) == "0o640"


def test_journal_sobre_unites_et_sudoers():
    unites = [x for x in (RACINE / "journal-sobre/unites").read_text().splitlines() if x and not x.startswith("#")]
    assert len(unites) == len(set(unites)) >= 40 and all("/" not in u and " " not in u for u in unites)
    conf = (RACINE / "journal-sobre/90-secubox-journal-sobre.conf").read_text()
    assert "[Service]\nLogLevelMax=notice" in conf
    rules = (RACINE / "debian/rules").read_text()
    assert "visudo -cf journal-sobre/sudoers" in rules and "-m 440 journal-sobre/sudoers" in rules
    sud = (RACINE / "journal-sobre/sudoers").read_text()
    assert "Defaults:secubox, secubox-antirootkit !pam_session" in sud and "NOPASSWD" not in sud


@pytest.mark.skipif(not shutil.which("visudo"), reason="visudo absent")
def test_sudoers_valide():
    assert subprocess.run(["visudo", "-cf", str(RACINE / "journal-sobre/sudoers")], capture_output=True).returncode == 0
