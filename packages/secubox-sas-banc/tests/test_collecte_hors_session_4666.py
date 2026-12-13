# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4666 (0.36.0) : charges collectées HORS SESSION par Tor (le puits, go test) versées dans secondes_charges,
dédoublonnées par sha256, auditées (destination masquée), comptées par le bandeau ; et le code réel de `tirer`."""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import bandeau  # noqa: E402
from sas_banc import collecte_tor as ct  # noqa: E402
from sas_banc import passage as ps  # noqa: E402
from sas_banc import pont_devicelab as pont  # noqa: E402

ID = "20261213080000-c5e3dfdd"
SHA1, SHA2, ECH = "1" * 64, "2" * 64, "e" * 64


def _l(sha, nom="Mozi.m", raison="hors_session_tor", verdict="relaye", dest="185.244.25.171", port=8088):
    return {"t": "x", "proto": "http", "dest": dest, "port": port, "octets": 1234, "verdict": verdict,
            "raison": f"{raison};{nom}", "fichier": f"charges/{sha}.zip"}


FLUX = [_l(SHA1), _l(SHA1, "i"), _l(SHA2, "Mozi.a", raison="hors_session_tor_deja_connue", dest="1.2.3.4", port=80),
        _l(ECH, "x.sh"), {"verdict": "refuse", "raison": "hors_session_tor_borne_tentatives", "dest": "9.9.9.9"},
        {"verdict": "puits", "raison": "hors_session"}, _l("../x", "y")]


def test_charges_dedoublonnees_et_deja_connue():
    c = ct.charges(FLUX, ECH)
    assert [x["sha256"] for x in c] == [SHA1, SHA2, ECH]
    assert [x["statut"] for x in c] == ["tiree", "tiree", "deja_connue"]
    assert all(x["origine"] == "hors_session_tor" for x in c)
    assert ct.fusionner([{"nom": "a", "statut": "tiree", "sha256": SHA1}], c)[1:] == c[1:]


def test_passage_audit_masque_et_secondes(monkeypatch):
    vus = []
    monkeypatch.setattr(ps, "audit", lambda ev, ident, raison: vus.append((ev, ident, raison)))
    rapport = {"sha256": ECH, "secondes_charges": [{"nom": "z", "statut": "echec", "sha256": None}]}
    d = ps._collecte_hors_session(ID, FLUX, rapport)
    assert d == ["185.x.x.x:8088", "1.x.x.x:80"]
    assert vus == [("banc_collecte_hors_session", ID, f"185.x.x.x:8088:{SHA1}"),
                   ("banc_collecte_hors_session", ID, f"1.x.x.x:80:{SHA2}")]
    s = rapport["secondes_charges"]
    assert len(s) == 4 and not any("dest" in x for x in s)
    assert "185.244.25.171" not in json.dumps(rapport)
    # le pont DeviceLab ne rejoue pas une session sur une charge qu'elle n'a pas tirée
    assert pont._charge_collectee({"secondes_charges": s[1:]}) is False


def test_bandeau_compte_les_charges_du_flux(tmp_path):
    d = tmp_path / ID
    d.mkdir()
    (d / "rapport.json").write_text(json.dumps({"id": ID, "sha256": ECH, "debut": "2026-12-13T08:00:00Z"}))
    (d / "flux.jsonl").write_text("\n".join(json.dumps(x) for x in FLUX) + "\n")
    out = bandeau.vivant(d, ID, "pensionnaire")
    ch = out["charges_non_rattachees"]
    assert sum(1 for x in ch if x["collectee"]) == 2 and len(ch) == 3
    assert "185.244.25.171" not in json.dumps(out)


def test_ctl_audit_collecte_motif_strict(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("mode essai refusé sous root")
    ctl = PKG / "sbin/secubox-sas-bancctl"
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(tmp_path))
    ok = subprocess.run([str(ctl), "audit", "banc_collecte_hors_session", ID, f"185.x.x.x:8088:{SHA1}"],
                        capture_output=True, text=True, env=env)
    assert ok.returncode == 0, ok.stderr
    for r in (f"185.244.25.171:8088:{SHA1}", "185.x.x.x:8088", "a b"):
        assert subprocess.run([str(ctl), "audit", "banc_collecte_hors_session", ID, r], env=env,
                              capture_output=True).returncode != 0, r
    assert "audit banc_collecte_hors_session *" in (PKG / "debian/secubox-sas-banc.sudoers").read_text()


def test_ctl_tirer_code_reel_de_wget(tmp_path):
    """Constat gk6 13/12 : un wget en échec (port 8088 fermé) était audité « echec_coupe » (set -e avortait le groupe)."""
    if os.geteuid() == 0:
        pytest.skip("mode essai refusé sous root")
    (tmp_path / "bin").mkdir()
    faux = tmp_path / "bin/lxc-attach"
    faux.write_text("#!/bin/sh\nexit 1\n")
    faux.chmod(faux.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "data/lxc/sas-banc-clones" / f"banc-{ID}").mkdir(parents=True)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(tmp_path))
    p = subprocess.run([str(PKG / "sbin/secubox-sas-bancctl"), "tirer", f"banc-{ID}", "8088", "Mozi.m"],
                       capture_output=True, text=True, env=env)
    assert p.returncode == 1
    raisons = [json.loads(x)["raison"] for x in (tmp_path / "var/log/secubox/audit.log").read_text().splitlines()]
    assert raisons == ["tirer_8088", "tirer_8088_echec_1"]
    faux.write_text("#!/bin/sh\necho corps\n")
    p = subprocess.run([str(PKG / "sbin/secubox-sas-bancctl"), "tirer", f"banc-{ID}", "8088", "Mozi.m"],
                       capture_output=True, text=True, env=env)
    assert p.returncode == 0 and p.stdout == "corps\n"
    assert json.loads((tmp_path / "var/log/secubox/audit.log").read_text().splitlines()[-1])["raison"] == "tirer_8088_ok"
