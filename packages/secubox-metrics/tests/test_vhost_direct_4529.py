# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4529 — vhosts DMZ relayés par sbxwaf sans nginx : journal direct-access.log."""

import datetime
import os

QUAND = datetime.datetime.now().strftime("%d/%b/%Y:10:00:00 +0100")
LIGNE = '{hote} {ip} - - [' + QUAND + '] "GET /{p} HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n'


def _preparer(tmp_path, monkeypatch, hotes_nginx=True):
    from api import vhost_stats as V
    nginx = tmp_path / "nginx"
    waf = tmp_path / "waf"
    nginx.mkdir()
    waf.mkdir()
    if hotes_nginx:
        (nginx / "secubox-hosts.log").write_text(LIGNE.format(hote="ganimed.fr", ip="93.184.216.34", p="a"))
    monkeypatch.setattr(V, "REP_LOGS", nginx)
    monkeypatch.setattr(V, "JOURNAL_HOTES", nginx / "secubox-hosts.log")
    monkeypatch.setattr(V, "JOURNAL_DIRECT", waf / "direct-access.log")
    monkeypatch.setattr(V, "CACHE", tmp_path / "cache.json")
    return V, waf / "direct-access.log"


def _hotes(ag):
    return {h for jour in ag._jours.values() for h in jour}


def test_vhosts_dmz_comptes_en_plus_de_nginx(tmp_path, monkeypatch):
    V, direct = _preparer(tmp_path, monkeypatch)
    direct.write_text(LIGNE.format(hote="kforum.kerma.eu", ip="203.0.113.7", p="t")
                      + LIGNE.format(hote="lgm.kerma.eu", ip="203.0.113.8", p="x")
                      + LIGNE.format(hote="localhost", ip="127.0.0.1", p="y"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    assert _hotes(ag) == {"ganimed.fr", "kforum.kerma.eu", "lgm.kerma.eu"}
    assert "kforum.kerma.eu" in ag.vhosts_connus()


def test_sans_journal_commun_nginx(tmp_path, monkeypatch):
    V, direct = _preparer(tmp_path, monkeypatch, hotes_nginx=False)
    direct.write_text(LIGNE.format(hote="kforum.kerma.eu", ip="203.0.113.7", p="t"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    assert _hotes(ag) == {"kforum.kerma.eu"}
    assert "kforum.kerma.eu" in ag.vhosts_connus()


def test_incremental_et_rotation_sans_perte(tmp_path, monkeypatch):
    V, direct = _preparer(tmp_path, monkeypatch)
    direct.write_text(LIGNE.format(hote="lgm.kerma.eu", ip="203.0.113.8", p="1"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    # Une ligne arrive, puis la rotation (renommage) avant le passage suivant.
    with direct.open("a") as fh:
        fh.write(LIGNE.format(hote="lgm.kerma.eu", ip="203.0.113.8", p="2"))
    os.rename(direct, direct.with_name("direct-access.log.1"))
    direct.write_text(LIGNE.format(hote="lgm.kerma.eu", ip="203.0.113.8", p="3"))
    ag.collecter()
    ag.collecter()  # rien de neuf : aucun double compte
    total = sum(j["lgm.kerma.eu"]["requetes"] for j in ag._jours.values() if "lgm.kerma.eu" in j)
    assert total == 3


def test_rafraichir_relit_journal_direct_et_rotation(tmp_path, monkeypatch):
    V, direct = _preparer(tmp_path, monkeypatch)
    direct.with_name("direct-access.log.1").write_text(LIGNE.format(hote="kforum.kerma.eu", ip="203.0.113.7", p="a"))
    direct.write_text(LIGNE.format(hote="kforum.kerma.eu", ip="203.0.113.7", p="b")
                      + LIGNE.format(hote="lgm.kerma.eu", ip="203.0.113.8", p="c"))
    ag = V.VhostStatsAggregator()
    r = ag.rafraichir("kforum.kerma.eu")
    assert r["lignes"] == 2
