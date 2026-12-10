# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4642 — visiteurs uniques par site et par jour (sources distinctes, robots exclus), locaux à part, sans adresse
claire dans le résumé ni dans le cache des empreintes ; accès L4 des redirections dnat lus dans le relevé de la DMZ."""

import datetime
import json

QUAND = datetime.datetime.now().strftime("%d/%b/%Y:10:00:00 +0100")
JOUR = datetime.date.today().isoformat()
LIGNE = '{hote} {ip} - - [' + QUAND + '] "GET /{p} HTTP/1.1" 200 100 "-" "{ua}"\n'
NAV = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
ROBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def _preparer(tmp_path, monkeypatch):
    from api import vhost_stats as V
    nginx = tmp_path / "nginx"
    waf = tmp_path / "waf"
    nginx.mkdir()
    waf.mkdir()
    monkeypatch.setattr(V, "REP_LOGS", nginx)
    monkeypatch.setattr(V, "JOURNAL_HOTES", nginx / "secubox-hosts.log")
    monkeypatch.setattr(V, "JOURNAL_DIRECT", waf / "direct-access.log")
    monkeypatch.setattr(V, "CACHE", tmp_path / "cache.json")
    monkeypatch.setattr(V, "_SEL", None)
    monkeypatch.setattr(V, "_PROPRES", {"127.0.0.1", "::1"})
    return V, nginx / "secubox-hosts.log", waf / "direct-access.log"


def _l(hote, ip, p="a", ua=NAV):
    return LIGNE.format(hote=hote, ip=ip, p=p, ua=ua)


def test_uniques_robots_exclus_locaux_a_part(tmp_path, monkeypatch):
    V, _, direct = _preparer(tmp_path, monkeypatch)
    direct.write_text(_l("lgm.kerma.eu", "93.184.216.34", "1") + _l("lgm.kerma.eu", "93.184.216.34", "2")
                      + _l("lgm.kerma.eu", "8.8.4.4") + _l("lgm.kerma.eu", "66.249.66.1", ua=ROBOT)
                      + _l("lgm.kerma.eu", "192.168.1.254") + _l("lgm.kerma.eu", "192.168.1.254", "b")
                      + _l("kforum.kerma.eu", "93.184.216.34"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    r = ag.resume_jours()["jours"][JOUR]
    assert r["lgm.kerma.eu"]["visiteurs"] == 2            # robot exclu, doublon compté une fois
    assert r["lgm.kerma.eu"]["visiteurs_locaux"] == 1     # Freebox (retour LAN) à part
    assert r["kforum.kerma.eu"]["visiteurs"] == 1
    vue = {v["vhost"]: v for v in ag.current("jour")["vhosts"]}
    assert vue["lgm.kerma.eu"]["visiteurs_uniques"] == 2 and vue["lgm.kerma.eu"]["visiteurs_locaux"] == 1


def test_pas_de_double_compte_nginx_et_direct(tmp_path, monkeypatch):
    V, hotes, direct = _preparer(tmp_path, monkeypatch)
    hotes.write_text(_l("lgm.kerma.eu", "93.184.216.34", "n"))
    direct.write_text(_l("lgm.kerma.eu", "93.184.216.34", "d"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    assert ag.resume_jours()["jours"][JOUR]["lgm.kerma.eu"]["visiteurs"] == 1


def test_aucune_adresse_claire_dans_resume_ni_empreintes(tmp_path, monkeypatch):
    V, _, direct = _preparer(tmp_path, monkeypatch)
    direct.write_text(_l("lgm.kerma.eu", "93.184.216.34") + _l("lgm.kerma.eu", "192.168.1.254"))
    ag = V.VhostStatsAggregator()
    ag.collecter()
    leger = (tmp_path / V.RESUME_JOURS).read_text()
    assert "93.184.216.34" not in leger and "192.168.1.254" not in leger
    seau = json.loads((tmp_path / "cache.json").read_text())["jours"][JOUR]["lgm.kerma.eu"]
    for cle in ("vu", "vu_lan"):
        assert seau[cle] and all("." not in e and len(e) == 16 for e in seau[cle])
    sel = tmp_path / V.SEL_FICHIER
    assert oct(sel.stat().st_mode & 0o777) == "0o600"


def test_empreintes_rechargees_apres_redemarrage(tmp_path, monkeypatch):
    V, _, direct = _preparer(tmp_path, monkeypatch)
    direct.write_text(_l("lgm.kerma.eu", "93.184.216.34"))
    V.VhostStatsAggregator().collecter()
    ag = V.VhostStatsAggregator()   # rechargé depuis le cache, même sel
    with direct.open("a") as fh:
        fh.write(_l("lgm.kerma.eu", "93.184.216.34", "z"))
    ag.collecter()
    assert ag.resume_jours()["jours"][JOUR]["lgm.kerma.eu"]["visiteurs"] == 1


def test_acces_l4_lu_sans_adresse(tmp_path, monkeypatch):
    from api import acces_l4 as A
    f = tmp_path / "acces-l4.json"
    monkeypatch.setattr(A, "RELEVE", f)
    assert A.lire()["present"] is False
    f.write_text(json.dumps({"ts": "2026-12-10T12:00:00+01:00", "present": True, "redirections": {
        "courrier-lgm2": {"connexions": 7, "sources": 3, "sources_locales": 1, "ports": [25, 993],
                          "description": "courrier", "fenetre_sources_h": 24, "destination": "10.6.2.41"}}}))
    d = A.lire()
    assert d["present"] is True and d["ts"]
    r = d["redirections"][0]
    assert r == {"id": "courrier-lgm2", "connexions": 7, "sources": 3, "sources_locales": 1, "ports": [25, 993],
                 "description": "courrier", "fenetre_sources_h": 24}
    assert "10.6.2.41" not in json.dumps(d)
