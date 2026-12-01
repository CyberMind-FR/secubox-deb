# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SBX-SIEM collecteur N0 (#4119) : SSH, sudo, dpkg ; angles morts refermés ; aucune adresse en clair."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import siem as S  # noqa: E402
from api import siem_collecte as C  # noqa: E402


def test_lignes_ssh_sudo_dpkg():
    e = C.lire_ssh("Accepted publickey for root from 9.9.9.9 port 4242 ssh2: ED25519 SHA256:x", 1.0)
    assert e["compte"] == "root" and e["hors_confiance"] is True
    assert C.lire_ssh("Accepted publickey for root from 192.168.1.10 port 1 ssh2", 1.0)["hors_confiance"] is False
    assert C.lire_ssh("Failed password for root from 1.2.3.4 port 1", 1.0) is None
    s = C.lire_sudo("secubox : PWD=/ ; USER=root ; COMMAND=/usr/sbin/wafctl ban x", 1.0)
    assert s["compte"] == "secubox" and s["cible"] == "root" and s["commande"].startswith("/usr/sbin/wafctl")
    d = C.lire_dpkg("2026-11-30 10:00:01 status installed secubox-soc:all 1.17.0-1~trixie1")
    assert d["quoi"] == "installe" and d["paquet"] == "secubox-soc" and d["version"] == "1.17.0-1~trixie1"
    assert C.lire_dpkg("2026-11-30 10:00:01 status unpacked secubox-soc:all 1.17.0") is None


def test_dpkg_reprend_au_decalage_et_part_de_maintenant(tmp_path, monkeypatch):
    log = tmp_path / "dpkg.log"
    log.write_text("2026-11-30 09:00:00 status installed vieux:all 1\n")
    monkeypatch.setattr(C, "DPKG_LOG", log)
    etat = {}
    assert C.dpkg(etat) == []                      # premier passage : pas l'historique
    with open(log, "a") as h:
        h.write("2026-11-30 10:00:00 status installed neuf:arm64 2\n2026-11-30 10:00:01 remove x:all 3")
    assert [e["paquet"] for e in C.dpkg(etat)] == ["neuf"]   # ligne incomplète gardée pour le passage suivant
    with open(log, "a") as h:
        h.write("\n")
    assert [e["paquet"] for e in C.dpkg(etat)] == ["x"]


def test_angles_morts_refermes_et_ip_masquee(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RACINE", tmp_path)
    d = tmp_path / "var/lib/secubox/siem"
    d.mkdir(parents=True)
    now = time.time()
    (d / "ssh-sessions.jsonl").write_text(json.dumps(
        {"ts": now - 10, "quoi": "ssh_ouvert", "methode": "publickey", "compte": "root", "ip": "9.9.9.9",
         "hors_confiance": True}) + "\n")
    (d / "sudo.jsonl").write_text("")
    (d / "paquets.jsonl").write_text("")
    ids = {a["id"] for a in S.angles_morts(S.etat_sources(now))}
    assert not {"ssh_reussi", "sudo", "paquets"} & ids
    ev = [e for e in S.evenements(now) if e["source"] == "ssh"]
    assert ev and ev[0]["gravite"] == "haute" and "9.9.9.9" not in json.dumps(ev[0]["quoi"])


def test_sudo_des_services_comptes_pas_journalises(monkeypatch):
    lignes = [{"__CURSOR": "c1", "__REALTIME_TIMESTAMP": "1000000", "SYSLOG_IDENTIFIER": "sudo",
               "MESSAGE": " secubox : PWD=/ ; USER=root ; COMMAND=/sbin/nft -j list"},
              {"__CURSOR": "c2", "__REALTIME_TIMESTAMP": "2000000", "SYSLOG_IDENTIFIER": "sudo",
               "MESSAGE": "gerald : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash"},
              {"__CURSOR": "c3", "__REALTIME_TIMESTAMP": "3000000", "SYSLOG_IDENTIFIER": "sshd-session",
               "MESSAGE": "Accepted publickey for root from 192.168.1.10 port 5 ssh2"}]

    class R:
        stdout = "\n".join(json.dumps(x) for x in lignes)
    monkeypatch.setattr(C.subprocess, "run", lambda *a, **k: R())
    ssh, sudo, curseur, services, _hap = C.journal("c0")
    assert services == 1 and [e["compte"] for e in sudo] == ["gerald"] and len(ssh) == 1 and curseur == "c3"


def test_lignes_haproxy_4123():
    h = C.lire_haproxy("9.9.9.9:51234 [30/Nov/2026:12:00:00.123] https~ be_waf/waf 0/0/1/-1/10001 504 194 - - sH-- "
                       "1/1/0/0/0 0/0 \"GET / HTTP/1.1\"", 1.0)
    assert h["ip"] == "9.9.9.9" and h["frontal"] == "https~" and h["statut"] == 504 and h["etat"] == "sH--"
    t = C.lire_haproxy("9.9.9.9:4000 [30/Nov/2026:12:00:00.1] gitea-ssh gitea_ssh/s1 1/-1/3001 0 SC 1/1/0/0/3 0/0", 1.0)
    assert t["statut"] is None and t["etat"] == "SC"
    assert C.lire_haproxy("Proxy https started.", 1.0) is None


def test_autotest_et_box_ne_sont_pas_le_lan_4125(tmp_path, monkeypatch):
    assert S.masquer("198.51.100.77") == "auto-test" and S.masquer("local") == "box"
    assert S.masquer("127.0.0.1") == "box" and S.masquer("192.168.1.10") == "LAN"
    monkeypatch.setattr(S, "RACINE", tmp_path)
    f = tmp_path / "var/lib/secubox/waf/bans.jsonl"
    f.parent.mkdir(parents=True)
    now = time.time()
    f.write_text("".join(json.dumps({"ip": ip, "cat": "xss", "sev": "high", "at": now - 5, "action": "ban"}) + "\n"
                         for ip in ("198.51.100.77", "198.51.100.78", "9.9.9.9")))
    v = S.lire(now)
    assert v["autotest_ecarte"] == {"nft": 2} and [e["ip"] for e in v["evenements"]] == ["9.9.•.•"]


def test_empreintes_config_sans_secrets_4131(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "RACINE", str(tmp_path))
    (tmp_path / "etc/secubox/secrets").mkdir(parents=True)
    (tmp_path / "etc/secubox/waf").mkdir()
    (tmp_path / "etc/secubox/haproxy.toml").write_text("a")
    (tmp_path / "etc/secubox/waf/deception.toml").write_text("mode = 'auto'")
    (tmp_path / "etc/secubox/secrets/cle.toml").write_text("NE PAS LIRE")
    e1 = C.empreintes()
    assert set(e1) == {"/etc/secubox/haproxy.toml", "/etc/secubox/waf/deception.toml"}
    assert C.changements_config({}, e1, 1.0) == []                     # premier passage : référence
    (tmp_path / "etc/secubox/haproxy.toml").write_text("b")
    ev = C.changements_config(e1, C.empreintes(), 2.0)
    assert [(e["quoi"], e["chemin"]) for e in ev] == [("config_modifie", "/etc/secubox/haproxy.toml")]


def test_capteur_ferme_releve_par_le_collecteur_4133(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RACINE", tmp_path)
    now = time.time()
    vrai = Path.stat

    def stat_ferme(self, *a, **k):
        if "antirootkit" in str(self):
            raise PermissionError(13, "fermé")
        return vrai(self, *a, **k)
    monkeypatch.setattr(Path, "stat", stat_ferme)
    etat = {s["id"]: s["etat"] for s in S.etat_sources(now)}
    assert etat["antirootkit"] == "illisible"                          # jamais « absente » par défaut de droits
    d = tmp_path / "var/lib/secubox/siem"
    d.mkdir(parents=True)
    (d / "sondes.json").write_text(json.dumps({"/var/lib/secubox/antirootkit/pouls.json": {"mtime": now - 60,
                                                                                          "taille": 203}}))
    etat = {s["id"]: s for s in S.etat_sources(now)}
    assert etat["antirootkit"]["etat"] == "vivante" and etat["antirootkit"]["age_s"] == 60


def test_compteurs_nft_deltas_et_angle_referme_4135(tmp_path, monkeypatch):
    class R:
        stdout = json.dumps({"nftables": [{"metainfos": {}}, {"counter": {"family": "inet", "table": "filter",
                                                                        "name": "sbx_drop_input_policy", "packets": 700}}]})
    monkeypatch.setattr(C.subprocess, "run", lambda *a, **k: R())
    apres = C.compteurs_nft()
    assert apres == {"filter/sbx_drop_input_policy": 700}
    assert C.deltas_nft({}, apres, 1.0) == []                                        # référence
    ev = C.deltas_nft({"filter/sbx_drop_input_policy": 634}, apres, 2.0)
    assert ev == [{"ts": 2.0, "quoi": "nft", "table": "filter", "compteur": "sbx_drop_input_policy", "paquets": 66}]
    assert C.deltas_nft({"filter/sbx_drop_input_policy": 900}, apres, 3.0)[0]["paquets"] == 700   # rechargé
    monkeypatch.setattr(S, "RACINE", tmp_path)
    d = tmp_path / "var/lib/secubox/siem"
    d.mkdir(parents=True)
    (d / "drops.jsonl").write_text(json.dumps(ev[0] | {"ts": time.time()}) + "\n")
    now = time.time()
    assert "drops_nft" not in {a["id"] for a in S.angles_morts(S.etat_sources(now))}
    assert any(e["source"] == "pare-feu" and "+66" in e["quoi"] for e in S.evenements(now))
