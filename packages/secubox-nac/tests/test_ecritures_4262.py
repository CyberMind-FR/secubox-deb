# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4262 : un commit par passe, aucune réécriture d'un appareil inchangé, last_seen rafraîchi toutes les LAST_SEEN_PERIODE s, WAL vidé."""
import os


def _collecteur(tmp_path, monkeypatch, appareils):
    import api.collector as C
    from api.store import DeviceStore
    s = DeviceStore(str(tmp_path / "d.db"))
    monkeypatch.setattr(C, "discover", lambda **k: [dict(a) for a in appareils])
    col = C.Collector(s, oui_map={}, interval=0)
    col._emit = lambda ev, d: None
    return C, s, col


def _compter_commits(s):
    n = {"c": 0}
    reel = s._conn

    class Espion:
        def __getattr__(self, nom):
            return getattr(reel, nom)

        def commit(self):
            n["c"] += 1
            reel.commit()
    s._conn = Espion()
    return n


def test_une_passe_un_seul_commit(tmp_path, monkeypatch):
    appareils = [{"mac": f"aa:bb:cc:00:01:{i:02x}", "ip": f"10.0.1.{i}", "hostname": f"h{i}", "source": "arp"} for i in range(40)]
    C, s, col = _collecteur(tmp_path, monkeypatch, appareils)
    n = _compter_commits(s)
    col.cycle_once()
    assert s.count() == 40 and n["c"] == 1


def test_appareil_inchange_non_reecrit_puis_last_seen_rafraichi(tmp_path, monkeypatch):
    C, s, col = _collecteur(tmp_path, monkeypatch, [{"mac": "aa:bb:cc:00:02:01", "ip": "10.0.2.1", "hostname": "tv", "source": "arp"}])
    t = [1_000_000]
    monkeypatch.setattr(C.time, "time", lambda: t[0])
    col.cycle_once()
    assert s.get("aa:bb:cc:00:02:01")["last_seen"] == 1_000_000
    appels = []
    vrai = s.upsert
    s.upsert = lambda d: (appels.append(d), vrai(d))
    t[0] += 30
    col.cycle_once()
    assert appels == []                                        # rien n'a changé : aucune écriture
    assert col.snapshot()[0]["last_seen"] == 1_000_030          # la vue mémoire reste exacte
    t[0] += C.LAST_SEEN_PERIODE
    col.cycle_once()
    assert len(appels) == 1 and s.get("aa:bb:cc:00:02:01")["last_seen"] == t[0]


def test_changement_ecrit_aussitot(tmp_path, monkeypatch):
    appareils = [{"mac": "aa:bb:cc:00:03:01", "ip": "10.0.3.1", "hostname": "pc", "source": "arp"}]
    C, s, col = _collecteur(tmp_path, monkeypatch, appareils)
    col.cycle_once()
    appareils[0]["ip"] = "10.0.3.9"
    col.cycle_once()
    assert s.get("aa:bb:cc:00:03:01")["ip"] == "10.0.3.9"


def test_checkpoint_vide_le_wal(tmp_path, monkeypatch):
    appareils = [{"mac": f"aa:bb:cc:00:04:{i:02x}", "ip": f"10.0.4.{i}", "hostname": f"h{i}", "source": "arp"} for i in range(20)]
    C, s, col = _collecteur(tmp_path, monkeypatch, appareils)
    for _ in range(C.CHECKPOINT_TOUS_LES):
        col.cycle_once()
    assert os.path.getsize(str(tmp_path / "d.db") + "-wal") == 0


def test_hors_lot_ecriture_validee_aussitot(tmp_path):
    from api.store import DeviceStore
    s = DeviceStore(str(tmp_path / "d.db"))
    s.upsert({"mac": "aa:bb:cc:00:05:01", "ip": "10.0.5.1", "last_seen": 1})
    autre = DeviceStore(str(tmp_path / "d.db"))
    assert autre.get("aa:bb:cc:00:05:01") is not None


def test_appareils_et_presences_meme_base_sans_blocage(tmp_path, monkeypatch):
    """Régression gk2 : les deux lots ouverts ensemble se bloquaient (busy 5 s par présence, aucune passe ne finissait)."""
    import time as _t
    import api.collector as C
    from api.store import DeviceStore
    from api.presence.store import PresenceStore
    db = str(tmp_path / "d.db")
    s, p = DeviceStore(db), PresenceStore(db)
    appareils = [{"mac": f"aa:bb:cc:00:06:{i:02x}", "ip": f"10.0.6.{i}", "hostname": f"h{i}", "source": "arp"} for i in range(5)]
    monkeypatch.setattr(C, "discover", lambda **k: [dict(a) for a in appareils])
    monkeypatch.setattr(C, "collect_wan", lambda *a, **k: 0)
    monkeypatch.setattr(C, "collect_kbin", lambda *a, **k: 0)
    monkeypatch.setattr(C, "load_config", lambda: None)
    col = C.Collector(s, oui_map={}, interval=0, presence_store=p)
    col._emit = lambda ev, d: None
    t0 = _t.monotonic()
    col.cycle_once()
    assert _t.monotonic() - t0 < 3
    assert p.count() >= 5
    assert DeviceStore(db).count() == 5 and PresenceStore(db).count() >= 5   # tout est validé, visible d'une autre connexion
