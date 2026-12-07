# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4537 : politique d'admission persistée (double tampon, auditée), validée, et appliquée aux nouveaux appareils."""
import json
import time

import pytest
from fastapi import HTTPException

USER = {"sub": "admin"}
ZONES = ("lan", "lxc", "iot", "guest", "quarantine")


def _setup(tmp_path, monkeypatch):
    from api.store import DeviceStore
    import api.main as main
    sets: dict = {}
    monkeypatch.setattr(main, "_nft_add_element", lambda s, e: sets.setdefault(s, set()).add(e) or True)
    monkeypatch.setattr(main, "_nft_delete_element", lambda s, e: sets.get(s, set()).discard(e) or True)
    monkeypatch.setattr(main, "_nft_list_set", lambda s: sorted(sets.get(s, set())))
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    monkeypatch.setattr(main, "HISTORY_FILE", tmp_path / "history.json")
    monkeypatch.setattr(main, "CLIENTS_META_FILE", tmp_path / "clients.json")
    monkeypatch.setattr(main, "ZONE_ASSIGNMENTS_FILE", tmp_path / "zone_assignments.json")
    monkeypatch.setattr(main, "AUDIT_LOG", tmp_path / "audit.log")
    monkeypatch.setattr(main._politique_mod, "CHEMIN", tmp_path / "nac-politique.toml")
    monkeypatch.setattr(main, "get_config", lambda section="": {})
    main.store = DeviceStore(str(tmp_path / "d.db"))
    main.stats_cache.clear()
    return main, sets


def _poser(main, **p):
    return main.set_policy(main.PolicyRequest(**p), USER)


def _audit(tmp_path):
    f = tmp_path / "audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


# ── persistance ─────────────────────────────────────────────────────────────────────────────────
def test_defauts_inchanges_sans_fichier(tmp_path, monkeypatch):
    main, _ = _setup(tmp_path, monkeypatch)
    p = main.get_policy(USER)
    assert (p["default_zone"], p["auto_approve"], p["quarantine_timeout"]) == ("quarantine", False, 0)


def test_aller_retour_double_tampon_et_audit(tmp_path, monkeypatch):
    main, _ = _setup(tmp_path, monkeypatch)
    _poser(main, default_zone="guest", auto_approve=True, quarantine_timeout=3600)
    p = main.get_policy(USER)
    assert (p["default_zone"], p["auto_approve"], p["quarantine_timeout"]) == ("guest", True, 3600)
    _poser(main, default_zone="iot", auto_approve=False, quarantine_timeout=0)
    assert (tmp_path / "nac-politique.toml.prev").exists() and not (tmp_path / "nac-politique.toml.shadow").exists()
    assert main.get_policy(USER)["default_zone"] == "iot"
    a = _audit(tmp_path)
    assert [x["evenement"] for x in a] == ["nac_politique_modifiee", "nac_politique_modifiee"]
    assert a[1]["avant"]["default_zone"] == "guest" and a[1]["apres"]["default_zone"] == "iot" and a[1]["par"] == "admin"


@pytest.mark.parametrize("p", [
    {"default_zone": "nimporte"}, {"default_zone": "blocked"}, {"quarantine_timeout": -1},
    {"quarantine_timeout": 30 * 86400 + 1},
])
def test_refus_rien_ne_change(tmp_path, monkeypatch, p):
    main, _ = _setup(tmp_path, monkeypatch)
    _poser(main, default_zone="guest")
    with pytest.raises(HTTPException) as e:
        _poser(main, **p)
    assert e.value.status_code == 400
    assert main.get_policy(USER)["default_zone"] == "guest"
    assert _audit(tmp_path)[-1]["evenement"] == "nac_politique_refusee"


def test_auto_approve_non_booleen_refuse(tmp_path, monkeypatch):
    from api import politique as P
    with pytest.raises(ValueError):
        P.valider({"auto_approve": "oui"}, ZONES)
    with pytest.raises(ValueError):
        P.valider({"quarantine_timeout": True}, ZONES)


def test_fichier_invalide_retombe_sur_defauts(tmp_path):
    from api import politique as P
    f = tmp_path / "p.toml"
    f.write_text('default_zone = "lan"\nquarantine_timeout = 99999999\n')
    assert P.lire(ZONES, chemin=f) == P.DEFAUTS


# ── application ─────────────────────────────────────────────────────────────────────────────────
def _nouveau(main, mac, ip="192.168.1.50", **x):
    dev = {"mac": mac, "ip": ip, "interface": "br-lan", "is_router": 0, "is_openwrt": 0, **x}
    return main._AdmissionNAC().nouveau(dev)


def test_defaut_nouvel_appareil_reste_en_attente(tmp_path, monkeypatch):
    main, sets = _setup(tmp_path, monkeypatch)
    assert _nouveau(main, "aa:bb:cc:00:00:01") is None
    assert main._get_client_zone("aa:bb:cc:00:00:01", "br-lan") == "quarantine" and not any(sets.values())


def test_nouvel_appareil_va_en_default_zone(tmp_path, monkeypatch):
    main, sets = _setup(tmp_path, monkeypatch)
    _poser(main, default_zone="guest")
    assert _nouveau(main, "aa:bb:cc:00:00:02") == "guest"
    assert "aa:bb:cc:00:00:02" in sets["guest_zone"]
    assert _audit(tmp_path)[-1]["evenement"] == "nac_admission"


def test_auto_approve_vrai_et_faux(tmp_path, monkeypatch):
    main, sets = _setup(tmp_path, monkeypatch)
    _poser(main, auto_approve=False)
    assert _nouveau(main, "aa:bb:cc:00:00:03") is None
    _poser(main, auto_approve=True)
    assert _nouveau(main, "aa:bb:cc:00:00:04") == "lan"
    assert "aa:bb:cc:00:00:04" in sets["lan_allowed"] and "aa:bb:cc:00:00:03" not in sets.get("lan_allowed", set())


@pytest.mark.parametrize("ip,x", [
    ("192.168.1.254", {}), ("10.6.2.1", {}), ("10.6.2.77", {}), ("10.10.0.5", {}),
    ("192.168.1.60", {"is_router": 1}), ("192.168.1.61", {"is_openwrt": 1}),
    ("192.168.1.62", {"interface": "br-lxc"}), ("10.0.3.12", {"interface": "br-lxc"}),
])
def test_infrastructure_jamais_deplacee(tmp_path, monkeypatch, ip, x):
    main, sets = _setup(tmp_path, monkeypatch)
    _poser(main, default_zone="guest", auto_approve=True, quarantine_timeout=3600)
    mac = "aa:bb:cc:00:01:01"
    assert _nouveau(main, mac, ip, **x) is None
    main.store.upsert({"mac": mac, "ip": ip, "first_seen": int(time.time()) - 86400, "last_seen": int(time.time()),
                       "interface": x.get("interface", "br-lan"), "is_router": x.get("is_router", 0), "is_openwrt": x.get("is_openwrt", 0)})
    assert main._AdmissionNAC().tick() == [] and not any(sets.values())


def test_delai_approuve_les_seuls_en_attente(tmp_path, monkeypatch):
    main, sets = _setup(tmp_path, monkeypatch)
    vieux = int(time.time()) - 7200
    for mac, fs in (("aa:bb:cc:00:02:01", vieux), ("aa:bb:cc:00:02:02", int(time.time())),
                    ("aa:bb:cc:00:02:03", vieux), ("aa:bb:cc:00:02:04", vieux), ("aa:bb:cc:00:02:05", vieux)):
        main.store.upsert({"mac": mac, "ip": "192.168.1.70", "first_seen": fs, "last_seen": fs, "interface": "br-lan"})
    main._set_client_zone("aa:bb:cc:00:02:03", "quarantine")    # quarantaine explicite (admin / actord)
    sets.setdefault("blocked", set()).add("aa:bb:cc:00:02:04")  # banni
    main.store.upsert({"mac": "aa:bb:cc:00:02:05", "allow_state": "deny"})
    assert main._AdmissionNAC().tick() == []                    # délai 0 : rien
    _poser(main, quarantine_timeout=3600)
    assert main._AdmissionNAC().tick() == ["aa:bb:cc:00:02:01"]
    assert sets["lan_allowed"] == {"aa:bb:cc:00:02:01"}
    assert main._AdmissionNAC().tick() == []                    # placé : plus en attente


def test_collecteur_appelle_admission(tmp_path, monkeypatch):
    import api.collector as C
    from api.store import DeviceStore
    s = DeviceStore(str(tmp_path / "c.db"))
    monkeypatch.setattr(C, "discover", lambda **k: [{"mac": "aa:bb:cc:00:03:01", "ip": "192.168.1.80", "source": "arp"}])
    vus = []

    class A:
        def nouveau(self, d):
            vus.append(("n", d["mac"]))

        def tick(self):
            vus.append(("t", None))
    col = C.Collector(s, oui_map={}, interval=0, admission=A())
    col._emit = lambda ev, d: None
    col.cycle_once()
    col.cycle_once()
    assert vus == [("n", "aa:bb:cc:00:03:01"), ("t", None), ("t", None)]
