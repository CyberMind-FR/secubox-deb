# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4258 : /_wake sans jeton (visiteur public), mais seule une vraie visite de navigateur tire le réveil."""
from fastapi.testclient import TestClient

NAV = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def _box(monkeypatch, tmp_path):
    import api.waker as waker
    from api.observe import Actual
    monkeypatch.setenv("SECUBOX_PROFILES_ROOT", str(tmp_path))
    (tmp_path / "modules.d").mkdir()
    (tmp_path / "modules.d" / "demo.toml").write_text(
        'id="demo"\ncategory="infra"\nruntime="native"\nexposure="public"\n'
        'units=["demo.service"]\nlifecycle="on-demand"\n[portal]\ndomain="demo.gk2"\n')
    monkeypatch.setattr(waker, "_observe_one", lambda m: Actual(enabled=False, active=False))
    monkeypatch.setattr(waker, "_write_wake_active", lambda: None)
    waker._last_wake.clear()
    tirs = []
    monkeypatch.setattr(waker, "_fire_wake", tirs.append)
    return waker, tirs


def test_visiteur_public_sans_jeton_reveille(monkeypatch, tmp_path):
    waker, tirs = _box(monkeypatch, tmp_path)
    from fastapi import HTTPException

    async def refuse(*a, **k):
        raise HTTPException(status_code=401)
    monkeypatch.setattr(waker, "require_lecture", refuse)
    r = TestClient(waker.app).get("/_wake/demo.gk2", headers={"User-Agent": NAV})
    assert r.status_code == 503 and r.headers["Retry-After"]
    assert tirs == ["demo"]


def test_robot_ou_sonde_ne_reveille_rien(monkeypatch, tmp_path):
    waker, tirs = _box(monkeypatch, tmp_path)
    c = TestClient(waker.app)
    for ua in ("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
               "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
               "secubox-webos-hotes", "curl/8.5.0", "python-httpx/0.27", ""):
        r = c.get("/_wake/demo.gk2", headers={"User-Agent": ua})
        assert r.status_code == 503 and r.headers["Retry-After"] == "300"
    assert tirs == []


def test_visite_reelle():
    from api.waker import visite_reelle
    assert visite_reelle(NAV)
    assert not visite_reelle("Mozilla/5.0 (compatible; bingbot/2.0)")
    assert not visite_reelle("  ")


def test_anonyme_n_atteint_ni_streamlit_ni_panne_qualifiee(monkeypatch, tmp_path):
    import api.waker as waker
    from fastapi import HTTPException
    monkeypatch.setenv("SECUBOX_PROFILES_ROOT", str(tmp_path))
    (tmp_path / "modules.d").mkdir()
    (tmp_path / "modules.d" / "fixe.toml").write_text(
        'id="fixe"\ncategory="infra"\nruntime="native"\nexposure="public"\n'
        'units=["fixe.service"]\nlifecycle="always-on"\n[portal]\ndomain="fixe.gk2"\n')

    async def refuse(*a, **k):
        raise HTTPException(status_code=401)
    monkeypatch.setattr(waker, "require_lecture", refuse)
    monkeypatch.setattr(waker, "qualifie", lambda *a, **k: (_ for _ in ()).throw(AssertionError("qualifie appelé")))
    monkeypatch.setattr(waker, "_fire_wake_streamlit", lambda app: (_ for _ in ()).throw(AssertionError("streamlit")))
    c = TestClient(waker.app)
    for vhost in ("fixe.gk2", "inconnu.gk2", "streamlit-x.gk2"):
        r = c.get(f"/_wake/{vhost}", headers={"User-Agent": NAV, "X-SecuBox-Origin-Status": "200"})
        assert r.status_code == 503 and "X-Sbx-Etat" not in r.headers
