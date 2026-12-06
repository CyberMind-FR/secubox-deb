# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4376 (bêta 3) — pages du waker dans la langue du navigateur (Accept-Language), repli français."""
from __future__ import annotations

from fastapi.testclient import TestClient

DEMO = ('id="demo"\ncategory="infra"\nruntime="native"\nexposure="public"\n'
        'units=["demo.service"]\nlifecycle="{cycle}"\n[portal]\ndomain="demo.gk2"\n')


def _client(monkeypatch, tmp_path, cycle):
    import api.waker as waker
    monkeypatch.setenv("SECUBOX_PROFILES_ROOT", str(tmp_path))
    (tmp_path / "modules.d").mkdir()
    (tmp_path / "modules.d" / "demo.toml").write_text(DEMO.replace("{cycle}", cycle))
    return waker, TestClient(waker.app)


def test_page_d_attente_en_allemand_et_repli_francais(monkeypatch, tmp_path):
    waker, c = _client(monkeypatch, tmp_path, "on-demand")
    r = c.get("/_wake/inconnu.gk2", headers={"Accept-Language": "de-DE,de;q=0.9"})
    assert r.status_code == 503 and "Dienst wird geweckt" in r.text and r.headers["Vary"] == "Accept-Language"
    r = c.get("/_wake/inconnu.gk2", headers={"Accept-Language": "pt-BR"})
    assert "réveil du service" in r.text and '<html lang="fr">' in r.text


def test_page_de_panne_traduite_par_identifiant_d_etat(monkeypatch, tmp_path):
    waker, c = _client(monkeypatch, tmp_path, "always-on")
    import api.etat_panne as ep
    monkeypatch.setattr(ep, "_systemctl", lambda u, p, conteneur=None: {
        "SubState": "auto-restart", "ActiveState": "activating", "NRestarts": "4050"}.get(p, ""))
    r = c.get("/_wake/demo.gk2", headers={"Accept-Language": "it-IT"})
    assert "Questo servizio si riavvia in loop" in r.text and "4050" in r.text and "__TITRE__" not in r.text
    assert r.headers["X-Sbx-Etat"] == "battement"          # identifiant jamais traduit
    r = c.get("/_wake/demo.gk2")
    assert "Ce service redémarre en boucle" in r.text


def test_epingle_off_traduite_et_echappee(monkeypatch, tmp_path):
    waker, c = _client(monkeypatch, tmp_path, "on-demand")
    monkeypatch.setattr(waker, "_epingle_off", lambda mid: True)
    r = c.get("/_wake/demo.gk2", headers={"Accept-Language": "es-ES", "User-Agent": "Mozilla/5.0"},
              cookies={})
    assert r.status_code == 503
    # visiteur anonyme : la garde #4258 rend la page d'attente, traduite elle aussi
    assert "despertando el servicio" in r.text or "desactivado" in r.text
    assert "<b>&lt;x&gt;</b>" in waker._reponse_epingle("<x>", "es-ES").body.decode()
