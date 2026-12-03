# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4257 — /situations : calcul en tâche de fond, double tampon, la route ne calcule jamais ; WAF lu en fichier."""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fastapi.testclient import TestClient  # noqa: E402

from api import defense, main, situations as S  # noqa: E402
from secubox_core.auth import require_lecture  # noqa: E402
from test_situations_3963 import T, banc, pop, sites  # noqa: E402,F401  (banc : fixture partagée)


@pytest.fixture
def client():
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    main.app.dependency_overrides[defense._est_admin] = lambda: True
    try:
        yield TestClient(main.app)
    finally:
        main.app.dependency_overrides.pop(require_lecture, None)
        main.app.dependency_overrides.pop(defense._est_admin, None)


def test_premier_demarrage_pas_encore_calcule(banc, client):
    r = client.get("/situations")
    j = r.json()
    assert r.status_code == 200 and j["disponible"] is False and j["situations"] == []
    assert j["sources"][0]["erreur"] == "pas encore calculé" and j["chiffres"]["en_cours"] is None
    assert banc.appels == []                                              # rien n'est calculé dans la requête


def test_route_lit_le_releve_sans_appeler_le_producteur(banc, client, monkeypatch):
    banc.rep[("waf", "/populations")]["populations"] = [pop()]
    S.produire(T)
    n = len(banc.appels)

    def interdit(*a, **k):
        raise AssertionError("calcul dans la requête")
    monkeypatch.setattr(S, "calculer", interdit)
    monkeypatch.setattr(S, "produire", interdit)
    j = client.get("/situations").json()
    assert j["disponible"] is True and j["genere_le"] == int(T) and j["age_s"] > 0 and len(j["situations"]) == 1
    assert len(banc.appels) == n


def test_relu_du_fichier_apres_redemarrage(banc, client, monkeypatch):
    S.produire(T)
    S.vider()                                                             # processus neuf : mémoire vide, fichier en place
    monkeypatch.setattr(S, "calculer", lambda *a, **k: (_ for _ in ()).throw(AssertionError("calcul")))
    assert client.get("/situations").json()["genere_le"] == int(T)


def test_vues_admin_et_lecteur_separees(banc):
    banc.sante({"nginx": {"ok": False}})
    S.produire(T)
    rep = Path(os.environ["SECUBOX_SOC_SITUATIONS"])
    assert sorted(p.name for p in rep.iterdir()) == ["situations-admin.json", "situations-lecture.json"]
    adm, lec = S.lire_releve(True), S.lire_releve(False)
    assert "nginx" in json.dumps(adm, ensure_ascii=False) and "nginx" not in json.dumps(lec["situations"], ensure_ascii=False)


def test_passe_partielle_garde_le_complet(banc):
    S.produire(T)
    assert S.lire_releve(True)["complet"] is True
    banc.rep.clear()                                                      # WAF et SADE muets : passe partielle
    S.produire(T + 60)
    p = S.lire_releve(True)
    assert p["genere_le"] == int(T) and p["complet"] is True
    S.vider()
    assert S.lire_releve(True)["genere_le"] == int(T)                    # le fichier non plus n'a pas été écrasé
    S.produire(T + S.DOUBLE_TAMPON_S + 1)                                 # au-delà de la garde, la passe partielle est dite
    assert S.lire_releve(True)["complet"] is False


def test_echange_atomique(banc, monkeypatch):
    S.produire(T)
    rep = Path(os.environ["SECUBOX_SOC_SITUATIONS"])
    avant = (rep / "situations-admin.json").read_bytes()

    def panne(*a, **k):
        raise OSError("disque plein")
    monkeypatch.setattr(S.os, "replace", panne)
    S.vider()
    S.produire(T + 60)
    assert (rep / "situations-admin.json").read_bytes() == avant          # l'ancien relevé reste entier
    assert not [p for p in rep.iterdir() if p.name.endswith(".tmp")]      # aucun temporaire laissé


def test_waf_lu_dans_ses_fichiers(tmp_path, monkeypatch):
    import time
    monkeypatch.setenv("SECUBOX_SOC_WAF_VUES", str(tmp_path / "vues.json"))
    monkeypatch.setenv("SECUBOX_SOC_WAF_POPULATIONS", str(tmp_path / "pops.json"))
    S.vider()
    assert S._waf_fichier("/dossiers/sites")["donnees"]["disponible"] is False
    assert S._waf_fichier("/populations")["donnees"] == {"disponible": False}
    t = int(time.time()) - 30
    liste = sites(genere_le=t)
    commun = {"genere_le": t, "complet": True}
    (tmp_path / "vues.json").write_text(json.dumps({"genere_le": t, "complet": True, "vues": {
        "commun": commun, "liste": liste, "dossiers": {"depot.exemple.test": {"id": "depot.exemple.test", "attaque": True}}}}))
    (tmp_path / "pops.json").write_text(json.dumps({"genere_le": t, "complet": True, "populations": [pop()]}))
    r = S._waf_fichier("/dossiers/sites")["donnees"]
    assert r["disponible"] is True and 25 <= r["age_s"] <= 60 and r["perime"] is False and r["calmes"] == []
    d = S._waf_fichier("/dossiers/sites/depot.exemple.test")["donnees"]
    assert d["attaque"] is True and d["disponible"] is True
    assert S._waf_fichier("/dossiers/sites/absent.test")["erreur"] == "http 404"
    p = S._waf_fichier("/populations")["donnees"]
    assert p["disponible"] is True and 25 <= p["age_s"] <= 60 and len(p["populations"]) == 1
    (tmp_path / "vues.json").write_text("{tronqué")
    os.utime(tmp_path / "vues.json", (t + 5, t + 5))
    assert S._waf_fichier("/dossiers/sites")["ok"] is False
