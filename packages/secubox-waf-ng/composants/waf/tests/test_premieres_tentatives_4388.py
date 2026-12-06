# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4388 — premières tentatives de chaque population : ordre chronologique, limite, hors rétention, rien d'inventé,
aucune adresse, réserve des journaux tournés, route inchangée (même garde, cache tel quel)."""
import gzip
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from api import populations as P  # noqa: E402
import test_populations_3919 as T  # noqa: E402

MAINTENANT = T.MAINTENANT
JOUR = 86400
ANCIENNE = T._ligne("7.7.7.7", "aspirateur_ua", il_y_a_s=5 * JOUR)    # le journal commence 5 jours plus tôt


def _ligne(ip, cat, il_y_a_s, **kw):
    return T._ligne(ip, cat, il_y_a_s=il_y_a_s, **kw)


def _calc(lignes, **kw):
    args = dict(maintenant=MAINTENANT, pays=lambda ip: "FR", classer=lambda ip: (64496, "Exemple AS", "hebergeur"),
                campagnes_smtp=[], campagnes_profileur=[], rotation=[])
    args.update(kw)
    return P.calculer(lignes, **args)


def test_ordre_chronologique_limite_et_champs():
    # 15 tentatives d'une même famille, écrites dans le désordre : les 10 plus anciennes, de la plus ancienne à la plus récente
    lignes = [ANCIENNE] + [_ligne(f"8.{i}.0.1", "scanners", 7200 - i * 60, path=f"/p{i}?jeton=secret") for i in range(15)][::-1]
    p = T._pop(_calc(lignes), "famille:balayage_web")
    assert p["premieres_etat"] == "ok" and len(p["premieres"]) == P.PREMIERES == 10
    ts = [x["t"] for x in p["premieres"]]
    assert ts == sorted(ts) and ts[0] == p["premier"] and ts[0] == int(MAINTENANT - 7200)
    x = p["premieres"][0]
    assert x == {"t": int(MAINTENANT - 7200), "asn": 64496, "org": "Exemple AS", "pays": "FR", "cible": "forge.exemple.test",
                 "methode": "GET", "chemin": "/p0?…", "categorie": "scanners", "gravite": "high", "action": "detect"}
    texte = json.dumps(p["premieres"])
    assert "8.0.0.1" not in texte and "secret" not in texte            # jamais une adresse, jamais la requête


def test_hors_retention_rien_a_la_place():
    # la famille a une ligne au premier jour lu : ses vraies premières peuvent être plus anciennes
    lignes = [_ligne("8.0.0.1", "scanners", 5 * JOUR), _ligne("8.1.0.1", "scanners", 3600)]
    p = T._pop(_calc(lignes), "famille:balayage_web")
    assert p["premieres_etat"] == "hors_retention" and p["premieres"] == []


def test_rotation_etablie_avant_les_lignes_hors_retention():
    rot = [{"signature": "0a1b2c3d" + "0" * 8, "etablie_le": int(MAINTENANT - 4 * JOUR), "dernier": int(MAINTENANT)}]
    lignes = [ANCIENNE, _ligne("8.0.0.1", "rotation:0a1b2c3d", 3600)]
    p = T._pop(_calc(lignes, rotation=rot), "rotation:0a1b2c3d")
    assert p["premieres_etat"] == "hors_retention" and p["premieres"] == []


def test_rotation_sans_ligne_aucune():
    rot = [{"signature": "0a1b2c3d" + "0" * 8, "etablie_le": int(MAINTENANT - 600), "dernier": int(MAINTENANT), "sources": 60}]
    p = T._pop(_calc([ANCIENNE], rotation=rot), "rotation:0a1b2c3d")
    assert p["premieres_etat"] == "aucune" and p["premieres"] == []


def test_profileur_ses_adresses_seules_toutes_familles():
    ips = [f"8.{i}.0.1" for i in range(12)]
    prof = [{"signature": "00aa11bb22cc33dd", "attaquants": ips}]
    lignes = [ANCIENNE]
    for i, ip in enumerate(ips):          # chaque adresse : une sonde puis un aspirateur ; des étrangers intercalés
        lignes += [_ligne(ip, "scanners", 9000 - i * 100), _ligne(ip, "aspirateur_ua", 8990 - i * 100),
                   _ligne(f"9.{i}.0.1", "scanners", 9050 - i * 100)]
    r = _calc(lignes, campagnes_profileur=prof)
    p = T._pop(r, "profileur:00aa11bb22cc33dd")
    assert p["premieres_etat"] == "ok" and len(p["premieres"]) == 10
    attendu = sorted(int(MAINTENANT - d) for i in range(12) for d in (9000 - i * 100, 8990 - i * 100))[:10]
    assert [x["t"] for x in p["premieres"]] == attendu
    assert {x["categorie"] for x in p["premieres"]} == {"scanners", "aspirateur_ua"}
    # la famille n'a plus que les étrangers
    f = T._pop(r, "famille:balayage_web")
    assert f["premieres"][0]["t"] == int(MAINTENANT - 9050)


def test_liste_tronquee_ne_saute_pas_de_ligne(monkeypatch):
    """Une adresse du profileur qui tire 6 lignes dans la même seconde : sa liste est tronquée, la borne écarte toute
    ligne plus récente qui laisserait un trou."""
    monkeypatch.setattr(P, "PREMIERES_IP", 2)
    ips = [f"8.{i}.0.1" for i in range(10)]
    prof = [{"signature": "00aa11bb22cc33dd", "attaquants": ips}]
    lignes = [ANCIENNE] + [_ligne(ips[0], "scanners", 9000)] * 6 + [_ligne(ip, "scanners", 8000) for ip in ips[1:]]
    p = T._pop(_calc(lignes, campagnes_profileur=prof), "profileur:00aa11bb22cc33dd")
    assert p["premieres_etat"] == "ok" and [x["t"] for x in p["premieres"]] == [int(MAINTENANT - 9000)] * 2


def test_premiere_absente_indisponible():
    """Les lignes gardées ne commencent pas à la première tentative comptée : rien n'est montré (jamais une liste
    présentée comme les premières qui ne l'est pas)."""
    a = P.agreger([ANCIENNE, _ligne("8.0.0.1", "scanners", 7200), _ligne("8.1.0.1", "scanners", 3600)], MAINTENANT)
    del a.premieres_cle["balayage_web"][0]
    r = P.assembler([a], MAINTENANT, lambda ip: "", lambda ip: (0, "", "inconnu"), [], [], [])
    p = T._pop(r, "famille:balayage_web")
    assert p["premieres_etat"] == "indisponible" and p["premieres"] == []


def test_compte_de_messagerie_jamais_en_clair():
    lignes = [ANCIENNE, _ligne("8.0.0.1", "auth_smtp:sasl_failed", 3600, host="smtp", path="gerald")]
    p = T._pop(_calc(lignes), "famille:messagerie")
    assert p["premieres"][0]["chemin"] == "" and p["premieres"][0]["cible"] == "ger…"
    assert "gerald" not in json.dumps(p)


def test_chemin_hostile_borne():
    lignes = [ANCIENNE, _ligne("8.0.0.1", "scanners", 3600, path="/" + "a" * 500 + "\x1b[31m", method="g e t")]
    x = T._pop(_calc(lignes), "famille:balayage_web")["premieres"][0]
    assert len(x["chemin"]) == P.MAX_CHEMIN and x["chemin"].endswith("…") and x["methode"] == ""


@pytest.mark.parametrize("chemin,attendu", [
    ("/s/aB3dE5fG7hJ9kL1mN/x", "/s/…/x"),
    ("/index.jsp;jsessionid=ABC123", "/index.jsp?…"),
    ("/wp-content/plugins/revslider/x.php", "/wp-content/plugins/revslider/x.php"),
    ("/a\u202eb\u0085c", "/abc"),
])
def test_chemin_sans_jeton_ni_parametre(chemin, attendu):
    assert P._chemin({"path": chemin, "category": "scanners", "host": "a.b"}, False) == attendu


def test_leurre_de_service_sans_trame():
    lignes = [ANCIENNE, _ligne("8.0.0.1", "leurre:telnet", 3600, host="telnet", path="root:motdepasse")]
    p = T._pop(_calc(lignes), "famille:acces_distant")
    assert p["premieres"][0]["chemin"] == "" and "motdepasse" not in json.dumps(p)


def test_reserve_aller_retour_et_journal_tourne(tmp_path):
    d = tmp_path / "waf"
    d.mkdir()
    (d / "waf-threats.log").write_text(_ligne("8.0.0.1", "scanners", 3600, path="/b") + "\n")
    with gzip.open(d / "waf-threats.log.1.gz", "wt") as f:
        f.write("\n".join([ANCIENNE, _ligne("8.1.0.1", "scanners", 2 * JOUR, path="/a?x=1")]) + "\n")
    for n in ("waf-threats.log", "waf-threats.log.1.gz"):
        os.utime(d / n, (MAINTENANT, MAINTENANT))
    reserve = tmp_path / "agregats"
    args = (MAINTENANT, lambda ip: "", lambda ip: (0, "", "inconnu"), [], [], [])
    premier = P.assembler(P.agregats_du_journal(str(d), str(reserve), MAINTENANT), *args)
    second = P.assembler(P.agregats_du_journal(str(d), str(reserve), MAINTENANT), *args)
    assert premier == second
    p = T._pop(second, "famille:balayage_web")
    assert [x["chemin"] for x in p["premieres"]] == ["/a?…", "/b"]
    garde = next(f for f in reserve.iterdir() if f.name.startswith("agregat-"))
    assert "8.1.0.1" in garde.read_text()                           # la réserve garde l'adresse (0640, groupe waf)…
    assert "8.1.0.1" not in json.dumps(second)                      # … le relevé jamais


def test_reserve_abimee_relue(tmp_path):
    a = P.agreger([ANCIENNE, _ligne("8.0.0.1", "scanners", 3600)], MAINTENANT)
    d = P._ranger(a)
    assert P._deranger(json.loads(json.dumps(d))) is not None
    for casse in ({"pc": {"balayage_web": [[1, 0, 0, 0, 0, 0, 0]]}}, {"pc": {"balayage_web": [[1, -1, 0, 0, 0, 0, 0, 0]]}},
                  {"pc": {"sqli": []}}, {"textes": ["\x1b"]}, {"textes": ["GET", "/?x=1", "c", "h", "d", "s"]},
                  {"textes": ["get me", "/", "c", "h", "d", "s"]}, {"textes": ["GET", "/", "a b", "h", "d", "s"]}, {"pi": [[0] + [[1, 0, 0, 0, 0, 0, 0, 0]] * 9]}):
        assert P._deranger({**d, **casse}) is None


@pytest.fixture
def waf(monkeypatch, tmp_path):
    w = T._importer_waf()
    monkeypatch.setattr(w, "POPULATIONS_CACHE", tmp_path / "populations.json")
    monkeypatch.setattr(w, "_maintenant", lambda: MAINTENANT)
    w.app.dependency_overrides.clear()
    w.app.dependency_overrides[w.require_lecture_ai] = lambda: {"sub": "lecteur"}
    yield w
    w.app.dependency_overrides.clear()


def test_route_rend_les_premieres_du_cache_avec_la_meme_garde(waf, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    releve = _calc([ANCIENNE, _ligne("8.0.0.1", "scanners", 3600)])
    (tmp_path / "populations.json").write_text(json.dumps(releve))
    monkeypatch.setattr(waf._populations, "calculer", lambda *a, **k: pytest.fail("recalcul à la requête"))
    j = TestClient(waf.app).get("/populations").json()
    p = T._pop(j, "famille:balayage_web")
    assert p["premieres_etat"] == "ok" and p["premieres"][0]["chemin"] == "/"
    route = next(r for r in waf.app.routes if getattr(r, "path", "") == "/populations")
    assert any(dep.call is waf.require_lecture_ai for dep in route.dependant.dependencies)
    assert datetime.fromtimestamp(p["premieres"][0]["t"], timezone.utc)
