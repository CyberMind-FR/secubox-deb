# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4574 : rapports PDF — base d'exploits copiée à l'identique, règle de matière, mesures, textes sans invention,
aucune adresse IP écrite, dépôt (rétention, demandes) et API (gardes, validation, 202)."""
import ast
import importlib.util
import os
import re
import time
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secubox_core.auth import require_jwt
from sas_analyse import rapports_depot as D, rapports_pdf as R

import donnees_rapports as F

PKG = Path(__file__).resolve().parents[1]
BANC = PKG.parent / "secubox-sas-banc" / "sas_banc"
IPV4 = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")


@pytest.fixture
def jeu(tmp_path, monkeypatch):
    return F.poser(tmp_path, R, monkeypatch)


def _rendu_possible():
    pytest.importorskip("fpdf")
    if not (R.POLICES / "dejavu" / "DejaVuSans.ttf").is_file():
        pytest.skip("polices DejaVu absentes")


def _texte_pdf(b: bytes, capture: list) -> str:
    """Texte du PDF par pypdf s'il est là, sinon le relevé du point d'écriture de fpdf."""
    try:
        import io
        from pypdf import PdfReader
        return "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(b)).pages)
    except ImportError:
        return "\n".join(capture)


# --- base d'exploits et techniques : copies tenues identiques --------------------------------------------------
def test_base_exploits_identique_a_sas_banc():
    assert (PKG / "sas_analyse" / "exploits.json").read_bytes() == (BANC / "exploits.json").read_bytes()


def test_techniques_identiques_a_l_analyste():
    arbre = ast.parse((BANC / "analyste.py").read_text(encoding="utf-8"))
    noeud = next(n for n in arbre.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "TECHNIQUES")
    assert ast.literal_eval(noeud.value) == R.TECHNIQUES


def test_identification_par_la_base():
    kb = R.charger_kb()
    assert R.identifier(kb, "POST /ctrlt/DeviceUpgrade_1 HTTP/1.1")["cve"] == ["CVE-2017-17215"]
    assert R.identifier(kb, "GET /cgi-bin/inconnu.cgi HTTP/1.1") is None


# --- règle de matière ------------------------------------------------------------------------------------------
def test_matiere_suffisante_ou_non(jeu):
    kb = R.charger_kb()
    assert R.matiere({"analyse": {"verdict": "x", "score": 1, "techniques": ["T1190"]}}, kb)
    assert R.matiere({"analyse": {"verdict": "x", "score": 1, "cves": ["CVE-2017-17215"]}}, kb)
    assert R.matiere({"attaques": [{"proto": "tcp", "port": 37215, "signature": "POST /ctrlt/DeviceUpgrade_1",
                                    "flux": 3}]}, kb)
    # signature inconnue seule, décomptes seuls, rien : pas de rapport
    assert not R.matiere({"attaques": [{"proto": "tcp", "port": 81, "signature": "GET /x", "flux": 3}]}, kb)
    assert not R.matiere({"contacts": 4, "issue": "fin"}, kb)
    assert not R.matiere(None, kb)
    # campagne : agrégat du banc avec analyse ou attaques
    assert R.matiere({"passages": 1, "attaques": [{"proto": "tcp", "port": 81, "signature": "GET /x", "flux": 3}]},
                     kb, campagne=True)
    assert not R.matiere({"passages": 2, "contacts": 3}, kb, campagne=True)
    el = R.acteurs_eligibles(kb)
    assert jeu["camp"] in el and jeu["sha"] in el and jeu["sans"] not in el and jeu["loader"] not in el
    assert R.source_acteur(jeu["sans"]) is None and R.source_acteur("zz") is None
    assert R.source_acteur(jeu["sha"])["nature"] == "echantillon"


# --- mesures et textes ----------------------------------------------------------------------------------------
def test_mesures_du_jour(jeu):
    kb = R.charger_kb()
    debut, fin = R.bornes("jour", F.FIN)
    m = R.mesurer(debut, fin, R.donnees(), kb)
    assert m["connexions"] == 161            # 120 + 40 + 1 (gk1) ; la session de test est exclue
    assert m["shell"] == 121 and m["sites"] == ["gk1", "gk2"]
    assert m["charges"] == 2 and m["nouvelles"] == 1 and m["telechargements"] == 3
    assert m["banc"] == 2 and m["actives"] == 1 and m["kev"] == 3
    assert m["acteurs"][0]["cle"] == jeu["camp"] and m["acteurs"][0]["rapport"]
    inconnus = [x for x in m["exploits"] if x["entree"] is None]
    assert len(inconnus) == 1 and inconnus[0]["ports"] == {"tcp/81"}
    assert set(m["techniques"]) == set(F.ANALYSE_MOZI["techniques"])


def test_textes_adosses_aux_mesures(jeu):
    kb = R.charger_kb()
    d = R.donnees()
    m = R.mesurer(*R.bornes("jour", F.FIN), d, kb)
    avant = R.mesurer(*R.bornes("jour", F.FIN - timedelta(days=1)), d, kb)
    t = R.en_bref_fiche("jour", m, avant)
    assert "161 connexions" in t.replace(" ", "") and "121 sessions" in t
    assert "« ver auto-propagateur de routeurs, très agressif » (88/100)" in t
    src = R.source_acteur(jeu["sha"], kb)
    ex = R.regrouper_exploits(src["banc"]["attaques"], kb)
    b = R.en_bref_acteur(src, ex).replace(" ", "")
    assert "2587 cibles en 90 secondes" in b and "1725 par minute" in b
    cs = " ".join(R.conseils(ex, F.ANALYSE_MOZI["techniques"], F.ANALYSE_MOZI["categories"]))
    assert "37215 (UPnP des routeurs Huawei)" in cs and "CVE-2017-17215" in cs and "UPnP" in cs
    # aucun conseil sans mesure
    assert R.conseils([], [], {}) == []


def test_masquer():
    assert R.masquer("wget http://196.189.198.153:56680/i ; 2a00:1450:4001:c21::6c") == "wget http://<ip>:56680/i ; <ip>"
    assert R.masquer("généré à 23:55:00") == "généré à 23:55:00"


# --- rendu ----------------------------------------------------------------------------------------------------
def _verifier(b: bytes, capture: list, attendus: list[str]):
    assert b.startswith(b"%PDF")
    texte = _texte_pdf(b, capture)
    for a in attendus:
        assert a in texte, a
    assert not IPV4.search("\n".join(capture)) and not IPV4.search(texte)
    for ip in F.IPS:
        assert ip not in texte


def test_fiche_du_jour(jeu):
    _rendu_possible()
    pdf, m = R._rendu_fiche("jour", F.FIN, R.donnees(), R.charger_kb())
    _verifier(bytes(pdf.output()), pdf.capture, ["Attaques du mardi 8 décembre 2026", "ver auto-propagateur",
              "CVE-2017-17215", "T1190", "signature à identifier", "https://attack.mitre.org/techniques/T1190/"])
    assert R.fiche("jour", F.FIN).startswith(b"%PDF")


def test_fiche_de_la_semaine(jeu):
    _rendu_possible()
    pdf, m = R._rendu_fiche("semaine", F.FIN, R.donnees(), R.charger_kb())
    _verifier(bytes(pdf.output()), pdf.capture, ["Tendances sur la semaine précédente", "Campagnes apparues",
              "Campagnes arrêtées", "CVE-2018-10561"])
    assert {c["id"] for c in m["arretees"]} == {jeu["sans"]}   # la campagne de la veille : moins de 72 h


def test_rapport_d_acteur(jeu):
    _rendu_possible()
    kb = R.charger_kb()
    for cle in (jeu["sha"], jeu["camp"]):
        pdf = R._rendu_acteur(R.source_acteur(cle, kb), kb)
        _verifier(bytes(pdf.output()), pdf.capture, ["Verdict : ver auto-propagateur de routeurs, très agressif",
                  "CVE-2014-8361", "T1564.001", "Se protéger", "https://nvd.nist.gov/vuln/detail/CVE-2017-17215"])
    with pytest.raises(LookupError):
        R.acteur(jeu["sans"])


# --- dépôt ----------------------------------------------------------------------------------------------------
def test_dates_et_cles():
    j = date(2026, 12, 8)
    assert D.date_valide("2026-12-08", j) == j and D.date_valide("2026-12-09", j) is None
    for x in ("2026-13-01", "2026-12-8", "2025-01-01", "../x", ""):
        assert D.date_valide(x, j) is None
    assert D.cle_valide("acteurs", "a" * 64) and D.cle_valide("acteurs", "0123456789abcdef")
    assert not D.cle_valide("acteurs", "../" + "a" * 61) and not D.cle_valide("autre", "2026-12-08")


def test_retention_et_demandes(tmp_path, monkeypatch):
    for g in ("jour", "semaine", "acteurs", "demandes"):
        (tmp_path / g).mkdir()
    for i in range(35):
        D.ecrire(tmp_path, "jour", (date(2026, 1, 1) + timedelta(days=i)).isoformat(), b"%PDF-1.4 x")
    for i in range(14):
        D.ecrire(tmp_path, "semaine", (date(2026, 1, 4) + timedelta(days=7 * i)).isoformat(), b"%PDF-1.4 x")
    D.purger(tmp_path)
    assert len(list((tmp_path / "jour").glob("*.pdf"))) == 30 and not (tmp_path / "jour" / "2026-01-01.pdf").exists()
    assert len(list((tmp_path / "semaine").glob("*.pdf"))) == 12
    with pytest.raises(ValueError):
        D.ecrire(tmp_path, "jour", "2026-01-01", b"<html>")
    D.demander(tmp_path, "jour", "2026-12-08")
    D.demander(tmp_path, "jour", "2026-12-08")      # idempotent
    (tmp_path / "demandes" / "n'importe-quoi").touch()
    fait = []
    monkeypatch.setattr(D, "generer", lambda r, g, c: fait.append((g, c)))
    monkeypatch.setattr(D, "date_valide", lambda c, a: date.fromisoformat(c))
    b = D.traiter_demandes(tmp_path)
    assert fait == [("jour", "2026-12-08")] and b["refuses"] == 1 and not list((tmp_path / "demandes").iterdir())
    assert {x["cle"] for x in D.lister(tmp_path)["semaine"]} and D.lister(tmp_path)["acteurs"] == []


def test_a_jour(tmp_path, jeu):
    D.ecrire(tmp_path, "jour", "2026-12-01", b"%PDF-1.4 x")      # période close : à jour
    assert D.a_jour(tmp_path, "jour", "2026-12-01")
    p = D.ecrire(tmp_path, "acteurs", jeu["sha"], b"%PDF-1.4 x")
    assert D.a_jour(tmp_path, "acteurs", jeu["sha"])
    vieux = time.time() - 3600
    os.utime(p, (vieux, vieux))                                    # analyse plus récente que le PDF
    assert not D.a_jour(tmp_path, "acteurs", jeu["sha"])
    auj = datetime.now(R.fuseau()).date().isoformat()
    q = D.ecrire(tmp_path, "jour", auj, b"%PDF-1.4 x")
    assert D.a_jour(tmp_path, "jour", auj)
    os.utime(q, (vieux, vieux))                                    # période en cours, plus de 15 min
    assert not D.a_jour(tmp_path, "jour", auj)


# --- API ------------------------------------------------------------------------------------------------------
_spec = importlib.util.spec_from_file_location("sas_analyse_api_rapports", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)


@pytest.fixture
def client(tmp_path, monkeypatch, jeu):
    monkeypatch.setattr(main, "ETAT", tmp_path / "etat")
    monkeypatch.setattr(main, "ANALYSE", tmp_path / "ana")
    for g in ("jour", "semaine", "acteurs", "demandes"):
        (tmp_path / "etat" / "rapports" / g).mkdir(parents=True, exist_ok=True)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), tmp_path / "etat" / "rapports"
    main.app.dependency_overrides.clear()


def test_routes_rapports_gardees():
    gardes = {r.path: [d.call for d in r.dependant.dependencies] for r in main.app.routes if hasattr(r, "dependant")}
    for chemin in ("/rapports", "/rapports/fiche", "/rapports/acteur/{cle}.pdf"):
        assert require_jwt in gardes[chemin], chemin


def test_api_validation_et_preparation(client, jeu):
    c, racine = client
    assert c.get("/rapports/fiche?periode=mois").status_code == 400
    assert c.get("/rapports/fiche?periode=jour&date=2026-02-30").status_code == 400
    demain = (datetime.now(R.fuseau()).date() + timedelta(days=1)).isoformat()
    assert c.get(f"/rapports/fiche?periode=jour&date={demain}").status_code == 400
    assert c.get("/rapports/acteur/ABC.pdf").status_code == 400
    assert c.get(f"/rapports/acteur/{jeu['sans']}.pdf").status_code == 404
    r = c.get(f"/rapports/acteur/{jeu['camp']}.pdf")
    assert r.status_code == 202 and r.json()["etat"] == "en_preparation"
    assert (racine / "demandes" / f"acteurs-{jeu['camp']}").exists()
    auj = datetime.now(R.fuseau()).date().isoformat()
    assert c.get("/rapports/fiche?periode=semaine").status_code == 202
    assert (racine / "demandes" / f"semaine-{auj}").exists()
    D.ecrire(racine, "acteurs", jeu["camp"], b"%PDF-1.4 essai")
    r = c.get(f"/rapports/acteur/{jeu['camp']}.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF")
    lst = c.get("/rapports").json()
    assert jeu["camp"] in lst["acteurs_eligibles"] and lst["acteurs"][0]["cle"] == jeu["camp"]
