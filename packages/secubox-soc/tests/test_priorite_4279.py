# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4279 — priorité par le risque : score pur (critères, « abs », escalade), référentiel de criticité, producteur, route."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient  # noqa: E402

from api import criticite, main, priorite as P, priorites as R  # noqa: E402
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

T = 1_764_750_000


def obj(**k):
    base = {"id": "x", "type": "population", "titre": "t", "perimetre": [], "compteurs": {}, "danger": {}, "preuves": {}, "confiance": {}}
    base.update(k)
    return base


def site(nom="www.exemple.test", crit="normale", expo="publique"):
    return {"cible": nom, "genre": "vhost", "criticite": crit, "exposition": expo, "source": "test"}


def crit(r, cle):
    return next(c for c in r["criteres"] if c["cle"] == cle)


# ── score pur ────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_bareme_somme_100_et_niveaux():
    assert sum(m for _, _, m in P.CRITERES) == 100
    assert [P.niveau(v) for v in (100, 85, 84, 65, 64, 40, 39, 0)] == ["P0", "P0", "P1", "P1", "P2", "P2", "P3", "P3"]


def test_absent_jamais_compte_zero_et_score_sur_le_max_connu():
    r = P.evaluer(obj())
    assert r["max_connu"] == 0 and r["total"] == 0 and r["pourcent"] == 0
    assert set(r["absents"]) == {c for c, _, _ in P.CRITERES}
    assert all(c["abs"] is True and c["points"] is None and c["source"] for c in r["criteres"])
    r = P.evaluer(obj(perimetre=[site(crit="critique")], danger={"famille": "messagerie"}))
    assert r["max_connu"] == 15 + 20 + 20 and r["total"] == 15 + 14 + 20      # 49/55, pas 49/100
    assert r["pourcent"] == round(100 * 49 / 55)
    assert "recurrence" in r["absents"] and crit(r, "recurrence")["source"] == "pas de dates"


def test_peu_de_criteres_connus_plafonne_a_p1():
    r = P.evaluer(obj(perimetre=[site(crit="critique")], danger={"famille": "messagerie"}))
    assert r["niveau_score"] == "P0" and r["niveau"] == "P1" and any("plafonné" in x for x in r["escalade"])


def test_serie_de_jours_non_mesures_est_absente():
    r = P.evaluer(obj(compteurs={"serie_jours": [None] * 7}))
    assert crit(r, "recurrence")["abs"] is True
    r = P.evaluer(obj(compteurs={"serie_jours": [0, 0, 0, 0, 0, 0, 0]}))
    assert crit(r, "recurrence")["abs"] is False and crit(r, "recurrence")["points"] == 0   # 0 mesuré n'est pas absent


def gitconfig(**k):
    """La campagne réelle du 03/12 : 5 adresses, 1065/1385 sondes de haute valeur sur /.git/config, sans cible."""
    o = obj(type="campagne", compteurs={"sondes": 1385, "adresses": 5}, danger={"haute_valeur": 1065, "outil": None},
            confiance={"origine": "profileur", "membres": 5})
    o.update(k)
    return o


def test_haute_valeur_cible_inconnue_au_moins_p2_et_suspect():
    r = P.evaluer(gitconfig())
    assert crit(r, "dangerosite")["points"] == 20 and crit(r, "exposition")["abs"] and crit(r, "impact")["abs"]
    assert P.RANG[r["niveau"]] <= P.RANG["P2"] and r["etat"] == "suspect"
    assert any("cible à établir" in x for x in r["escalade"]) or r["niveau_score"] in ("P0", "P1", "P2")


def test_haute_valeur_sur_cible_reelle_au_moins_p1():
    r = P.evaluer(gitconfig(perimetre=[site(crit="faible", expo="interne")]))
    assert r["niveau"] in ("P0", "P1")
    assert crit(r, "exposition")["points"] == 6 and crit(r, "impact")["points"] == 5


def test_haute_valeur_faible_part_ne_monte_pas():
    o = gitconfig(danger={"haute_valeur": 10})
    o["perimetre"] = [site(crit="faible", expo="non_servie")]
    o["compteurs"] = {"sondes": 1385, "adresses": 1}
    r = P.evaluer(o)
    assert P.part_haute_valeur(o) == 0 and r["niveau"] == "P3" and r["escalade"] == []


def test_leurre_seul_au_plus_p3_et_observe():
    o = gitconfig(perimetre=[site("leurre.exemple.test", crit="leurre")])
    r = P.evaluer(o)
    assert r["niveau"] == "P3" and r["etat"] == "observe"
    assert crit(r, "exposition")["points"] == 2 and crit(r, "impact")["points"] == 1


def test_leurre_et_cible_reelle_n_est_pas_leurre_seul():
    o = gitconfig(perimetre=[site("leurre.exemple.test", crit="leurre"), site(crit="haute")])
    assert not P.leurre_seul(o) and P.evaluer(o)["niveau"] in ("P0", "P1")


def test_succes_confirme_p0_meme_sur_peu_de_points():
    r = P.evaluer(obj(preuves={"succes": True}, compteurs={"actives_24h": 1}))
    assert r["niveau"] == "P0" and r["etat"] == "confirme" and "succès confirmé : P0" in r["escalade"]


def test_cve_presente_sur_la_box_au_moins_p1():
    o = obj(perimetre=[site(crit="faible", expo="non_servie")], danger={"famille": "collecte", "cves": ["CVE-2025-0003"]},
            preuves={"cves_vulnerables": ["CVE-2025-0003"]}, compteurs={"actives_24h": 1, "serie_jours": [0, 0, 0, 0, 0, 0, 1]},
            confiance={"origine": "famille"})
    r = P.evaluer(o)
    assert crit(r, "vulnerabilite")["points"] == 10 and r["niveau"] in ("P0", "P1") and r["etat"] == "suspect"
    o["preuves"] = {"cves_vulnerables": []}
    assert P.evaluer(o)["criteres"][6]["points"] == 2
    o["preuves"] = {"cves_vulnerables": None}
    assert crit(P.evaluer(o), "vulnerabilite")["abs"] is True


def test_critique_et_dangereux_au_moins_p1():
    o = obj(perimetre=[site(crit="critique", expo="interne")], danger={"famille": "messagerie"},
            compteurs={"actives_24h": 0, "serie_jours": [0] * 7, "reseaux": 1}, confiance={"origine": "famille"},
            preuves={})
    r = P.evaluer(o)
    assert r["niveau"] in ("P0", "P1")


def test_entree_mal_formee_ne_leve_pas():
    for o in (None, [], "x", {"perimetre": "x", "compteurs": [], "danger": None}, {"compteurs": {"sondes": True, "actives_24h": -3}}):
        r = P.evaluer(o)
        assert r["niveau"] in P.RANG


def test_aucun_effet_de_blocage():
    src = (Path(P.__file__).read_text() + Path(R.__file__).read_text())
    for interdit in ("wafctl", "subprocess", "sudo", "/ban", "nft "):
        assert interdit not in src, interdit


# ── référentiel de criticité ─────────────────────────────────────────────────────────────────────────────────────────

REF = '[vhosts]\n"mail.exemple.test" = "critique"\n"*.exemple.test" = "haute"\n"leurre.*" = "leurre"\n[modules]\nmail = "critique"\n'


@pytest.fixture
def fichiers(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_SOC_CRITICITE", str(tmp_path / "criticite.toml"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    for cle, nom in (("SECUBOX_SOC_WAF_POPULATIONS", "populations.json"), ("SECUBOX_SOC_WAF_CAMPAGNES", "campaigns.json"),
                     ("SECUBOX_SOC_WAF_ROUTES", "routes.json"), ("SECUBOX_SOC_HAPROXY_TOML", "haproxy.toml"),
                     ("SECUBOX_SOC_CVE_PAQUETS", "paquets-vulns.json"), ("SECUBOX_SOC_PRIORITES", "priorites.json")):
        monkeypatch.setenv(cle, str(tmp_path / nom))
    R.vider()
    yield tmp_path
    R.vider()


def test_correspondance_exacte_puis_motif_le_plus_long_puis_defaut():
    ref = criticite.valider(REF)
    assert criticite.pour_vhost(ref, "MAIL.exemple.test")[0] == "critique"
    assert criticite.pour_vhost(ref, "www.exemple.test") == ("haute", "référentiel : *.exemple.test")
    assert criticite.pour_vhost(ref, "leurre.autre.test")[0] == "leurre"
    assert criticite.pour_vhost(ref, "ailleurs.test") == ("normale", "défaut prudent")
    assert criticite.pour_module(ref, "mail")[0] == "critique" and criticite.pour_module(ref, "ssh")[0] == "normale"


@pytest.mark.parametrize("texte", ['[vhosts]\n"a" = "grave"\n', "[autre]\n", '[vhosts]\n"a b" = "haute"\n', "[[x", 'vhosts = 3\n'])
def test_referentiel_invalide_refuse(texte):
    with pytest.raises(criticite.Invalide):
        criticite.valider(texte)


def test_absent_ou_invalide_vaut_defaut_prudent(fichiers):
    assert criticite.charger() == ({"vhosts": {}, "modules": {}}, "absent")
    (fichiers / "criticite.toml").write_text('[vhosts]\n"a" = "grave"\n')
    ref, motif = criticite.charger()
    assert ref == {"vhosts": {}, "modules": {}} and motif.startswith("invalide")


def test_ecriture_double_tampon_auditee_et_retour_arriere(fichiers, monkeypatch):
    assert criticite.ecrire(REF, "admin") == {"vhosts": 3, "modules": 1}
    f = fichiers / "criticite.toml"
    assert f.read_text() == REF and oct(f.stat().st_mode & 0o777) == "0o640"
    ligne = json.loads((fichiers / "audit.log").read_text().splitlines()[-1])
    assert ligne["action"] == "criticite-ecrire" and ligne["operateur"] == "admin" and ligne["module"] == "soc"
    with pytest.raises(criticite.Invalide):
        criticite.ecrire('[vhosts]\n"a" = "grave"\n', "admin")
    assert f.read_text() == REF                                          # un texte invalide ne touche à rien
    neuf = '[modules]\nmail = "haute"\n'

    def audit_ko(_):
        raise criticite.defense_etat.AuditIndisponible("OSError")
    monkeypatch.setattr(criticite.defense_etat, "ecrire_audit", audit_ko)
    with pytest.raises(criticite.defense_etat.AuditIndisponible):
        criticite.ecrire(neuf, "admin")
    assert f.read_text() == REF                                          # sans trace d'audit, le changement est défait
    assert not [x for x in os.listdir(fichiers) if x.endswith(".ombre")]


# ── producteur (formes réelles des relevés) ─────────────────────────────────────────────────────────────────────────

def ecrire_sources(d, routes=True, cve=True, ref=True):
    pops = {"genere_le": T, "complet": True, "populations": [
        {"id": "profileur:aaaa1111", "famille": "balayage_web", "nom_cible": "www.exemple.test", "cibles": ["www.exemple.test", "evil.invalid"],
         "adresses": 42, "reseaux": 9, "actives_24h": 12, "bannies_24h": 3, "serie": [3, 5, 8, 0, 9, 14, 6], "rotation": False,
         "cves": [], "etat": "observee"},
        {"id": "famille:messagerie", "famille": "messagerie", "nom_cible": "compte@exemple.test", "cibles": ["compte@exemple.test"],
         "adresses": 38, "reseaux": 9, "actives_24h": 38, "bannies_24h": 38, "serie": [0, 0, 12, 30, 44, 51, 9], "cves": [], "etat": "bannie"},
        {"id": "famille:collecte", "famille": "collecte", "cibles": ["leurre.exemple.test"], "adresses": 400, "reseaux": 60,
         "actives_24h": 150, "bannies_24h": 0, "serie": [50] * 7, "rotation": True, "cves": ["CVE-2025-0003"], "etat": "observee"},
        {"id": "famille:autre", "famille": "autre", "cibles": [], "adresses": 3, "actives_24h": 0, "serie": [1, 0, 0, 0, 0, 0, 0], "etat": "inactive"}]}
    camps = {"attaquants": 60, "campagnes": [
        {"signature": "aaaa1111", "outil": "nuclei", "attaquants": ["198.51.100.%d" % i for i in range(42)], "sondes": 900,
         "exemple_sequence": ["/wp-login.php"], "haute_valeur": 30},
        {"signature": "beef0001", "attaquants": ["192.0.2.%d" % i for i in range(5)], "sondes": 1385,
         "exemple_sequence": ["/.git/config", "/.git/config", "/.env"], "haute_valeur": 1065},
        {"signature": "cafe0002", "attaquants": ["192.0.2.200"], "sondes": 3, "exemple_sequence": ["/"], "haute_valeur": 0},
        {"signature": "dead0003", "attaquants": ["192.0.2.%d" % i for i in range(3)], "sondes": 40,
         "exemple_sequence": ["/<script>alert(1)</script>"], "haute_valeur": 0}]}
    (d / "populations.json").write_text(json.dumps(pops))
    (d / "campaigns.json").write_text(json.dumps(camps))
    if routes:
        (d / "routes.json").write_text(json.dumps({"www.exemple.test": {}, "leurre.exemple.test": {}, "admin.exemple.test": {}}))
        (d / "haproxy.toml").write_text('[vhosts.leurre]\ndomain = "leurre.exemple.test"\nwaf_bypass = false\n')
    if cve:
        (d / "paquets-vulns.json").write_text(json.dumps({"paquets": [{"paquet": "openssl", "cves": [{"cve": "CVE-2025-0003"}]}]}))
    if ref:
        (d / "criticite.toml").write_text('[vhosts]\n"www.exemple.test" = "haute"\n"leurre.*" = "leurre"\n[modules]\nmail = "critique"\n')


def test_producteur_formes_reelles(fichiers):
    ecrire_sources(fichiers)
    r = R.calculer(T)
    par = {x["id"]: x for x in r["items"]}
    assert r["complet"] is True and all(s["ok"] for s in r["sources"])
    # la campagne /.git/config, sans carte, paraît dans les priorités
    g = par["campagne:beef0001"]
    assert g["carte"] is False and g["titre"] == "Campagne d’attaque : /.git/config" and g["etat"] == "suspect"
    assert P.RANG[g["niveau"]] <= P.RANG["P2"] and g["chiffres"]["haute_valeur"] == 1065 and g["chiffres"]["attaquants"] == 5
    assert {"exposition", "impact", "recurrence", "vulnerabilite"} <= set(g["absents"])
    # la campagne qui a sa population n'apparaît qu'une fois, enrichie de ses sondes
    assert "campagne:aaaa1111" not in par and par["population:profileur:aaaa1111"]["chiffres"]["sondes"] == 900
    w = par["population:profileur:aaaa1111"]
    assert w["carte"] is True and w["reponse"] == "observee" and w["titre"] == "Balayage des sites web : www.exemple.test"
    assert {"cible": "un nom non servi", "criticite": "faible", "exposition": "non_servie"} in w["perimetre"]
    # leurre seul : au plus P3 malgré le volume ; CVE présente mais sur un leurre : pas d'escalade
    c = par["population:famille:collecte"]
    assert c["niveau"] == "P3" and c["etat"] == "observe" and next(k for k in c["criteres"] if k["cle"] == "vulnerabilite")["points"] == 10
    # messagerie : module critique (référentiel)
    m = par["population:famille:messagerie"]
    assert m["perimetre"][0]["criticite"] == "critique" and m["niveau"] in ("P0", "P1") and m["reponse"] == "bannie"
    # bruit de fond (une adresse, aucune sonde de haute valeur) et population inactive écartés ; texte d'attaquant jamais recopié
    assert "campagne:cafe0002" not in par and "population:famille:autre" not in par
    assert par["campagne:dead0003"]["titre"] == "Campagne d’attaque"
    texte = json.dumps(r)
    assert "192.0.2." not in texte and "198.51.100." not in texte and "evil.invalid" not in texte and "<script>" not in texte
    assert [x["niveau"] for x in r["items"]] == sorted((x["niveau"] for x in r["items"]), key=P.RANG.get)
    assert sum(r["compte"].values()) == len(r["items"])


def test_sources_absentes_dites_et_abs(fichiers):
    ecrire_sources(fichiers, routes=False, cve=False, ref=False)
    r = R.calculer(T)
    src = {s["id"]: s for s in r["sources"]}
    assert src["routes"]["ok"] is False and src["cve"]["erreur"] == "absent" and "normale" in src["criticite"]["erreur"]
    w = next(x for x in r["items"] if x["id"] == "population:profileur:aaaa1111")
    assert next(k for k in w["criteres"] if k["cle"] == "exposition")["abs"] is True
    c = next(x for x in r["items"] if x["id"] == "population:famille:collecte")
    assert next(k for k in c["criteres"] if k["cle"] == "vulnerabilite")["abs"] is True


def test_double_tampon_partiel_ne_remplace_pas_complet(fichiers):
    ecrire_sources(fichiers)
    assert R.produire(T) is True
    (fichiers / "campaigns.json").unlink()
    assert R.produire(T + 60) is False                                    # partiel, complet de moins de 15 min en place
    assert json.loads((fichiers / "priorites.json").read_text())["genere_le"] == T
    assert R.produire(T + R.DOUBLE_TAMPON_S + 1) is True
    assert oct((fichiers / "priorites.json").stat().st_mode & 0o777) == "0o640"


@pytest.fixture
def client():
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        yield TestClient(main.app)
    finally:
        main.app.dependency_overrides.pop(require_lecture, None)
        main.app.dependency_overrides.pop(require_jwt, None)


def test_route_premier_demarrage_puis_releve_sans_calcul(fichiers, client, monkeypatch):
    j = client.get("/priorites").json()
    assert j["disponible"] is False and j["items"] == [] and j["sources"][0]["erreur"] == "pas encore calculé"
    ecrire_sources(fichiers)
    R.produire(int(time.time()) - 30)
    R.vider()
    monkeypatch.setattr(R, "calculer", lambda *_: pytest.fail("la route ne calcule jamais"))
    j = client.get("/priorites").json()
    assert j["disponible"] is True and j["age_s"] >= 30 and j["items"]


def test_routes_criticite(fichiers, client):
    assert client.get("/criticite").json()["erreur"] == "absent"
    r = client.post("/criticite", json={"texte": '[vhosts]\n"a" = "grave"\n'})
    assert r.status_code == 400
    r = client.post("/criticite", json={"texte": REF})
    assert r.status_code == 200 and r.json() == {"ok": True, "vhosts": 3, "modules": 1}
    assert client.get("/criticite").json()["referentiel"]["modules"] == {"mail": "critique"}


def test_gardes_des_routes():
    gardes = {}
    for r in main.app.routes:
        if getattr(r, "path", "") in ("/priorites", "/criticite"):
            deps = [d.call for d in r.dependant.dependencies]
            for m in r.methods:
                gardes[(m, r.path)] = deps
    assert require_lecture in gardes[("GET", "/priorites")] and require_lecture in gardes[("GET", "/criticite")]
    assert require_jwt in gardes[("POST", "/criticite")]


# ── page Situations ──────────────────────────────────────────────────────────────────────────────────────────────────

PAGE = (Path(__file__).resolve().parents[1] / "www" / "soc" / "situations.html").read_text(encoding="utf-8")


def test_page_statique_priorites():
    assert "'/api/v1/soc/priorites'" in PAGE and "POST" not in PAGE and "innerHTML" not in PAGE
    assert "backdrop-filter" not in PAGE and "blur(" not in PAGE                                 # Aurora, sans flou


@pytest.fixture(scope="module")
def nav():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


def _page(nav, prio, largeur=1280):
    from test_situations_3963 import ouvre, reponse
    rep = reponse()
    rep["situations"][0]["id"] = "population:profileur:aaaa1111"
    p = ouvre(nav, rep, taille=(largeur, 900))
    if prio is not None:
        p.route("http://sbx.test/api/v1/soc/priorites", lambda r: r.fulfill(
            status=prio if isinstance(prio, int) else 200, content_type="application/json", body="{}" if isinstance(prio, int) else json.dumps(prio)))
        p.reload()
    return p


def _releve(fichiers):
    ecrire_sources(fichiers)
    r = R.calculer(int(time.time()))
    r["items"][0]["titre"] += " <img src=x onerror=window.xss=1>"
    return {**r, "disponible": True, "age_s": 30}


def test_page_bloc_priorites_campagne_sans_carte_et_detail(nav, fichiers):
    p = _page(nav, _releve(fichiers))
    p.wait_for_selector("#prio details[data-prio='campagne:beef0001']")
    t = p.inner_text("#prio")
    assert "Priorités, par le risque" in t and "sans carte" in t and "/.git/config" in t
    assert p.evaluate("window.xss") is None and p.locator("#prio img").count() == 0
    p.click("#prio details[data-prio='campagne:beef0001'] summary")
    p.wait_for_selector("#prio details[data-prio='campagne:beef0001'] .corps")
    d = p.inner_text("#prio details[data-prio='campagne:beef0001']")
    assert "abs" in d and "Cible inconnue" in d and "Pas de carte de situation" in d and "40/45 (89 %)" in d
    # la situation qui a sa priorité porte la pastille, et son dossier le détail des critères
    p.wait_for_selector("#liste .item[data-id='population:profileur:aaaa1111'] .pb")
    p.click("#liste .item[data-id='population:profileur:aaaa1111']")
    p.wait_for_selector("#dossier .dprio")
    assert "Priorité" in p.inner_text("#dossier .dprio summary")
    assert p.erreurs == []
    p.context.close()


@pytest.mark.parametrize("prio,attendu", [(404, "Priorités indisponibles"), ({"disponible": False, "items": []}, "pas encore calculées")])
def test_page_priorites_absentes_dites_sans_erreur(nav, prio, attendu):
    p = _page(nav, prio)
    p.wait_for_function(f"document.querySelector('#prio').textContent.includes({json.dumps(attendu)})")
    assert p.locator("#prio .compte").inner_text().count("—") == 4 and p.erreurs == []
    p.context.close()


@pytest.mark.parametrize("largeur", [1400, 420])
def test_page_priorites_sans_debordement(nav, fichiers, largeur):
    p = _page(nav, _releve(fichiers), largeur)
    p.wait_for_selector("#prio details")
    p.click("#prio details >> nth=0 >> summary")
    p.wait_for_selector("#prio details .corps")
    assert p.evaluate("document.documentElement.scrollWidth") <= largeur and p.erreurs == []
    assert p.evaluate("[...document.querySelectorAll('#prio summary')].filter(e=>e.offsetParent&&e.getBoundingClientRect().height<40).length") == 0
    p.screenshot(path=str(fichiers / f"prio-{largeur}.png"), full_page=True)
    p.context.close()


def test_page_demo_priorites_sans_appel(nav):
    from test_situations_3963 import ouvre, reponse
    p = ouvre(nav, reponse(), url="situations.html?demo=1")
    p.wait_for_selector("#prio details")
    assert "Campagne d’attaque : /.git/config" in p.inner_text("#prio") and p.appels == [] and p.erreurs == []
    p.context.close()
