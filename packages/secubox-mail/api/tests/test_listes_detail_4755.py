# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Détail d'une liste de diffusion (#4755) : confirmations en attente, type modifiable, alerte de domaine (MX),
gardes et cloisonnement des nouvelles routes, échappement du sujet dans la page.

Aucun conteneur, aucun DNS réel : subprocess et la résolution sont remplacés.
"""
import importlib.util
import json
import pathlib
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

RACINE = pathlib.Path(__file__).parents[2]
sys.path.insert(0, str(RACINE))

spec = importlib.util.spec_from_file_location("listes_ctl_4755", RACINE / "lib" / "mail" / "listes.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

from api.main import app  # noqa: E402
from api.routers import listes as R  # noqa: E402

CONF = {"container": "mail", "lxc_path": "/data/lxc", "data_path": "/nulle/part"}
client = TestClient(app)


# ─── Validation avant mailctl / lxc-attach ───────────────────────────────────
@pytest.mark.parametrize("dom", ["gk2.secubox.in", "secubox.in", "A.Exemple.FR"])
def test_domaine_accepte(dom):
    assert R.domaine_ou_422(dom) == dom.lower()
    assert L.domaine_valide(dom.lower()) == dom.lower()


@pytest.mark.parametrize("dom", ["", "in", "-a.fr", "a..fr", "a.fr;id", "a.fr\n", "$(id).fr", "../etc", "a b.fr",
                                 "x" * 254 + ".fr", None])
def test_domaine_refuse(dom):
    with pytest.raises(Exception):
        R.domaine_ou_422(dom)
    with pytest.raises(L.Refus):
        L.verifier_domaine(CONF, dom, servis=["secubox.in"])


@pytest.mark.parametrize("nom", ["../info", "info;id", "Info", "-x"])
def test_confirmations_nom_refuse_avant_conteneur(nom, monkeypatch):
    monkeypatch.setattr(L.subprocess, "run", lambda *a, **k: pytest.fail("conteneur appelé"))
    with pytest.raises(L.Refus):
        L.principal(["confirmations", nom], conf=CONF)


# ─── Confirmations en attente (spool subconf) ────────────────────────────────
def test_confirmations_arguments_et_analyse(monkeypatch):
    vus = []

    def faux(cmd, input=None, capture_output=True, timeout=None, text=True):
        vus.append(cmd)
        out = ("3edb3cfa683609b7-alice=exemple.fr\t1000\tAlice@Exemple.fr\n"
               "5fe4c7a76cf90d85-bob=exemple.fr\t2000\tbob@exemple.fr\n"
               "bad\tx\tpas une adresse\n"
               "$(id)\t3000\tc@d.fr\n")
        return subprocess.CompletedProcess(cmd, 0, out, "")
    monkeypatch.setattr(L.subprocess, "run", faux)
    d = L.confirmations(CONF, "info")
    cmd = vus[0]
    assert cmd[:6] == ["lxc-attach", "-P", "/data/lxc", "-n", "mail", "--"]
    # Script fixe, valeur en paramètre positionnel : le chemin n'est jamais interpolé dans le script.
    assert cmd[6] == "sh" and cmd[-1] == "/var/spool/mlmmj/info" and "/var/spool/mlmmj/info" not in cmd[8]
    assert [c["adresse"] for c in d["confirmations"]] == ["bob@exemple.fr", "alice@exemple.fr"]
    assert d["total"] == 2


def test_anciennete_des_confirmations():
    items = L.analyser_confirmations("ab12-x=y.fr\t1000\tx@y.fr\n", maintenant=4600)
    assert items == [{"adresse": "x@y.fr", "depuis": 1000, "age_s": 3600}]


# ─── Alerte de domaine (MX simulé) ───────────────────────────────────────────
SERVIS = ["gk2.secubox.in", "secubox.in"]
IP = {"mail.secubox.in": {"82.67.100.75"}, "mx.ailleurs.fr": {"203.0.113.9"}}


def test_mx_absent_alerte_et_propose_les_domaines_servis():
    v = L.evaluer_domaine("gk2.secubox.in", SERVIS, {"gk2.secubox.in": [], "secubox.in": ["mail.secubox.in"]}, IP)
    assert v["etat"] == "sans_mx" and v["alerte"] is True
    assert v["domaines_recus"] == ["secubox.in"]


def test_mx_vers_la_box_sans_alerte():
    mx = {"gk2.secubox.in": ["mail.secubox.in"], "secubox.in": ["mail.secubox.in"]}
    v = L.evaluer_domaine("gk2.secubox.in", SERVIS, mx, IP)
    assert v["etat"] == "ok" and v["alerte"] is False


def test_mx_ailleurs_alerte():
    mx = {"gk2.secubox.in": ["mx.ailleurs.fr"], "secubox.in": ["mail.secubox.in"]}
    v = L.evaluer_domaine("gk2.secubox.in", SERVIS, mx, IP)
    assert v["etat"] == "mx_ailleurs" and v["alerte"] is True


def test_domaine_non_servi_alerte():
    v = L.evaluer_domaine("autre.fr", SERVIS, {"autre.fr": ["mail.secubox.in"]}, IP)
    assert v["etat"] == "non_servi" and v["alerte"] is True


def test_dns_muet_pas_d_alerte_fausse():
    v = L.evaluer_domaine("gk2.secubox.in", SERVIS, {"gk2.secubox.in": None, "secubox.in": None}, {})
    assert v["etat"] == "inconnu" and v["alerte"] is False


def test_releve_dns_en_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(L, "CACHE_MX", str(tmp_path / "mx.json"))
    appels = []
    monkeypatch.setattr(L, "cibles_mx", lambda d: appels.append(d) or ([] if d.startswith("gk2") else ["mail.secubox.in"]))
    monkeypatch.setattr(L, "adresses_de", lambda h: {"82.67.100.75"})
    v1 = L.verifier_domaine(CONF, "gk2.secubox.in", servis=SERVIS)
    v2 = L.verifier_domaine(CONF, "gk2.secubox.in", servis=SERVIS)
    assert v1 == v2 and v1["etat"] == "sans_mx"
    assert len(appels) == 2          # un seul relevé (2 domaines), le second passage lit le cache
    assert json.loads((tmp_path / "mx.json").read_text())["mx"]["gk2.secubox.in"] == []


def test_echec_dns_non_mis_en_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(L, "CACHE_MX", str(tmp_path / "mx.json"))
    monkeypatch.setattr(L, "cibles_mx", lambda d: None)
    L.releve_dns(SERVIS)
    assert not (tmp_path / "mx.json").exists()


def test_resolution_dig_liste_d_arguments(monkeypatch):
    import builtins
    vrai = builtins.__import__

    def sans_dnspython(nom, *a, **k):
        if nom.startswith("dns"):
            raise ImportError
        return vrai(nom, *a, **k)
    vus = []
    monkeypatch.setattr(builtins, "__import__", sans_dnspython)
    monkeypatch.setattr(L.subprocess, "run", lambda cmd, **k: vus.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, "10 mail.secubox.in.\n", ""))
    assert L.cibles_mx("secubox.in") == ["mail.secubox.in"]
    assert vus[0][-1] == "secubox.in" and "--" not in vus[0] and isinstance(vus[0], list)


def test_creation_non_bloquee_par_l_alerte(monkeypatch, tmp_path):
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(L, "domaines_servis", lambda conf: SERVIS)
    monkeypatch.setattr(L, "dans", lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(L, "reglages_type", lambda *a, **k: None)
    monkeypatch.setattr(L, "ecrire_controle", lambda *a, **k: None)
    monkeypatch.setattr(L, "tables", lambda *a, **k: None)
    monkeypatch.setattr(L, "verifier_domaine", lambda conf, d: {"etat": "sans_mx", "alerte": True})
    r = L.creer(CONF, "info", "gk2.secubox.in", "annonces", "a@secubox.in")
    assert r["success"] is True and r["alerte_domaine"]["alerte"] is True


# ─── Type modifiable par les réglages ────────────────────────────────────────
def test_reglages_type_change_et_audit(monkeypatch, tmp_path):
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(L, "une_liste", lambda conf, nom: {"type": "annonces", "moderee": True})
    vus = []
    monkeypatch.setattr(L, "reglages_type", lambda conf, nom, t, m: vus.append((nom, t, m)))
    r = L.reglages(CONF, "info", {"type": "discussion"})
    assert r["modifies"] == ["type"] and vus == [("info", "discussion", True)]
    assert '"action": "liste_reglages"' in (tmp_path / "audit.log").read_text()
    with pytest.raises(L.Refus):
        L.reglages(CONF, "info", {"type": "forum"})


# ─── API : gardes, cloisonnement, délégation ─────────────────────────────────
@pytest.mark.parametrize("chemin", ["/listes/info/confirmations", "/listes/domaines/verifier?domaine=secubox.in"])
def test_nouvelles_routes_gardees(chemin, monkeypatch):
    monkeypatch.setattr(app, "dependency_overrides", {})
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé sans jeton"))
    assert client.get(chemin).status_code in (401, 403)


def test_lecture_seule_ne_voit_pas_les_confirmations(monkeypatch):
    """Cloisonnement : un jeton de simple lecture ne suffit pas pour des adresses personnelles."""
    from secubox_core.auth import require_lecture
    monkeypatch.setattr(app, "dependency_overrides", {require_lecture: lambda: {"sub": "lecteur"}})
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    assert client.get("/listes/info/confirmations").status_code in (401, 403)
    assert client.get("/listes/domaines/verifier?domaine=secubox.in").status_code in (401, 403)


@pytest.fixture
def admin():
    from secubox_core.auth import require_jwt, require_lecture
    avant = dict(app.dependency_overrides)
    app.dependency_overrides[require_jwt] = lambda: {"sub": "test"}
    app.dependency_overrides[require_lecture] = lambda: {"sub": "test"}
    yield
    app.dependency_overrides.clear()
    app.dependency_overrides.update(avant)


def _capture(monkeypatch, sortie='{"success": true}'):
    vus = []

    def faux(argv, input=None, capture_output=True, text=True, timeout=None):
        vus.append((argv, input))
        return subprocess.CompletedProcess(argv, 0, sortie, "")
    monkeypatch.setattr(R.subprocess, "run", faux)
    return vus


def test_verifier_domaine_delegue(admin, monkeypatch):
    vus = _capture(monkeypatch, '{"etat": "sans_mx", "alerte": true}')
    r = client.get("/listes/domaines/verifier", params={"domaine": "GK2.secubox.in"})
    assert r.status_code == 200 and r.json()["alerte"] is True
    assert vus[0][0] == ["/usr/sbin/mailctl", "listes", "domain-check", "gk2.secubox.in"]


@pytest.mark.parametrize("dom", ["a.fr;id", "$(id).fr", "-x.fr", "a..fr"])
def test_verifier_domaine_invalide_sans_ctl(admin, monkeypatch, dom):
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    assert client.get("/listes/domaines/verifier", params={"domaine": dom}).status_code == 422


def test_confirmations_delegue(admin, monkeypatch):
    vus = _capture(monkeypatch, '{"confirmations": [], "total": 0}')
    assert client.get("/listes/info/confirmations").status_code == 200
    assert vus[0][0] == ["/usr/sbin/mailctl", "listes", "confirmations", "info"]


def test_reglages_type_valide_par_le_modele(admin, monkeypatch):
    vus = _capture(monkeypatch)
    assert client.post("/listes/info/reglages", json={"type": "discussion"}).status_code == 200
    assert json.loads(vus[0][1]) == {"type": "discussion"}
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    assert client.post("/listes/info/reglages", json={"type": "forum;id"}).status_code == 422


# ─── Page : sujet et expéditeur jamais injectés comme HTML ───────────────────
PAGE = (RACINE / "www" / "mail" / "listes.html").read_text(encoding="utf-8")


def test_page_sans_innerhtml_ni_insertion_html():
    assert not re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write", PAGE)


def test_sujet_et_expediteur_en_textcontent():
    # el() pose le texte par textContent ; sujet/expéditeur des archives et de la file passent par lui.
    assert "if (txt != null) e.textContent = txt" in PAGE
    assert "el('td', '', m.sujet || '—')" in PAGE and "el('td', 'mono', m.de || '—')" in PAGE
    assert "el('div', '', m.sujet || '—')" in PAGE


def test_entetes_sujet_hostile_reste_du_texte():
    brut = b"From: <script>x</script> <a@b.fr>\r\nSubject: <img src=x onerror=alert(1)>\r\n\r\ncorps\r\n"
    h = L.entetes_courts(brut)
    # Le ctl rend le sujet tel quel (texte) ; c'est la page qui ne l'interprète jamais (textContent).
    assert h["sujet"] == "<img src=x onerror=alert(1)>" and "corps" not in json.dumps(h)


def test_cles_i18n_presentes_dans_les_5_langues():
    # Les 18 clés #4755 sont écrites dans les 5 catalogues ; en-GB complète en-US pour les anciennes.
    cles = set(re.findall(r'T\("(li\.[a-z.]+)"', PAGE)) | set(re.findall(r'data-i18n="(li\.[a-z.]+)"', PAGE))
    def lire(lg):
        return json.loads((RACINE / "www" / "mail" / "i18n" / f"{lg}.json").read_text(encoding="utf-8"))
    for lg in ("en-US", "en-GB", "de-DE", "es-ES", "it-IT"):
        cat = lire(lg)
        if lg == "en-GB":   # repli voulu en-GB → en-US (shared/i18n.js)
            cat = {**lire("en-US"), **cat}
        manque = sorted(c for c in cles if c not in cat)
        assert not manque, (lg, manque)


# ─── Cache MX : écriture sûre (mailctl tourne en root) ───────────────────────
def test_cache_ne_suit_pas_un_lien_tmp(tmp_path, monkeypatch):
    victime = tmp_path / "victime"
    victime.write_text("intact")
    monkeypatch.setattr(L, "CACHE_MX", str(tmp_path / "mx.json"))
    (tmp_path / "mx.json.tmp").symlink_to(victime)
    L._cache_ecrire({"t": 1, "mx": {}, "ip": {}})
    assert victime.read_text() == "intact"
    assert json.loads((tmp_path / "mx.json").read_text())["t"] == 1
    assert (tmp_path / "mx.json").stat().st_mode & 0o777 == 0o640


def test_cache_refuse_un_repertoire_lien(tmp_path, monkeypatch, capsys):
    vrai = tmp_path / "vrai"
    vrai.mkdir()
    (tmp_path / "lien").symlink_to(vrai)
    monkeypatch.setattr(L, "CACHE_MX", str(tmp_path / "lien" / "mx.json"))
    L._cache_ecrire({"t": 1})            # non bloquant…
    assert not (vrai / "mx.json").exists()
    assert "cache" in capsys.readouterr().err   # …mais journalisé


def test_cache_repertoire_cree_en_0750(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "CACHE_MX", str(tmp_path / "neuf" / "mx.json"))
    L._cache_ecrire({"t": 1})
    assert (tmp_path / "neuf").stat().st_mode & 0o777 == 0o750


def test_adresses_par_resoudre_avec_delai(monkeypatch):
    assert not hasattr(L, "socket")   # plus de getaddrinfo sans délai
    vus = []
    monkeypatch.setattr(L, "_resoudre", lambda nom, t: vus.append((nom, t)) or (["192.0.2.1"] if t == "A" else ["2001:db8::1"]))
    assert L.adresses_de("mail.secubox.in") == {"192.0.2.1", "2001:db8::1"}
    assert vus == [("mail.secubox.in", "A"), ("mail.secubox.in", "AAAA")]


def test_resoudre_refuse_un_nom_invalide(monkeypatch):
    monkeypatch.setattr(L.subprocess, "run", lambda *a, **k: pytest.fail("dig appelé"))
    assert L._resoudre("-x.fr", "MX") is None
